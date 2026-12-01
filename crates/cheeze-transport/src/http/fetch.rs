use std::{future::Future, io, net::SocketAddr, time::Duration};

use http_body_util::{BodyExt, Empty};
use hyper::{
    Request, Response, StatusCode, Version,
    body::{Bytes, Incoming},
    client::conn::{http1, http2},
    header,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use url::{Host, Position, Url};

use super::tls::{fetch_tls, secure_session};
use crate::tcp::{Destination, Session};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REQUESTS: usize = 10;

/// Issues a GET over the supplied dial function and streams the body.
/// TLS negotiates HTTP/2 or HTTP/1.1. Plain HTTP uses HTTP/1.1.
/// Redirects use the same dial function as the initial request.
pub async fn fetch<F>(
    url: &str,
    output: &mut (impl AsyncWrite + Unpin),
    connect: impl Fn(Destination) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<Session>>,
{
    let mut url = if url.starts_with("//") {
        Url::parse(&format!("http:{url}"))
    } else {
        Url::parse(url)
    }
    .map_err(invalid)?;
    for _ in 0..MAX_REQUESTS {
        let destination = destination(&url)?;
        let session = connect(destination).await?;
        let (session, version) = if url.scheme() == "https" {
            let host = url[Position::BeforeHost..Position::AfterHost].trim_matches(['[', ']']);
            let tls = fetch_tls(host)?;
            timeout(HANDSHAKE_TIMEOUT, secure_session(session, &tls)).await??
        } else {
            (session, Version::HTTP_11)
        };
        match request(session, version, &url, output).await? {
            Some(redirect) => url = redirect,
            None => return Ok(()),
        }
    }
    Err(invalid(
        "stopped after 10 HTTP requests while following redirects",
    ))
}

fn destination(url: &Url) -> io::Result<Destination> {
    match url.scheme() {
        "http" | "https" => {}
        scheme => return Err(invalid(format!("unsupported URL scheme: {scheme}"))),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("credentials in fetch URLs are unsupported"));
    }
    let port = url
        .port_or_known_default()
        .filter(|port| *port != 0)
        .ok_or_else(|| invalid("invalid URL port"))?;
    Ok(
        match url.host().ok_or_else(|| invalid("URL has no host"))? {
            Host::Domain(host) => Destination::Domain(host.to_owned(), port),
            Host::Ipv4(ip) => Destination::Ip(SocketAddr::new(ip.into(), port)),
            Host::Ipv6(ip) => Destination::Ip(SocketAddr::new(ip.into(), port)),
        },
    )
}

async fn request(
    session: Session,
    version: Version,
    url: &Url,
    output: &mut (impl AsyncWrite + Unpin),
) -> io::Result<Option<Url>> {
    let request = if version == Version::HTTP_2 {
        Request::get(&url[..Position::AfterQuery]).version(Version::HTTP_2)
    } else {
        Request::get(&url[Position::BeforePath..Position::AfterQuery])
            .header(
                header::HOST,
                &url[Position::BeforeHost..Position::AfterPort],
            )
            .header(header::CONNECTION, "close")
    };
    let request = request
        .header(header::USER_AGENT, "curl/7.88.0")
        .body(Empty::<Bytes>::new())
        .map_err(invalid)?;
    let io = TokioIo::new(session);
    if version == Version::HTTP_2 {
        let (mut sender, connection) = timeout(
            HANDSHAKE_TIMEOUT,
            http2::handshake(TokioExecutor::new(), io),
        )
        .await?
        .map_err(io::Error::other)?;
        transfer(connection, sender.send_request(request), url, output).await
    } else {
        let (mut sender, connection) = http1::handshake(io).await.map_err(io::Error::other)?;
        transfer(connection, sender.send_request(request), url, output).await
    }
}

async fn transfer(
    connection: impl Future<Output = Result<(), hyper::Error>>,
    response: impl Future<Output = Result<Response<Incoming>, hyper::Error>>,
    url: &Url,
    output: &mut (impl AsyncWrite + Unpin),
) -> io::Result<Option<Url>> {
    let transfer = async {
        let mut response = timeout(RESPONSE_HEADER_TIMEOUT, response)
            .await?
            .map_err(io::Error::other)?;
        if matches!(
            response.status(),
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) && let Some(location) = response.headers().get(header::LOCATION)
            && !location.is_empty()
        {
            let redirect = url
                .join(location.to_str().map_err(invalid)?)
                .map_err(invalid)?;
            return Ok(Some(redirect));
        }
        while let Some(frame) = response.body_mut().frame().await {
            if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
                output.write_all(&data).await?;
            }
        }
        Ok(None)
    };
    tokio::pin!(transfer);
    tokio::select! {
        biased;
        result = &mut transfer => result,
        result = connection => {
            result.map_err(io::Error::other)?;
            transfer.await
        }
    }
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use http_body_util::Full;
    use hyper::{server, service::service_fn};

    use super::*;

    #[tokio::test]
    async fn sends_http2_authority_and_streams_the_body() {
        let (client, peer) = tokio::io::duplex(4096);
        let server = server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(
            TokioIo::new(peer),
            service_fn(|request: Request<Incoming>| async move {
                assert_eq!(request.version(), Version::HTTP_2);
                assert_eq!(request.uri(), "https://example.com:8443/a%2Fb?q=1");
                assert!(!request.headers().contains_key(header::CONNECTION));
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"body"))))
            }),
        );
        let server = tokio::spawn(server);
        let session = Session::from_stream(client, ([127, 0, 0, 1], 0).into());
        let url = Url::parse("https://example.com:8443/a%2Fb?q=1#fragment").unwrap();
        let mut output = Vec::new();
        let result = request(session, Version::HTTP_2, &url, &mut output).await;
        server.abort();
        assert_eq!(result.unwrap(), None);
        assert_eq!(output, b"body");
    }
}
