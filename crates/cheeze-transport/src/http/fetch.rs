mod http3;
mod tcp;

use std::{io, net::SocketAddr, pin::pin, time::Duration};

use async_compression::tokio::bufread::GzipDecoder;
use futures_util::{Stream, TryStreamExt};
use hyper::{HeaderMap, Request, StatusCode, body::Bytes, header};
use percent_encoding::percent_decode_str;
use tokio::io::{self as async_io, AsyncWrite, AsyncWriteExt};
use tokio_util::io::StreamReader;
use url::{Host, Position, Url};

use super::basic;
use crate::tcp::{Destination, Dialer};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REQUESTS: usize = 10;

/// Fetches URLs through one TCP dialer and keeps connections between requests.
pub struct FetchClient<D> {
    tcp: tcp::Client<D>,
    http3: http3::Client,
}

impl<D: Dialer + Clone + 'static> FetchClient<D> {
    pub fn new(dialer: D) -> Self {
        Self {
            tcp: tcp::Client::new(dialer),
            http3: http3::Client::default(),
        }
    }

    /// Streams a GET response using the configured TCP dialer.
    pub async fn fetch(&self, url: &str, output: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        let url = if url.starts_with("//") {
            Url::parse(&format!("http:{url}"))
        } else {
            Url::parse(url)
        }
        .map_err(invalid)?;
        follow_redirects(url, output, async |url, output| {
            self.tcp.request(url, output).await
        })
        .await
    }

    /// Streams a GET response for an explicit http3:// URL via direct UDP.
    pub async fn fetch_http3_direct(
        &self,
        url: &str,
        output: &mut (impl AsyncWrite + Unpin),
    ) -> io::Result<()> {
        let authority_and_path = url
            .split_once("://")
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("http3"))
            .map(|(_, rest)| rest)
            .ok_or_else(|| invalid("expected an http3:// URL"))?;
        // HTTP/3 uses the https scheme in the request and when resolving redirects.
        let url = Url::parse(&format!("https://{authority_and_path}")).map_err(invalid)?;
        follow_redirects(url, output, async |url, output| {
            if url.scheme() != "https" {
                return Err(invalid("HTTP/3 redirects must use HTTPS"));
            }
            self.http3.request(url, output).await
        })
        .await
    }
}

async fn follow_redirects<W: AsyncWrite + Unpin>(
    mut url: Url,
    output: &mut W,
    mut request: impl AsyncFnMut(&Url, &mut W) -> io::Result<Option<Url>>,
) -> io::Result<()> {
    for _ in 0..MAX_REQUESTS {
        match request(&url, output).await? {
            Some(redirect) => url = redirect,
            None => return Ok(()),
        }
    }
    Err(invalid(
        "stopped after 10 HTTP requests while following redirects",
    ))
}

fn tls_name(url: &Url) -> &str {
    url[Position::BeforeHost..Position::AfterHost].trim_matches(['[', ']'])
}

fn destination(url: &Url) -> io::Result<Destination> {
    match url.scheme() {
        "http" | "https" => {}
        scheme => return Err(invalid(format!("unsupported URL scheme: {scheme}"))),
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

fn request<B>(url: &Url, body: B) -> io::Result<Request<B>> {
    let authority = &url[Position::BeforeHost..Position::AfterPort];
    let path = &url[Position::BeforePath..Position::AfterQuery];
    let mut request = Request::get(format!("{}://{authority}{path}", url.scheme()))
        .header(header::USER_AGENT, "curl/7.88.0")
        .header(header::ACCEPT_ENCODING, "gzip");
    if !url.username().is_empty() || url.password().is_some() {
        let value = basic::encode_authorization(
            percent_decode_str(url.username()),
            percent_decode_str(url.password().unwrap_or_default()),
        )?;
        request = request.header(header::AUTHORIZATION, value);
    }
    request.body(body).map_err(invalid)
}

fn redirect(url: &Url, status: StatusCode, headers: &HeaderMap) -> io::Result<Option<Url>> {
    if matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    ) && let Some(location) = headers.get(header::LOCATION)
        && !location.is_empty()
    {
        let redirect = url
            .join(location.to_str().map_err(invalid)?)
            .map_err(invalid)?;
        return Ok(Some(redirect));
    }
    Ok(None)
}

async fn write_body(
    status: StatusCode,
    headers: &HeaderMap,
    body: impl Stream<Item = io::Result<Bytes>>,
    output: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    let mut body = pin!(body);
    let gzip = headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
    if gzip && !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED) {
        let mut decoder = GzipDecoder::new(StreamReader::new(body));
        decoder.multiple_members(true);
        async_io::copy(&mut decoder, output).await?;
    } else {
        while let Some(data) = body.try_next().await? {
            output.write_all(&data).await?;
        }
    }
    Ok(())
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_url_credentials_out_of_the_request_target_and_cross_host_redirects() {
        let url = Url::parse("https://a%6Cice:pa%3Ass@example.test/start#fragment").unwrap();
        let initial = request(&url, ()).unwrap();
        assert_eq!(initial.uri(), "https://example.test/start");
        assert_eq!(
            initial.headers()[header::AUTHORIZATION],
            "Basic YWxpY2U6cGE6c3M="
        );
        assert!(initial.headers()[header::AUTHORIZATION].is_sensitive());
        assert_eq!(initial.headers()[header::ACCEPT_ENCODING], "gzip");

        let relative = request(&url.join("/next").unwrap(), ()).unwrap();
        assert_eq!(
            relative.headers()[header::AUTHORIZATION],
            initial.headers()[header::AUTHORIZATION]
        );
        let other = request(&url.join("//other.test/next").unwrap(), ()).unwrap();
        assert!(!other.headers().contains_key(header::AUTHORIZATION));
    }
}
