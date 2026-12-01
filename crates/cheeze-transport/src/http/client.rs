use std::io;

use cheeze_tls::Client;
use http_body_util::Empty;
use hyper::{
    Method, Request, StatusCode, Uri, body::Bytes, client::conn::http1, header,
    http::uri::Authority,
};
use hyper_util::rt::TokioIo;

use super::basic;
use crate::{
    auth::Credentials,
    tcp::{Destination, Session},
};

/// Opens a TCP tunnel over a session connected to an HTTP/1.1 proxy.
pub async fn connect_over(session: Session, target: &Destination) -> io::Result<Session> {
    connect_over_with_auth(session, target, None).await
}

/// Establishes TLS to an HTTP proxy on the supplied session before CONNECT.
pub async fn connect_over_tls(
    session: Session,
    target: &Destination,
    credentials: Option<&Credentials>,
    tls: &Client,
) -> io::Result<Session> {
    let bound_addr = session.bound_addr();
    let stream = tls
        .connect(session)
        .await
        .map_err(|error| io::Error::new(error.kind(), format!("TLS handshake: {error}")))?;
    connect_over_with_auth(
        Session::from_stream(stream, bound_addr),
        target,
        credentials,
    )
    .await
}

/// Opens a CONNECT tunnel, sending proxy Basic credentials when supplied.
pub async fn connect_over_with_auth(
    session: Session,
    target: &Destination,
    credentials: Option<&Credentials>,
) -> io::Result<Session> {
    let authority = authority(target)?;
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(Uri::from(authority.clone()))
        .header(header::HOST, authority.as_str());
    if let Some(credentials) = credentials {
        request = request.header(
            header::PROXY_AUTHORIZATION,
            basic::authorization(credentials)?,
        );
    }
    let request = request
        .body(Empty::<Bytes>::new())
        .map_err(io::Error::other)?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(session))
        .await
        .map_err(io::Error::other)?;
    let verify = async move {
        let response = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let kind = match status {
            StatusCode::FORBIDDEN | StatusCode::PROXY_AUTHENTICATION_REQUIRED => {
                io::ErrorKind::PermissionDenied
            }
            StatusCode::GATEWAY_TIMEOUT => io::ErrorKind::TimedOut,
            _ => io::ErrorKind::Other,
        };
        Err(io::Error::new(
            kind,
            format!("HTTP proxy rejected CONNECT with {status}"),
        ))
    };
    let (_, parts) = tokio::try_join!(verify, async {
        connection
            .without_shutdown()
            .await
            .map_err(io::Error::other)
    })?;
    let mut session = parts.io.into_inner();
    session.prepend_read_ahead(parts.read_buf);
    session.set_bound_addr(None);
    Ok(session)
}

fn authority(target: &Destination) -> io::Result<Authority> {
    let text = match target {
        Destination::Ip(address) => address.to_string(),
        Destination::Domain(host, port) => format!("{host}:{port}"),
    };
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTP CONNECT target");
    let authority = text.parse::<Authority>().map_err(|_| invalid())?;
    if let Destination::Domain(host, _) = target
        && (authority.host() != host || host.is_empty() || host.contains('@'))
    {
        return Err(invalid());
    }
    if authority.port_u16().is_none_or(|port| port == 0) {
        return Err(invalid());
    }
    Ok(authority)
}
