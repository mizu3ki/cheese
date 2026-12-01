use std::io;

use http_body_util::Empty;
use hyper::{
    Method, Request, StatusCode, Uri, body::Bytes, client::conn::http1, header,
    http::uri::Authority,
};
use hyper_util::rt::TokioIo;

use crate::tcp::{Destination, Session};

/// Opens a TCP tunnel over a session connected to an HTTP/1.1 proxy.
pub async fn connect_over(session: Session, target: &Destination) -> io::Result<Session> {
    let authority = authority(target)?;
    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(Uri::from(authority.clone()))
        .header(header::HOST, authority.as_str())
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
