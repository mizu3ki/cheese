use std::io;

use http_body_util::Empty;
use hyper::{
    Method, Request, StatusCode, Uri,
    body::Bytes,
    client::conn::http1,
    header,
    http::{
        HeaderMap,
        uri::{Authority, PathAndQuery},
    },
};
use hyper_util::rt::TokioIo;

use super::basic;
use crate::{
    auth::Credentials,
    tcp::{Destination, Session},
};

/// Opens a CONNECT tunnel, sending proxy Basic credentials when supplied.
async fn connect_over_with_auth(
    session: Session,
    target: &Destination,
    credentials: Option<&Credentials>,
    path: Option<&PathAndQuery>,
    headers: &HeaderMap,
) -> io::Result<Session> {
    let authority = authority(target)?;
    let uri = match path {
        Some(path) => Uri::from(path.clone()),
        None => Uri::from(authority.clone()),
    };
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .body(Empty::<Bytes>::new())
        .map_err(io::Error::other)?;
    *request.headers_mut() = headers.clone();
    let host = header::HeaderValue::from_str(authority.as_str()).map_err(io::Error::other)?;
    request.headers_mut().entry(header::HOST).or_insert(host);
    if let Some(credentials) = credentials {
        request.headers_mut().append(
            header::PROXY_AUTHORIZATION,
            basic::authorization(credentials)?,
        );
    }
    let (mut sender, connection) = http1::handshake(TokioIo::new(session))
        .await
        .map_err(io::Error::other)?;
    let verify = async move {
        let response = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        let status = response.status();
        tracing::debug!(%authority, status = status.as_u16(), "HTTP proxy CONNECT result");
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

/// An HTTP CONNECT client that uses a supplied carrier to reach its proxy.
pub struct Connect {
    /// Carrier used to open a stream to the proxy, optionally with TLS.
    pub lower: std::sync::Arc<dyn crate::stream::StreamDialer>,
    /// Proxy server address. Each CONNECT request carries its own target separately.
    pub server: Destination,
    /// Optional HTTP Basic proxy credentials.
    pub credentials: Option<Credentials>,
    /// Optional path and query to send as the CONNECT request target.
    pub path: Option<PathAndQuery>,
    /// Additional headers to send to the proxy.
    pub headers: HeaderMap,
}

impl crate::stream::StreamDialer for Connect {
    fn open_stream<'a>(
        &'a self,
        target: &'a Destination,
        opts: crate::stream::DialOptions,
    ) -> crate::stream::Open<'a> {
        Box::pin(async move {
            let session = self.lower.open_stream(&self.server, opts).await?;
            tokio::time::timeout(
                opts.handshake_timeout,
                connect_over_with_auth(
                    session,
                    target,
                    self.credentials.as_ref(),
                    self.path.as_ref(),
                    &self.headers,
                ),
            )
            .await?
        })
    }
}
