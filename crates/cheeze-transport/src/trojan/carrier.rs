use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::{Sink, Stream};
use hyper::http::{HeaderMap, HeaderName, Method, Request, header};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, handshake::derive_accept_key, protocol::Role},
};

use crate::tcp::{Destination, Session};

/// Optional HTTP-based carrier for Trojan connections.
#[derive(Clone, Debug)]
pub enum Transport {
    /// Streams carried by a V2Ray-compatible QUIC endpoint.
    Quic,
    /// V2Ray HTTP transport using HTTP/2 over TLS or HTTP/1.1 over TCP.
    Http {
        /// Paths accepted by the server and the path requested by the client.
        path: String,
        /// Accepted Host values and candidates to send to the server.
        hosts: Vec<String>,
        /// HTTP method, defaulting to PUT on clients.
        method: Option<Method>,
        /// Custom request or response headers.
        headers: HeaderMap,
        /// Time between HTTP/2 keepalive probes.
        idle_timeout: Option<Duration>,
        /// Time allowed for a keepalive reply.
        ping_timeout: Option<Duration>,
    },
    /// gRPC bidirectional stream carrying protobuf byte messages.
    Grpc {
        /// HTTP path for the configured gRPC service.
        path: String,
        /// Time between HTTP/2 keepalive probes.
        idle_timeout: Option<Duration>,
        /// Time allowed for a keepalive reply.
        ping_timeout: Option<Duration>,
        /// Whether to retain keepalives when the HTTP/2 connection has no active stream.
        permit_without_stream: bool,
    },
    /// RFC 6455 WebSocket transport with optional data in the HTTP handshake.
    WebSocket {
        /// Request path, including any configured query string.
        path: String,
        /// Additional outbound request headers.
        headers: HeaderMap,
        /// Maximum number of initial bytes placed in the handshake.
        max_early_data: usize,
        /// Selects a header instead of appending early data to the request path.
        early_data_header: Option<HeaderName>,
    },
    /// HTTP Upgrade followed by a raw byte stream.
    HttpUpgrade {
        /// Request path.
        path: String,
        /// Outbound Host header or accepted inbound Host filter.
        host: Option<String>,
        /// Additional outbound request headers.
        headers: HeaderMap,
    },
}

impl Transport {
    pub(super) async fn connect(
        &self,
        mut session: Session,
        server: &Destination,
        mut first: Bytes,
        tls: bool,
    ) -> io::Result<(Session, Bytes)> {
        if matches!(self, Self::Http { .. } | Self::Grpc { .. }) {
            return self.connect_http(session, server, first, tls).await;
        }
        let (path, host, headers, websocket) = match self {
            Self::Quic => return Err(invalid("QUIC requires a datagram carrier")),
            Self::Http { .. } | Self::Grpc { .. } => unreachable!(),
            Self::WebSocket {
                path,
                headers,
                max_early_data,
                early_data_header,
            } => (
                path,
                None,
                headers,
                Some((*max_early_data, early_data_header.as_ref())),
            ),
            Self::HttpUpgrade {
                path,
                host,
                headers,
            } => (path, host.as_deref(), headers, None),
        };
        let authority = authority(server);
        let mut headers = headers.clone();
        if let Some(host) = host {
            headers.insert(header::HOST, host.parse().map_err(io::Error::other)?);
        } else if !headers.contains_key(header::HOST) {
            headers.insert(header::HOST, authority.parse().map_err(io::Error::other)?);
        }
        headers.insert(header::CONNECTION, "Upgrade".parse().unwrap());
        headers.insert(header::UPGRADE, "websocket".parse().unwrap());
        let mut path = path.clone();
        let key = if let Some((max_early_data, early_data_header)) = websocket {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).map_err(io::Error::other)?;
            let key = STANDARD.encode(nonce);
            headers.insert(header::SEC_WEBSOCKET_KEY, key.parse().unwrap());
            headers.insert(header::SEC_WEBSOCKET_VERSION, "13".parse().unwrap());
            if max_early_data > 0 {
                let data = first.split_to(first.len().min(max_early_data));
                let encoded = URL_SAFE_NO_PAD.encode(data);
                if let Some(name) = early_data_header {
                    if headers.get(name).is_some() {
                        return Err(invalid("duplicate WebSocket early data header"));
                    }
                    headers.insert(name, encoded.parse().unwrap());
                } else {
                    path.push_str(&encoded);
                }
            }
            Some(key)
        } else {
            None
        };
        // The reference upgrade handler can hand off prefetched bytes in a
        // separate read. Give it the complete Trojan prelude in the same write
        // as the HTTP request so it never sees a lone byte from its pending read.
        let early = if key.is_none() {
            std::mem::take(&mut first)
        } else {
            Bytes::new()
        };
        write_head(
            &mut session,
            format!("GET {path} HTTP/1.1"),
            &headers,
            &early,
        )
        .await?;
        read_upgrade_reply(&mut session, key.as_deref()).await?;
        if key.is_some() {
            session = websocket_stream(session, Role::Client).await;
        }
        Ok((session, first))
    }

    /// Validates an inbound HTTP transport handshake and returns its stream.
    pub async fn accept(&self, mut session: Session) -> io::Result<Session> {
        let head = read_head(&mut session).await?;
        let mut raw = [httparse::EMPTY_HEADER; 64];
        let mut request = httparse::Request::new(&mut raw);
        if !request
            .parse(&head)
            .map_err(io::Error::other)?
            .is_complete()
            || request.version != Some(1)
        {
            return Err(invalid("invalid HTTP upgrade request"));
        }
        let path = request.path.unwrap_or_default();
        if matches!(self, Self::Http { .. }) {
            return self.accept_http1(session, request).await;
        }
        if request.method != Some("GET") || !upgraded(request.headers) {
            return Err(invalid("invalid HTTP upgrade request"));
        }
        let request_path = path.split('?').next().unwrap_or_default();
        match self {
            Self::Quic => return Err(invalid("QUIC requires a datagram listener")),
            Self::Grpc { .. } | Self::Http { .. } => return Err(invalid("invalid HTTP/2 carrier")),
            Self::HttpUpgrade { path, host, .. } => {
                if request_path != path
                    || host
                        .as_ref()
                        .is_some_and(|host| get(request.headers, "host") != Some(host.as_bytes()))
                    || get(request.headers, "sec-websocket-key").is_some()
                {
                    return Err(invalid("invalid HTTP Upgrade path, host, or request type"));
                }
                session.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").await?;
            }
            Self::WebSocket {
                path: expected,
                max_early_data,
                early_data_header,
                ..
            } => {
                let key = get(request.headers, "sec-websocket-key")
                    .ok_or_else(|| invalid("missing WebSocket handshake key"))?;
                if get(request.headers, "sec-websocket-version") != Some(b"13")
                    || !STANDARD.decode(key).is_ok_and(|nonce| nonce.len() == 16)
                {
                    return Err(invalid("invalid WebSocket handshake key or version"));
                }
                let encoded = match early_data_header {
                    Some(name) if request_path == expected => {
                        get(request.headers, name.as_str()).unwrap_or_default()
                    }
                    Some(_) => return Err(invalid("invalid WebSocket request path")),
                    None => path
                        .strip_prefix(expected)
                        .ok_or_else(|| invalid("invalid WebSocket request path"))?
                        .as_bytes(),
                };
                let early = URL_SAFE_NO_PAD
                    .decode(encoded)
                    .map_err(|_| invalid("invalid WebSocket early data"))?;
                if early.len() > *max_early_data {
                    return Err(invalid("WebSocket early data exceeds configured limit"));
                }
                let accept = derive_accept_key(key);
                session.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes()).await?;
                let control = session.tcp_control.clone();
                session = websocket_stream(session, Role::Server).await;
                session.tcp_control = control;
                session.prepend_read_ahead(Bytes::from(early));
            }
        }
        Ok(session)
    }
}

impl Transport {
    async fn connect_http(
        &self,
        mut session: Session,
        server: &Destination,
        first: Bytes,
        tls: bool,
    ) -> io::Result<(Session, Bytes)> {
        match self {
            Self::Grpc { path, .. } => {
                let host = authority(server);
                let request =
                    super::http2::request(Method::POST, &host, path, tls, &HeaderMap::new())?;
                super::http2::connect(self, session, request, first).await
            }
            Self::Http {
                path,
                hosts,
                method,
                headers,
                ..
            } => {
                let host = match hosts.len() {
                    0 if tls => "www.example.com".to_owned(),
                    0 => authority(server),
                    length => hosts[fastrand::usize(..length)].clone(),
                };
                let method = method.clone().unwrap_or(Method::PUT);
                if tls {
                    let request = super::http2::request(method, &host, path, true, headers)?;
                    super::http2::connect(self, session, request, first).await
                } else {
                    let mut headers = headers.clone();
                    headers
                        .entry(header::HOST)
                        .or_insert(host.parse().map_err(io::Error::other)?);
                    write_head(
                        &mut session,
                        format!("{method} {path} HTTP/1.1"),
                        &headers,
                        &first,
                    )
                    .await?;
                    let reply_data = read_head(&mut session).await?;
                    let mut raw = [httparse::EMPTY_HEADER; 64];
                    let mut reply = httparse::Response::new(&mut raw);
                    if !reply
                        .parse(&reply_data)
                        .map_err(io::Error::other)?
                        .is_complete()
                        || reply.code != Some(200)
                    {
                        return Err(invalid("proxy refused the HTTP carrier"));
                    }
                    Ok((session, Bytes::new()))
                }
            }
            _ => unreachable!(),
        }
    }

    async fn accept_http1(
        &self,
        mut session: Session,
        request: httparse::Request<'_, '_>,
    ) -> io::Result<Session> {
        let Self::Http {
            path,
            hosts,
            method,
            headers,
            ..
        } = self
        else {
            unreachable!()
        };
        if !request.path.is_some_and(|value| value.starts_with(path))
            || method
                .as_ref()
                .is_some_and(|method| Some(method.as_str()) != request.method)
            || (!hosts.is_empty()
                && !hosts
                    .iter()
                    .any(|host| get(request.headers, "host") == Some(host.as_bytes())))
        {
            return Err(invalid("invalid Trojan HTTP carrier request"));
        }
        write_head(&mut session, "HTTP/1.1 200 OK".into(), headers, &[]).await?;
        Ok(session)
    }

    pub(super) fn http2_timeouts(&self) -> (Option<Duration>, Option<Duration>) {
        match self {
            Self::Grpc {
                idle_timeout,
                ping_timeout,
                ..
            }
            | Self::Http {
                idle_timeout,
                ping_timeout,
                ..
            } => (*idle_timeout, *ping_timeout),
            _ => unreachable!(),
        }
    }

    pub(super) fn accepts_http2(&self, request: &Request<h2::RecvStream>) -> bool {
        match self {
            Self::Grpc { path, .. } => {
                request.uri().path() == path
                    && request.method() == Method::POST
                    && request
                        .headers()
                        .get(header::CONTENT_TYPE)
                        .is_some_and(|value| value.as_bytes().starts_with(b"application/grpc"))
            }
            Self::Http {
                path,
                hosts,
                method,
                ..
            } => {
                request.uri().path().starts_with(path)
                    && method
                        .as_ref()
                        .is_none_or(|method| request.method() == method)
                    && (hosts.is_empty()
                        || request.uri().authority().is_some_and(|authority| {
                            hosts.iter().any(|host| host == authority.as_str())
                        }))
            }
            _ => false,
        }
    }

    /// Checks ALPN or the unencrypted HTTP/2 connection preface for a Trojan carrier.
    pub async fn uses_http2(&self, session: &mut Session, alpn: Option<&[u8]>) -> io::Result<bool> {
        match self {
            Self::Grpc { .. } => Ok(true),
            Self::Http { .. } if alpn == Some(b"h2") => Ok(true),
            Self::Http { .. } if alpn.is_none() => {
                let mut prefix = [0; 24];
                session.read_exact(&mut prefix).await?;
                session.prepend_read_ahead(Bytes::copy_from_slice(&prefix));
                Ok(&prefix == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            }
            _ => Ok(false),
        }
    }

    /// Serves bidirectional HTTP/2 carrier streams on an accepted connection.
    pub async fn serve_http2<F>(
        &self,
        session: Session,
        handle: impl FnMut(Session) -> F,
    ) -> io::Result<()>
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        super::http2::serve(Some(self), session, handle).await
    }
}

fn authority(server: &Destination) -> String {
    match server {
        Destination::Ip(address) => address.to_string(),
        Destination::Domain(host, port) => format!("{host}:{port}"),
    }
}

async fn write_head(
    session: &mut Session,
    line: String,
    headers: &HeaderMap,
    data: &[u8],
) -> io::Result<()> {
    let mut request = line.into_bytes();
    request.extend_from_slice(b"\r\n");
    for (name, value) in headers {
        request.extend_from_slice(name.as_str().as_bytes());
        request.extend_from_slice(b": ");
        request.extend_from_slice(value.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    request.extend_from_slice(data);
    session.write_all(&request).await
}

fn get<'a>(headers: &[httparse::Header<'a>], name: &str) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value)
}

fn upgraded(headers: &[httparse::Header<'_>]) -> bool {
    get(headers, "connection").is_some_and(|value| value.eq_ignore_ascii_case(b"upgrade"))
        && get(headers, "upgrade").is_some_and(|value| value.eq_ignore_ascii_case(b"websocket"))
}

async fn read_upgrade_reply(session: &mut Session, key: Option<&str>) -> io::Result<()> {
    let reply_data = read_head(session).await?;
    let mut raw = [httparse::EMPTY_HEADER; 64];
    let mut reply = httparse::Response::new(&mut raw);
    if !reply
        .parse(&reply_data)
        .map_err(io::Error::other)?
        .is_complete()
        || reply.code != Some(101)
        || !upgraded(reply.headers)
    {
        return Err(invalid("proxy refused the HTTP upgrade"));
    }
    if let Some(key) = key {
        let expected = derive_accept_key(key.as_bytes());
        if get(reply.headers, "sec-websocket-accept") != Some(expected.as_bytes()) {
            return Err(invalid("invalid WebSocket handshake response"));
        }
    }
    Ok(())
}

async fn websocket_stream(session: Session, role: Role) -> Session {
    let bound = session.bound_addr();
    let websocket = WebSocketStream::from_raw_socket(session, role, None).await;
    Session::from_stream(
        WebSocket {
            websocket,
            pending: Bytes::new(),
        },
        bound,
    )
}

struct WebSocket {
    websocket: WebSocketStream<Session>,
    pending: Bytes,
}

impl AsyncRead for WebSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.pending.is_empty() {
            match ready!(Pin::new(&mut self.websocket).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => self.pending = data,
                Some(Ok(Message::Text(data))) => {
                    self.pending = Bytes::copy_from_slice(data.as_bytes())
                }
                Some(Ok(Message::Close(_))) | None => return Poll::Ready(Ok(())),
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                Some(Ok(_)) => {}
            }
        }
        let count = self.pending.len().min(buffer.remaining());
        buffer.put_slice(&self.pending[..count]);
        self.pending.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WebSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut websocket = Pin::new(&mut self.websocket);
        ready!(websocket.as_mut().poll_ready(cx)).map_err(io::Error::other)?;
        let count = data.len().min(16 * 1024);
        websocket
            .start_send(Message::Binary(Bytes::copy_from_slice(&data[..count])))
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.websocket)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.websocket)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

async fn read_head(stream: &mut Session) -> io::Result<Bytes> {
    let mut data = BytesMut::with_capacity(4096);
    loop {
        if let Some(end) = data.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            let rest = data.split_off(end + 4);
            stream.prepend_read_ahead(rest.freeze());
            return Ok(data.freeze());
        }
        if data.len() >= 32 * 1024 {
            return Err(invalid("HTTP upgrade header exceeds 32 KiB"));
        }
        if stream.read_buf(&mut data).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}
