use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use bytes::{Buf, Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Uri, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use tokio::{task::JoinHandle, time::timeout};

use crate::{
    http,
    stream::{DialOptions, StreamDialer},
    tcp::Destination,
};

use super::{AUTH, BANDWIDTH, H3Stream, send_response};

const PROXY_TIMEOUT: Duration = Duration::from_secs(20);
const BODY_LIMIT: usize = 16 * 1024 * 1024;

/// How to answer HTTP/3 requests that do not authenticate as Hysteria 2.
#[derive(Clone, Debug, Default)]
pub enum Masquerade {
    /// Sends the built-in HTTP 404 response.
    #[default]
    NotFound,
    /// Sends a fixed HTTP response.
    String {
        /// Status code for the fixed response.
        status: StatusCode,
        /// Headers sent with the response.
        headers: HeaderMap,
        /// Body bytes sent for requests other than HEAD.
        content: Bytes,
    },
    /// Serves files rooted at the supplied directory.
    Files(PathBuf),
    /// Forwards the request to an HTTP or HTTPS upstream.
    Proxy {
        /// Base upstream URL. Its path and query are combined with the incoming request.
        url: Uri,
        /// Rewrites the request's Host header to the upstream authority when true.
        rewrite_host: bool,
    },
}

impl Masquerade {
    pub(super) async fn respond(
        &self,
        request: Request<()>,
        stream: &mut H3Stream,
        dialer: &dyn StreamDialer,
    ) -> io::Result<()> {
        let head = request.method() == Method::HEAD;
        let (response, body) = match self {
            Self::NotFound => (
                with_status(StatusCode::NOT_FOUND),
                Bytes::from_static(b"404 page not found\n"),
            ),
            Self::String {
                status,
                headers,
                content,
            } => {
                let mut response = with_status(*status);
                *response.headers_mut() = headers.clone();
                (response, content.clone())
            }
            Self::Files(directory) => {
                return serve_file(directory, request.uri().path(), stream, head).await;
            }
            Self::Proxy { url, rewrite_host } => {
                match timeout(
                    PROXY_TIMEOUT,
                    prepare_proxy(request, stream, url, *rewrite_host, dialer),
                )
                .await
                {
                    Ok(Ok((response, _driver))) => return forward(response, stream, head).await,
                    Ok(Err(error)) => {
                        tracing::debug!(%error, "Hysteria 2 masquerade upstream failed")
                    }
                    Err(error) => {
                        tracing::debug!(%error, "Hysteria 2 masquerade upstream timed out")
                    }
                }
                (with_status(StatusCode::BAD_GATEWAY), Bytes::new())
            }
        };
        send_response(stream, response, if head { Bytes::new() } else { body }).await
    }
}

async fn prepare_proxy(
    request: Request<()>,
    stream: &mut H3Stream,
    base: &Uri,
    rewrite_host: bool,
    dialer: &dyn StreamDialer,
) -> io::Result<(Response<hyper::body::Incoming>, Driver)> {
    let (mut parts, ()) = request.into_parts();
    let authority = base
        .authority()
        .ok_or_else(|| io::Error::other("missing masquerade authority"))?;
    let mut path = format!("{}{}", base.path().trim_end_matches('/'), parts.uri.path());
    match (base.query(), parts.uri.query()) {
        (Some(base), Some(request)) => path.push_str(&format!("?{base}&{request}")),
        (Some(query), None) | (None, Some(query)) => path.push_str(&format!("?{query}")),
        (None, None) => {}
    }
    let host = if rewrite_host {
        Some(authority.as_str())
    } else {
        parts
            .uri
            .authority()
            .map(hyper::http::uri::Authority::as_str)
    };
    if let Some(host) = host {
        parts
            .headers
            .insert(header::HOST, host.parse().map_err(io::Error::other)?);
    }
    parts.uri = path.parse().map_err(io::Error::other)?;
    parts.version = hyper::Version::HTTP_11;
    http::request::strip_hop_headers(&mut parts.headers);
    parts.headers.remove(AUTH);
    parts.headers.remove(BANDWIDTH);
    parts.headers.remove("hysteria-padding");
    parts.headers.insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    let body = request_body(stream).await?;
    let request = Request::from_parts(parts, Full::new(body));

    let host = authority.host().trim_matches(['[', ']']);
    let tls = base.scheme_str() == Some("https");
    let port = authority.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let target = host.parse::<IpAddr>().map_or_else(
        |_| Destination::Domain(host.to_owned(), port),
        |ip| Destination::Ip(SocketAddr::new(ip, port)),
    );
    let connection = dialer
        .open_stream(
            &target,
            DialOptions {
                socket_timeout: PROXY_TIMEOUT,
                handshake_timeout: PROXY_TIMEOUT,
            },
        )
        .await?;
    let connection = if tls {
        http::connect_tls_session(connection, host).await?
    } else {
        connection
    };
    let (mut sender, connection) = http1::handshake(TokioIo::new(connection))
        .await
        .map_err(io::Error::other)?;
    let driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let response = sender
        .send_request(request)
        .await
        .map_err(io::Error::other)?;
    Ok((response, driver))
}

async fn request_body(stream: &mut H3Stream) -> io::Result<Bytes> {
    let mut body = BytesMut::new();
    while let Some(mut chunk) = stream.recv_data().await.map_err(io::Error::other)? {
        let len = chunk.remaining();
        if len > BODY_LIMIT.saturating_sub(body.len()) {
            return Err(io::Error::other("masquerade request body exceeds limit"));
        }
        body.extend_from_slice(&chunk.copy_to_bytes(len));
    }
    Ok(body.freeze())
}

async fn forward(
    response: Response<hyper::body::Incoming>,
    stream: &mut H3Stream,
    head: bool,
) -> io::Result<()> {
    let (mut parts, mut body) = response.into_parts();
    http::request::strip_hop_headers(&mut parts.headers);
    let response = Response::from_parts(parts, ());
    stream
        .send_response(response)
        .await
        .map_err(io::Error::other)?;
    if head {
        return stream.finish().await.map_err(io::Error::other);
    }
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(io::Error::other)?;
        match frame.into_data() {
            Ok(data) => stream.send_data(data).await.map_err(io::Error::other)?,
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    stream
                        .send_trailers(trailers)
                        .await
                        .map_err(io::Error::other)?;
                }
            }
        }
    }
    stream.finish().await.map_err(io::Error::other)
}

struct Driver(JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn with_status(status: StatusCode) -> Response<()> {
    let mut response = Response::new(());
    *response.status_mut() = status;
    response
}

async fn serve_file(
    root: &std::path::Path,
    path: &str,
    stream: &mut H3Stream,
    head: bool,
) -> io::Result<()> {
    use tokio::io::AsyncReadExt;
    let Some(path) = file_path(root, path).await else {
        return send_response(stream, with_status(StatusCode::NOT_FOUND), Bytes::new()).await;
    };
    let file = tokio::fs::File::open(&path).await?;
    let length = file.metadata().await?.len();
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_LENGTH, length)
        .header(header::CONTENT_TYPE, content_type(&path))
        .body(())
        .map_err(io::Error::other)?;
    stream
        .send_response(response)
        .await
        .map_err(io::Error::other)?;
    if !head {
        let mut buffer = BytesMut::with_capacity(16 * 1024);
        let mut body = file.take(length);
        while body.read_buf(&mut buffer).await? != 0 {
            stream
                .send_data(buffer.split().freeze())
                .await
                .map_err(io::Error::other)?;
            buffer.reserve(16 * 1024);
        }
    }
    stream.finish().await.map_err(io::Error::other)
}

async fn file_path(root: &std::path::Path, path: &str) -> Option<PathBuf> {
    let path = percent_encoding::percent_decode_str(path.trim_start_matches('/'))
        .decode_utf8()
        .ok()?;
    let path = std::path::Path::new(path.as_ref());
    if !path
        .components()
        .all(|component| matches!(component, std::path::Component::Normal(_)))
    {
        return None;
    }
    let root = tokio::fs::canonicalize(root).await.ok()?;
    let mut path = root.join(path);
    if tokio::fs::metadata(&path).await.ok()?.is_dir() {
        path.push("index.html");
    }
    let path = tokio::fs::canonicalize(path).await.ok()?;
    if !path.starts_with(&root) || !tokio::fs::metadata(&path).await.ok()?.is_file() {
        return None;
    }
    Some(path)
}

fn content_type(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(std::ffi::OsStr::to_str) {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
