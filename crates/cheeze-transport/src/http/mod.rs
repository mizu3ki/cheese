//! HTTP proxy handshakes, forwarding and fetch clients.

mod basic;
mod client;
mod fetch;
pub(crate) mod request;
mod tls;

use std::{future::Future, io, pin::Pin, time::Duration};

use cheeze_tls::Server;
use http_body_util::{BodyExt, Empty, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    client::conn::http1,
    header::{self, HeaderValue},
    server,
    service::service_fn,
    upgrade,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
    time::timeout,
};

use crate::{
    auth::Credentials,
    tcp::{self, ConnectError, ConnectRequest, Destination, Session, TcpStream},
};
pub use client::{connect_over, connect_over_tls, connect_over_with_auth};
pub use fetch::{FetchClient, FetchProtocol, fetch_routed, is_http3};
use request::{prepare_forward, target};
pub use tls::{client_tls, client_tls_with_time, server_tls, server_tls_with_time};

type Body = UnsyncBoxBody<Bytes, hyper::Error>;
type Work = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

/// Serves one HTTP/1 exchange or tunnel on the client connection.
/// Upstream I/O stays owned by this future so cancellation closes both sides.
pub async fn serve<F>(
    client: TcpStream,
    connect: impl Fn(Destination) -> F + Clone,
) -> io::Result<()>
where
    F: Future<Output = Result<Session, ConnectError>>,
{
    serve_with_auth(client, &[], move |request| connect(request.destination)).await
}

/// Serves one HTTP/1 proxy exchange, requiring Basic credentials when users are configured.
pub async fn serve_with_auth<F>(
    client: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    users: &[Credentials],
    connect: impl Fn(ConnectRequest) -> F + Clone,
) -> io::Result<()>
where
    F: Future<Output = Result<Session, ConnectError>>,
{
    let (jobs, mut work) = mpsc::channel::<Work>(1);
    let service = service_fn(move |request| {
        let connect = connect.clone();
        let jobs = jobs.clone();
        async move { Ok::<_, std::convert::Infallible>(handle(request, users, connect, jobs).await) }
    });
    let connection = server::conn::http1::Builder::new()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(client), service)
        .with_upgrades();
    tokio::try_join!(
        async { connection.await.map_err(io::Error::other) },
        async {
            match work.recv().await {
                Some(task) => task.await,
                None => Ok(()),
            }
        }
    )?;
    Ok(())
}

/// Accepts TLS before processing the HTTP proxy request.
pub async fn serve_with_tls<F>(
    client: TcpStream,
    users: &[Credentials],
    connect: impl Fn(ConnectRequest) -> F + Clone,
    tls: &Server,
) -> io::Result<()>
where
    F: Future<Output = Result<Session, ConnectError>>,
{
    let stream = timeout(Duration::from_secs(10), tls.accept(client)).await??;
    serve_with_auth(stream, users, connect).await
}

async fn handle<F>(
    mut request: Request<Incoming>,
    users: &[Credentials],
    connect: impl FnOnce(ConnectRequest) -> F,
    jobs: mpsc::Sender<Work>,
) -> Response<Body>
where
    F: Future<Output = Result<Session, ConnectError>>,
{
    let auth_user = if users.is_empty() {
        None
    } else if let Some(user) = basic::authenticate_request(request.headers(), users) {
        Some(user.to_owned())
    } else {
        tracing::debug!("HTTP proxy authentication rejected");
        let mut response = empty(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        response.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"cheeze-box\", charset=\"UTF-8\""),
        );
        return response;
    };
    let tunnel = request.method() == Method::CONNECT;
    let Some(target) = target(request.uri(), tunnel) else {
        return empty(StatusCode::BAD_REQUEST);
    };
    if !tunnel && prepare_forward(&mut request).is_err() {
        return empty(StatusCode::BAD_REQUEST);
    }
    let mut upstream = match connect(ConnectRequest {
        destination: target,
        auth_user,
    })
    .await
    .inspect_err(|error| {
        if !matches!(error, ConnectError::Rejected) {
            tracing::debug!(
                method = if tunnel { "CONNECT" } else { "forward" },
                ?error,
                "HTTP proxy upstream unavailable"
            );
        }
    }) {
        Ok(stream) => stream,
        Err(ConnectError::Rejected) => return empty(StatusCode::FORBIDDEN),
        Err(ConnectError::Dial(error)) if error.kind() == io::ErrorKind::TimedOut => {
            return empty(StatusCode::GATEWAY_TIMEOUT);
        }
        Err(ConnectError::Dial(_) | ConnectError::Unavailable) => {
            return empty(StatusCode::BAD_GATEWAY);
        }
    };
    if tunnel {
        let upgrade = upgrade::on(&mut request);
        let job: Work = Box::pin(async move {
            let mut client = TokioIo::new(upgrade.await.map_err(io::Error::other)?);
            tcp::relay(&mut client, &mut upstream).await
        });
        return match jobs.send(job).await {
            Ok(()) => empty(StatusCode::OK),
            Err(_) => empty(StatusCode::BAD_GATEWAY),
        };
    }
    forward(request, upstream, jobs).await
}

async fn forward(
    request: Request<Incoming>,
    upstream: Session,
    jobs: mpsc::Sender<Work>,
) -> Response<Body> {
    let Ok((mut sender, connection)) = http1::handshake(TokioIo::new(upstream)).await else {
        return empty(StatusCode::BAD_GATEWAY);
    };
    // Drive the upstream connection while the client request and response stream.
    // send_request reports upstream errors before headers. Body errors are passed
    // through the returned body after headers have already been sent.
    let work: Work = Box::pin(async move {
        if let Err(error) = connection.await {
            tracing::debug!(%error, "HTTP proxy upstream connection failed");
        }
        Ok(())
    });
    if jobs.send(work).await.is_err() {
        return empty(StatusCode::BAD_GATEWAY);
    }
    let mut response = match sender.send_request(request).await {
        Ok(response) => response,
        Err(error) => {
            tracing::debug!(%error, "HTTP proxy forwarding failed");
            return empty(StatusCode::BAD_GATEWAY);
        }
    };
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return empty(StatusCode::BAD_GATEWAY);
    }
    request::strip_hop_headers(response.headers_mut());
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response.map(BodyExt::boxed_unsync)
}

fn empty(status: StatusCode) -> Response<Body> {
    let body = Empty::new().map_err(|never| match never {}).boxed_unsync();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
}

pub(crate) async fn connect_tls_session(session: Session, host: &str) -> io::Result<Session> {
    let config = tls::client_tls(host, None)?;
    tls::secure_session(session, &config)
        .await
        .map(|(session, _)| session)
}
