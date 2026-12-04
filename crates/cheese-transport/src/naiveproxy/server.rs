use std::{future::Future, io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

use hyper::{
    Method, Request, StatusCode, Uri,
    header::{self, HeaderValue},
    server::conn::http2,
    service::service_fn,
    upgrade,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{sync::mpsc, task::JoinSet};

use super::{PADDING, padding};
use crate::{
    auth::Credentials,
    http::{basic, request::target},
    inbound::Handler,
    tcp::{self, ConnectError, ConnectRequest, Destination, Session},
    uot,
};

type Relay = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

#[derive(Clone)]
pub(super) struct Context<H> {
    pub(super) peer: SocketAddr,
    pub(super) users: Arc<[Credentials]>,
    pub(super) handler: H,
    pub(super) idle: Option<Duration>,
}

pub(super) enum Tunnel {
    Tcp(Session),
    Udp(uot::Version, String),
}

impl Tunnel {
    pub(super) async fn relay<H: Handler>(
        self,
        mut stream: Session,
        context: Context<H>,
    ) -> io::Result<()> {
        match self {
            Self::Tcp(mut upstream) => tcp::relay(&mut stream, &mut upstream).await,
            Self::Udp(version, user) => {
                let association =
                    uot::Inbound::accept(stream, version, context.peer, Some(user), context.idle)
                        .await?;
                context.handler.relay_udp(association).await
            }
        }
    }
}

/// Serves a TLS session that has negotiated HTTP/2.
pub async fn serve(
    client: Session,
    peer: SocketAddr,
    users: Arc<[Credentials]>,
    handler: impl Handler + Clone + 'static,
    idle: Option<Duration>,
) -> io::Result<()> {
    let context = Context {
        peer,
        users,
        handler,
        idle,
    };
    let (send, mut recv) = mpsc::channel::<Relay>(128);
    let service = service_fn(move |mut request| {
        let context = context.clone();
        let send = send.clone();
        async move {
            let (mut reply, tunnel, padded) = context.prepare(&request).await;
            if let Some(tunnel) = tunnel {
                let upgraded = upgrade::on(&mut request);
                let job = Box::pin(async move {
                    let stream = TokioIo::new(upgraded.await.map_err(io::Error::other)?);
                    let stream =
                        Session::from_stream(padding::Padded::new(stream, padded), context.peer);
                    tunnel.relay(stream, context).await
                });
                if send.try_send(job).is_err() {
                    reply = response(StatusCode::SERVICE_UNAVAILABLE);
                }
            }
            Ok::<_, std::convert::Infallible>(
                reply.map(|()| http_body_util::Empty::<bytes::Bytes>::new()),
            )
        }
    });
    let mut connection = std::pin::pin!(
        http2::Builder::new(TokioExecutor::new())
            .max_concurrent_streams(128)
            .serve_connection(TokioIo::new(client), service)
    );
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            result = &mut connection => return result.map_err(io::Error::other),
            Some(relay) = recv.recv() => { tasks.spawn(relay); }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result.map_err(io::Error::other).flatten() {
                    tracing::debug!(%error, "Naive relay ended");
                }
            }
        }
    }
}

impl<H: Handler> Context<H> {
    pub(super) async fn prepare<B>(
        &self,
        request: &Request<B>,
    ) -> (hyper::Response<()>, Option<Tunnel>, bool) {
        match self.tunnel(request).await {
            Ok(tunnel) => {
                let padded = request
                    .headers()
                    .get(&PADDING)
                    .is_some_and(|value| !value.is_empty());
                let mut reply = response(StatusCode::OK);
                if padded {
                    let value =
                        HeaderValue::from_str(&padding::header(30, 62)).expect("ASCII padding");
                    reply.headers_mut().insert(PADDING, value);
                }
                (reply, Some(tunnel), padded)
            }
            Err(status) => {
                let mut reply = response(status);
                if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                    reply.headers_mut().insert(
                        header::PROXY_AUTHENTICATE,
                        HeaderValue::from_static("Basic realm=\"cheese-box\""),
                    );
                }
                (reply, None, false)
            }
        }
    }

    async fn tunnel<B>(&self, request: &Request<B>) -> Result<Tunnel, StatusCode> {
        if request.method() != Method::CONNECT {
            return Err(StatusCode::BAD_REQUEST);
        }
        let destination = destination(request.uri()).ok_or(StatusCode::BAD_REQUEST)?;
        let user = basic::authenticate_request(request.headers(), &self.users)
            .ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED)?
            .to_owned();
        if let Some(version) = uot::Version::inbound(&destination) {
            return Ok(Tunnel::Udp(version, user));
        }
        let request = ConnectRequest {
            destination,
            auth_user: Some(user),
        };
        match self.handler.connect_tcp(self.peer, request).await {
            Ok(upstream) => Ok(Tunnel::Tcp(upstream)),
            Err(ConnectError::Rejected) => Err(StatusCode::FORBIDDEN),
            Err(ConnectError::Dial(error)) if error.kind() == io::ErrorKind::TimedOut => {
                Err(StatusCode::GATEWAY_TIMEOUT)
            }
            Err(_) => Err(StatusCode::BAD_GATEWAY),
        }
    }
}

fn destination(uri: &Uri) -> Option<Destination> {
    target(uri, true).or_else(|| {
        let authority = uri.authority()?;
        if uri.scheme().is_some()
            || uri.path_and_query().is_some()
            || authority.port_u16() != Some(0)
            || authority.as_str().contains('@')
        {
            return None;
        }
        let candidate = Destination::Domain(authority.host().to_owned(), 0);
        uot::Version::inbound(&candidate).map(|_| candidate)
    })
}

fn response(status: StatusCode) -> hyper::Response<()> {
    let mut response = hyper::Response::new(());
    *response.status_mut() = status;
    response
}
