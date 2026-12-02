//! Clash-compatible management API, event streams and dashboard hosting.

mod backend;
mod dashboard;
mod options;
mod response;
mod routes;
mod streaming;

use std::{future::Future, io, net::SocketAddr, sync::Arc};

use hyper::{Request, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::{net::TcpListener, task::JoinSet};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

pub use backend::{Backend, Error, Log};
pub use options::Options;

use dashboard::Dashboard;

/// A bound Clash API listener.
pub struct Server {
    listener: TcpListener,
    options: Options,
}

impl Server {
    /// Binds the configured listener, returning no server for an empty address.
    pub async fn bind(options: Options) -> io::Result<Option<Self>> {
        if options.external_controller.is_empty() {
            return Ok(None);
        }
        let listener = TcpListener::bind(&options.external_controller).await?;
        Ok(Some(Self { listener, options }))
    }

    /// Reports the address assigned to the listener.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Serves requests and subscriptions until the provided shutdown future completes.
    pub async fn serve(
        self,
        backend: Arc<impl Backend>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let runtime = Arc::new(Runtime {
            dashboard: Dashboard::new(&self.options)?,
            options: self.options,
            backend,
            stop: CancellationToken::new(),
            tasks: TaskTracker::new(),
        });
        tracing::info!(listen = %self.listener.local_addr()?, "Clash API started");
        runtime.start_dashboard();
        let mut clients = JoinSet::new();
        tokio::pin!(shutdown);
        let result = loop {
            tokio::select! {
                () = &mut shutdown => break Ok(()),
                next = self.listener.accept(), if clients.len() < 256 => {
                    let (stream, peer) = match next {
                        Ok(next) => next,
                        Err(error) => break Err(error),
                    };
                    let runtime = runtime.clone();
                    clients.spawn(async move {
                        let service = service_fn(move |request: Request<Incoming>| {
                            runtime.clone().handle(request)
                        });
                        if let Err(error) = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .with_upgrades().await
                        {
                            tracing::debug!(%peer, %error, "Clash API connection ended");
                        }
                    });
                }
                Some(_) = clients.join_next() => {}
            }
        };
        runtime.stop.cancel();
        clients.shutdown().await;
        runtime.tasks.close();
        runtime.tasks.wait().await;
        result
    }
}

struct Runtime<B> {
    dashboard: Option<Dashboard>,
    options: Options,
    backend: Arc<B>,
    stop: CancellationToken,
    tasks: TaskTracker,
}
