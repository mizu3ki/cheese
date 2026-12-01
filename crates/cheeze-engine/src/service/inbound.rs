use std::{io, net::SocketAddr, sync::Arc};

use cheeze_tls::{Server, TimeProvider};
use cheeze_transport::{
    auth::Credentials,
    http,
    inbound::{DatagramSession, Handler},
    socks5,
    tcp::{ConnectError, ConnectRequest, Dialer, Session, TcpListener, TcpStream},
};
use tokio::{sync::watch, task::JoinSet};

use super::{State, udp_forward};
use crate::config::{InboundConfig, InboundKind};

pub(super) struct Inbound {
    listener: TcpListener,
    settings: Arc<InboundSettings>,
}

struct InboundSettings {
    kind: InboundKind,
    tag: Arc<str>,
    users: Vec<Credentials>,
    tls: Option<Server>,
}

impl InboundSettings {
    async fn serve(
        &self,
        client: TcpStream,
        peer: SocketAddr,
        handler: &impl Handler,
    ) -> io::Result<()> {
        let connect = |request| handler.connect_tcp(peer, request);
        match (self.kind, &self.tls) {
            (InboundKind::Socks, _) => {
                socks5::serve_with_handler(client, &self.users, handler).await
            }
            (InboundKind::Http, None) => http::serve_with_auth(client, &self.users, connect).await,
            (InboundKind::Http, Some(tls)) => {
                http::serve_with_tls(client, &self.users, connect, tls).await
            }
        }
    }
}

/// An owned routing handler for a built-in or externally hosted inbound protocol.
pub struct InboundHandler<D> {
    state: Arc<State<D>>,
    inbound: Arc<str>,
}

impl<D> InboundHandler<D> {
    pub(super) fn new(state: Arc<State<D>>, inbound: Arc<str>) -> Self {
        Self { state, inbound }
    }
}

impl<D: Dialer + 'static> Handler for InboundHandler<D> {
    async fn connect_tcp(
        &self,
        source: SocketAddr,
        request: ConnectRequest,
    ) -> Result<Session, ConnectError> {
        self.state.connect(&self.inbound, source, request).await
    }

    async fn relay_udp(&self, association: impl DatagramSession) -> io::Result<()> {
        udp_forward::serve(&self.state, &self.inbound, association).await
    }
}

impl Inbound {
    pub async fn bind(
        options: InboundConfig,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let tls = options
            .tls
            .as_ref()
            .map(|tls| {
                http::server_tls_with_time(&tls.certificate_path, &tls.key_path, clock).map_err(
                    |error| {
                        io::Error::new(
                            error.kind(),
                            format!("inbound {:?} TLS: {error}", options.tag),
                        )
                    },
                )
            })
            .transpose()?;
        let listener = TcpListener::bind(options.listen).await.map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "bind {} inbound {:?} at {}: {error}",
                    options.kind.name(),
                    options.tag,
                    options.listen
                ),
            )
        })?;
        Ok(Self {
            listener,
            settings: Arc::new(InboundSettings {
                kind: options.kind,
                tag: options.tag.into(),
                users: options.users,
                tls,
            }),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run<D: Dialer + 'static>(
        self,
        state: Arc<State<D>>,
        mut shutdown: watch::Receiver<()>,
    ) -> io::Result<()> {
        tracing::info!(inbound = self.settings.kind.name(), tag = %self.settings.tag, listen = %self.local_addr()?, "proxy listener started");
        let mut clients = JoinSet::new();
        let result = loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break Ok(()),
                Some(result) = clients.join_next(), if !clients.is_empty() => {
                    if let Err(error) = result {
                        tracing::warn!(tag = %self.settings.tag, %error, "proxy connection task failed");
                    }
                }
                accepted = self.listener.accept() => {
                    let (client, peer) = match accepted {
                        Ok(connection) => connection,
                        Err(error) => break Err(io::Error::new(
                            error.kind(),
                            format!("accept on inbound {:?}: {error}", self.settings.tag),
                        )),
                    };
                    let state = Arc::clone(&state);
                    let settings = Arc::clone(&self.settings);
                    clients.spawn(async move {
                        let handler = InboundHandler::new(state, settings.tag.clone());
                        if let Err(error) = settings.serve(client, peer, &handler).await {
                            tracing::debug!(tag = %settings.tag, %peer, %error, "proxy connection ended");
                        }
                    });
                }
            }
        };
        drop(self.listener);
        clients.shutdown().await;
        result
    }
}
