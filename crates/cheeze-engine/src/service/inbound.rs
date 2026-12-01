use std::{io, net::SocketAddr, sync::Arc};

use cheeze_tls::{Server, TimeProvider};
use cheeze_transport::{
    auth::Credentials,
    http, hysteria2,
    inbound::{DatagramSession, Handler},
    socks5,
    tcp::{ConnectError, ConnectRequest, Destination, Dialer, Session, TcpListener, TcpStream},
    trojan,
};
use tokio::{sync::watch, task::JoinSet};

use super::{State, udp_forward};
use crate::config::{InboundConfig, InboundKind, TrojanInbound};

pub(super) enum Inbound {
    Tcp(TcpInbound),
    Hysteria2 {
        server: hysteria2::Server,
        tag: Arc<str>,
    },
}

pub(super) struct TcpInbound {
    listener: TcpListener,
    settings: Arc<InboundSettings>,
}

struct InboundSettings {
    kind: InboundKind,
    tag: Arc<str>,
    users: Vec<Credentials>,
    tls: Option<Server>,
    trojan: Option<TrojanInbound>,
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
            (InboundKind::Trojan, tls) => {
                let options = self
                    .trojan
                    .as_ref()
                    .ok_or_else(|| super::invalid("missing Trojan settings"))?;
                let stream = Session::from_tcp_stream(client)?;
                let (stream, alpn) = match tls {
                    Some(tls) => {
                        tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            cheeze_transport::stream::accept_tls(stream, tls),
                        )
                        .await??
                    }
                    None => (stream, None),
                };
                trojan::serve_stream(
                    stream,
                    peer,
                    alpn.as_deref(),
                    &options.users,
                    &options.fallback,
                    handler,
                )
                .await
            }
            (InboundKind::Hysteria2, _) => unreachable!("Hysteria 2 has a QUIC listener"),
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

struct MasqueradeDialer<D>(Arc<State<D>>);

impl<D: Dialer> Dialer for MasqueradeDialer<D> {
    async fn connect(&self, destination: &Destination) -> io::Result<Session> {
        self.0
            .router
            .outbounds
            .connect_direct(&self.0.dialer, destination)
            .await
    }
}

impl Inbound {
    pub async fn bind(
        options: InboundConfig,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let mut options = options;
        if let Some(hysteria2) = options.hysteria2.take() {
            let tls = cheeze_tls::server_config_with_pem(
                hysteria2.tls.certificate.as_pem(),
                hysteria2.tls.key.as_pem(),
                clock,
            )?;
            let server = hysteria2::Server::bind(options.listen, tls, hysteria2.server).map_err(
                |error| {
                    io::Error::new(
                        error.kind(),
                        format!("bind hysteria2 inbound {:?}: {error}", options.tag),
                    )
                },
            )?;
            return Ok(Self::Hysteria2 {
                server,
                tag: options.tag.into(),
            });
        }
        TcpInbound::bind(options, clock).await.map(Self::Tcp)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(inbound) => inbound.listener.local_addr(),
            Self::Hysteria2 { server, .. } => server.local_addr(),
        }
    }

    pub async fn run<D: Dialer + 'static>(
        self,
        state: Arc<State<D>>,
        mut shutdown: watch::Receiver<()>,
    ) -> io::Result<()> {
        match self {
            Self::Tcp(inbound) => inbound.run(state, shutdown).await,
            Self::Hysteria2 { server, tag } => {
                tracing::info!(inbound = "hysteria2", %tag, listen = %server.local_addr()?, "proxy listener started");
                server
                    .serve_until(
                        InboundHandler::new(state.clone(), tag),
                        MasqueradeDialer(state),
                        async {
                            let _ = shutdown.changed().await;
                        },
                    )
                    .await
            }
        }
    }
}

impl TcpInbound {
    async fn bind(
        options: InboundConfig,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let tls = match options
            .trojan
            .as_ref()
            .and_then(|options| options.tls.as_ref())
        {
            Some(tls) => {
                let mut config = cheeze_tls::server_config_with_versions(
                    tls.certificate.as_pem(),
                    tls.key.as_pem(),
                    clock,
                    tls.versions,
                )?;
                config.alpn_protocols.clone_from(&tls.alpn);
                Some(Server::new(config))
            }
            None => options
                .tls
                .as_ref()
                .map(|tls| http::server_tls_with_time(&tls.certificate_path, &tls.key_path, clock))
                .transpose()
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("inbound {:?} TLS: {error}", options.tag),
                    )
                })?,
        };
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
                trojan: options.trojan,
                tls,
            }),
        })
    }

    async fn run<D: Dialer + 'static>(
        self,
        state: Arc<State<D>>,
        mut shutdown: watch::Receiver<()>,
    ) -> io::Result<()> {
        tracing::info!(inbound = self.settings.kind.name(), tag = %self.settings.tag, listen = %self.listener.local_addr()?, "proxy listener started");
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
