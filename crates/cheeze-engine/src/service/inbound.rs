use std::{io, net::SocketAddr, sync::Arc};
use tokio::net::{TcpListener, TcpStream};

use cheeze_tls::{Server, TimeProvider};
use cheeze_transport::{
    auth::Credentials,
    http, hysteria2,
    inbound::{DatagramSession, Handler},
    socks5,
    tcp::{ConnectError, ConnectRequest, Session},
    trojan, tuic,
};
use tokio::{sync::watch, task::JoinSet};

use super::{State, udp_forward};
use crate::config::{Hysteria2Inbound, InboundConfig, InboundKind, TrojanInbound, TuicInbound};

pub(super) enum Inbound {
    Tcp(TcpInbound),
    Dns {
        listener: cheeze_transport::dns::Listener,
        tag: Arc<str>,
    },
    Quic(QuicInbound),
}

pub(super) struct QuicInbound {
    protocol: QuicProtocol,
    tag: Arc<str>,
}

enum QuicProtocol {
    Tuic(tuic::Server),
    Hysteria2(hysteria2::Server),
}

pub(super) struct TcpInbound {
    listener: TcpListener,
    settings: Arc<InboundSettings>,
}

struct InboundSettings {
    protocol: TcpProtocol,
    tag: Arc<str>,
}

enum TcpProtocol {
    Socks(Vec<Credentials>),
    Http(Vec<Credentials>, Option<Server>),
    Trojan {
        users: Vec<trojan::User>,
        fallback: trojan::Fallback,
        tls: Option<Server>,
    },
}

impl TcpProtocol {
    fn name(&self) -> &'static str {
        match self {
            Self::Socks(_) => "socks",
            Self::Http(..) => "http",
            Self::Trojan { .. } => "trojan",
        }
    }
}

impl InboundSettings {
    async fn serve(
        &self,
        client: TcpStream,
        peer: SocketAddr,
        handler: &impl Handler,
    ) -> io::Result<()> {
        let connect = |request| handler.connect_tcp(peer, request);
        match &self.protocol {
            TcpProtocol::Socks(users) => socks5::serve_with_handler(client, users, handler).await,
            TcpProtocol::Http(users, tls) => {
                let (stream, _) = accept_stream(client, tls.as_ref()).await?;
                http::serve_with_auth(stream, users, connect).await
            }
            TcpProtocol::Trojan {
                users,
                fallback,
                tls,
            } => {
                let (stream, alpn) = accept_stream(client, tls.as_ref()).await?;
                trojan::serve_stream(stream, peer, alpn.as_deref(), users, fallback, handler).await
            }
        }
    }
}

async fn accept_stream(
    client: TcpStream,
    tls: Option<&Server>,
) -> io::Result<(Session, Option<Vec<u8>>)> {
    let session = Session::from_tcp_stream(client)?;
    match tls {
        Some(tls) => {
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                cheeze_transport::stream::accept_tls(session, tls),
            )
            .await?
        }
        None => Ok((session, None)),
    }
}

/// An owned routing handler for a built-in or externally hosted inbound protocol.
pub struct InboundHandler {
    state: Arc<State>,
    inbound: Arc<str>,
}

impl InboundHandler {
    pub(super) fn new(state: Arc<State>, inbound: Arc<str>) -> Self {
        Self { state, inbound }
    }
}

impl Handler for InboundHandler {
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
        let protocol = match options.kind {
            InboundKind::Socks(users) => TcpProtocol::Socks(users),
            InboundKind::Http { users, tls } => {
                let tls = tls
                    .map(|tls| {
                        http::server_tls_with_time(&tls.certificate_path, &tls.key_path, clock)
                    })
                    .transpose()
                    .map_err(|e| {
                        io::Error::new(e.kind(), format!("inbound {:?} TLS: {e}", options.tag))
                    })?;
                TcpProtocol::Http(users, tls)
            }
            InboundKind::Trojan(TrojanInbound {
                users,
                fallback,
                tls,
            }) => {
                let tls = tls
                    .map(|tls| {
                        let mut config = cheeze_tls::server_config_with_versions(
                            tls.certificate.as_pem(),
                            tls.key.as_pem(),
                            clock,
                            tls.versions,
                        )?;
                        config.alpn_protocols = tls.alpn;
                        Ok::<_, io::Error>(Server::new(config))
                    })
                    .transpose()?;
                TcpProtocol::Trojan {
                    users,
                    fallback,
                    tls,
                }
            }
            InboundKind::Dns(dns) => {
                let tls = dns.tls_config(clock)?;
                let listener = cheeze_transport::dns::Listener::bind(
                    options.listen,
                    &dns.protocols,
                    tls,
                    dns.path,
                )
                .await?;
                return Ok(Self::Dns {
                    listener,
                    tag: options.tag.into(),
                });
            }
            InboundKind::Tuic(tuic) => {
                return QuicInbound::bind_tuic(options.listen, options.tag, *tuic, clock)
                    .map(Self::Quic);
            }
            InboundKind::Hysteria2(hysteria2) => {
                return QuicInbound::bind_hysteria2(options.listen, options.tag, *hysteria2, clock)
                    .map(Self::Quic);
            }
        };
        TcpInbound::bind(options.listen, options.tag, protocol)
            .await
            .map(Self::Tcp)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(inbound) => inbound.listener.local_addr(),
            Self::Dns { listener, .. } => Ok(listener.local_addr()),
            Self::Quic(inbound) => inbound.local_addr(),
        }
    }

    pub async fn run(self, state: Arc<State>, mut shutdown: watch::Receiver<()>) -> io::Result<()> {
        match self {
            Self::Tcp(inbound) => inbound.run(state, shutdown).await,
            Self::Dns { listener, tag } => {
                tracing::info!(inbound = "dns", %tag, listen = %listener.local_addr(), "proxy listener started");
                listener
                    .serve(
                        move |peer, protocol, packet| {
                            let outbounds = state.router.outbounds.clone();
                            let tag = tag.clone();
                            async move {
                                let context = cheeze_rules::MatchContext {
                                    inbound: Some(&tag),
                                    source_ip: Some(peer.ip()),
                                    source_port: peer.port(),
                                    network: Some(if protocol.datagram() {
                                        cheeze_rules::Network::Udp
                                    } else {
                                        cheeze_rules::Network::Tcp
                                    }),
                                    protocol: Some("dns"),
                                    ..Default::default()
                                };
                                outbounds
                                    .answer_dns(
                                        &packet,
                                        &context,
                                        protocol == cheeze_transport::dns::Protocol::Udp,
                                    )
                                    .await
                            }
                        },
                        async {
                            let _ = shutdown.changed().await;
                        },
                    )
                    .await
            }

            Self::Quic(inbound) => inbound.run(state, shutdown).await,
        }
    }
}

impl QuicInbound {
    fn bind_tuic(
        listen: SocketAddr,
        tag: String,
        options: TuicInbound,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let tls = options.tls_config(clock)?;
        Self::bind(
            tag,
            "tuic",
            tuic::Server::bind(listen, tls, options.server).map(QuicProtocol::Tuic),
        )
    }

    fn bind_hysteria2(
        listen: SocketAddr,
        tag: String,
        options: Hysteria2Inbound,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let tls = cheeze_tls::server_config_with_pem(
            options.tls.certificate.as_pem(),
            options.tls.key.as_pem(),
            clock,
        )?;
        Self::bind(
            tag,
            "hysteria2",
            hysteria2::Server::bind(listen, tls, options.server).map(QuicProtocol::Hysteria2),
        )
    }

    fn bind(tag: String, name: &str, protocol: io::Result<QuicProtocol>) -> io::Result<Self> {
        let protocol = protocol.map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("bind {name} inbound {tag:?}: {error}"),
            )
        })?;
        Ok(Self {
            protocol,
            tag: tag.into(),
        })
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.protocol {
            QuicProtocol::Tuic(server) => server.local_addr(),
            QuicProtocol::Hysteria2(server) => server.local_addr(),
        }
    }

    async fn run(self, state: Arc<State>, mut shutdown: watch::Receiver<()>) -> io::Result<()> {
        let name = match &self.protocol {
            QuicProtocol::Tuic(_) => "tuic",
            QuicProtocol::Hysteria2(_) => "hysteria2",
        };
        tracing::info!(inbound = name, tag = %self.tag, listen = %self.local_addr()?, "proxy listener started");
        let handler = InboundHandler::new(state.clone(), self.tag);
        let stop = async {
            let _ = shutdown.changed().await;
        };
        match self.protocol {
            QuicProtocol::Tuic(server) => server.serve_until(handler, stop).await,
            QuicProtocol::Hysteria2(server) => {
                server
                    .serve_until(handler, state.router.outbounds.direct(), stop)
                    .await
            }
        }
    }
}

impl TcpInbound {
    async fn bind(listen: SocketAddr, tag: String, protocol: TcpProtocol) -> io::Result<Self> {
        let listener = TcpListener::bind(listen).await.map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "bind {} inbound {:?} at {}: {error}",
                    protocol.name(),
                    tag,
                    listen
                ),
            )
        })?;
        Ok(Self {
            listener,
            settings: Arc::new(InboundSettings {
                protocol,
                tag: tag.into(),
            }),
        })
    }

    async fn run(self, state: Arc<State>, mut shutdown: watch::Receiver<()>) -> io::Result<()> {
        tracing::info!(inbound = self.settings.protocol.name(), tag = %self.settings.tag, listen = %self.listener.local_addr()?, "proxy listener started");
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
