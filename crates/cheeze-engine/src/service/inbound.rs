use std::{io, net::SocketAddr, sync::Arc};
use tokio::net::{TcpListener, TcpStream};

use cheeze_tls::{Server, TimeProvider};
use cheeze_transport::{
    auth::Credentials,
    http, hysteria2,
    inbound::{DatagramSession, Handler},
    socks5,
    tcp::{ConnectError, ConnectRequest, Session},
    trojan,
};
use tokio::{sync::watch, task::JoinSet};

use super::{State, udp_forward};
use crate::config::{InboundConfig, InboundKind, TrojanInbound};

pub(super) enum Inbound {
    Tcp(TcpInbound),
    Dns {
        listener: cheeze_transport::dns::Listener,
        tag: Arc<str>,
    },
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
            InboundKind::Hysteria2(hysteria2) => {
                let tls = cheeze_tls::server_config_with_pem(
                    hysteria2.tls.certificate.as_pem(),
                    hysteria2.tls.key.as_pem(),
                    clock,
                )?;
                let server = hysteria2::Server::bind(options.listen, tls, hysteria2.server)
                    .map_err(|error| {
                        io::Error::new(
                            error.kind(),
                            format!("bind hysteria2 inbound {:?}: {error}", options.tag),
                        )
                    })?;
                return Ok(Self::Hysteria2 {
                    server,
                    tag: options.tag.into(),
                });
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
            Self::Hysteria2 { server, .. } => server.local_addr(),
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

            Self::Hysteria2 { server, tag } => {
                tracing::info!(inbound = "hysteria2", %tag, listen = %server.local_addr()?, "proxy listener started");
                let direct = state.router.outbounds.direct();
                server
                    .serve_until(InboundHandler::new(state, tag), direct, async {
                        let _ = shutdown.changed().await;
                    })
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
