use std::{future::Future, io, net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;

use cheeze_tls::{Server, TimeProvider};
use cheeze_transport::{
    auth::Credentials,
    http, hysteria2,
    inbound::{DatagramSession, Handler},
    socks5,
    tcp::{self, ConnectError, ConnectRequest, Session},
    trojan, tuic,
};
use tokio::sync::watch;

use super::{State, udp_forward};
use crate::config::{
    Hysteria2Inbound, InboundConfig, InboundKind, Socks5Network, TrojanInbound, TuicInbound,
};

mod direct;
mod system_proxy;

pub(super) enum Inbound {
    Tcp(TcpInbound),
    Direct {
        tcp: Option<TcpInbound>,
        udp: Option<direct::Association>,
        address: SocketAddr,
        tag: Arc<str>,
    },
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
    Trojan(trojan::QuicServer),
    Hysteria2(Box<BoundHysteria2>),
}

struct BoundHysteria2 {
    server: hysteria2::Server,
    resolver: Option<crate::config::DomainResolverConfig>,
}

struct StunResolver(Arc<super::Outbounds>, crate::config::DomainResolverConfig);

impl socks5::RelayResolver for StunResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> cheeze_transport::stream::Open<'a, Vec<SocketAddr>> {
        Box::pin(async move {
            let context = cheeze_rules::MatchContext {
                network: Some(cheeze_rules::Network::Udp),
                destination_domain: Some(host),
                destination_port: port,
                ..Default::default()
            };
            let addresses = self.0.lookup_dial(host, Some(&self.1), &context).await?;
            Ok(addresses
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect())
        })
    }
}

pub(super) struct TcpInbound {
    listener: TcpListener,
    settings: Arc<InboundSettings>,
}

pub(super) struct InboundSettings {
    protocol: TcpProtocol,
    tag: Arc<str>,
}

enum TcpProtocol {
    Direct(direct::Target),
    Socks(
        Vec<Credentials>,
        Box<cheeze_transport::socket::Options>,
        Option<std::time::Duration>,
    ),
    Http(Vec<Credentials>, Option<Server>, bool),
    Trojan(Box<TrojanTcp>),
}

impl TcpProtocol {
    fn name(&self) -> &'static str {
        match self {
            Self::Direct(_) => "direct",
            Self::Socks(..) => "socks",
            Self::Http(..) => "http",
            Self::Trojan(_) => "trojan",
        }
    }
}

impl InboundSettings {
    fn serve<'a>(
        &'a self,
        client: Session,
        local: SocketAddr,
        peer: SocketAddr,
        handler: &'a InboundHandler,
    ) -> std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let connect = |request| handler.connect_tcp(peer, request);
            match &self.protocol {
                TcpProtocol::Direct(target) => {
                    let destination = target.destination(local);
                    let mut client = client;
                    let mut remote = match connect(ConnectRequest {
                        destination,
                        auth_user: None,
                    })
                    .await
                    {
                        Ok(stream) => stream,
                        Err(ConnectError::Dial(error)) => return Err(error),
                        Err(_) => return Ok(()),
                    };
                    tcp::relay(&mut client, &mut remote).await
                }
                TcpProtocol::Socks(users, socket, timeout) => {
                    socks5::serve_stream(client, local, peer, users, handler, socket, *timeout)
                        .await
                }
                TcpProtocol::Http(users, tls, _) => {
                    let (stream, _) = accept_stream(client, tls.as_ref()).await?;
                    http::serve_with_auth(stream, users, connect).await
                }
                TcpProtocol::Trojan(trojan) => trojan.serve(client, peer, handler).await,
            }
        })
    }
}

struct TrojanTcp {
    users: Arc<[trojan::User]>,
    fallback: Arc<trojan::Fallback>,
    transport: Option<trojan::Transport>,
    multiplex: Option<trojan::MultiplexOptions>,
    tls: Option<Server>,
}

impl TrojanTcp {
    async fn serve(
        &self,
        mut stream: Session,
        peer: SocketAddr,
        handler: &InboundHandler,
    ) -> io::Result<()> {
        if self.multiplex.is_some_and(|mux| mux.brutal.is_some()) {
            stream.retain_tcp_control()?;
        }
        let (mut stream, alpn) = accept_stream(stream, self.tls.as_ref()).await?;
        if let Some(transport) = &self.transport {
            let budget = std::time::Duration::from_secs(10);
            if tokio::time::timeout(budget, transport.uses_http2(&mut stream, alpn.as_deref()))
                .await??
            {
                return transport
                    .serve_http2(stream, self.stream_handler(peer, alpn, handler.clone()))
                    .await;
            }
            stream = tokio::time::timeout(budget, transport.accept(stream)).await??;
        }
        trojan::serve_stream_with_mux(
            stream,
            peer,
            alpn.as_deref(),
            &self.users,
            &self.fallback,
            handler,
            self.multiplex,
        )
        .await
    }

    fn stream_handler(
        &self,
        peer: SocketAddr,
        alpn: Option<Vec<u8>>,
        handler: InboundHandler,
    ) -> impl FnMut(Session) -> std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + use<>
    {
        let (users, fallback, multiplex) =
            (self.users.clone(), self.fallback.clone(), self.multiplex);
        move |session| {
            let (users, fallback, handler, alpn) = (
                users.clone(),
                fallback.clone(),
                handler.clone(),
                alpn.clone(),
            );
            Box::pin(async move {
                trojan::serve_stream_with_mux(
                    session,
                    peer,
                    alpn.as_deref(),
                    &users,
                    &fallback,
                    &handler,
                    multiplex,
                )
                .await
            })
        }
    }
}

async fn accept_stream(
    session: Session,
    tls: Option<&Server>,
) -> io::Result<(Session, Option<Vec<u8>>)> {
    match tls {
        Some(tls) => {
            tokio::time::timeout(
                tls.handshake_timeout()
                    .unwrap_or(std::time::Duration::from_secs(10)),
                cheeze_transport::stream::accept_tls(session, tls),
            )
            .await?
        }
        None => Ok((session, None)),
    }
}

/// An owned routing handler for a built-in or externally hosted inbound protocol.
#[derive(Clone)]
pub struct InboundHandler {
    state: Arc<State>,
    inbound: Arc<str>,
    origin: Option<SocketAddr>,
}

impl InboundHandler {
    pub(super) fn new(state: Arc<State>, inbound: Arc<str>) -> Self {
        Self {
            state,
            inbound,
            origin: None,
        }
    }
    fn with_origin(mut self, address: SocketAddr) -> Self {
        self.origin = Some(address);
        self
    }
}

impl Handler for InboundHandler {
    async fn connect_tcp(
        &self,
        source: SocketAddr,
        request: ConnectRequest,
    ) -> Result<Session, ConnectError> {
        if let Some(target) = self.origin.and_then(|address| {
            self.state
                .inbound_detours
                .get(&self.inbound)
                .map(|target| (address, target.clone()))
        }) {
            let (local, settings) = target;
            let handler = InboundHandler::new(self.state.clone(), settings.tag.clone());
            return Ok(super::session::bridge(move |accepted| async move {
                let session = Session::from_stream(accepted, local);
                if let Err(error) = settings.serve(session, local, source, &handler).await {
                    tracing::debug!(%error, "inbound detour stream ended");
                }
            }));
        }
        self.state.connect(&self.inbound, source, request).await
    }

    async fn relay_udp(&self, association: impl DatagramSession) -> io::Result<()> {
        if self.origin.is_some() && self.state.inbound_detours.contains_key(&self.inbound) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "target inbound does not accept injected UDP packets",
            ));
        }
        udp_forward::serve(&self.state, &self.inbound, association).await
    }
}

struct Bind {
    listen: SocketAddr,
    tag: String,
    udp_timeout: Option<std::time::Duration>,
    socket: cheeze_transport::socket::Options,
}

fn server_config(
    tls: crate::config::InboundTlsConfig,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<cheeze_tls::ServerConfig> {
    let mut config = cheeze_tls::server_config_with_crypto(
        tls.certificate.as_pem(),
        tls.key.as_pem(),
        clock,
        tls.versions,
        tls.client_auth.as_ref(),
        &tls.crypto,
    )?;
    config.alpn_protocols = tls.alpn;
    Ok(config)
}

impl Inbound {
    pub async fn bind(
        options: InboundConfig,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let InboundConfig {
            listen,
            tag,
            udp_timeout,
            socket,
            kind,
            detour: _,
        } = options;
        let common = Bind {
            listen,
            tag,
            udp_timeout,
            socket,
        };
        let protocol = match kind {
            InboundKind::Direct {
                network,
                override_address,
                override_port,
            } => return Self::bind_direct(common, network, override_address, override_port),
            InboundKind::Socks(users) => {
                TcpProtocol::Socks(users, Box::new(common.socket.clone()), common.udp_timeout)
            }
            InboundKind::Http {
                users,
                tls,
                set_system_proxy,
            } => {
                let tls = tls
                    .map(|tls| {
                        let timeout = tls.handshake_timeout;
                        server_config(*tls, clock)
                            .map(|config| Server::new(config).with_handshake_timeout(timeout))
                    })
                    .transpose()
                    .map_err(|e| {
                        io::Error::new(e.kind(), format!("inbound {:?} TLS: {e}", common.tag))
                    })?;
                TcpProtocol::Http(users, tls, set_system_proxy)
            }
            InboundKind::Trojan(trojan) => return Self::bind_trojan(common, *trojan, clock),
            InboundKind::Dns(dns) => {
                let tls = dns.tls_config(clock)?;
                let listener = cheeze_transport::dns::Listener::bind_with_options(
                    common.listen,
                    &dns.protocols,
                    tls,
                    dns.path,
                    &common.socket,
                    dns.handshake_timeout,
                )?;
                return Ok(Self::Dns {
                    listener,
                    tag: common.tag.into(),
                });
            }
            InboundKind::Tuic(tuic) => {
                return QuicInbound::bind_tuic(
                    common.listen,
                    common.tag,
                    *tuic,
                    clock,
                    &common.socket,
                )
                .map(Self::Quic);
            }
            InboundKind::Hysteria2(hysteria2) => {
                return QuicInbound::bind_hysteria2(
                    common.listen,
                    common.tag,
                    *hysteria2,
                    clock,
                    &common.socket,
                )
                .map(Self::Quic);
            }
        };
        TcpInbound::bind(common.listen, common.tag, protocol, &common.socket).map(Self::Tcp)
    }

    fn bind_direct(
        options: Bind,
        network: Socks5Network,
        target_address: Option<String>,
        target_port: Option<u16>,
    ) -> io::Result<Self> {
        let mut address = options.listen;
        let target = direct::Target {
            address: target_address,
            port: target_port,
        };
        let tcp = if network != Socks5Network::Udp {
            let bound = TcpInbound::bind(
                address,
                options.tag.clone(),
                TcpProtocol::Direct(target.clone()),
                &options.socket,
            )?;
            address = bound.listener.local_addr()?;
            Some(bound)
        } else {
            None
        };
        let udp = if network != Socks5Network::Tcp {
            let socket = options.socket.bind_udp(address)?;
            address = socket.local_addr()?;
            Some(direct::Association {
                socket,
                target: target.destination(address),
                idle: options.udp_timeout,
            })
        } else {
            None
        };
        Ok(Self::Direct {
            tcp,
            udp,
            address,
            tag: options.tag.into(),
        })
    }

    fn bind_trojan(
        options: Bind,
        settings: TrojanInbound,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let TrojanInbound {
            users,
            fallback,
            tls,
            transport,
            multiplex,
        } = settings;
        let handshake_timeout = tls.as_ref().and_then(|tls| tls.handshake_timeout);
        let tls = tls.map(|tls| server_config(tls, clock)).transpose()?;
        if matches!(transport, Some(trojan::Transport::Quic)) {
            let tls = tls.ok_or_else(|| io::Error::other("Trojan QUIC requires TLS"))?;
            let listener = trojan::QuicServer::bind(
                options.listen,
                tls,
                &options.socket,
                users,
                fallback,
                multiplex,
            )
            .map(|server| server.with_handshake_timeout(handshake_timeout));
            return QuicInbound::bind(options.tag, "trojan", listener.map(QuicProtocol::Trojan))
                .map(Self::Quic);
        }
        let tls = tls.map(|mut tls| {
            if matches!(
                transport,
                Some(trojan::Transport::Http { .. } | trojan::Transport::Grpc { .. })
            ) && !tls.alpn_protocols.iter().any(|protocol| protocol == b"h2")
            {
                tls.alpn_protocols.insert(0, b"h2".to_vec());
            }
            Server::new(tls).with_handshake_timeout(handshake_timeout)
        });
        let protocol = TcpProtocol::Trojan(Box::new(TrojanTcp {
            tls,
            users: users.into(),
            fallback: Arc::new(fallback),
            transport,
            multiplex,
        }));
        TcpInbound::bind(options.listen, options.tag, protocol, &options.socket).map(Self::Tcp)
    }

    pub(super) fn injectable(&self) -> Option<Arc<InboundSettings>> {
        match self {
            Self::Tcp(inbound)
            | Self::Direct {
                tcp: Some(inbound), ..
            } => Some(inbound.settings.clone()),
            _ => None,
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(inbound) => inbound.listener.local_addr(),
            Self::Direct { address, .. } => Ok(*address),
            Self::Dns { listener, .. } => Ok(listener.local_addr()),
            Self::Quic(inbound) => inbound.local_addr(),
        }
    }

    pub async fn run(self, state: Arc<State>, mut shutdown: watch::Receiver<()>) -> io::Result<()> {
        match self {
            Self::Tcp(inbound) => inbound.run(state, shutdown).await,
            Self::Direct {
                tcp,
                udp,
                address,
                tag,
            } => {
                let tcp_state = state.clone();
                let tcp_shutdown = shutdown.clone();
                let tcp = async move {
                    if let Some(tcp) = tcp {
                        tcp.run(tcp_state, tcp_shutdown).await?;
                    }
                    Ok::<_, io::Error>(())
                };
                let udp = async move {
                    if let Some(udp) = udp {
                        tracing::info!(inbound = "direct", %tag, listen = %address, "UDP listener started");
                        let handler = InboundHandler::new(state, tag).with_origin(address);
                        tokio::select! {
                            _ = shutdown.changed() => {}
                            result = handler.relay_udp(udp) => result?,
                        }
                    }
                    Ok::<_, io::Error>(())
                };
                tokio::try_join!(tcp, udp)?;
                Ok(())
            }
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
        socket: &cheeze_transport::socket::Options,
    ) -> io::Result<Self> {
        let tls = options.tls_config(clock)?;
        Self::bind(
            tag,
            "tuic",
            tuic::Server::bind_with_options(listen, tls, options.server, socket)
                .map(QuicProtocol::Tuic),
        )
    }

    fn bind_hysteria2(
        listen: SocketAddr,
        tag: String,
        options: Hysteria2Inbound,
        clock: Option<Arc<dyn TimeProvider>>,
        socket: &cheeze_transport::socket::Options,
    ) -> io::Result<Self> {
        let tls = cheeze_tls::server_config_with_crypto(
            options.tls.certificate.as_pem(),
            options.tls.key.as_pem(),
            clock,
            cheeze_tls::Versions::Tls13,
            options.tls.client_auth.as_ref(),
            &options.tls.crypto,
        )?;
        Self::bind(
            tag,
            "hysteria2",
            hysteria2::Server::bind_with_options(listen, tls, options.server, socket).map(
                |server| {
                    QuicProtocol::Hysteria2(Box::new(BoundHysteria2 {
                        server,
                        resolver: options.stun_resolver,
                    }))
                },
            ),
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
            QuicProtocol::Trojan(server) => server.local_addr(),
            QuicProtocol::Hysteria2(bound) => bound.server.local_addr(),
        }
    }

    async fn run(self, state: Arc<State>, mut shutdown: watch::Receiver<()>) -> io::Result<()> {
        let name = match &self.protocol {
            QuicProtocol::Tuic(_) => "tuic",
            QuicProtocol::Trojan(_) => "trojan",
            QuicProtocol::Hysteria2(_) => "hysteria2",
        };
        tracing::info!(inbound = name, tag = %self.tag, listen = %self.local_addr()?, "proxy listener started");
        let local = self.local_addr()?;
        let handler = InboundHandler::new(state.clone(), self.tag).with_origin(local);
        let stop = async {
            let _ = shutdown.changed().await;
        };
        match self.protocol {
            QuicProtocol::Tuic(server) => server.serve_until(handler, stop).await,
            QuicProtocol::Trojan(server) => server.serve_until(handler, stop).await,
            QuicProtocol::Hysteria2(bound) => {
                let BoundHysteria2 {
                    mut server,
                    resolver,
                } = *bound;
                if let Some(resolver) = resolver {
                    server = server.with_stun_resolver(Arc::new(StunResolver(
                        state.router.outbounds.clone(),
                        resolver,
                    )));
                }
                server
                    .serve_until(handler, state.router.outbounds.direct(), stop)
                    .await
            }
        }
    }
}

impl TcpInbound {
    fn bind(
        listen: SocketAddr,
        tag: String,
        protocol: TcpProtocol,
        socket: &cheeze_transport::socket::Options,
    ) -> io::Result<Self> {
        let listener = socket.listen_tcp(listen).map_err(|error| {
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
        let _system_proxy = if matches!(self.settings.protocol, TcpProtocol::Http(_, _, true)) {
            Some(system_proxy::SystemProxy::enable(
                self.listener.local_addr()?,
            )?)
        } else {
            None
        };
        let tag = self.settings.tag.clone();
        let settings = self.settings;
        tcp::serve_until(
            self.listener,
            None,
            move |client, peer| {
                let handler = InboundHandler::new(state.clone(), settings.tag.clone());
                let settings = settings.clone();
                async move {
                    let local = client.local_addr()?;
                    let handler = handler.with_origin(local);
                    settings
                        .serve(Session::from_tcp_stream(client)?, local, peer, &handler)
                        .await
                }
            },
            async {
                let _ = shutdown.changed().await;
            },
        )
        .await
        .map_err(|error| {
            io::Error::new(error.kind(), format!("accept on inbound {tag:?}: {error}"))
        })
    }
}
