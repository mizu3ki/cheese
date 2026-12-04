use std::{future::Future, io, net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;

use cheese_tls::{Server, TimeProvider};
use cheese_transport::{
    auth::Credentials,
    http, hysteria2,
    inbound::{DatagramSession, Handler},
    shadowsocks, socks5,
    tcp::{self, ConnectError, ConnectRequest, Session},
    trojan, tuic,
};
use tokio::sync::watch;

use super::{State, udp_forward};
use crate::config::{
    Hysteria2Inbound, InboundConfig, InboundKind, ShadowsocksInbound, Socks5Network, TrojanInbound,
    TuicInbound,
};

mod direct;
#[cfg(not(windows))]
mod system_proxy;
#[cfg(windows)]
use cheese_platform as system_proxy;

pub(super) enum Inbound {
    Tcp(TcpInbound),
    TcpUdp(Box<TcpUdpInbound>),
    Dns {
        listener: cheese_transport::dns::Listener,
        tag: Arc<str>,
    },
    Quic(QuicInbound),
    Tun {
        device: Box<cheese_tun::Inbound>,
        tag: Arc<str>,
        updates: Option<watch::Receiver<cheese_tun::RoutePrefixes>>,
        root: bool,
    },
}

pub(super) struct TcpUdpInbound {
    tcp: Option<TcpInbound>,
    udp: Option<UdpProtocol>,
    address: SocketAddr,
    tag: Arc<str>,
}

enum UdpProtocol {
    Direct(direct::Association),
    #[cfg(feature = "naiveproxy")]
    Naive(cheese_transport::naiveproxy::QuicServer),
    #[cfg(target_os = "linux")]
    Tproxy(cheese_transport::socket::tproxy::Association),
    Shadowsocks {
        socket: tokio::net::UdpSocket,
        server: shadowsocks::Inbound,
        idle: Option<std::time::Duration>,
    },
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
    resolver: Option<cheese_dns::runtime::DomainResolverConfig>,
}

struct StunResolver(
    Arc<super::Outbounds>,
    cheese_dns::runtime::DomainResolverConfig,
);

impl socks5::RelayResolver for StunResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> cheese_transport::stream::Open<'a, Vec<SocketAddr>> {
        Box::pin(async move {
            let context = cheese_rules::MatchContext {
                network: Some(cheese_rules::Network::Udp),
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
    Redirect,
    #[cfg(target_os = "linux")]
    Tproxy,
    Direct(direct::Target),
    Socks(
        Vec<Credentials>,
        Box<cheese_transport::socket::Options>,
        Option<std::time::Duration>,
    ),
    Http(Vec<Credentials>, Option<Server>, bool),
    #[cfg(feature = "naiveproxy")]
    Naive(Arc<[Credentials]>, Server, Option<std::time::Duration>),
    Mixed {
        users: Vec<Credentials>,
        socket: Box<cheese_transport::socket::Options>,
        timeout: Option<std::time::Duration>,
        tls: Option<Server>,
        set_system_proxy: bool,
    },
    Trojan(Box<TrojanTcp>),
    Shadowsocks(
        shadowsocks::Inbound,
        Option<std::time::Duration>,
        Option<cheese_multiplex::Options>,
    ),
}

impl TcpProtocol {
    fn name(&self) -> &'static str {
        match self {
            Self::Direct(_) => "direct",
            Self::Redirect => "redirect",
            #[cfg(target_os = "linux")]
            Self::Tproxy => "tproxy",
            Self::Socks(..) => "socks",
            Self::Http(..) => "http",
            #[cfg(feature = "naiveproxy")]
            Self::Naive(..) => "naive",
            Self::Mixed { .. } => "mixed",
            Self::Trojan(_) => "trojan",
            Self::Shadowsocks(..) => "shadowsocks",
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
                    forward_tcp(client, target.destination(local), connect).await
                }
                TcpProtocol::Redirect => {
                    forward_tcp(client, tcp::Destination::Ip(local), connect).await
                }
                #[cfg(target_os = "linux")]
                TcpProtocol::Tproxy => {
                    forward_tcp(client, tcp::Destination::Ip(local), connect).await
                }
                TcpProtocol::Socks(users, socket, timeout) => {
                    socks5::serve_stream(client, local, peer, users, handler, socket, *timeout)
                        .await
                }
                TcpProtocol::Http(users, tls, _) => {
                    let (stream, _) = accept_stream(client, tls.as_ref()).await?;
                    http::serve_with_auth(stream, users, connect).await
                }
                #[cfg(feature = "naiveproxy")]
                TcpProtocol::Naive(users, tls, idle) => {
                    let (stream, alpn) = accept_stream(client, Some(tls)).await?;
                    if alpn.as_deref() != Some(b"h2") {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Naive requires h2",
                        ));
                    }
                    cheese_transport::naiveproxy::serve(
                        stream,
                        peer,
                        users.clone(),
                        handler.clone(),
                        *idle,
                    )
                    .await
                }
                TcpProtocol::Mixed {
                    users,
                    socket,
                    timeout,
                    tls,
                    ..
                } => {
                    let (client, _) = accept_stream(client, tls.as_ref()).await?;
                    cheese_transport::mixed::serve(
                        client, local, peer, users, handler, socket, *timeout,
                    )
                    .await
                }
                TcpProtocol::Trojan(trojan) => trojan.serve(client, peer, handler).await,
                TcpProtocol::Shadowsocks(server, idle, mux) => {
                    server
                        .serve_stream(client, peer, handler, *idle, *mux)
                        .await
                }
            }
        })
    }
}

async fn forward_tcp<F: Future<Output = Result<Session, ConnectError>>>(
    mut client: Session,
    destination: tcp::Destination,
    connect: impl FnOnce(ConnectRequest) -> F,
) -> io::Result<()> {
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

struct TrojanTcp {
    users: Arc<[trojan::User]>,
    fallback: Arc<trojan::Fallback>,
    transport: Option<cheese_v2ray::Transport>,
    multiplex: Option<cheese_multiplex::Options>,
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
        let (stream, alpn) = accept_stream(stream, self.tls.as_ref()).await?;
        if let Some(transport) = &self.transport {
            let handle = self.stream_handler(peer, alpn.clone(), handler.clone());
            return trojan::serve_transport(stream, transport, alpn.as_deref(), handle).await;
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
                cheese_transport::stream::accept_tls(session, tls),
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
        if self
            .state
            .intercepts_dns(&self.inbound, &request.destination)
        {
            return Ok(self
                .state
                .outbounds
                .dns_stream(&self.inbound, source, request.auth_user));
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

impl cheese_tun::PacketHandler for InboundHandler {
    fn bridges(&self) -> bool {
        !self.state.bridges.is_empty()
    }

    async fn forward_packet(
        &self,
        packet: &[u8],
        reply: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> bool {
        let Some(endpoints) = cheese_tun::bridge::endpoints(packet) else {
            return false;
        };
        let destination = tcp::Destination::Ip(endpoints.destination);
        if self.state.intercepts_dns(&self.inbound, &destination) {
            return false;
        }
        let network = match endpoints.network {
            cheese_tun::PacketNetwork::Tcp => cheese_rules::Network::Tcp,
            cheese_tun::PacketNetwork::Udp => cheese_rules::Network::Udp,
            cheese_tun::PacketNetwork::Icmp => cheese_rules::Network::Icmp,
        };
        let snapshot = self.state.platform.snapshot(false);
        let is_local = endpoints.destination.ip().is_loopback()
            || snapshot.contains(endpoints.destination.ip());
        let bridge_tags = self
            .state
            .bridges
            .keys()
            .map(String::as_str)
            .filter(|_| !is_local)
            .collect::<Vec<_>>();
        let context = cheese_rules::MatchContext {
            network: Some(network),
            preferred_by: &bridge_tags,
            ..Default::default()
        };
        let Ok(cheese_router::RouteDecision::Dial(selection)) = self
            .state
            .select(
                &self.inbound,
                endpoints.source,
                &destination,
                context,
                &mut None,
            )
            .await
        else {
            return false;
        };
        let Some(bridge) = self.state.bridges.get(&selection.outbound) else {
            return false;
        };
        if !is_local
            && let Some(target) = selection.targets.iter().find_map(|target| match target {
                tcp::Destination::Ip(address)
                    if address.is_ipv4() == endpoints.destination.is_ipv4()
                        && !address.ip().is_loopback()
                        && !snapshot.contains(address.ip()) =>
                {
                    Some(*address)
                }
                _ => None,
            })
            && let Err(error) = bridge.forward(packet, target, reply).await
        {
            tracing::debug!(%error, "bridge packet ended");
        }
        true
    }

    async fn echo(&self, echo: cheese_tun::Echo) -> io::Result<()> {
        use cheese_rules::{MatchContext, Network};
        let source = SocketAddr::new(echo.source, 0);
        let destination = tcp::Destination::Ip(SocketAddr::new(echo.destination, 0));
        let decision = self
            .state
            .select(
                &self.inbound,
                source,
                &destination,
                MatchContext {
                    network: Some(Network::Icmp),
                    ..Default::default()
                },
                &mut None,
            )
            .await
            .map_err(|error| io::Error::other(format!("ICMP route: {error:?}")))?;
        let cheese_router::RouteDecision::Dial(selection) = decision else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DNS action cannot handle ICMP",
            ));
        };
        let socket = self
            .state
            .outbounds
            .echo_socket(&selection.outbound)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "outbound cannot relay ICMP")
            })?;
        let upstream = selection
            .targets
            .into_iter()
            .find_map(|target| match target {
                tcp::Destination::Ip(target) => Some(target),
                _ => None,
            })
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no resolved ICMP destination")
            })?;
        tokio::task::spawn_blocking(move || {
            let send = || {
                let source = socket.source_address(upstream);
                cheese_platform::icmp::echo(
                    upstream,
                    (!source.ip().is_unspecified()).then_some(source),
                    socket.interface.as_deref(),
                    socket.egress.as_deref(),
                    socket.routing_mark,
                    &echo.payload,
                    std::time::Duration::from_secs(3),
                )
            };
            match socket.namespace_path()? {
                Some(namespace) => cheese_platform::namespace::enter(&namespace, send),
                None => send(),
            }
        })
        .await
        .map_err(io::Error::other)?
    }

    fn pre_match(&self, packet: cheese_tun::Packet<'_>) -> cheese_tun::PreMatch {
        use cheese_rules::{ActionKind, MatchContext, Network, ProcessMetadata};
        let mac = packet.mac.map(|bytes| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(":")
        });
        let context = MatchContext {
            inbound: Some(&self.inbound),
            network: Some(match packet.network {
                cheese_tun::PacketNetwork::Tcp => Network::Tcp,
                cheese_tun::PacketNetwork::Udp => Network::Udp,
                cheese_tun::PacketNetwork::Icmp => Network::Icmp,
            }),
            source_ip: Some(packet.source.ip()),
            source_port: packet.source.port(),
            destination_ip: Some(packet.destination.ip()),
            destination_port: packet.destination.port(),
            process: ProcessMetadata {
                user_id: packet.uid.and_then(|uid| i32::try_from(uid).ok()),
                ..Default::default()
            },
            source_mac_address: mac.as_deref(),
            auto_redirect: true,
            ..Default::default()
        };
        match self.state.router.pre_match(&context) {
            Some(ActionKind::Bypass) => cheese_tun::PreMatch::Bypass,
            Some(ActionKind::Reject) => cheese_tun::PreMatch::Drop,
            _ => cheese_tun::PreMatch::Intercept,
        }
    }
}

struct Bind {
    listen: SocketAddr,
    tag: String,
    udp_timeout: Option<std::time::Duration>,
    socket: cheese_transport::socket::Options,
}

fn server_config(
    tls: crate::config::InboundTlsConfig,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<cheese_tls::ServerConfig> {
    let mut config = cheese_tls::server_config_with_crypto(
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

fn listener_tls(
    tls: Option<crate::config::InboundTlsConfig>,
    clock: Option<Arc<dyn TimeProvider>>,
    tag: &str,
) -> io::Result<Option<Server>> {
    tls.map(|tls| {
        let timeout = tls.handshake_timeout;
        server_config(tls, clock)
            .map(|config| Server::new(config).with_handshake_timeout(timeout))
            .map_err(|error| io::Error::new(error.kind(), format!("inbound {tag:?} TLS: {error}")))
    })
    .transpose()
}

impl Inbound {
    pub async fn bind(
        options: InboundConfig,
        clock: Option<Arc<dyn TimeProvider>>,
        updates: Option<watch::Receiver<cheese_tun::RoutePrefixes>>,
    ) -> io::Result<Self> {
        let common = Bind {
            listen: options.listen,
            tag: options.tag,
            udp_timeout: options.udp_timeout,
            socket: options.socket,
        };
        let protocol = match options.kind {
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
                let tls = listener_tls(tls.map(|tls| *tls), clock, &common.tag)?;
                TcpProtocol::Http(users, tls, set_system_proxy)
            }
            #[cfg(feature = "naiveproxy")]
            InboundKind::Naive {
                users,
                tls,
                network,
            } => return Self::bind_naive(common, users, *tls, network, clock),
            InboundKind::Redirect => TcpProtocol::Redirect,
            InboundKind::Tproxy {
                network,
                limit,
                nat,
            } => {
                return Self::bind_tproxy(common, network, limit, nat);
            }
            InboundKind::Mixed {
                users,
                tls,
                set_system_proxy,
            } => TcpProtocol::Mixed {
                users,
                socket: Box::new(common.socket.clone()),
                timeout: common.udp_timeout,
                tls: listener_tls(tls.map(|tls| *tls), clock, &common.tag)?,
                set_system_proxy,
            },
            InboundKind::Tun(options) => return Self::bind_tun(common, *options, updates),
            InboundKind::Shadowsocks(settings) => {
                return Self::bind_shadowsocks(common, *settings, clock);
            }
            InboundKind::Trojan(trojan) => return Self::bind_trojan(common, *trojan, clock),
            InboundKind::Dns(dns) => return Self::bind_dns(common, *dns, clock),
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

    #[cfg(feature = "naiveproxy")]
    fn bind_naive(
        common: Bind,
        users: Vec<Credentials>,
        tls: crate::config::InboundTlsConfig,
        network: Socks5Network,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let timeout = tls.handshake_timeout;
        let server = server_config(tls, clock).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("inbound {:?} TLS: {error}", common.tag),
            )
        })?;
        let users: Arc<[_]> = users.into();
        let idle = common.udp_timeout;
        let tcp = TcpProtocol::Naive(
            users.clone(),
            Server::new(server.clone()).with_handshake_timeout(timeout),
            idle,
        );
        Self::bind_tcp_udp(common, network, tcp, |socket, _| {
            cheese_transport::naiveproxy::QuicServer::new(socket, server, users, timeout, idle)
                .map(UdpProtocol::Naive)
        })
    }

    fn bind_tun(
        common: Bind,
        options: cheese_tun::Options,
        updates: Option<watch::Receiver<cheese_tun::RoutePrefixes>>,
    ) -> io::Result<Self> {
        let namespace = common.socket.namespace_path()?;
        let mut socket = common.socket;
        socket.namespace = None;
        socket.managed_namespace = None;
        if socket != Default::default() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN device cannot use listener socket options",
            ));
        }
        let root = namespace.is_none();
        let device = cheese_tun::Inbound::bind(options, namespace)?;
        Ok(Self::Tun {
            device: Box::new(device),
            tag: common.tag.into(),
            updates,
            root,
        })
    }

    fn bind_dns(
        options: Bind,
        dns: crate::config::InboundDns,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let tls = dns.tls_config(clock)?;
        let listener = cheese_transport::dns::Listener::bind_with_options(
            options.listen,
            &dns.protocols,
            tls,
            dns.path,
            &options.socket,
            dns.handshake_timeout,
        )?;
        Ok(Self::Dns {
            listener,
            tag: options.tag.into(),
        })
    }

    #[cfg(target_os = "linux")]
    fn bind_tproxy(
        mut options: Bind,
        network: Socks5Network,
        limit: std::num::NonZeroUsize,
        nat: cheese_transport::inbound::UdpNat,
    ) -> io::Result<Self> {
        options.socket.transparent = true;
        let socket_options = options.socket.clone();
        let idle = options.udp_timeout;
        Self::bind_tcp_udp(options, network, TcpProtocol::Tproxy, |socket, _| {
            Ok(UdpProtocol::Tproxy(
                cheese_transport::socket::tproxy::Association::new(
                    socket,
                    &socket_options,
                    idle,
                    limit,
                    nat,
                ),
            ))
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn bind_tproxy(
        _: Bind,
        _: Socks5Network,
        _: std::num::NonZeroUsize,
        _: cheese_transport::inbound::UdpNat,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tproxy requires Linux",
        ))
    }

    fn bind_direct(
        options: Bind,
        network: Socks5Network,
        target_address: Option<String>,
        target_port: Option<u16>,
    ) -> io::Result<Self> {
        let idle = options.udp_timeout;
        let target = direct::Target {
            address: target_address,
            port: target_port,
        };
        Self::bind_tcp_udp(
            options,
            network,
            TcpProtocol::Direct(target.clone()),
            |socket, address| {
                Ok(UdpProtocol::Direct(direct::Association {
                    socket,
                    target: target.destination(address),
                    idle,
                }))
            },
        )
    }

    fn bind_shadowsocks(
        options: Bind,
        settings: ShadowsocksInbound,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let idle = options.udp_timeout;
        let server = settings.mode.with_clock(clock);
        let tcp = TcpProtocol::Shadowsocks(server.clone(), idle, settings.multiplex);
        Self::bind_tcp_udp(options, settings.network, tcp, |socket, _| {
            Ok(UdpProtocol::Shadowsocks {
                socket,
                server,
                idle,
            })
        })
    }

    fn bind_tcp_udp(
        options: Bind,
        network: Socks5Network,
        protocol: TcpProtocol,
        bind_udp: impl FnOnce(tokio::net::UdpSocket, SocketAddr) -> io::Result<UdpProtocol>,
    ) -> io::Result<Self> {
        const MAX_SHARED_PORT_RETRIES: usize = 7;
        let name = protocol.name();
        let mut retries = if options.listen.port() == 0 && network == Socks5Network::Both {
            MAX_SHARED_PORT_RETRIES
        } else {
            0
        };
        let (tcp, udp, address) = loop {
            let mut address = options.listen;
            let tcp = if network != Socks5Network::Udp {
                let listener = TcpInbound::listen(address, &options.tag, name, &options.socket)?;
                address = listener.local_addr()?;
                Some(listener)
            } else {
                None
            };
            let udp = if network != Socks5Network::Tcp {
                match options.socket.bind_udp(address) {
                    Ok(socket) => {
                        address = socket.local_addr()?;
                        Some(socket)
                    }
                    // A TCP ephemeral port can be unavailable in the separate UDP port space.
                    Err(error) if retries > 0 && shared_port_unavailable(&error) => {
                        retries -= 1;
                        continue;
                    }
                    Err(error) => {
                        return Err(inbound_bind_error(
                            error,
                            "UDP",
                            name,
                            &options.tag,
                            address,
                        ));
                    }
                }
            } else {
                None
            };
            break (tcp, udp, address);
        };
        let tag: Arc<str> = options.tag.into();
        Ok(Self::TcpUdp(Box::new(TcpUdpInbound {
            tcp: tcp.map(|listener| TcpInbound::from_listener(listener, tag.clone(), protocol)),
            udp: udp.map(|socket| bind_udp(socket, address)).transpose()?,
            address,
            tag,
        })))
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
        if matches!(transport, Some(cheese_v2ray::Transport::Quic)) {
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
                Some(cheese_v2ray::Transport::Http { .. } | cheese_v2ray::Transport::Grpc { .. })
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
        let inbound = match self {
            Self::Tcp(inbound) => inbound,
            Self::TcpUdp(inbound) => inbound.tcp.as_ref()?,
            _ => return None,
        };
        Some(inbound.settings.clone())
    }

    pub(super) fn interface_name(&self) -> Option<&str> {
        match self {
            Self::Tun {
                device, root: true, ..
            } => Some(device.name()),
            _ => None,
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(inbound) => inbound.listener.local_addr(),
            Self::TcpUdp(inbound) => Ok(inbound.address),
            Self::Dns { listener, .. } => Ok(listener.local_addr()),
            Self::Quic(inbound) => inbound.local_addr(),
            Self::Tun { device, .. } => device.local_addr(),
        }
    }

    pub async fn run(self, state: Arc<State>, mut shutdown: watch::Receiver<()>) -> io::Result<()> {
        match self {
            Self::Tcp(inbound) => inbound.run(state, shutdown).await,
            Self::TcpUdp(inbound) => inbound.run(state, shutdown).await,
            Self::Dns { listener, tag } => {
                tracing::info!(inbound = "dns", %tag, listen = %listener.local_addr(), "proxy listener started");
                listener
                    .serve(
                        move |peer, protocol, packet| {
                            let outbounds = state.outbounds.clone();
                            let tag = tag.clone();
                            async move {
                                let context = cheese_rules::MatchContext {
                                    inbound: Some(&tag),
                                    source_ip: Some(peer.ip()),
                                    source_port: peer.port(),
                                    network: Some(if protocol.datagram() {
                                        cheese_rules::Network::Udp
                                    } else {
                                        cheese_rules::Network::Tcp
                                    }),
                                    protocol: Some("dns"),
                                    ..Default::default()
                                };
                                outbounds
                                    .answer_dns(
                                        &packet,
                                        &context,
                                        protocol == cheese_transport::dns::Protocol::Udp,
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
            Self::Tun {
                device,
                tag,
                updates,
                ..
            } => {
                let handler = InboundHandler::new(state, tag).with_origin(device.local_addr()?);
                device
                    .serve(handler, updates, async {
                        let _ = shutdown.changed().await;
                    })
                    .await
            }
        }
    }
}

impl TcpUdpInbound {
    async fn run(self, state: Arc<State>, mut shutdown: watch::Receiver<()>) -> io::Result<()> {
        let Self {
            tcp,
            udp,
            address,
            tag,
        } = self;
        let tcp_state = state.clone();
        let tcp_shutdown = shutdown.clone();
        let has_tcp = tcp.is_some();
        let tcp = async move {
            if let Some(tcp) = tcp {
                tcp.run(tcp_state, tcp_shutdown).await?;
            }
            Ok::<_, io::Error>(())
        };
        let udp = async move {
            let Some(udp) = udp else {
                return Ok::<_, io::Error>(());
            };
            let name = match &udp {
                UdpProtocol::Direct(_) => "direct",
                #[cfg(feature = "naiveproxy")]
                UdpProtocol::Naive(_) => "naive",
                #[cfg(target_os = "linux")]
                UdpProtocol::Tproxy(_) => "tproxy",
                UdpProtocol::Shadowsocks { .. } => "shadowsocks",
            };
            if has_tcp {
                tracing::info!(inbound = name, %tag, listen = %address, "UDP listener started");
            } else {
                tracing::info!(inbound = name, %tag, listen = %address, "proxy listener started");
            }
            let handler = InboundHandler::new(state, tag).with_origin(address);
            match udp {
                #[cfg(feature = "naiveproxy")]
                UdpProtocol::Naive(server) => {
                    server
                        .serve(handler, async {
                            let _ = shutdown.changed().await;
                        })
                        .await;
                    Ok(())
                }
                #[cfg(target_os = "linux")]
                UdpProtocol::Tproxy(udp) => tokio::select! {
                    _ = shutdown.changed() => Ok(()),
                    result = handler.relay_udp(udp) => result,
                },
                UdpProtocol::Direct(udp) => tokio::select! {
                    _ = shutdown.changed() => Ok(()),
                    result = handler.relay_udp(udp) => result,
                },
                UdpProtocol::Shadowsocks {
                    socket,
                    server,
                    idle,
                } => {
                    server
                        .serve_udp(socket, handler, idle, async {
                            let _ = shutdown.changed().await;
                        })
                        .await
                }
            }
        };
        tokio::try_join!(tcp, udp)?;
        Ok(())
    }
}

impl QuicInbound {
    fn bind_tuic(
        listen: SocketAddr,
        tag: String,
        options: TuicInbound,
        clock: Option<Arc<dyn TimeProvider>>,
        socket: &cheese_transport::socket::Options,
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
        socket: &cheese_transport::socket::Options,
    ) -> io::Result<Self> {
        let tls = cheese_tls::server_config_with_crypto(
            options.tls.certificate.as_pem(),
            options.tls.key.as_pem(),
            clock,
            cheese_tls::Versions::Tls13,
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
                        state.outbounds.clone(),
                        resolver,
                    )));
                }
                server
                    .serve_until(handler, state.outbounds.direct(), stop)
                    .await
            }
        }
    }
}

fn enable_system_proxy(address: SocketAddr, socks: bool) -> io::Result<system_proxy::SystemProxy> {
    #[cfg(windows)]
    {
        let _ = socks;
        system_proxy::SystemProxy::enable(address)
    }
    #[cfg(not(windows))]
    system_proxy::SystemProxy::enable(address, socks)
}

fn shared_port_unavailable(error: &io::Error) -> bool {
    // Winsock can report WSAEACCES when an exclusive UDP bind already exists.
    error.kind() == io::ErrorKind::AddrInUse
        || (cfg!(windows) && error.raw_os_error() == Some(10013))
}

fn inbound_bind_error(
    error: io::Error,
    transport: &str,
    name: &str,
    tag: &str,
    address: SocketAddr,
) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("bind {transport} for {name} inbound {tag:?} at {address}: {error}"),
    )
}

impl TcpInbound {
    fn bind(
        listen: SocketAddr,
        tag: String,
        protocol: TcpProtocol,
        socket: &cheese_transport::socket::Options,
    ) -> io::Result<Self> {
        let listener = Self::listen(listen, &tag, protocol.name(), socket)?;
        Ok(Self::from_listener(listener, tag.into(), protocol))
    }

    fn listen(
        address: SocketAddr,
        tag: &str,
        name: &str,
        socket: &cheese_transport::socket::Options,
    ) -> io::Result<TcpListener> {
        socket
            .listen_tcp(address)
            .map_err(|error| inbound_bind_error(error, "TCP", name, tag, address))
    }

    fn from_listener(listener: TcpListener, tag: Arc<str>, protocol: TcpProtocol) -> Self {
        Self {
            listener,
            settings: Arc::new(InboundSettings { protocol, tag }),
        }
    }

    async fn run(self, state: Arc<State>, mut shutdown: watch::Receiver<()>) -> io::Result<()> {
        tracing::info!(inbound = self.settings.protocol.name(), tag = %self.settings.tag, listen = %self.listener.local_addr()?, "proxy listener started");
        let _system_proxy = match self.settings.protocol {
            TcpProtocol::Http(_, _, true) => {
                Some(enable_system_proxy(self.listener.local_addr()?, false)?)
            }
            TcpProtocol::Mixed {
                set_system_proxy: true,
                ..
            } => Some(enable_system_proxy(self.listener.local_addr()?, true)?),
            _ => None,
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
                    let local = if matches!(settings.protocol, TcpProtocol::Redirect) {
                        cheese_transport::socket::redirect::destination(&client)?
                    } else {
                        client.local_addr()?
                    };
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
