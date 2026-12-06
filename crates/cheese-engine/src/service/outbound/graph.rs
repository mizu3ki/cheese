use super::*;
use crate::config::ShadowsocksPlugin;
use cheese_rules::Network;
use cheese_transport::udp::{DatagramDialer, DatagramPath};
use std::sync::{OnceLock, Weak};

type Stream = Arc<dyn StreamDialer>;
type Datagram = Arc<dyn DatagramDialer>;

pub(super) enum Access {
    Stream(Stream),
    Datagram(Datagram),
    Both(Stream, Datagram),
    Bridge,
}

impl Access {
    fn dual<T: StreamDialer + DatagramDialer + 'static>(client: T, network: Socks5Network) -> Self {
        let client = Arc::new(client);
        match network {
            Socks5Network::Tcp => Self::Stream(client),
            Socks5Network::Udp => Self::Datagram(client),
            Socks5Network::Both => Self::Both(client.clone(), client),
        }
    }
}

pub(super) struct Outbound {
    pub(super) policy: Policy,
    pub(super) direct: bool,
    pub(super) display: &'static str,
    pub(super) group: Option<Arc<super::group::Group>>,
    pub(super) carrier: Carrier,
    socket: Arc<cheese_transport::socket::Options>,
    access: Access,
}

/// Network used by a protocol to reach its configured detour.
pub(super) enum Carrier {
    Stream,
    Datagram,
    SameNetwork,
    Socks { native_udp: bool },
}

impl Carrier {
    fn for_protocol(kind: &OutboundKind) -> Self {
        match kind {
            OutboundKind::Hysteria2 { .. } | OutboundKind::Tuic { .. } => Self::Datagram,
            #[cfg(feature = "naiveproxy")]
            OutboundKind::Naive(options) if options.quic.is_some() => Self::Datagram,
            OutboundKind::Trojan { options, .. }
                if matches!(options.transport, Some(cheese_v2ray::Transport::Quic)) =>
            {
                Self::Datagram
            }
            OutboundKind::Shadowsocks { options, .. }
                if matches!(options.plugin, Some(ShadowsocksPlugin::Quic(_))) =>
            {
                Self::Datagram
            }
            OutboundKind::Shadowsocks { options, .. }
                if options.udp_over_tcp.is_none() && options.multiplex.is_none() =>
            {
                Self::SameNetwork
            }
            OutboundKind::Socks5 {
                version,
                udp_over_tcp,
                ..
            } => Self::Socks {
                native_udp: *version == socks5::Version::V5 && udp_over_tcp.is_none(),
            },
            _ => Self::Stream,
        }
    }

    pub(super) fn networks(&self, network: Network) -> (Network, Option<Network>) {
        match self {
            Self::Stream => (Network::Tcp, None),
            Self::Datagram => (Network::Udp, None),
            Self::SameNetwork => (network, None),
            Self::Socks { native_udp } if *native_udp && network == Network::Udp => {
                (Network::Udp, Some(Network::Tcp))
            }
            Self::Socks { .. } => (Network::Tcp, None),
        }
    }
}

impl Outbound {
    pub(super) fn direct_socket(&self) -> Option<Arc<cheese_transport::socket::Options>> {
        self.direct.then(|| self.socket.clone())
    }

    pub(super) fn stream(&self) -> io::Result<&Stream> {
        match &self.access {
            Access::Stream(s) | Access::Both(s, _) => Ok(s),
            _ => Err(unsupported_network(self.policy.tag(), "TCP")),
        }
    }
    pub(super) fn datagram(&self) -> io::Result<&Datagram> {
        match &self.access {
            Access::Datagram(d) | Access::Both(_, d) => Ok(d),
            _ => Err(unsupported_network(self.policy.tag(), "UDP")),
        }
    }
}

#[derive(Clone)]
pub(super) struct Policy {
    tag: Option<String>,
    pub(super) resolver: Option<DomainResolverConfig>,
    resolve_domains: bool,
    graph: Arc<OnceLock<Weak<Graph>>>,
}

impl Policy {
    pub(super) fn tag(&self) -> &str {
        self.tag.as_deref().unwrap_or("direct")
    }
    pub(super) async fn addresses(
        &self,
        target: &Destination,
        context: &MatchContext<'_>,
    ) -> io::Result<Vec<SocketAddr>> {
        let (host, port) = match target {
            Destination::Domain(host, port) => (host, port),
            Destination::Ip(addr) => return Ok(vec![*addr]),
        };
        let graph =
            self.graph.get().and_then(Weak::upgrade).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "outbound graph closed")
            })?;
        let outbounds = Outbounds(graph);
        let context = MatchContext {
            outbound: self.tag.as_deref(),
            destination_domain: Some(host),
            destination_port: *port,
            ..context.clone()
        };
        Ok(outbounds
            .lookup_dial(host, self.resolver.as_ref(), &context)
            .await
            .map_err(|e| hop_error(e, self.tag(), "DNS resolve"))?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, *port))
            .collect())
    }
    async fn resolve(&self, target: &Destination, network: Network) -> io::Result<Vec<SocketAddr>> {
        self.addresses(
            target,
            &MatchContext {
                network: Some(network),
                ..Default::default()
            },
        )
        .await
    }
}

struct Direct<D> {
    dialer: Arc<D>,
    socket: Arc<cheese_transport::socket::Options>,
    connect_timeout: Option<Duration>,
    policy: Policy,
}

impl<D: Dialer> StreamDialer for Direct<D> {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let budget = self.connect_timeout.unwrap_or(opts.socket_timeout);
            let result = if *self.socket != cheese_transport::socket::Options::default() {
                timeout(budget, self.open_native(target)).await
            } else if self.policy.resolve_domains && matches!(target, Destination::Domain(..)) {
                let addresses = self.policy.resolve(target, Network::Tcp).await?;
                timeout(budget, dial_addresses(self.dialer.as_ref(), addresses)).await
            } else {
                timeout(budget, self.dialer.connect(target)).await
            };
            result
                .map_err(io::Error::from)
                .and_then(|r| r)
                .map_err(|e| hop_error(e, self.policy.tag(), "dial"))
        })
    }
}
impl<D> Direct<D> {
    async fn open_native(&self, target: &Destination) -> io::Result<Session> {
        let addresses = match target {
            Destination::Domain(host, port) if !self.policy.resolve_domains => {
                tokio::net::lookup_host((host.as_str(), *port))
                    .await?
                    .collect()
            }
            _ => self.policy.resolve(target, Network::Tcp).await?,
        };
        if let Some(delay) = self.socket.fallback_delay {
            let mut attempts = tokio::task::JoinSet::new();
            for (index, address) in addresses.into_iter().enumerate() {
                let options = self.socket.clone();
                attempts.spawn(async move {
                    if index > 0 {
                        tokio::time::sleep(
                            delay.saturating_mul(u32::try_from(index).unwrap_or(u32::MAX)),
                        )
                        .await;
                    }
                    Session::from_tcp_stream(options.connect_tcp(address).await?)
                });
            }
            let mut error = invalid("no TCP destination");
            while let Some(result) = attempts.join_next().await {
                match result.map_err(io::Error::other)? {
                    Ok(session) => return Ok(session),
                    Err(failure) => error = failure,
                }
            }
            return Err(error);
        }
        let mut error = invalid("no TCP destination");
        for address in addresses {
            match self.socket.connect_tcp(address).await {
                Ok(stream) => return Session::from_tcp_stream(stream),
                Err(failure) => error = failure,
            }
        }
        Err(error)
    }
}

impl<D: Dialer> DatagramDialer for Direct<D> {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        _: DialOptions,
    ) -> Open<'a, DatagramPath> {
        Box::pin(async move {
            let addresses = self.policy.resolve(target, Network::Udp).await?;
            Ok(
                if *self.socket == cheese_transport::socket::Options::default() {
                    DatagramPath::Direct(addresses)
                } else {
                    DatagramPath::DirectWith(addresses, self.socket.clone())
                },
            )
        })
    }
}

struct Stage<T> {
    inner: T,
    tag: String,
    operation: &'static str,
}
fn stage<T>(inner: T, policy: &Policy, operation: &'static str) -> Stage<T> {
    Stage {
        inner,
        tag: policy.tag().to_owned(),
        operation,
    }
}
impl<T: StreamDialer> StreamDialer for Stage<T> {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            self.inner
                .open_stream(target, opts)
                .await
                .map_err(|e| hop_error(e, &self.tag, self.operation))
        })
    }
}
impl<T: DatagramDialer> DatagramDialer for Stage<T> {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, DatagramPath> {
        Box::pin(async move {
            self.inner
                .open_datagram(target, opts)
                .await
                .map_err(|e| hop_error(e, &self.tag, self.operation))
        })
    }
}

// A caller with an explicit resolver resolves its own server before passing it
// to a shared detour. Each socket attempt still uses the caller's TLS name.
struct Resolved<T: ?Sized> {
    lower: Arc<T>,
    policy: Policy,
}
impl StreamDialer for Resolved<dyn StreamDialer> {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let mut error = invalid("no proxy addresses");
            for addr in self.policy.resolve(target, Network::Tcp).await? {
                match self.lower.open_stream(&Destination::Ip(addr), opts).await {
                    Ok(session) => return Ok(session),
                    Err(e) => error = e,
                }
            }
            Err(error)
        })
    }
}
impl DatagramDialer for Resolved<dyn DatagramDialer> {
    fn targets<'a>(&'a self, target: &'a Destination) -> Open<'a, Vec<Destination>> {
        Box::pin(async move {
            Ok(self
                .policy
                .resolve(target, Network::Udp)
                .await?
                .into_iter()
                .map(Destination::Ip)
                .collect())
        })
    }
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, DatagramPath> {
        Box::pin(async move {
            let addresses = self.policy.resolve(target, Network::Udp).await?;
            let mut error = invalid("no proxy addresses");
            for addr in &addresses {
                match self
                    .lower
                    .open_datagram(&Destination::Ip(*addr), opts)
                    .await
                {
                    Ok(DatagramPath::Direct(_)) => return Ok(DatagramPath::Direct(addresses)),
                    Ok(DatagramPath::DirectWith(_, options)) => {
                        return Ok(DatagramPath::DirectWith(addresses, options));
                    }
                    Ok(path) => return Ok(path),
                    Err(e) => error = e,
                }
            }
            Err(error)
        })
    }
}

impl socks5::RelayResolver for Policy {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> Open<'a, Vec<SocketAddr>> {
        Box::pin(async move {
            self.resolve(&Destination::Domain(host.to_owned(), port), Network::Udp)
                .await
        })
    }
}

pub(super) struct Assembly {
    pub(super) detours: Vec<Option<usize>>,
    pub(super) members: Vec<Vec<usize>>,
    pub(super) order: Vec<usize>,
    pub(super) dns: Option<Arc<DnsRuntime>>,
    pub(super) clock: Option<Arc<dyn TimeProvider>>,
    pub(super) default: usize,
    pub(super) socket: cheese_transport::socket::Options,
    pub(super) store: Option<Arc<Store>>,
    pub(super) mode: Option<Mode>,
}

pub(super) fn assemble<D: Dialer + 'static>(
    configs: Vec<OutboundConfig>,
    assembly: Assembly,
    dialer: Arc<D>,
) -> io::Result<Outbounds> {
    let Assembly {
        detours,
        members,
        order,
        dns,
        clock,
        default,
        socket,
        store,
        mode,
    } = assembly;
    let graph = Arc::new(OnceLock::new());
    let mut entries: Vec<Option<Outbound>> = (0..configs.len()).map(|_| None).collect();
    let mut configs: Vec<_> = configs.into_iter().map(Some).collect();
    for &index in &order {
        let config = configs[index]
            .take()
            .expect("dependency order visits each tag once");
        let entry = if config.kind.group().is_some() {
            let members = members[index]
                .iter()
                .map(|&index| {
                    (
                        index,
                        entries[index].as_ref().expect("assembled group member"),
                    )
                })
                .collect();
            assemble_group(config, members, graph.clone(), store.as_deref())
        } else {
            let detour = detours[index].map(|i| entries[i].as_ref().expect("assembled detour"));
            prepare(
                config,
                detour,
                dialer.clone(),
                dns.as_deref(),
                graph.clone(),
                clock.clone(),
            )
            .map_err(|e| io::Error::new(e.kind(), format!("outbounds[{index}]: {e}")))?
        };
        entries[index] = Some(entry);
    }
    let direct = Arc::new(Direct {
        dialer,
        socket: Arc::new(socket),
        connect_timeout: None,
        policy: Policy {
            tag: None,
            resolver: None,
            resolve_domains: dns.is_some(),
            graph: graph.clone(),
        },
    });
    let result = Outbounds(Arc::new(Graph {
        entries: entries.into_iter().map(Option::unwrap).collect(),
        dns,
        direct,
        detours,
        order,
        history: Default::default(),
        network_revision: Default::default(),
        store,
        mode,
        default,
    }));
    graph.set(Arc::downgrade(&result.0)).expect("new graph");
    if let Some(dns) = &result.0.dns {
        dns.validate_networks(&result)?;
    }
    Ok(result)
}

fn assemble_group(
    config: OutboundConfig,
    members: Vec<(usize, &Outbound)>,
    graph: Arc<OnceLock<Weak<Graph>>>,
    store: Option<&Store>,
) -> Outbound {
    let saved = if matches!(config.kind, OutboundKind::Selector { .. }) {
        store.and_then(|store| match store.load("selected", &config.tag) {
            Ok(tag) => tag,
            Err(error) => {
                tracing::warn!(%error, tag = config.tag, "could not load group selection");
                None
            }
        })
    } else {
        None
    };
    let (group, access) =
        group::Group::build(&config.kind, members, graph.clone(), saved.as_deref());
    Outbound {
        policy: Policy {
            tag: Some(config.tag),
            resolver: None,
            resolve_domains: false,
            graph,
        },
        direct: false,
        socket: Arc::new(config.socket),
        group: Some(group),
        carrier: Carrier::Stream,
        display: config.kind.display_name(),
        access,
    }
}

fn prepare<D: Dialer + 'static>(
    config: OutboundConfig,
    detour: Option<&Outbound>,
    dialer: Arc<D>,
    dns: Option<&DnsRuntime>,
    graph: Arc<OnceLock<Weak<Graph>>>,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<Outbound> {
    if let Some(resolver) = &config.domain_resolver {
        dns.ok_or_else(|| invalid("domain_resolver requires a dns configuration"))?
            .validate_tag(&resolver.server)
            .map_err(|e| hop_error(e, &config.tag, "domain_resolver"))?;
    }
    let policy = Policy {
        tag: Some(config.tag.clone()),
        resolver: config.domain_resolver.clone(),
        resolve_domains: dns.is_some(),
        graph,
    };
    let base = Arc::new(Direct {
        dialer,
        socket: Arc::new(config.socket.clone()),
        connect_timeout: config.connect_timeout,
        policy: policy.clone(),
    });
    assemble_protocol(config, detour, base, policy, clock)
}

struct Layers<'a, D> {
    base: Arc<Direct<D>>,
    detour: Option<&'a Outbound>,
    policy: &'a Policy,
}
impl<D: Dialer + 'static> Layers<'_, D> {
    fn socks(
        &self,
        server: Destination,
        credentials: Option<cheese_transport::auth::Credentials>,
        network: Socks5Network,
        version: socks5::Version,
        udp_over_tcp: Option<cheese_transport::uot::Version>,
    ) -> io::Result<Access> {
        let native_udp = version == socks5::Version::V5 && udp_over_tcp.is_none();
        let needs_datagram_path = native_udp && self.detour.is_some_and(|hop| !hop.direct);
        let (udp_lower, network) = match (needs_datagram_path, network) {
            (true, Socks5Network::Udp) => (Some(self.datagram()?), network),
            (true, Socks5Network::Both) => match self.datagram() {
                Ok(lower) => (Some(lower), network),
                Err(_) => (None, Socks5Network::Tcp),
            },
            (_, Socks5Network::Both) if !native_udp && udp_over_tcp.is_none() => {
                (None, Socks5Network::Tcp)
            }
            _ => (None, network),
        };
        Ok(Access::dual(
            stage(
                socks5::Client {
                    lower: self.stream()?,
                    server,
                    credentials,
                    version,
                    udp_over_tcp,
                    udp_lower,
                    udp_socket: self
                        .detour
                        .map_or_else(|| self.base.socket.clone(), |d| d.socket.clone()),
                    resolver: Arc::new(self.policy.clone()),
                },
                self.policy,
                "SOCKS5",
            ),
            network,
        ))
    }
    fn shadowsocks(
        &self,
        server: Destination,
        config: crate::config::ShadowsocksOutbound,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Access> {
        let through_stream = config.udp_over_tcp.is_some() || config.multiplex.is_some();
        let brutal = config.multiplex.is_some_and(|mux| mux.brutal.is_some());
        let tcp = (config.network != Socks5Network::Udp || through_stream)
            .then(|| self.shadowsocks_stream(&server, config.plugin, brutal, clock.clone()))
            .transpose();
        let udp = (config.network != Socks5Network::Tcp && !through_stream)
            .then(|| self.datagram())
            .transpose();
        // Both is the implicit default. A single-capability detour can still
        // carry the matching Shadowsocks network on its own.
        let (tcp, udp, network) = match (tcp, udp, config.network) {
            (Ok(Some(tcp)), Err(error), Socks5Network::Both)
                if error.kind() == io::ErrorKind::Unsupported =>
            {
                (Some(tcp), None, Socks5Network::Tcp)
            }
            (Err(error), Ok(Some(udp)), Socks5Network::Both)
                if error.kind() == io::ErrorKind::Unsupported =>
            {
                (None, Some(udp), Socks5Network::Udp)
            }
            (tcp, udp, network) => (tcp?, udp?, network),
        };
        let client = cheese_transport::shadowsocks::Client {
            server,
            keys: config.keys,
            tcp,
            udp,
            udp_over_tcp: config.udp_over_tcp,
            clock,
        };
        Ok(match config.multiplex {
            Some(options) => Access::dual(
                stage(
                    cheese_transport::multiplex::Client::new(client, options),
                    self.policy,
                    "Shadowsocks multiplex",
                ),
                network,
            ),
            None => Access::dual(stage(client, self.policy, "Shadowsocks"), network),
        })
    }

    fn shadowsocks_stream(
        &self,
        server: &Destination,
        plugin: Option<ShadowsocksPlugin>,
        retain_tcp_control: bool,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Stream> {
        use cheese_transport::shadowsocks::plugin;
        let tls_config = |tls: &crate::config::ShadowsocksPluginTls| {
            cheese_tls::client_config_with_pem(
                tls.certificate.as_ref().map(|pem| pem.as_pem()),
                clock.clone(),
                false,
            )
        };
        Ok(match plugin {
            None => return self.stream(),
            Some(ShadowsocksPlugin::Obfs { mode, host }) => Arc::new(plugin::Obfs {
                lower: self.stream()?,
                host,
                mode,
                retain_tcp_control,
            }),
            Some(ShadowsocksPlugin::WebSocket {
                host,
                path,
                tls,
                mux,
            }) => {
                let tls = tls
                    .map(|tls| {
                        Client::new(
                            tls_config(&tls)?,
                            &tls_name(tls.server_name.as_deref(), server),
                        )
                    })
                    .transpose()?;
                let encrypted = tls.is_some();
                let lower = self.secure(tls, retain_tcp_control)?;
                Arc::new(
                    plugin::WebSocket::new(lower, host, path, encrypted, mux)
                        .with_tcp_control(retain_tcp_control),
                )
            }
            Some(ShadowsocksPlugin::Quic(tls)) => {
                let name = tls_name(tls.server_name.as_deref(), server).into_owned();
                Arc::new(cheese_transport::v2ray::QuicDialer::new(
                    self.datagram()?,
                    tls_config(&tls)?,
                    name,
                )?)
            }
        })
    }

    #[cfg(feature = "naiveproxy")]
    fn naive(&self, options: crate::config::NaiveOutbound) -> io::Result<Access> {
        use cheese_transport::naiveproxy::{Carrier, Client};

        let roots = options
            .certificate
            .map(|material| match material.as_pem() {
                cheese_tls::Pem::File(path) => std::fs::read(path),
                cheese_tls::Pem::Inline(pem) => Ok(pem.to_vec()),
            })
            .transpose()
            .map_err(|error| hop_error(error, self.policy.tag(), "Naive trust roots"))?;
        let carrier = match options.quic {
            Some(quic) => Carrier::Http3(self.datagram()?, quic),
            None => Carrier::Http2(self.stream()?),
        };
        let client = Client::new(
            carrier,
            options.server,
            options.server_name.as_deref(),
            &options.credentials,
            roots,
            options.handshake_timeout,
        )
        .map_err(|error| hop_error(error, self.policy.tag(), "Naive configuration"))?
        .with_udp_over_tcp(options.udp_over_tcp);
        let network = if options.udp_over_tcp.is_some() {
            Socks5Network::Both
        } else {
            Socks5Network::Tcp
        };
        Ok(Access::dual(stage(client, self.policy, "Naive"), network))
    }

    fn trojan(
        &self,
        server: Destination,
        mut options: crate::config::TrojanOutbound,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Access> {
        let encrypted = options.tls.is_some();
        let lower = if matches!(options.transport, Some(cheese_v2ray::Transport::Quic)) {
            let tls = options
                .tls
                .as_ref()
                .ok_or_else(|| invalid("Trojan QUIC requires TLS"))?;
            let name = tls_name(tls.server_name.as_deref(), &server).into_owned();
            let timeout = tls.handshake_timeout;
            let tls = trojan_tls_config(tls, clock)?;
            let lower = trojan::QuicClient::new(self.datagram()?, tls, name)?
                .with_handshake_timeout(timeout);
            options.transport = None;
            Arc::new(lower) as Stream
        } else {
            let tls = trojan_tls(&server, &options, clock)
                .map_err(|e| hop_error(e, self.policy.tag(), "Trojan TLS"))?;
            self.secure(
                tls,
                options.multiplex.is_some_and(|mux| mux.brutal.is_some()),
            )?
        };
        let client = trojan::Client {
            lower,
            server,
            key: options.key,
            transport: options.transport,
            encrypted,
        };
        Ok(if let Some(multiplex) = options.multiplex {
            Access::dual(
                stage(
                    trojan::MultiplexClient::new(client, multiplex),
                    self.policy,
                    "Trojan multiplex",
                ),
                options.network,
            )
        } else {
            Access::dual(stage(client, self.policy, "Trojan"), options.network)
        })
    }

    fn hysteria2(
        &self,
        server: Destination,
        options: crate::config::Hysteria2Outbound,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Access> {
        let lower = self.datagram()?;
        #[cfg(feature = "hysteria2-cronet")]
        if options.chrome_parrot {
            let opts = hysteria_cronet_options(&server, &options, clock)
                .map_err(|error| hop_error(error, self.policy.tag(), "Cronet QUIC TLS"))?;
            let client = hysteria2::CronetClient::new(server, lower, opts)
                .map_err(|error| hop_error(error, self.policy.tag(), "Cronet QUIC TLS"))?;
            let client = if let Some(realm) = options.realm {
                client.with_realm(realm, self.stream()?)?
            } else {
                client
            };
            return Ok(Access::dual(
                stage(client, self.policy, "Hysteria 2"),
                options.network,
            ));
        }
        let client = hysteria_client_options(&server, &options, clock)
            .and_then(|opts| hysteria2::Client::new(server, lower, opts))
            .map_err(|error| hop_error(error, self.policy.tag(), "QUIC TLS"))?;
        let client = if let Some(realm) = options.realm {
            client.with_realm(realm, self.stream()?)?
        } else {
            client
        };
        Ok(Access::dual(
            stage(client, self.policy, "Hysteria 2"),
            options.network,
        ))
    }

    fn stream(&self) -> io::Result<Stream> {
        let Some(d) = self.detour else {
            return Ok(self.base.clone());
        };
        let lower = d
            .stream()
            .map_err(|e| hop_error(e, self.policy.tag(), "requires TCP detour"))?
            .clone();
        Ok(if self.policy.resolver.is_some() {
            Arc::new(Resolved {
                lower,
                policy: self.policy.clone(),
            })
        } else {
            lower
        })
    }
    fn datagram(&self) -> io::Result<Datagram> {
        let Some(d) = self.detour else {
            return Ok(self.base.clone());
        };
        let lower = d
            .datagram()
            .map_err(|e| hop_error(e, self.policy.tag(), "requires UDP detour"))?
            .clone();
        Ok(if self.policy.resolver.is_some() {
            Arc::new(Resolved {
                lower,
                policy: self.policy.clone(),
            })
        } else {
            lower
        })
    }
    fn secure(&self, tls: Option<Client>, retain_tcp_control: bool) -> io::Result<Stream> {
        let lower = self.stream()?;
        Ok(match tls {
            Some(tls) => Arc::new(stage(
                TlsDialer {
                    lower,
                    tls,
                    retain_tcp_control,
                },
                self.policy,
                "TLS handshake",
            )),
            None => lower,
        })
    }
}

fn assemble_protocol<D: Dialer + 'static>(
    config: OutboundConfig,
    detour: Option<&Outbound>,
    base: Arc<Direct<D>>,
    policy: Policy,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<Outbound> {
    let direct = matches!(config.kind, OutboundKind::Direct);
    let layers = Layers {
        base: base.clone(),
        detour,
        policy: &policy,
    };
    let socket = base.socket.clone();
    let carrier = Carrier::for_protocol(&config.kind);
    let display = config.kind.display_name();
    let access = match config.kind {
        OutboundKind::Direct => Access::Both(base.clone(), base),
        OutboundKind::Bridge(_) => Access::Bridge,
        OutboundKind::Selector { .. } | OutboundKind::UrlTest { .. } => {
            unreachable!("groups already assembled")
        }
        OutboundKind::Tuic { server, options } => {
            let lower = layers.datagram()?;
            let client = options
                .client_options(&server, clock)
                .and_then(|config| cheese_transport::tuic::Client::new(server, lower, config))
                .map_err(|error| hop_error(error, policy.tag(), "QUIC TLS"))?;
            Access::dual(stage(client, &policy, "TUIC"), options.network)
        }
        OutboundKind::Hysteria2 { server, options } => layers.hysteria2(server, *options, clock)?,
        OutboundKind::Http {
            tls,
            server,
            credentials,
            path,
            headers,
        } => {
            let tls = http_tls(&server, tls, clock)
                .map_err(|e| hop_error(e, policy.tag(), "HTTP TLS"))?;
            Access::Stream(Arc::new(stage(
                http::Connect {
                    lower: layers.secure(tls, false)?,
                    server,
                    credentials,
                    path,
                    headers,
                },
                &policy,
                "HTTP CONNECT",
            )))
        }
        #[cfg(feature = "naiveproxy")]
        OutboundKind::Naive(options) => layers.naive(*options)?,
        OutboundKind::Trojan { server, options } => layers.trojan(server, *options, clock)?,
        OutboundKind::Shadowsocks { server, options } => {
            layers.shadowsocks(server, *options, clock)?
        }
        OutboundKind::Socks5 {
            server,
            credentials,
            network,
            version,
            udp_over_tcp,
        } => layers.socks(server, credentials, network, version, udp_over_tcp)?,
    };
    Ok(Outbound {
        policy,
        direct,
        display,
        group: None,
        carrier,
        socket,
        access,
    })
}
