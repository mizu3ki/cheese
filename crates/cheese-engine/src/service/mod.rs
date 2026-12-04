//! Proxy service driven by the Route rule program.

mod connections;
mod control;
mod control_mode;
mod control_store;
mod fetch;
mod inbound;
mod ntp;
mod outbound;
mod platform;
mod router;
mod rule_sources;
mod session;
mod sniff;
mod udp_forward;

use std::{collections::HashMap, future::Future, io, net::SocketAddr, sync::Arc};

use cheese_rules::{ActionKind, Network, RuleKind};
use cheese_transport::tcp::{
    ConnectError, ConnectRequest, Destination, Dialer, Session, SystemDialer,
};
pub use fetch::FetchClient;
use tokio::{
    io::AsyncWriteExt,
    sync::{oneshot, watch},
    task::JoinSet,
};

use crate::config::{Config, InboundKind};
use cheese_router::{RouteDecision, RouteError, Router};
use inbound::Inbound;
pub use inbound::InboundHandler;
use outbound::Outbounds;
use sniff::{Sniffer, StreamSniffer};

/// A bound proxy runtime with inbound listeners, routing, and an outbound graph.
///
/// [`Self::bind`] prepares the runtime and binds sockets. Drive listeners and
/// optional NTP synchronization with [`Self::run_until`] and a shutdown future.
/// An independently hosted listener can obtain a routing handle with
/// [`Self::inbound_handler`] and manage its own lifetime.
///
/// # Example
///
/// ```no_run
/// use cheese_engine::{config::Config, service::Service};
/// use std::io;
///
/// async fn serve(shutdown: impl Future<Output = io::Result<()>>) -> io::Result<()> {
///     let config = Config::parse(r#"{
///         "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": 0}],
///         "outbounds": [{"type": "direct", "tag": "direct"}]
///     }"#).map_err(io::Error::other)?;
///     let service = Service::bind(&config).await?;
///     println!("SOCKS5 listener: {}", service.local_addr()?);
///     service.run_until(shutdown).await
/// }
/// ```
pub struct Service {
    inbounds: Vec<Inbound>,
    state: Arc<State>,
    ntp: Option<ntp::Service>,
    rule_refresh: Option<cheese_rules::sources::Refresh>,
    egress: Option<Arc<cheese_platform::Egress>>,
    _namespaces: Namespaces,
    tun_routes: Vec<TunRoutes>,
    clash: Option<cheese_control::clash::Server>,
}

struct TunRoutes {
    include: Vec<String>,
    exclude: Vec<String>,
    sender: watch::Sender<cheese_tun::RoutePrefixes>,
}

impl TunRoutes {
    fn prefixes(
        include: &[String],
        exclude: &[String],
        sets: &cheese_rules::sources::AddressSets,
    ) -> cheese_tun::RoutePrefixes {
        let read = |tags: &[String]| {
            tags.iter()
                .filter_map(|tag| sets.get(tag))
                .flatten()
                .copied()
                .collect()
        };
        cheese_tun::RoutePrefixes {
            include: read(include),
            exclude: read(exclude),
        }
    }
}

struct Namespaces(Vec<Arc<cheese_platform::namespace::Managed>>);

impl Namespaces {
    fn start(config: &Config) -> io::Result<Self> {
        let namespaces = Self(config.managed_namespaces().collect());
        for namespace in &namespaces.0 {
            namespace.start()?;
        }
        Ok(namespaces)
    }
}

impl Drop for Namespaces {
    fn drop(&mut self) {
        for namespace in &self.0 {
            namespace.stop();
        }
    }
}

struct State {
    router: Router,
    platform: platform::Platform,
    bridges: HashMap<String, Arc<cheese_tun::bridge::Bridge>>,
    outbounds: Arc<Outbounds>,
    inbound_detours: HashMap<Arc<str>, Arc<inbound::InboundSettings>>,
    inbound_kinds: HashMap<String, &'static str>,
    tun_dns: HashMap<String, (cheese_tun::Dns, Vec<ipnet::IpNet>)>,
    control: Option<control::Control>,
}

impl Service {
    /// Validates settings, policy, and outbound capabilities without binding listeners.
    pub async fn check(config: &Config) -> io::Result<()> {
        rule_sources::prepare(config).await?;
        config.compile_rules(RuleKind::Route).map_err(invalid)?;
        let outbounds = Outbounds::new(config.outbounds().to_vec(), Some(config))?;
        validate_clash(config, &outbounds)?;
        inbound_detour_indexes(config.inbounds())?;
        Ok(())
    }

    /// Builds the Route program and binds all listeners with the system dialer.
    pub async fn bind(config: &Config) -> io::Result<Self> {
        Self::bind_with_dialer(config, SystemDialer).await
    }

    /// Binds a service that uses the supplied dialer for initial outbound sockets.
    pub async fn bind_with_dialer<D: Dialer + 'static>(
        config: &Config,
        dialer: D,
    ) -> io::Result<Self> {
        let options = config.service_config().map_err(invalid)?;
        let namespaces = Namespaces::start(config)?;
        let egress = config.outbound_socket_defaults().egress.clone();
        if let Some(egress) = &egress {
            egress.refresh()?;
        }
        rule_sources::prepare(config).await?;
        let mut ntp = config.ntp().cloned().map(ntp::Service::new);
        let clock = ntp.as_ref().map(ntp::Service::time_provider);
        let dialer = Arc::new(dialer);
        let outbounds =
            Outbounds::with_dialer(options.outbounds, Some(config), clock.clone(), dialer)?;
        preserve_system_dns(config, &outbounds).await;
        if let Some(ntp) = &mut ntp {
            ntp.bind(&outbounds)?;
        }
        validate_clash(config, &outbounds)?;
        let rules = config.compile_rules(RuleKind::Route).map_err(invalid)?;
        let inbound_kinds = options
            .inbounds
            .iter()
            .map(|inbound| (inbound.tag.clone(), inbound.kind.name()))
            .collect();
        let tun_dns = tun_dns_options(&options.inbounds);
        let detours = inbound_detour_indexes(&options.inbounds)?;
        let bridges = bind_bridges(config)?;
        let (inbounds, tun_routes) = bind_inbounds(config, options.inbounds, clock).await?;
        if let Some(egress) = &egress {
            for name in inbounds.iter().filter_map(Inbound::interface_name) {
                egress.exclude_interface(name);
            }
        }
        let platform = platform::Platform::new(
            config.force_platform_metadata(),
            inbounds
                .iter()
                .filter_map(Inbound::interface_name)
                .map(str::to_owned)
                .collect(),
        );
        let inbound_detours = detours
            .into_iter()
            .map(|(source, target)| {
                inbounds[target]
                    .injectable()
                    .map(|settings| (source, settings))
                    .ok_or_else(|| invalid("target inbound does not accept injected TCP streams"))
            })
            .collect::<io::Result<HashMap<_, _>>>()?;
        let clash = match config.clash() {
            Some(options) => cheese_control::clash::Server::bind(options.clone()).await?,
            None => None,
        };
        Ok(Self {
            inbounds,
            ntp,
            clash,
            egress,
            _namespaces: namespaces,
            tun_routes,
            rule_refresh: rule_sources::refresh(config)?,
            state: Arc::new(State {
                inbound_detours,
                inbound_kinds,
                tun_dns,
                control: control::Control::new(config),
                router: Router::new(rules),
                platform,
                bridges,
                outbounds: Arc::new(outbounds),
            }),
        })
    }

    /// Returns the bound Clash API address, if the listener is enabled.
    pub fn clash_local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.clash
            .as_ref()
            .map(cheese_control::clash::Server::local_addr)
            .transpose()
    }

    /// Exposes events from a logging dispatcher to connected Clash API clients.
    #[cfg(feature = "logging")]
    pub fn set_log_events(&self, logs: crate::logging::LogEvents) {
        if let Some(control) = &self.state.control {
            *control.logs.write().unwrap() = logs.sender;
        }
    }

    /// Returns the address of the first configured inbound.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inbounds
            .first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no proxy inbound"))?
            .local_addr()
    }

    /// Returns the bound addresses in configuration order.
    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.inbounds.iter().map(Inbound::local_addr).collect()
    }

    /// Routes an independently hosted inbound through this service's rule program.
    /// The host owns the inbound's listener and association lifetimes.
    pub fn inbound_handler(&self, tag: &str) -> InboundHandler {
        InboundHandler::new(self.state.clone(), tag.into())
    }

    /// Serves connections until shutdown, then closes all listeners and active streams.
    pub async fn run_until(self, shutdown: impl Future<Output = io::Result<()>>) -> io::Result<()> {
        tokio::pin!(shutdown);
        let outbounds = &self.state.outbounds;
        if let Some(ntp) = &self.ntp {
            tokio::select! {
                biased;
                result = &mut shutdown => return result,
                () = ntp.refresh(outbounds) => {},
            }
        }
        let (stop, signal) = watch::channel(());
        let mut listeners = JoinSet::new();
        for inbound in self.inbounds {
            listeners.spawn(inbound.run(Arc::clone(&self.state), signal.clone()));
        }
        if let Some(clash) = self.clash {
            let mut stopped = signal.clone();
            listeners.spawn(clash.serve(self.state.clone(), async move {
                let _ = stopped.changed().await;
            }));
        }
        for bridge in self.state.bridges.values() {
            let bridge = bridge.clone();
            let mut stopped = signal.clone();
            listeners.spawn(async move {
                bridge
                    .serve(async {
                        let _ = stopped.changed().await;
                    })
                    .await
            });
        }
        outbounds.start_groups(&mut listeners, signal.clone());
        outbounds.spawn_dns_services(&mut listeners, signal.clone());
        let refresh_rules = async {
            if let Some(refresh) = self.rule_refresh {
                return refresh
                    .run(
                        async |tag, url| {
                            fetch::download_rule_set(outbounds.clone(), tag, url).await
                        },
                        |route, dns, addresses| {
                            for routes in &self.tun_routes {
                                routes.sender.send_replace(TunRoutes::prefixes(
                                    &routes.include,
                                    &routes.exclude,
                                    &addresses,
                                ));
                            }
                            self.state.router.replace_rules(route);
                            outbounds.replace_dns_rules(dns);
                        },
                    )
                    .await;
            }
            std::future::pending::<io::Result<()>>().await
        };
        let synchronize = async {
            if let Some(ntp) = &self.ntp {
                ntp.run(outbounds).await;
            }
            std::future::pending::<io::Result<()>>().await
        };
        let monitor = monitor_egress(self.egress.as_deref(), outbounds);
        let mut result = tokio::select! {
            result = &mut shutdown => result,
            Some(result) = listeners.join_next() => result.map_err(io::Error::other).flatten(),
            result = synchronize => result,
            result = refresh_rules => result,
            result = monitor => result,
        };
        tracing::info!("proxy service stopping");
        // Dropping the sender wakes all listener tasks so each can close its clients.
        drop(stop);
        while let Some(listener) = listeners.join_next().await {
            result = result.and(listener.map_err(io::Error::other).flatten());
        }
        outbounds.shutdown_dns().await;
        result
    }
}

fn tun_dns_options(
    inbounds: &[crate::config::InboundConfig],
) -> HashMap<String, (cheese_tun::Dns, Vec<ipnet::IpNet>)> {
    inbounds
        .iter()
        .filter_map(|inbound| match &inbound.kind {
            InboundKind::Tun(tun) => Some((
                inbound.tag.clone(),
                (tun.dns.clone(), tun.addresses.clone()),
            )),
            _ => None,
        })
        .collect()
}

async fn preserve_system_dns(config: &Config, outbounds: &Outbounds) {
    if config.inbounds().iter().any(|inbound| {
        matches!(&inbound.kind, InboundKind::Tun(tun) if tun.dns.mode != cheese_tun::DnsMode::Disabled)
            && inbound.socket.namespace.is_none() && inbound.socket.managed_namespace.is_none()
    }) {
        outbounds.preserve_system_dns(config.outbound_socket_defaults()).await;
    }
}

fn bind_bridges(config: &Config) -> io::Result<HashMap<String, Arc<cheese_tun::bridge::Bridge>>> {
    config
        .outbounds()
        .iter()
        .filter_map(|outbound| match &outbound.kind {
            crate::config::OutboundKind::Bridge(options) => Some((&outbound.tag, options)),
            _ => None,
        })
        .enumerate()
        .map(|(index, (tag, options))| {
            let bridge =
                cheese_tun::bridge::Bridge::bind(options, index as u32).map_err(|error| {
                    io::Error::new(error.kind(), format!("bind bridge {tag:?}: {error}"))
                })?;
            Ok((tag.clone(), Arc::new(bridge)))
        })
        .collect()
}

async fn bind_inbounds(
    config: &Config,
    configured: Vec<crate::config::InboundConfig>,
    clock: Option<Arc<dyn cheese_tls::TimeProvider>>,
) -> io::Result<(Vec<Inbound>, Vec<TunRoutes>)> {
    let sets = config
        .rule_definitions()
        .address_sets(
            config
                .rule_sources()
                .get()
                .map(Vec::as_slice)
                .unwrap_or_default(),
        )
        .map_err(invalid)?;
    let mut inbounds = Vec::with_capacity(configured.len());
    let mut tun_routes = Vec::new();
    for inbound in configured {
        let updates = match &inbound.kind {
            InboundKind::Tun(tun)
                if !tun.include_sets.is_empty() || !tun.exclude_sets.is_empty() =>
            {
                let (sender, updates) = watch::channel(TunRoutes::prefixes(
                    &tun.include_sets,
                    &tun.exclude_sets,
                    &sets,
                ));
                tun_routes.push(TunRoutes {
                    include: tun.include_sets.clone(),
                    exclude: tun.exclude_sets.clone(),
                    sender,
                });
                Some(updates)
            }
            _ => None,
        };
        inbounds.push(Inbound::bind(inbound, clock.clone(), updates).await?);
    }
    Ok((inbounds, tun_routes))
}

async fn monitor_egress(
    egress: Option<&cheese_platform::Egress>,
    outbounds: &Outbounds,
) -> io::Result<()> {
    if let Some(egress) = egress {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            match egress.refresh() {
                Ok(true) => outbounds.reset_connections(),
                Ok(false) => {}
                Err(error) => tracing::debug!(%error, "refresh default uplink"),
            }
        }
    }
    std::future::pending().await
}

fn validate_clash(config: &Config, outbounds: &Outbounds) -> io::Result<()> {
    let Some(tag) = config
        .clash()
        .and_then(|options| options.external_ui_download_detour.as_deref())
        .filter(|tag| !tag.is_empty())
    else {
        return Ok(());
    };
    let index = outbounds.index(Some(tag)).ok_or_else(|| {
        invalid(format!(
            "external_ui_download_detour: outbound {tag:?} not found"
        ))
    })?;
    outbounds.require_network(index, Network::Tcp)
}

fn inbound_detour_indexes(
    inbounds: &[crate::config::InboundConfig],
) -> io::Result<Vec<(Arc<str>, usize)>> {
    use crate::config::{InboundKind, Socks5Network};
    let mut indexes = HashMap::new();
    for (index, inbound) in inbounds.iter().enumerate() {
        if indexes.insert(inbound.tag.as_str(), index).is_some() {
            return Err(invalid(format!("duplicate inbound tag {:?}", inbound.tag)));
        }
    }
    let mut detours = Vec::new();
    for inbound in inbounds {
        let Some(target) = inbound.detour.as_deref() else {
            continue;
        };
        if matches!(inbound.kind, InboundKind::Dns(_)) {
            return Err(invalid(format!(
                "DNS inbound {:?} cannot use an inbound detour",
                inbound.tag
            )));
        }
        let index = *indexes
            .get(target)
            .ok_or_else(|| invalid(format!("inbound detour {target:?} not found")))?;
        if target == inbound.tag {
            return Err(invalid(format!(
                "inbound detour {target:?} points to itself"
            )));
        }
        let can_inject = match &inbounds[index].kind {
            InboundKind::Socks(_) | InboundKind::Http { .. } => true,
            #[cfg(feature = "naiveproxy")]
            InboundKind::Naive { .. } => true,
            InboundKind::Direct { network, .. } => *network != Socks5Network::Udp,
            InboundKind::Shadowsocks(settings) => settings.network != Socks5Network::Udp,
            InboundKind::Trojan(settings) => {
                !matches!(settings.transport, Some(cheese_v2ray::Transport::Quic))
            }
            _ => false,
        };
        if !can_inject {
            return Err(invalid(format!(
                "inbound detour {target:?} cannot accept injected TCP streams"
            )));
        }
        detours.push((inbound.tag.as_str().into(), index));
    }
    Ok(detours)
}

impl State {
    fn inbound_kind(&self, tag: &str) -> &'static str {
        self.inbound_kinds.get(tag).copied().unwrap_or("inbound")
    }

    fn register(
        &self,
        flow: connections::Flow<'_>,
        chains: Vec<String>,
    ) -> Option<connections::Registration> {
        self.control
            .as_ref()
            .map(|control| flow.register(&control.connections, chains))
    }

    async fn connect(
        self: &Arc<Self>,
        inbound_tag: &str,
        peer: SocketAddr,
        request: ConnectRequest,
    ) -> Result<Session, ConnectError> {
        if !self.router.has_action(ActionKind::Sniff) {
            let decision = self
                .tcp_route(inbound_tag, peer, &request, &mut None)
                .await?;
            return self
                .connect_route(inbound_tag, peer, &request, decision)
                .await;
        }
        let (ready, outcome) = oneshot::channel();
        let inbound = inbound_tag.to_owned();
        let state = self.clone();
        let bridge = session::bridge(|stream| async move {
            let mut sniffer = StreamSniffer {
                stream,
                prefix: Vec::new(),
                ready: Some(ready),
            };
            let upstream = match state
                .tcp_route(&inbound, peer, &request, &mut sniffer)
                .await
            {
                Ok(decision) => {
                    state
                        .connect_route(&inbound, peer, &request, decision)
                        .await
                }
                Err(error) => Err(error),
            };
            if let Some(ready) = sniffer.ready.take() {
                // No sniff action ran. Let the inbound report any dial error before replying.
                let _ = ready.send(upstream.map(Some));
            } else {
                relay_sniffed(&inbound, peer, &request.destination, &mut sniffer, upstream).await;
            }
        });
        // Keep the bridge alive while routing. Dropping it aborts the routing task.
        Ok(outcome
            .await
            .map_err(|_| ConnectError::Unavailable)??
            .unwrap_or(bridge))
    }

    async fn tcp_route(
        &self,
        inbound_tag: &str,
        peer: SocketAddr,
        request: &ConnectRequest,
        sniffer: &mut impl Sniffer,
    ) -> Result<RouteDecision, ConnectError> {
        self.select(
            inbound_tag,
            peer,
            &request.destination,
            cheese_rules::MatchContext {
                auth_user: request.auth_user.as_deref(),
                network: Some(Network::Tcp),
                ..Default::default()
            },
            sniffer,
        )
        .await
        .map_err(|error| match error {
            RouteError::Rejected => ConnectError::Rejected,
            RouteError::Unavailable => ConnectError::Unavailable,
            RouteError::Resolve(error) => ConnectError::Dial(error),
        })
    }

    fn intercepts_dns(&self, inbound: &str, destination: &Destination) -> bool {
        let Destination::Ip(destination) = destination else {
            return false;
        };
        self.tun_dns
            .get(inbound)
            .is_some_and(|(dns, addresses)| dns.intercepts(addresses, *destination))
    }

    async fn connect_route(
        &self,
        inbound_tag: &str,
        peer: SocketAddr,
        request: &ConnectRequest,
        decision: RouteDecision,
    ) -> Result<Session, ConnectError> {
        let selection = match decision {
            RouteDecision::Dial(selection) => selection,
            RouteDecision::HijackDns => {
                return Ok(self
                    .outbounds
                    .dns_stream(inbound_tag, peer, request.auth_user.clone()));
            }
        };
        let outbound = self
            .outbounds
            .index(Some(&selection.outbound))
            .ok_or(ConnectError::Unavailable)?;
        let trace = self.outbounds.trace(outbound, Network::Tcp);
        let mut error = io::Error::new(io::ErrorKind::NotFound, "no route target");
        for target in &selection.targets {
            match trace
                .dial(self.outbounds.connect_tcp(outbound, target))
                .await
            {
                Ok(session) => {
                    let flow = connections::Flow {
                        inbound: inbound_tag,
                        inbound_kind: self.inbound_kind(inbound_tag),
                        network: Network::Tcp,
                        peer,
                        requested: &request.destination,
                        target,
                        selection: &selection,
                    };
                    let entry = self.register(flow, trace.chains);
                    return Ok(connections::track_stream(session, entry, trace.tokens));
                }
                Err(failed) => error = failed,
            }
        }
        Err(ConnectError::Dial(error))
    }
}

async fn relay_sniffed(
    inbound: &str,
    peer: SocketAddr,
    destination: &Destination,
    sniffer: &mut StreamSniffer,
    upstream: Result<Session, ConnectError>,
) {
    let mut upstream = match upstream {
        Ok(upstream) => upstream,
        Err(ConnectError::Rejected) => return, // Already logged by the router.
        Err(error) => {
            tracing::debug!(inbound, %peer, ?destination, ?error, "TCP connection failed after sniff");
            return;
        }
    };
    if let Err(error) = upstream.write_all(&sniffer.prefix).await {
        tracing::debug!(inbound, %peer, ?destination, %error, "TCP sniff prefix replay failed");
        return;
    }
    if let Err(error) = cheese_transport::tcp::relay(&mut sniffer.stream, &mut upstream).await {
        tracing::debug!(inbound, %peer, ?destination, %error, "TCP relay failed after sniff");
    }
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}
