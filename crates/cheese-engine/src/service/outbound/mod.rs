use std::{
    borrow::Cow,
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use cheese_dns::{
    ExchangeOptions, Strategy,
    runtime::{self, DnsRuntime, DomainResolverConfig, NetworkContext, Settings},
};
use cheese_rules::MatchContext;
use cheese_tls::{Client, TimeProvider};
use cheese_transport::{
    http, hysteria2, socks5,
    stream::{DialOptions, Open, StreamDialer, TlsDialer},
    tcp::{Destination, Dialer, Session},
    trojan, udp,
};
use tokio::{net::lookup_host, time::timeout};

use crate::config::{Config, OutboundConfig, OutboundKind, Socks5Network};

use super::{control_mode::Mode, control_store::Store, invalid};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(super) struct Outbounds(Arc<Graph>);
struct Graph {
    entries: Vec<Outbound>,
    dns: Option<Arc<DnsRuntime>>,
    direct: Arc<dyn StreamDialer>,
    detours: Vec<Option<usize>>,
    order: Vec<usize>,
    history: std::sync::Mutex<HashMap<usize, group::Sample>>,
    network_revision: std::sync::atomic::AtomicU64,
    store: Option<Arc<Store>>,
    pub(super) mode: Option<Mode>,
    default: usize,
}

mod graph;
mod group;
mod trace;
use graph::Outbound;
pub(in crate::service) use trace::RouteTrace;

fn hysteria_client_options(
    server: &Destination,
    options: &crate::config::Hysteria2Outbound,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<hysteria2::ClientOptions> {
    let name = tls_name(options.tls.server_name.as_deref(), server);
    let mut tls = cheese_tls::client_config_with_crypto(
        options.tls.certificate.as_ref().map(|pem| pem.as_pem()),
        clock,
        options.tls.insecure,
        options.tls.pins.clone(),
        cheese_tls::Versions::Tls13,
        &options.tls.crypto,
    )?;
    if let Some(identity) = &options.tls.client_identity {
        identity.apply(&mut tls)?;
    }
    tls.enable_sni = !options.tls.disable_sni;
    Ok(hysteria2::ClientOptions {
        tls,
        handshake_timeout: options.tls.handshake_timeout,
        server_name: name.into_owned(),
        password: options.password.clone(),
        bandwidth: options.bandwidth,
        quic: options.quic.clone(),
        chrome_parrot: options.chrome_parrot,
        obfs: options.obfs.clone(),
        hopping: options.hopping.clone(),
    })
}
#[cfg(feature = "hysteria2-cronet")]
fn hysteria_cronet_options(
    server: &Destination,
    options: &crate::config::Hysteria2Outbound,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<hysteria2::CronetClientOptions> {
    let tls = &options.tls;
    if tls.insecure
        || tls.disable_sni
        || !tls.pins.is_empty()
        || tls.client_identity.is_some()
        || !tls.crypto.cipher_suites.is_empty()
        || !tls.crypto.key_exchange.is_empty()
        || tls.crypto.ech.is_some()
        || tls.crypto.utls.is_some()
        || clock.is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Chrome Parrot uses Cronet TLS verification with system or PEM roots. Set disable_chrome_parrot to true for advanced TLS options.",
        ));
    }
    let certificate = tls
        .certificate
        .as_ref()
        .map(|pem| match pem.as_pem() {
            cheese_tls::Pem::File(path) => std::fs::read(path),
            cheese_tls::Pem::Inline(bytes) => Ok(bytes.to_vec()),
        })
        .transpose()?;
    Ok(hysteria2::CronetClientOptions {
        server_name: tls_name(tls.server_name.as_deref(), server).into_owned(),
        certificate,
        handshake_timeout: tls.handshake_timeout,
        password: options.password.clone(),
        bandwidth_down: options.bandwidth.down,
        obfs: options.obfs.clone(),
        hopping: options.hopping.clone(),
    })
}

fn http_tls(
    server: &Destination,
    tls: Option<Box<crate::config::OutboundTlsConfig>>,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<Option<Client>> {
    tls.map(|tls| {
        let mut config = cheese_tls::client_config_with_crypto(
            tls.certificate.as_ref().map(|pem| pem.as_pem()),
            clock,
            tls.insecure,
            tls.pins,
            tls.versions,
            &tls.crypto,
        )?;
        if let Some(identity) = &tls.client_identity {
            identity.apply(&mut config)?;
        }
        config.enable_sni = !tls.disable_sni;
        config.alpn_protocols = tls.alpn;
        Client::new(config, &tls_name(tls.server_name.as_deref(), server))
            .map(|client| client.with_handshake_timeout(tls.handshake_timeout))
    })
    .transpose()
}

fn trojan_tls(
    server: &Destination,
    options: &crate::config::TrojanOutbound,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<Option<Client>> {
    options
        .tls
        .as_ref()
        .map(|tls| {
            let mut config = trojan_tls_config(tls, clock)?;
            if config.alpn_protocols.is_empty()
                && matches!(
                    options.transport,
                    Some(
                        cheese_v2ray::Transport::Http { .. } | cheese_v2ray::Transport::Grpc { .. }
                    )
                )
            {
                config.alpn_protocols.push(b"h2".to_vec());
            }
            Client::new(config, &tls_name(tls.server_name.as_deref(), server))
                .map(|client| client.with_handshake_timeout(tls.handshake_timeout))
        })
        .transpose()
}

fn trojan_tls_config(
    tls: &crate::config::OutboundTlsConfig,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<cheese_tls::ClientConfig> {
    let mut config = cheese_tls::client_config_with_crypto(
        tls.certificate.as_ref().map(|pem| pem.as_pem()),
        clock,
        tls.insecure,
        tls.pins.clone(),
        tls.versions,
        &tls.crypto,
    )?;
    if let Some(identity) = &tls.client_identity {
        identity.apply(&mut config)?;
    }
    config.enable_sni = !tls.disable_sni;
    config.alpn_protocols.clone_from(&tls.alpn);
    Ok(config)
}
fn tls_name<'a>(name: Option<&'a str>, server: &'a Destination) -> Cow<'a, str> {
    match (name, server) {
        (Some(name), _) => Cow::Borrowed(name),
        (None, Destination::Ip(address)) => Cow::Owned(address.ip().to_string()),
        (None, Destination::Domain(host, _)) => Cow::Borrowed(host),
    }
}

fn build_dns(
    config: &Config,
    clock: Option<Arc<dyn TimeProvider>>,
    bootstrap: bool,
) -> io::Result<DnsRuntime> {
    use cheese_rules::{RuleKind, RuleProgram};

    let options = config.dns();
    let rules = if bootstrap {
        RuleProgram::from_rules(&Default::default(), &Default::default(), RuleKind::Dns, &[])
    } else {
        config.compile_rules(RuleKind::Dns)
    }
    .map_err(invalid)?;
    DnsRuntime::new(
        Settings {
            servers: &options.servers,
            strategy: options.strategy,
            final_server: options.rules.final_tag(),
            default_resolver: config.default_domain_resolver(),
            reverse_mapping: options.reverse_mapping,
            disable_cache: options.disable_cache,
            cache_capacity: options.cache_capacity,
            cache_policy: options.cache_policy,
            exchange: options.exchange,
            cache_file: config.cache_file(),
            dhcp_lease_files: config.dhcp_lease_files(),
            services: config.dns_services(),
        },
        clock,
        rules,
    )
}

fn resolve_detours(
    configs: &[OutboundConfig],
    tags: &HashMap<&str, usize>,
) -> io::Result<Vec<Option<usize>>> {
    configs
        .iter()
        .enumerate()
        .map(|(index, outbound)| {
            let Some(tag) = outbound.detour.as_deref() else {
                return Ok(None);
            };
            if matches!(
                outbound.kind,
                OutboundKind::Direct | OutboundKind::Bridge(_)
            ) {
                return Err(invalid(format!(
                    "outbounds[{index}].detour: native outbounds cannot use a detour"
                )));
            }
            tags.get(tag).copied().map(Some).ok_or_else(|| {
                invalid(format!(
                    "outbounds[{index}].detour: outbound {tag:?} not found"
                ))
            })
        })
        .collect()
}

impl Outbounds {
    pub fn new(configs: Vec<OutboundConfig>, config: Option<&Config>) -> io::Result<Self> {
        Self::with_dialer(
            configs,
            config,
            None,
            Arc::new(cheese_transport::tcp::SystemDialer),
        )
    }

    pub fn with_dialer<D: Dialer + 'static>(
        configs: Vec<OutboundConfig>,
        config: Option<&Config>,
        clock: Option<Arc<dyn TimeProvider>>,
        dialer: Arc<D>,
    ) -> io::Result<Self> {
        Self::build(configs, config, clock, dialer, false)
    }

    pub(super) fn bootstrap(config: &Config) -> io::Result<Self> {
        Self::build(
            config.outbounds().to_vec(),
            Some(config),
            None,
            Arc::new(cheese_transport::tcp::SystemDialer),
            true,
        )
    }

    fn build<D: Dialer + 'static>(
        mut configs: Vec<OutboundConfig>,
        config: Option<&Config>,
        clock: Option<Arc<dyn TimeProvider>>,
        dialer: Arc<D>,
        bootstrap: bool,
    ) -> io::Result<Self> {
        let socket = config
            .map(Config::outbound_socket_defaults)
            .cloned()
            .unwrap_or_default();
        let mut dns = config
            .map(|config| build_dns(config, clock.clone(), bootstrap))
            .transpose()?;
        if configs.is_empty() {
            configs.push(OutboundConfig {
                tag: "direct".into(),
                kind: OutboundKind::Direct,
                detour: None,
                domain_resolver: None,
                socket: socket.clone(),
                connect_timeout: None,
            });
        }
        for config in &mut configs {
            config.socket.inherit_egress(&socket);
        }
        let mut tags = HashMap::new();
        for (index, outbound) in configs.iter().enumerate() {
            if tags.insert(outbound.tag.as_str(), index).is_some() {
                return Err(invalid(format!(
                    "outbounds[{index}].tag: duplicate outbound tag {:?}",
                    outbound.tag
                )));
            }
        }
        let detours = resolve_detours(&configs, &tags)?;
        let members = configs
            .iter()
            .map(|outbound| {
                outbound.kind.group().map_or_else(
                    || Ok(Vec::new()),
                    |group| group::resolve_members(group, &tags, &outbound.tag),
                )
            })
            .collect::<io::Result<Vec<_>>>()?;
        let order = dependency_order(&configs, &detours, &members)?;
        if let Some(runtime) = &mut dns {
            runtime.bind_detours(&tags)?;
        }
        let default = config
            .and_then(Config::route_final)
            .and_then(|tag| tags.get(tag))
            .copied()
            .unwrap_or(0);
        let store = (!bootstrap)
            .then(|| config.and_then(Store::from_config))
            .flatten()
            .map(Arc::new);
        let mode = config.and_then(|config| Mode::new(config, store.as_deref()));
        graph::assemble(
            configs,
            graph::Assembly {
                detours,
                members,
                order,
                dns: dns.map(Arc::new),
                clock,
                default,
                socket,
                store,
                mode,
            },
            dialer,
        )
    }

    pub(super) fn mode(&self) -> Option<&Mode> {
        self.0.mode.as_ref()
    }

    pub(super) async fn preserve_system_dns(&self, options: &cheese_transport::socket::Options) {
        if let Some(dns) = &self.0.dns {
            dns.preserve_system_path(Arc::new(options.clone())).await;
        }
    }

    pub(super) fn echo_socket(&self, tag: &str) -> Option<Arc<cheese_transport::socket::Options>> {
        let index = self.index(Some(tag))?;
        self.0.entries[index].direct_socket()
    }

    pub(super) fn reset_connections(&self) {
        self.0
            .network_revision
            .store(group::next_revision(), std::sync::atomic::Ordering::Relaxed);
    }

    pub(super) fn default_index(&self) -> usize {
        self.0.default
    }

    pub(super) async fn save_control(&self, kind: &'static str, tag: &str, value: &str) {
        if let Some(store) = &self.0.store {
            let (store, tag, value) = (store.clone(), tag.to_owned(), value.to_owned());
            let result = tokio::task::spawn_blocking(move || store.save(kind, &tag, &value))
                .await
                .map_err(io::Error::other)
                .flatten();
            if let Err(error) = result {
                tracing::warn!(%error, "could not persist control state");
            }
        }
    }

    pub(super) async fn clear_dns_cache(&self) {
        if let Some(dns) = &self.0.dns {
            dns.clear_cache().await;
        }
    }

    pub(super) async fn clear_fake_ip(&self) -> io::Result<()> {
        if let Some(dns) = &self.0.dns {
            dns.clear_fake_ip().await?;
        }
        Ok(())
    }

    pub(super) async fn diagnostic_dns(
        &self,
        query: &cheese_dns::Message,
    ) -> io::Result<cheese_dns::Message> {
        cheese_dns::runtime::diagnostic_exchange(self.0.dns.as_ref(), self, query).await
    }

    pub(super) fn replace_dns_rules(&self, rules: cheese_rules::RuleProgram) {
        if let Some(dns) = &self.0.dns {
            dns.replace_rules(rules);
        }
    }

    pub(super) async fn shutdown_dns(&self) {
        if let Some(dns) = &self.0.dns {
            dns.shutdown().await;
        }
    }

    pub(super) fn spawn_dns_services(
        self: &Arc<Self>,
        tasks: &mut tokio::task::JoinSet<io::Result<()>>,
        shutdown: tokio::sync::watch::Receiver<()>,
    ) {
        let Some(dns) = &self.0.dns else { return };
        dns.start_platform(self.clone(), tasks, shutdown);
    }

    pub(super) fn validate_resolver(&self, resolver: &DomainResolverConfig) -> io::Result<()> {
        self.0
            .dns
            .as_ref()
            .ok_or_else(|| invalid("domain_resolver requires DNS configuration"))?
            .validate_tag(&resolver.server)
    }

    pub fn index(&self, tag: Option<&str>) -> Option<usize> {
        match tag {
            Some(tag) => self
                .0
                .entries
                .iter()
                .position(|outbound| outbound.policy.tag() == tag),
            None => (!self.0.entries.is_empty()).then_some(0),
        }
    }

    pub(super) fn direct(&self) -> Arc<dyn StreamDialer> {
        self.0.direct.clone()
    }

    pub(super) fn tag(&self, index: usize) -> &str {
        self.0.entries[index].policy.tag()
    }

    pub(super) fn require_network(
        &self,
        index: usize,
        network: cheese_rules::Network,
    ) -> io::Result<()> {
        let hop = &self.0.entries[index];
        match network {
            cheese_rules::Network::Tcp => hop.stream().map(drop),
            cheese_rules::Network::Udp => hop.datagram().map(drop),
            other => Err(unsupported_network(hop.policy.tag(), other.as_str())),
        }
    }
    pub(super) async fn open_dns_socket(&self, target: &Destination) -> io::Result<Session> {
        self.0
            .direct
            .open_stream(
                target,
                DialOptions {
                    socket_timeout: CONNECT_TIMEOUT,
                    handshake_timeout: CONNECT_TIMEOUT,
                },
            )
            .await
    }

    pub async fn open_udp(
        &self,
        index: usize,
        target: &Destination,
    ) -> io::Result<udp::DatagramPath> {
        self.open_datagram(index, target, DialOptions::FETCH).await
    }

    pub async fn open_datagram(
        &self,
        index: usize,
        target: &Destination,
        opts: DialOptions,
    ) -> io::Result<udp::DatagramPath> {
        let hop = &self.0.entries[index];
        let operation = hop.datagram()?.open_datagram(target, opts);
        self.scope_dial(index, cheese_rules::Network::Udp, operation)
            .await
            .map_err(|e| hop_error(e, hop.policy.tag(), "UDP"))
    }

    pub fn fake_domain(&self, address: IpAddr) -> io::Result<Option<String>> {
        match &self.0.dns {
            Some(dns) => dns.fake_domain(address),
            None => Ok(None),
        }
    }

    pub fn reverse_domain(&self, address: IpAddr) -> Option<String> {
        self.0.dns.as_ref()?.reverse_domain(address)
    }

    pub(super) async fn neighbor(&self, ip: std::net::IpAddr) -> (Option<String>, Option<String>) {
        match &self.0.dns {
            Some(dns) => dns.neighbor(ip).await,
            None => (None, None),
        }
    }

    pub async fn answer_dns(
        &self,
        packet: &[u8],
        context: &MatchContext<'_>,
        datagram: bool,
    ) -> cheese_transport::dns::Reply {
        runtime::answer_wire(self.0.dns.as_ref(), self, packet, context, datagram).await
    }

    pub fn dns_stream(
        &self,
        inbound: &str,
        peer: SocketAddr,
        auth_user: Option<String>,
    ) -> Session {
        let outbounds = self.clone();
        let inbound = inbound.to_owned();
        super::session::bridge(|dns| async move {
            let call = |packet: Vec<u8>| {
                let outbounds = outbounds.clone();
                let inbound = inbound.clone();
                let auth_user = auth_user.clone();
                async move {
                    let context = MatchContext {
                        inbound: Some(&inbound),
                        source_ip: Some(peer.ip()),
                        source_port: peer.port(),
                        auth_user: auth_user.as_deref(),
                        network: Some(cheese_rules::Network::Tcp),
                        protocol: Some("dns"),
                        ..Default::default()
                    };
                    outbounds.answer_dns(&packet, &context, false).await
                }
            };
            if let Err(error) = cheese_transport::dns::serve_frames(dns, call).await {
                tracing::debug!(%error, "intercepted DNS stream ended");
            }
        })
    }

    pub async fn lookup_dial(
        &self,
        host: &str,
        resolver: Option<&DomainResolverConfig>,
        context: &MatchContext<'_>,
    ) -> io::Result<Vec<IpAddr>> {
        if let Some(dns) = &self.0.dns {
            return dns.lookup_dial(self, host, resolver, context).await;
        }
        self.resolve(
            host,
            resolver.map(|entry| entry.server.as_str()),
            resolver.and_then(|entry| entry.strategy),
            context,
            resolver.map_or_else(ExchangeOptions::default, |entry| entry.exchange),
        )
        .await
    }

    pub async fn resolve(
        &self,
        host: &str,
        tag: Option<&str>,
        strategy: Option<Strategy>,
        context: &MatchContext<'_>,
        options: ExchangeOptions,
    ) -> io::Result<Vec<IpAddr>> {
        if let Some(dns) = &self.0.dns {
            return dns
                .lookup(self, host, tag, strategy, context, options)
                .await;
        }
        if tag.is_some() {
            return Err(invalid(
                "route resolve references an unconfigured DNS server",
            ));
        }
        let mut addresses = lookup_host((host, 0))
            .await?
            .map(|addr| addr.ip())
            .filter(|ip| match strategy {
                Some(Strategy::Ipv4Only) => ip.is_ipv4(),
                Some(Strategy::Ipv6Only) => ip.is_ipv6(),
                _ => true,
            })
            .collect::<Vec<_>>();
        match strategy {
            Some(Strategy::PreferIpv4) => addresses.sort_by_key(IpAddr::is_ipv6),
            Some(Strategy::PreferIpv6) => addresses.sort_by_key(IpAddr::is_ipv4),
            _ => {}
        }
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "DNS returned no addresses",
            ));
        }
        Ok(addresses)
    }

    pub async fn resolve_direct(
        &self,
        index: usize,
        target: &Destination,
        context: &MatchContext<'_>,
    ) -> io::Result<Vec<IpAddr>> {
        let outbound = &self.0.entries[index];
        if !outbound.direct || (outbound.policy.resolver.is_none() && self.0.dns.is_none()) {
            return Ok(Vec::new());
        }
        Ok(outbound
            .policy
            .addresses(target, context)
            .await?
            .into_iter()
            .map(|addr| addr.ip())
            .collect())
    }

    pub async fn connect_tcp(&self, index: usize, target: &Destination) -> io::Result<Session> {
        let hop = &self.0.entries[index];
        let operation = hop.stream()?.open_stream(
            target,
            DialOptions {
                socket_timeout: CONNECT_TIMEOUT,
                handshake_timeout: CONNECT_TIMEOUT,
            },
        );
        timeout(
            CONNECT_TIMEOUT,
            self.scope_dial(index, cheese_rules::Network::Tcp, operation),
        )
        .await
        .map_err(io::Error::from)
        .and_then(|r| r)
        .map_err(|e| hop_error(e, hop.policy.tag(), "TCP"))
    }
    pub async fn open_stream(
        &self,
        index: usize,
        target: &Destination,
        opts: DialOptions,
    ) -> io::Result<Session> {
        let hop = &self.0.entries[index];
        let operation = hop.stream()?.open_stream(target, opts);
        self.scope_dial(index, cheese_rules::Network::Tcp, operation)
            .await
            .map_err(|e| hop_error(e, hop.policy.tag(), "TCP"))
    }
}

impl NetworkContext for Outbounds {
    fn clash_mode(&self) -> Option<Arc<str>> {
        self.mode().map(Mode::current)
    }

    fn share(&self) -> Arc<dyn NetworkContext> {
        Arc::new(self.clone())
    }

    fn require_network(&self, index: usize, network: cheese_rules::Network) -> io::Result<()> {
        self.require_network(index, network)
    }

    fn direct(&self) -> Arc<dyn StreamDialer> {
        self.direct()
    }

    fn open_dns_socket<'a>(&'a self, target: &'a Destination) -> Open<'a, Session> {
        Box::pin(self.open_dns_socket(target))
    }

    fn connect_tcp<'a>(&'a self, index: usize, target: &'a Destination) -> Open<'a, Session> {
        Box::pin(self.connect_tcp(index, target))
    }

    fn open_stream<'a>(
        &'a self,
        index: usize,
        target: &'a Destination,
        options: DialOptions,
    ) -> Open<'a, Session> {
        Box::pin(self.open_stream(index, target, options))
    }

    fn open_datagram<'a>(
        &'a self,
        index: usize,
        target: &'a Destination,
        options: DialOptions,
    ) -> Open<'a, udp::DatagramPath> {
        Box::pin(self.open_datagram(index, target, options))
    }
}

async fn dial_addresses(dialer: &impl Dialer, addresses: Vec<SocketAddr>) -> io::Result<Session> {
    let mut error = io::Error::new(io::ErrorKind::NotFound, "DNS returned no addresses");
    for address in addresses {
        match dialer.connect(&Destination::Ip(address)).await {
            Ok(session) => return Ok(session),
            Err(failed) => error = failed,
        }
    }
    Err(error)
}

fn unsupported_network(tag: &str, network: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("outbound {tag:?} does not support {network}"),
    )
}

fn hop_error(error: io::Error, tag: &str, operation: &str) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("outbound {tag:?} {operation}: {error}"),
    )
}

#[derive(Clone, Copy)]
enum Visit {
    New,
    InPath,
    Done,
}

fn dependency_order(
    configs: &[OutboundConfig],
    detours: &[Option<usize>],
    members: &[Vec<usize>],
) -> io::Result<Vec<usize>> {
    let mut order = Vec::with_capacity(configs.len());
    let mut visited = vec![Visit::New; configs.len()];
    let mut path = Vec::new();
    for start in 0..configs.len() {
        if matches!(visited[start], Visit::Done) {
            continue;
        }
        visited[start] = Visit::InPath;
        path.push((start, 0));
        while let Some((index, next)) = path.last_mut() {
            let dependency = members[*index].get(*next).copied().or_else(|| {
                (*next == members[*index].len())
                    .then_some(detours[*index])
                    .flatten()
            });
            let Some(dependency) = dependency else {
                visited[*index] = Visit::Done;
                order.push(*index);
                path.pop();
                continue;
            };
            *next += 1;
            match visited[dependency] {
                Visit::Done => {}
                Visit::InPath => {
                    let tags = path
                        .iter()
                        .map(|&(member, _)| member)
                        .skip_while(|&member| member != dependency)
                        .chain([dependency])
                        .map(|member| configs[member].tag.as_str())
                        .collect::<Vec<_>>();
                    return Err(invalid(format!(
                        "circular outbound detour or group: {}",
                        tags.join(" -> ")
                    )));
                }
                Visit::New => {
                    visited[dependency] = Visit::InPath;
                    path.push((dependency, 0));
                }
            }
        }
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::SocketAddr, sync::Mutex};

    #[derive(Default)]
    struct RecordingDialer(Mutex<Vec<SocketAddr>>);

    impl Dialer for RecordingDialer {
        async fn connect(&self, destination: &Destination) -> io::Result<Session> {
            let Destination::Ip(address) = destination else {
                panic!("expected a socket address");
            };
            self.0.lock().unwrap().push(*address);
            Err(io::ErrorKind::ConnectionRefused.into())
        }
    }

    fn proxy(tag: &str, detour: Option<&str>) -> OutboundConfig {
        OutboundConfig {
            tag: tag.into(),
            kind: OutboundKind::Http {
                tls: None,
                server: Destination::Domain("proxy.example".into(), 8080),
                credentials: None,
                path: None,
                headers: Default::default(),
            },
            detour: detour.map(str::to_owned),
            domain_resolver: None,
            socket: Default::default(),
            connect_timeout: None,
        }
    }

    #[tokio::test]
    async fn direct_dns_errors_identify_the_resolving_hop() {
        let config = Config::parse(r#"{
            "dns":{"servers":[{"type":"hosts","tag":"empty"}]},
            "outbounds":[
                {"type":"direct","tag":"entry","domain_resolver":"empty"},
                {"type":"http","tag":"exit","server":"proxy.test","server_port":8080,"detour":"entry"}
            ]
        }"#).unwrap();
        let configs = config.outbounds().to_vec();
        let graph = Outbounds::new(configs, Some(&config)).unwrap();
        let target = Destination::Domain("peer.test".into(), 443);
        let tcp = graph
            .open_stream(1, &target, DialOptions::FETCH)
            .await
            .err()
            .unwrap();
        let udp = graph.open_udp(0, &target).await.err().unwrap();
        for error in [tcp, udp] {
            assert!(
                error.to_string().contains("outbound \"entry\" DNS resolve"),
                "{error}"
            );
        }
    }

    #[test]
    fn rejects_missing_or_cyclic_detours_before_dialing() {
        for (configs, expected) in [
            (
                vec![proxy("exit", Some("missing"))],
                "outbound \"missing\" not found",
            ),
            (vec![proxy("exit", Some("exit"))], "exit -> exit"),
            (
                vec![
                    proxy("exit", Some("b")),
                    proxy("b", Some("c")),
                    proxy("c", Some("b")),
                ],
                "b -> c -> b",
            ),
        ] {
            let Err(error) = Outbounds::new(configs, None) else {
                panic!("expected an invalid detour");
            };
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn resolves_forward_references_and_allows_a_shared_detour() {
        let outbounds = Outbounds::new(
            vec![
                proxy("one", Some("entry")),
                proxy("two", Some("entry")),
                proxy("entry", None),
            ],
            None,
        )
        .unwrap();
        assert_eq!(outbounds.index(None), Some(0));
        assert_eq!(outbounds.index(Some("entry")), Some(2));
        // The entry itself and the two CONNECT clients each own a handle.
        assert_eq!(
            Arc::strong_count(outbounds.0.entries[2].stream().unwrap()),
            3
        );
        let weak = Arc::downgrade(&outbounds.0);
        drop(outbounds);
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn socks_over_a_stream_proxy_exposes_tcp_and_reports_why_udp_is_unavailable() {
        let config = Config::parse(
            r#"{"outbounds":[
            {"type":"socks","tag":"exit","server":"127.0.0.1","server_port":1080,"detour":"entry"},
            {"type":"http","tag":"entry","server":"127.0.0.1","server_port":8080}
        ]}"#,
        )
        .unwrap();
        let configs = config.outbounds().to_vec();
        let outbounds = Outbounds::new(configs, Some(&config)).unwrap();
        let exit = outbounds.index(Some("exit")).unwrap();
        assert!(outbounds.0.entries[exit].stream().is_ok());

        let target = Destination::Ip(([127, 0, 0, 1], 53).into());
        let Err(error) = outbounds.open_udp(exit, &target).await else {
            panic!("expected UDP ASSOCIATE to require a UDP-capable detour");
        };
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("outbound \"exit\""), "{error}");
        assert!(
            error.to_string().contains("does not support UDP"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn dials_the_chain_entry_or_the_direct_target() {
        let entry = SocketAddr::from(([127, 0, 0, 1], 4567));
        let target = SocketAddr::from(([127, 0, 0, 1], 9876));
        let dialer = Arc::new(RecordingDialer::default());
        let outbounds = Outbounds::with_dialer(
            vec![
                proxy("exit", Some("middle")),
                proxy("middle", Some("entry")),
                OutboundConfig {
                    tag: "entry".into(),
                    kind: OutboundKind::Socks5 {
                        server: Destination::Ip(entry),
                        credentials: None,
                        network: Socks5Network::Both,
                        version: Default::default(),
                        udp_over_tcp: None,
                    },
                    detour: None,
                    domain_resolver: None,
                    socket: Default::default(),
                    connect_timeout: None,
                },
                OutboundConfig {
                    tag: "direct".into(),
                    kind: OutboundKind::Direct,
                    detour: None,
                    domain_resolver: None,
                    socket: Default::default(),
                    connect_timeout: None,
                },
            ],
            None,
            None,
            dialer.clone(),
        )
        .unwrap();
        for (tag, failed_outbound) in [("exit", "entry"), ("direct", "direct")] {
            let index = outbounds.index(Some(tag)).unwrap();
            let Err(error) = outbounds.connect_tcp(index, &Destination::Ip(target)).await else {
                panic!("expected the injected dialer error");
            };
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
            assert!(
                error
                    .to_string()
                    .contains(&format!("outbound {failed_outbound:?} dial"))
            );
        }
        assert_eq!(*dialer.0.lock().unwrap(), [entry, target]);
    }
}
