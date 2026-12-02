use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, OnceLock, RwLock},
};

use crate::{Message, RData, Record, RecordType, Resolver, ResponseCode};
use tokio::time::Instant;

use super::{NetworkContext, invalid};
use crate::runtime::{DnsRuntime, DnsServer, ResolvedConfig};

mod neighbor;
mod network;
mod resolved;
pub(super) use neighbor::Neighbors;

pub(super) struct Registry(Vec<(ResolvedConfig, resolved::State)>);

impl Registry {
    pub fn new(services: &[ResolvedConfig]) -> io::Result<Self> {
        if !services.is_empty() && !cfg!(target_os = "linux") {
            return Err(invalid("resolved service requires Linux"));
        }
        if services.len() > 1 {
            return Err(invalid(
                "only one resolved D-Bus service can own org.freedesktop.resolve1",
            ));
        }
        Ok(Self(
            services
                .iter()
                .cloned()
                .map(|config| (config, resolved::State::default()))
                .collect(),
        ))
    }

    pub fn build(&self, config: &DnsServer) -> io::Result<Server> {
        match config {
            DnsServer::Hosts { paths, predefined } => {
                Ok(Server::Hosts(Hosts::new(paths, predefined)?))
            }
            DnsServer::Dhcp { interface, detour } => Ok(Server::Dhcp(
                network::Dhcp::new(interface.clone()),
                detour.clone(),
                OnceLock::new(),
            )),
            DnsServer::Mdns { interfaces } => Ok(Server::Mdns(interfaces.clone())),
            DnsServer::Resolved {
                service,
                accept_default,
            } => {
                let (_, state) = self
                    .0
                    .iter()
                    .find(|(config, _)| config.tag == *service)
                    .ok_or_else(|| invalid(format!("resolved service not found: {service:?}")))?;
                Ok(Server::Resolved(state.clone(), *accept_default))
            }
            _ => unreachable!(),
        }
    }

    pub fn service(&self) -> Option<(ResolvedConfig, resolved::State)> {
        self.0.first().cloned()
    }
}

pub(super) enum Server {
    Hosts(Hosts),
    Dhcp(network::Dhcp, Option<String>, OnceLock<usize>),
    Mdns(Vec<String>),
    Resolved(resolved::State, bool),
}

impl Server {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Hosts(_) => "hosts",
            Self::Dhcp(..) => "dhcp",
            Self::Mdns(_) => "mdns",
            Self::Resolved(..) => "resolved",
        }
    }

    pub fn prefers(&self, name: &str) -> bool {
        match self {
            Self::Hosts(hosts) => hosts.current.read().unwrap().contains_key(name),
            Self::Mdns(_) => network::is_mdns(name),
            Self::Resolved(state, _) => state.prefers(name),
            Self::Dhcp(state, _, _) => state.prefers(name),
        }
    }

    pub fn start(
        self: &Arc<Self>,
        tasks: &mut tokio::task::JoinSet<io::Result<()>>,
        shutdown: tokio::sync::watch::Receiver<()>,
    ) {
        if matches!(self.as_ref(), Self::Dhcp(..) | Self::Hosts(_)) {
            let server = self.clone();
            tasks.spawn(async move {
                match server.as_ref() {
                    Self::Dhcp(state, _, _) => state.refresh(shutdown).await,
                    Self::Hosts(hosts) => hosts.refresh(shutdown).await,
                    _ => unreachable!(),
                }
            });
        }
    }

    pub fn cache_environment(&self) -> Option<u64> {
        match self {
            Self::Resolved(state, _) => Some(state.cache_environment()),
            Self::Hosts(hosts) => Some(hosts.cache_environment()),
            _ => None,
        }
    }

    pub fn bind_detour(&self, name: &str, tags: &HashMap<&str, usize>) -> io::Result<()> {
        if let Self::Dhcp(_, Some(tag), index) = self {
            let target = tags.get(tag.as_str()).copied().ok_or_else(|| {
                invalid(format!("DNS server {name:?}: outbound {tag:?} not found"))
            })?;
            let _ = index.set(target);
        }
        Ok(())
    }

    pub fn validate_networks(&self, outbounds: &dyn NetworkContext) -> io::Result<()> {
        if let Self::Dhcp(_, _, index) = self
            && let Some(&index) = index.get()
        {
            outbounds.require_network(index, cheese_rules::Network::Udp)?;
            outbounds.require_network(index, cheese_rules::Network::Tcp)?;
        }
        Ok(())
    }

    pub async fn exchange(
        &self,
        outbounds: &dyn NetworkContext,
        query: &Message,
        deadline: Instant,
    ) -> io::Result<Message> {
        match self {
            Self::Hosts(hosts) => {
                if !matches!(
                    query.queries[0].query_type(),
                    RecordType::A | RecordType::AAAA
                ) {
                    return Ok(response(query, ResponseCode::NXDomain));
                }
                let key = name(query);
                let entries = hosts.current.read().unwrap();
                let Some(addresses) = entries.get(&key) else {
                    return Ok(response(query, ResponseCode::NXDomain));
                };
                Ok(host_response(query, addresses.iter().copied(), 60))
            }
            Self::Dhcp(state, _, index) => {
                let servers = state.servers().await?;
                super::server::try_candidates(&servers, deadline, |&server| async move {
                    super::server::classic_exchange(
                        outbounds,
                        index.get().copied(),
                        server,
                        query,
                        deadline,
                        None,
                    )
                    .await
                })
                .await
            }
            Self::Mdns(interfaces) => network::mdns(query, interfaces).await,
            Self::Resolved(state, accept_default) => {
                let servers = state.select(&name(query), *accept_default);
                if servers.is_empty() {
                    return Ok(response(query, ResponseCode::NXDomain));
                }
                super::server::try_candidates(&servers, deadline, |endpoint| async move {
                    if endpoint.tls {
                        super::server::resolved_tls(
                            outbounds,
                            endpoint.address,
                            endpoint.server_name(),
                            query,
                        )
                        .await
                    } else {
                        super::server::classic_exchange(
                            outbounds,
                            None,
                            endpoint.address,
                            query,
                            deadline,
                            None,
                        )
                        .await
                    }
                })
                .await
            }
        }
    }
}

struct SystemPath {
    servers: Vec<SocketAddr>,
    socket: Arc<cheese_transport::socket::Options>,
}

pub(super) struct Local {
    detour: Option<String>,
    outbound: OnceLock<usize>,
    own_resolved: Option<SocketAddr>,
    prefer_go: bool,
    preserved: OnceLock<SystemPath>,
    neighbor_domain: Vec<String>,
    neighbors: Arc<Neighbors>,
}

impl Local {
    pub fn new(
        prefer_go: bool,
        neighbor_domain: Vec<String>,
        neighbors: Arc<Neighbors>,
        detour: Option<String>,
        own_resolved: Option<SocketAddr>,
    ) -> Self {
        Self {
            detour,
            outbound: OnceLock::new(),
            own_resolved,
            prefer_go,
            preserved: OnceLock::new(),
            neighbor_domain,
            neighbors,
        }
    }

    pub fn resolver(self: Arc<Self>) -> Resolver {
        Resolver::with_exchange_deadline(move |query, deadline| {
            let local = self.clone();
            Box::pin(async move { local.exchange(&query, deadline, None).await })
        })
    }

    pub async fn preserve(&self, socket: Arc<cheese_transport::socket::Options>) {
        let mut servers = nameservers(self.own_resolved).await.unwrap_or_default();
        #[cfg(target_os = "linux")]
        if servers.iter().any(|address| address.ip().is_loopback())
            && let Ok(direct) =
                nameservers_from("/run/systemd/resolve/resolv.conf", self.own_resolved).await
            && !direct.is_empty()
        {
            servers = direct;
        }
        servers.dedup();
        let _ = self.preserved.set(SystemPath { servers, socket });
    }

    pub fn bind_detour(&self, name: &str, tags: &HashMap<&str, usize>) -> io::Result<()> {
        if let Some(tag) = &self.detour {
            let outbound = tags.get(tag.as_str()).copied().ok_or_else(|| {
                invalid(format!("DNS server {name:?}: outbound {tag:?} not found"))
            })?;
            let _ = self.outbound.set(outbound);
        }
        Ok(())
    }

    pub fn validate_networks(&self, outbounds: &dyn NetworkContext) -> io::Result<()> {
        if let Some(&index) = self.outbound.get() {
            outbounds.require_network(index, cheese_rules::Network::Udp)?;
            outbounds.require_network(index, cheese_rules::Network::Tcp)?;
        }
        Ok(())
    }

    fn neighbor_host<'a>(&self, name: &'a str) -> Option<&'a str> {
        self.neighbor_domain.iter().find_map(|suffix| {
            let host = if suffix == "." {
                name
            } else {
                name.strip_suffix(suffix)?
            };
            (!host.is_empty() && !host.contains('.')).then_some(host)
        })
    }

    pub async fn prefers(&self, name: &str) -> bool {
        if network::is_mdns(name) {
            return true;
        }
        match self.neighbor_host(name) {
            Some(host) => !self.neighbors.addresses(host).await.is_empty(),
            None => false,
        }
    }

    pub async fn exchange(
        &self,
        query: &Message,
        deadline: Instant,
        outbounds: Option<&dyn NetworkContext>,
    ) -> io::Result<Message> {
        let name = name(query);
        if network::is_mdns(&name) {
            return network::mdns(query, &[]).await;
        }
        let is_address = matches!(
            query.queries[0].query_type(),
            RecordType::A | RecordType::AAAA
        );
        if is_address && let Some(host) = self.neighbor_host(&name) {
            let addresses = self.neighbors.addresses(host).await;
            if !addresses.is_empty() {
                return Ok(host_response(query, addresses, 60));
            }
        }
        if is_address
            && self.preserved.get().is_none()
            && !self.prefer_go
            && self.detour.is_none()
            && self.own_resolved.is_none()
        {
            match tokio::net::lookup_host((name.as_str(), 0)).await {
                Ok(addresses) => {
                    let result = host_response(query, addresses.map(|address| address.ip()), 60);
                    if !result.answers.is_empty() {
                        return Ok(result);
                    }
                }
                Err(error) => tracing::trace!(%error, "system hostname resolution failed"),
            }
        }
        let preserved = self.preserved.get();
        let current;
        let servers = if let Some(path) = preserved {
            path.servers.as_slice()
        } else {
            current = nameservers(self.own_resolved).await?;
            current.as_slice()
        };
        super::server::try_candidates(servers, deadline, |&server| async move {
            if let Some(outbounds) = outbounds
                && (preserved.is_some() || self.outbound.get().is_some())
            {
                return super::server::classic_exchange(
                    outbounds,
                    self.outbound.get().copied(),
                    server,
                    query,
                    deadline,
                    preserved.map(|path| path.socket.clone()),
                )
                .await;
            }
            Resolver::new(server)
                .with_options(crate::ExchangeOptions {
                    timeout: Some(deadline.saturating_duration_since(Instant::now())),
                    ..Default::default()
                })
                .exchange(query)
                .await
        })
        .await
    }
}

fn matches_domain(name: &str, suffix: &str) -> bool {
    name == suffix
        || name
            .strip_suffix(suffix)
            .is_some_and(|stem| stem.ends_with('.'))
}

pub(super) fn name(query: &Message) -> String {
    query.queries[0]
        .name()
        .to_ascii()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub(super) fn host_response(
    query: &Message,
    addresses: impl IntoIterator<Item = IpAddr>,
    ttl: u32,
) -> Message {
    let mut answer = response(query, ResponseCode::NoError);
    let question = &query.queries[0];
    for address in addresses {
        if matches!(
            (question.query_type(), address),
            (RecordType::A, IpAddr::V4(_))
                | (RecordType::AAAA, IpAddr::V6(_))
                | (RecordType::ANY, _)
        ) {
            answer.answers.push(Record::from_rdata(
                question.name().clone(),
                ttl,
                RData::from(address),
            ));
        }
    }
    answer
}

pub(super) fn response(query: &Message, code: ResponseCode) -> Message {
    let mut answer = Message::error_msg(query.metadata.id, query.metadata.op_code, code);
    answer.queries.clone_from(&query.queries);
    answer.metadata.recursion_desired = query.metadata.recursion_desired;
    answer.metadata.recursion_available = true;
    answer
}

type HostEntries = BTreeMap<String, Vec<IpAddr>>;

pub(super) struct Hosts {
    paths: Vec<PathBuf>,
    predefined: HashMap<String, Vec<IpAddr>>,
    current: RwLock<HostEntries>,
}

impl Hosts {
    fn new(paths: &[PathBuf], predefined: &HashMap<String, Vec<IpAddr>>) -> io::Result<Self> {
        let paths = if paths.is_empty() {
            vec![PathBuf::from("/etc/hosts")]
        } else {
            paths.to_vec()
        };
        let current = Self::read(&paths, predefined)?;
        Ok(Self {
            paths,
            predefined: predefined.clone(),
            current: RwLock::new(current),
        })
    }

    fn cache_environment(&self) -> u64 {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut hash = DefaultHasher::new();
        self.current.read().unwrap().hash(&mut hash);
        hash.finish()
    }

    async fn refresh(&self, mut shutdown: tokio::sync::watch::Receiver<()>) -> io::Result<()> {
        loop {
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                () = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
            }
            let paths = self.paths.clone();
            let predefined = self.predefined.clone();
            match tokio::task::spawn_blocking(move || Self::read(&paths, &predefined)).await {
                Ok(Ok(entries)) => *self.current.write().unwrap() = entries,
                Ok(Err(error)) => tracing::debug!(%error, "hosts reload failed"),
                Err(error) => tracing::debug!(%error, "hosts reload task ended"),
            }
        }
    }

    fn read(
        paths: &[PathBuf],
        predefined: &HashMap<String, Vec<IpAddr>>,
    ) -> io::Result<HostEntries> {
        let mut entries = HostEntries::new();
        for file in paths.iter().rev() {
            let content = match std::fs::read_to_string(file) {
                Ok(content) => content,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let mut file_entries = HostEntries::new();
            for line in content.lines() {
                let mut fields = line
                    .split('#')
                    .next()
                    .unwrap_or_default()
                    .split_whitespace();
                let Some(address) = fields.next().and_then(|field| field.parse::<IpAddr>().ok())
                else {
                    continue;
                };
                for host in fields {
                    let addresses = file_entries
                        .entry(host.trim_end_matches('.').to_ascii_lowercase())
                        .or_default();
                    if !addresses.contains(&address) {
                        addresses.push(address);
                    }
                }
            }
            entries.extend(file_entries);
        }
        entries.extend(predefined.iter().map(|(host, addresses)| {
            (
                host.trim_end_matches('.').to_ascii_lowercase(),
                addresses.clone(),
            )
        }));
        Ok(entries)
    }
}

async fn nameservers(own: Option<SocketAddr>) -> io::Result<Vec<SocketAddr>> {
    #[cfg(windows)]
    {
        let output = tokio::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-DnsClientServerAddress | Select-Object -ExpandProperty ServerAddresses",
            ])
            .output()
            .await?;
        if !output.status.success() {
            return Err(io::Error::other(
                "read Windows interface DNS server addresses",
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| dns_socket(line.trim()))
            .filter(|address| Some(*address) != own)
            .collect())
    }
    #[cfg(not(windows))]
    {
        let addresses = nameservers_from("/etc/resolv.conf", own).await?;
        #[cfg(target_os = "linux")]
        if addresses.is_empty() && own.is_some() {
            return nameservers_from("/run/systemd/resolve/resolv.conf", own).await;
        }
        Ok(addresses)
    }
}

#[cfg(windows)]
fn dns_socket(value: &str) -> Option<SocketAddr> {
    if let Some((ip, zone)) = value.split_once('%') {
        let ip = ip.parse().ok()?;
        Some(std::net::SocketAddrV6::new(ip, 53, 0, zone.parse().ok()?).into())
    } else {
        Some(SocketAddr::new(value.parse().ok()?, 53))
    }
}

#[cfg(not(windows))]
async fn nameservers_from(path: &str, own: Option<SocketAddr>) -> io::Result<Vec<SocketAddr>> {
    let config = tokio::fs::read_to_string(path).await?;
    Ok(config
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "nameserver").then_some(())?;
            let ip = words.next()?.parse::<IpAddr>().ok()?;
            let address = SocketAddr::new(ip, 53);
            (own != Some(address)).then_some(address)
        })
        .collect())
}

pub(in crate::runtime) async fn serve_resolved(
    config: ResolvedConfig,
    state: resolved::State,
    runtime: Arc<DnsRuntime>,
    outbounds: Arc<dyn NetworkContext>,
    shutdown: tokio::sync::watch::Receiver<()>,
) -> io::Result<()> {
    resolved::serve(config, state, runtime, outbounds, shutdown).await
}
