//! DNS upstreams, cache management and platform listeners.

mod settings;
pub use settings::{
    CacheFile, DnsServer, DomainResolverConfig, RemoteDns, ResolvedConfig, SecureFactory, Settings,
};

use cheese_transport::{
    stream::{DialOptions, Open, StreamDialer},
    tcp::{Destination, Session},
    udp::DatagramPath,
};

/// Dialing operations supplied by the application's outbound graph.
pub trait NetworkContext: Send + Sync {
    /// Returns the current policy mode, when provided by the host.
    fn clash_mode(&self) -> Option<Arc<str>> {
        None
    }

    /// Returns an owned network handle for use by concurrent upstream exchanges.
    fn share(&self) -> Arc<dyn NetworkContext>;

    /// Verifies that a configured outbound supports the requested network.
    fn require_network(&self, index: usize, network: cheese_rules::Network) -> io::Result<()>;

    /// Returns the application's direct stream dialer.
    fn direct(&self) -> Arc<dyn StreamDialer>;

    /// Opens a direct TCP socket using the default DNS timeout.
    fn open_dns_socket<'a>(&'a self, target: &'a Destination) -> Open<'a, Session>;

    /// Opens a detoured TCP socket using the default DNS timeout.
    fn connect_tcp<'a>(&'a self, index: usize, target: &'a Destination) -> Open<'a, Session>;

    /// Opens a detoured stream with the specified deadlines.
    fn open_stream<'a>(
        &'a self,
        index: usize,
        target: &'a Destination,
        options: DialOptions,
    ) -> Open<'a, Session>;

    /// Opens a detoured datagram path with the specified deadlines.
    fn open_datagram<'a>(
        &'a self,
        index: usize,
        target: &'a Destination,
        options: DialOptions,
    ) -> Open<'a, DatagramPath>;
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

mod cache_config;
mod mapping;
mod platform;
mod server;

use std::{io, net::IpAddr};

use crate::{ExchangeOptions, Message, Resolver, ResponseCache, Strategy};

use mapping::{FakeIp, Reverse};
use server::Server;
use std::sync::{Arc, RwLock};

tokio::task_local! { static DNS_PATH: Vec<String>; }

/// Executes DNS rules, owns configured upstreams and manages their cache lifecycle.
pub struct DnsRuntime {
    policy: RwLock<Arc<crate::Policy>>,
    servers: Vec<(String, Server)>,
    strategy: Strategy,
    final_server: Option<String>,
    default_resolver: Option<DomainResolverConfig>,
    fake_ip: Option<Arc<FakeIp>>,
    reverse: Option<Reverse>,
    cache: Option<ResponseCache>,
    rejected: Option<crate::RejectedCache>,
    exchange: ExchangeOptions,
    platform: platform::Registry,
    neighbors: Arc<platform::Neighbors>,
    fallback_local: Arc<platform::Local>,
}

impl DnsRuntime {
    /// Prepares the upstreams, policy and caches.
    pub fn new(
        config: Settings<'_>,
        clock: Option<Arc<dyn cheese_tls::TimeProvider>>,
        rules: cheese_rules::RuleProgram,
    ) -> io::Result<Self> {
        let platform = platform::Registry::new(config.services)?;
        let neighbors = Arc::new(platform::Neighbors::new(config.dhcp_lease_files));
        let servers = config
            .servers
            .iter()
            .map(|(tag, server)| {
                Ok((
                    tag.clone(),
                    Server::from_config(
                        server,
                        clock.clone(),
                        &platform,
                        config.cache_file,
                        &neighbors,
                    )?,
                ))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let mut fake_ips = servers.iter().filter_map(|(_, server)| match server {
            Server::FakeIp(store) => Some(store.clone()),
            _ => None,
        });
        let fake_ip = fake_ips.next();
        if fake_ips.next().is_some() {
            return Err(invalid("only one FakeIP DNS server is supported"));
        }
        let fallback_local = Arc::new(platform::Local::new(
            false,
            Vec::new(),
            neighbors.clone(),
            None,
            platform.service().map(|(config, _)| config.address),
        ));
        let rejected = cache_config::open_rejected(&config)?;
        let runtime = Self {
            policy: RwLock::new(Arc::new(
                crate::Policy::new(rules).with_rejected_cache(rejected.clone()),
            )),
            servers,
            strategy: config.strategy,
            final_server: config.final_server.map(str::to_owned),
            default_resolver: config.default_resolver.cloned(),
            fake_ip,
            reverse: config.reverse_mapping.then(Reverse::default),
            cache: cache_config::open(&config)?,
            rejected,
            exchange: config.exchange,
            platform,
            neighbors,
            fallback_local,
        };
        if let Some(resolver) = &runtime.default_resolver {
            runtime.validate_tag(&resolver.server)?;
        }
        if runtime.is_fake_ip(runtime.final_server.as_deref()) {
            return Err(invalid("default DNS server cannot be FakeIP"));
        }
        if let Some(tag) = &runtime.final_server {
            runtime.validate_tag(tag)?;
        }
        Ok(runtime)
    }

    /// Replaces the DNS rule program for subsequent queries.
    pub fn replace_rules(&self, rules: cheese_rules::RuleProgram) {
        *self.policy.write().unwrap() =
            Arc::new(crate::Policy::new(rules).with_rejected_cache(self.rejected.clone()));
    }

    /// Drains pending writes to the response cache.
    pub async fn shutdown(&self) {
        if let Some(cache) = &self.cache {
            cache.shutdown().await;
        }
    }

    /// Clears DNS response and rejection caches for this runtime.
    pub async fn clear_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.clear().await;
        }
        if let Some(rejected) = &self.rejected {
            rejected.clear().await;
        }
    }

    /// Resets FakeIP allocation and removes persisted mappings for its pools.
    pub async fn clear_fake_ip(&self) -> io::Result<()> {
        if let Some(store) = &self.fake_ip {
            let store = store.clone();
            tokio::task::spawn_blocking(move || store.clear())
                .await
                .map_err(io::Error::other)??;
        }
        Ok(())
    }

    /// Starts DHCP discovery and the configured platform DNS service.
    pub fn start_platform(
        self: &Arc<Self>,
        network: Arc<dyn NetworkContext>,
        tasks: &mut tokio::task::JoinSet<io::Result<()>>,
        shutdown: tokio::sync::watch::Receiver<()>,
    ) {
        for (_, server) in &self.servers {
            if let Server::Platform(server) = server {
                server.start(tasks, shutdown.clone());
            }
        }
        if let Some((config, state)) = self.platform.service() {
            tasks.spawn(platform::serve_resolved(
                config,
                state,
                self.clone(),
                network,
                shutdown,
            ));
        }
    }

    fn server(
        self: &Arc<Self>,
        outbounds: &dyn NetworkContext,
        tag: Option<&str>,
    ) -> io::Result<Resolver> {
        let tag = tag.or(self.final_server.as_deref());
        let selected = match tag {
            Some(tag) => self.servers.iter().find(|(key, _)| key == tag),
            None => self.servers.first(),
        };
        let Some((selected_tag, transport)) = selected else {
            if let Some(tag) = tag
                && !(self.servers.is_empty() && tag == "local")
            {
                tracing::debug!(upstream = tag, "DNS upstream unavailable");
                return Err(invalid(format!("DNS server not found: {tag:?}")));
            }
            return Ok(self.system_resolver(outbounds));
        };
        tracing::debug!(
            upstream = selected_tag,
            transport = transport.kind(),
            "DNS upstream selected"
        );
        let mut path = DNS_PATH.try_with(Clone::clone).unwrap_or_default();
        if path.contains(selected_tag) {
            path.push(selected_tag.clone());
            return Err(invalid(format!(
                "cyclic DNS resolution: {}",
                path.join(" -> ")
            )));
        }
        path.push(selected_tag.clone());
        let cacheable = !matches!(transport, Server::FakeIp(_));
        let cache_tag = match transport {
            Server::Platform(transport) => transport
                .cache_environment()
                .map(|environment| format!("{selected_tag}\0{environment:016x}")),
            _ => None,
        };
        let zero_id = transport.zero_id();
        let transport = transport.clone();
        let coalesce = path.len() == 1;
        let runtime = self.clone();
        let outbounds = outbounds.share();
        let resolver = Resolver::with_exchange_deadline(move |query, deadline| {
            let outbounds = outbounds.clone();
            let transport = transport.clone();
            let runtime = runtime.clone();
            let path = path.clone();
            Box::pin(DNS_PATH.scope(path, async move {
                transport
                    .exchange(&runtime, outbounds.as_ref(), &query, deadline)
                    .await
            }))
        });
        let resolver = if zero_id {
            resolver.with_zero_id()
        } else {
            resolver
        };
        Ok(if cacheable {
            self.cached(
                resolver,
                cache_tag.as_deref().unwrap_or(selected_tag),
                coalesce,
            )
        } else {
            resolver.with_options(self.exchange)
        })
    }

    fn system_resolver(&self, outbounds: &dyn NetworkContext) -> Resolver {
        tracing::debug!(
            upstream = "local",
            transport = "local",
            "DNS upstream selected"
        );
        let local = self.fallback_local.clone();
        let outbounds = outbounds.share();
        let resolver = Resolver::with_exchange_deadline(move |query, deadline| {
            let local = local.clone();
            let outbounds = outbounds.clone();
            Box::pin(async move {
                local
                    .exchange(&query, deadline, Some(outbounds.as_ref()))
                    .await
            })
        });
        self.cached(
            resolver,
            "local",
            DNS_PATH.try_with(Vec::is_empty).unwrap_or(true),
        )
    }

    /// Captures system nameservers before installing DNS on a TUN interface.
    pub async fn preserve_system_path(&self, socket: Arc<cheese_transport::socket::Options>) {
        if self.servers.is_empty() {
            self.fallback_local.preserve(socket).await;
        } else {
            for (_, server) in &self.servers {
                if let Server::Local(local) = server {
                    local.preserve(socket.clone()).await;
                }
            }
        }
    }

    fn cached(&self, resolver: Resolver, tag: &str, coalesce: bool) -> Resolver {
        let resolver = resolver.with_options(self.exchange);
        match &self.cache {
            Some(cache) => resolver.with_cache(cache.clone(), tag, coalesce),
            None => resolver,
        }
    }

    fn is_fake_ip(&self, tag: Option<&str>) -> bool {
        let server = match tag.or(self.final_server.as_deref()) {
            Some(tag) => self.servers.iter().find(|(name, _)| name == tag),
            None => self.servers.first(),
        };
        matches!(server, Some((_, Server::FakeIp(_))))
    }

    /// Maps a synthetic address to its allocated name.
    pub fn fake_domain(&self, ip: IpAddr) -> io::Result<Option<String>> {
        match &self.fake_ip {
            Some(fake_ip) => match fake_ip.domain(ip) {
                Ok(Some(domain)) => {
                    tracing::debug!(%ip, domain, "FakeIP destination mapped");
                    Ok(Some(domain))
                }
                outcome => outcome.inspect_err(|error| {
                    tracing::debug!(%ip, %error, "FakeIP destination lookup failed");
                }),
            },
            None => Ok(None),
        }
    }

    /// Looks up a name learned from a previous DNS response.
    pub fn reverse_domain(&self, ip: IpAddr) -> Option<String> {
        let domain = self.reverse.as_ref()?.domain(ip)?;
        tracing::debug!(%ip, domain, "DNS reverse mapping matched");
        Some(domain)
    }

    /// Binds configured detour tags to outbound indices and validates bootstrap resolvers.
    pub fn bind_detours(
        &mut self,
        tags: &std::collections::HashMap<&str, usize>,
    ) -> io::Result<()> {
        for (_, server) in &self.servers {
            if let Server::Remote(server) = server
                && let Some(bootstrap) = &server.bootstrap
            {
                self.validate_tag(&bootstrap.server)?;
            }
        }
        for (name, server) in &mut self.servers {
            match server {
                Server::Platform(server) => server.bind_detour(name, tags)?,
                Server::Local(server) => server.bind_detour(name, tags)?,
                _ => {}
            }
            if let Server::Remote(remote) = server {
                remote.outbound = remote
                    .detour
                    .as_deref()
                    .map(|tag| {
                        tags.get(tag).copied().ok_or_else(|| {
                            invalid(format!("DNS server {name:?}: outbound {tag:?} not found"))
                        })
                    })
                    .transpose()?;
            }
        }
        Ok(())
    }

    /// Checks the TCP and UDP capabilities required by upstream detours.
    pub fn validate_networks(&self, outbounds: &dyn NetworkContext) -> io::Result<()> {
        for (tag, server) in &self.servers {
            match server {
                Server::Platform(server) => server.validate_networks(outbounds)?,
                Server::Local(server) => server.validate_networks(outbounds)?,
                _ => {}
            }
            if let Server::Remote(server) = server
                && let Some(index) = server.outbound
            {
                use cheese_rules::Network;
                let check = |network| {
                    outbounds
                        .require_network(index, network)
                        .map_err(|e| invalid(format!("DNS server {tag:?}.detour: {e}")))
                };
                check(if server.protocol.datagram() {
                    Network::Udp
                } else {
                    Network::Tcp
                })?;
                if server.protocol == cheese_transport::dns::Protocol::Udp {
                    check(Network::Tcp)?;
                }
            }
        }
        Ok(())
    }

    /// Checks that the named upstream is available.
    pub fn validate_tag(&self, tag: &str) -> io::Result<()> {
        if (self.servers.is_empty() && tag == "local")
            || self.servers.iter().any(|(name, _)| name == tag)
        {
            Ok(())
        } else {
            Err(invalid(format!("DNS server not found: {tag:?}")))
        }
    }

    async fn preferred<'a>(&'a self, host: &str, existing: &[&'a str]) -> Vec<&'a str> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut tags = existing.to_vec();
        for (tag, server) in &self.servers {
            if server.prefers(&host).await && !tags.contains(&tag.as_str()) {
                tags.push(tag);
            }
        }
        tags
    }

    /// Looks up addresses for an outbound connection using its resolver policy.
    pub async fn lookup_dial(
        self: &Arc<Self>,
        outbounds: &dyn NetworkContext,
        host: &str,
        resolver: Option<&DomainResolverConfig>,
        context: &cheese_rules::MatchContext<'_>,
    ) -> io::Result<Vec<IpAddr>> {
        if let Some(resolver) = resolver.or(self.default_resolver.as_ref()) {
            return self
                .lookup(
                    outbounds,
                    host,
                    Some(&resolver.server),
                    resolver.strategy,
                    context,
                    resolver.exchange,
                )
                .await;
        }
        if self.servers.len() == 1
            && context.clash_mode.is_none()
            && outbounds.clash_mode().is_none()
        {
            return self
                .server(outbounds, None)?
                .lookup_host(host, self.strategy)
                .await;
        }
        self.lookup(
            outbounds,
            host,
            None,
            None,
            context,
            ExchangeOptions::default(),
        )
        .await
    }

    /// Looks up a hostname using an explicit upstream or the DNS rules.
    pub async fn lookup(
        self: &Arc<Self>,
        outbounds: &dyn NetworkContext,
        host: &str,
        tag: Option<&str>,
        strategy: Option<Strategy>,
        context: &cheese_rules::MatchContext<'_>,
        options: ExchangeOptions,
    ) -> io::Result<Vec<IpAddr>> {
        let strategy = strategy.unwrap_or(self.strategy);
        if tag.is_some() {
            if self.is_fake_ip(tag) {
                return Err(invalid("a dial resolver cannot use FakeIP"));
            }
            self.server(outbounds, tag)?
                .with_options(options)
                .lookup_host(host, strategy)
                .await
        } else {
            let policy = self.policy.read().unwrap().clone();
            let preferred = self.preferred(host, context.preferred_by).await;
            let mode = outbounds.clash_mode();
            let context = cheese_rules::MatchContext {
                clash_mode: context.clash_mode.or(mode.as_deref()),
                preferred_by: &preferred,
                ..context.clone()
            };
            policy
                .lookup_host_filtered(
                    host,
                    strategy,
                    &context,
                    |tag| {
                        self.server(outbounds, tag)
                            .map(|resolver| resolver.with_options(options))
                    },
                    |action| {
                        !matches!(
                            action.kind(),
                            cheese_rules::ActionKind::Route | cheese_rules::ActionKind::Evaluate
                        ) || !self.is_fake_ip(action.parameters().server.as_deref())
                    },
                )
                .await
        }
    }

    /// Looks up the source hostname and link-layer address using the local neighbor cache.
    pub async fn neighbor(&self, ip: std::net::IpAddr) -> (Option<String>, Option<String>) {
        let peer = self.neighbors.peer(ip).await;
        (peer.name, peer.mac)
    }

    /// Applies the DNS rules and exchanges a query with the selected upstream.
    pub async fn exchange(
        self: &Arc<Self>,
        outbounds: &dyn NetworkContext,
        query: &Message,
        context: &cheese_rules::MatchContext<'_>,
    ) -> io::Result<Message> {
        self.exchange_request(outbounds, query, context, true).await
    }

    async fn exchange_request(
        self: &Arc<Self>,
        outbounds: &dyn NetworkContext,
        query: &Message,
        context: &cheese_rules::MatchContext<'_>,
        remember: bool,
    ) -> io::Result<Message> {
        let policy = self.policy.read().unwrap().clone();
        let name = platform::name(query);
        let preferred = self.preferred(&name, context.preferred_by).await;
        let peer = match context.source_ip {
            Some(ip) => self.neighbors.peer(ip).await,
            None => Default::default(),
        };
        let mode = outbounds.clash_mode();
        let context = cheese_rules::MatchContext {
            clash_mode: context.clash_mode.or(mode.as_deref()),
            preferred_by: &preferred,
            source_hostname: context.source_hostname.or(peer.name.as_deref()),
            source_mac_address: context.source_mac_address.or(peer.mac.as_deref()),
            ..context.clone()
        };
        let response = policy
            .exchange(query, &context, &|tag| self.server(outbounds, tag))
            .await?;
        if remember && let Some(reverse) = &self.reverse {
            let contains_fake_ip = response
                .answers
                .iter()
                .filter_map(|record| record.data.ip_addr())
                .any(|ip| !matches!(self.fake_domain(ip), Ok(None)));
            if !contains_fake_ip {
                reverse.remember(&response);
            }
        }
        Ok(response)
    }
}

/// Runs a management DNS query without storing its answer in the reverse map.
pub async fn diagnostic_exchange(
    runtime: Option<&Arc<DnsRuntime>>,
    network: &dyn NetworkContext,
    query: &Message,
) -> io::Result<Message> {
    match runtime {
        Some(runtime) => {
            runtime
                .exchange_request(
                    network,
                    query,
                    &cheese_rules::MatchContext::default(),
                    false,
                )
                .await
        }
        None => server::local_resolver().exchange(query).await,
    }
}

/// Parses, exchanges and encodes one DNS request for a stream or datagram listener.
///
/// With no DNS runtime configured, requests use the system resolver.
pub async fn answer_wire(
    runtime: Option<&Arc<DnsRuntime>>,
    network: &dyn NetworkContext,
    packet: &[u8],
    context: &cheese_rules::MatchContext<'_>,
    datagram: bool,
) -> cheese_transport::dns::Reply {
    use crate::{Message, ResponseCode};
    use cheese_transport::dns::Reply;
    let Ok(query) = Message::from_vec(packet) else {
        return Reply::Drop;
    };
    let response = if !crate::is_query(&query) {
        platform::response(&query, ResponseCode::FormErr)
    } else {
        let answer = match runtime {
            Some(runtime) => runtime.exchange(network, &query, context).await,
            None => server::local_resolver().exchange(&query).await,
        };
        match answer {
            Ok(answer) => answer,
            Err(error)
                if error
                    .get_ref()
                    .is_some_and(|error| error.is::<crate::QueryDropped>()) =>
            {
                return Reply::Drop;
            }
            Err(error) => {
                tracing::debug!(%error, "DNS query failed");
                platform::response(&query, ResponseCode::ServFail)
            }
        }
    };
    let wire = if datagram {
        crate::udp_response(&query, response)
    } else {
        response.to_vec().map_err(io::Error::other)
    };
    wire.map_or(Reply::Drop, Reply::Message)
}
