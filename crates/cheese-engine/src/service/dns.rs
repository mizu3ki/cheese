mod cache_config;
mod mapping;
mod platform;
pub(super) use platform::serve_resolved;
mod server;

use std::{io, net::IpAddr};

use cheese_dns::{ExchangeOptions, Message, Resolver, ResponseCache, Strategy};

use super::{invalid, outbound::Outbounds};
use mapping::{FakeIp, Reverse};
use server::Server;
pub(super) use server::local_resolver;
use std::sync::{Arc, RwLock};

use crate::config::DomainResolverConfig;

tokio::task_local! { static DNS_PATH: Vec<String>; }

pub(super) struct DnsRuntime {
    policy: RwLock<Arc<cheese_dns::Policy>>,
    servers: Vec<(String, Server)>,
    strategy: Strategy,
    final_server: Option<String>,
    default_resolver: Option<DomainResolverConfig>,
    fake_ip: Option<Arc<FakeIp>>,
    reverse: Option<Reverse>,
    cache: Option<ResponseCache>,
    rejected: Option<cheese_dns::RejectedCache>,
    exchange: ExchangeOptions,
    platform: platform::Registry,
    neighbors: Arc<platform::Neighbors>,
}

impl DnsRuntime {
    pub fn new(
        config: &crate::config::Config,
        clock: Option<Arc<dyn cheese_tls::TimeProvider>>,
        bootstrap: bool,
    ) -> io::Result<Self> {
        let platform = platform::Registry::new(config)?;
        let options = config.dns();
        let neighbors = Arc::new(platform::Neighbors::new(config.dhcp_lease_files()));
        let servers = options
            .servers
            .iter()
            .map(|(tag, server)| {
                Ok((
                    tag.clone(),
                    Server::from_config(
                        server,
                        clock.clone(),
                        &platform,
                        config.cache_file(),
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
        use cheese_rules::{RuleKind, RuleProgram};
        let rules = if bootstrap {
            RuleProgram::from_rules(&Default::default(), &Default::default(), RuleKind::Dns, &[])
        } else {
            config.compile_rules(RuleKind::Dns)
        }
        .map_err(invalid)?;
        let rejected = cache_config::open_rejected(config)?;
        let runtime = Self {
            policy: RwLock::new(Arc::new(
                cheese_dns::Policy::new(rules).with_rejected_cache(rejected.clone()),
            )),
            servers,
            strategy: options.strategy,
            final_server: options.rules.final_tag().map(str::to_owned),
            default_resolver: config.default_domain_resolver().cloned(),
            fake_ip,
            reverse: options.reverse_mapping.then(Reverse::default),
            cache: cache_config::open(config)?,
            rejected,
            exchange: options.exchange,
            platform,
            neighbors,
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

    pub(super) fn replace_rules(&self, rules: cheese_rules::RuleProgram) {
        *self.policy.write().unwrap() =
            Arc::new(cheese_dns::Policy::new(rules).with_rejected_cache(self.rejected.clone()));
    }

    pub(super) async fn shutdown(&self) {
        if let Some(cache) = &self.cache {
            cache.shutdown().await;
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn clear_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.clear().await;
        }
        if let Some(rejected) = &self.rejected {
            rejected.clear().await;
        }
    }

    pub(super) fn start_platform(
        &self,
        tasks: &mut tokio::task::JoinSet<io::Result<()>>,
        shutdown: &tokio::sync::watch::Receiver<()>,
    ) {
        for (_, server) in &self.servers {
            if let Server::Platform(server) = server {
                server.start(tasks, shutdown.clone());
            }
        }
    }

    pub(super) fn resolved_service(
        &self,
    ) -> Option<(crate::config::ResolvedConfig, platform::ResolvedState)> {
        self.platform.service()
    }

    fn server(&self, outbounds: &Outbounds, tag: Option<&str>) -> io::Result<Resolver> {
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
            tracing::debug!(
                upstream = "local",
                transport = "local",
                "DNS upstream selected"
            );
            let local = Arc::new(platform::Local::new(
                false,
                Vec::new(),
                self.neighbors.clone(),
                None,
                self.platform.service().map(|(config, _)| config.address),
            ));
            return Ok(self.cached(
                local.resolver(),
                "local",
                DNS_PATH.try_with(Vec::is_empty).unwrap_or(true),
            ));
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
        let outbounds = outbounds.clone();
        let resolver = Resolver::with_exchange_deadline(move |query, deadline| {
            let outbounds = outbounds.clone();
            let transport = transport.clone();
            let path = path.clone();
            Box::pin(DNS_PATH.scope(path, async move {
                transport.exchange(&outbounds, &query, deadline).await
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

    pub fn reverse_domain(&self, ip: IpAddr) -> Option<String> {
        let domain = self.reverse.as_ref()?.domain(ip)?;
        tracing::debug!(%ip, domain, "DNS reverse mapping matched");
        Some(domain)
    }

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

    pub(super) fn validate_networks(&self, outbounds: &Outbounds) -> io::Result<()> {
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

    pub async fn lookup_dial(
        &self,
        outbounds: &Outbounds,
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
        if self.servers.len() == 1 {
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

    pub async fn lookup(
        &self,
        outbounds: &Outbounds,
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
            let context = cheese_rules::MatchContext {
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

    pub async fn exchange(
        &self,
        outbounds: &Outbounds,
        query: &Message,
        context: &cheese_rules::MatchContext<'_>,
    ) -> io::Result<Message> {
        let policy = self.policy.read().unwrap().clone();
        let name = platform::name(query);
        let preferred = self.preferred(&name, context.preferred_by).await;
        let peer = match context.source_ip {
            Some(ip) => self.neighbors.peer(ip).await,
            None => Default::default(),
        };
        let context = cheese_rules::MatchContext {
            preferred_by: &preferred,
            source_hostname: context.source_hostname.or(peer.name.as_deref()),
            source_mac_address: context.source_mac_address.or(peer.mac.as_deref()),
            ..context.clone()
        };
        let response = policy
            .exchange(query, &context, &|tag| self.server(outbounds, tag))
            .await?;
        if let Some(reverse) = &self.reverse {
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
