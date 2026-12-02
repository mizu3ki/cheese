use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{Arc, RwLock},
};

use crate::runtime::{DnsRuntime, NetworkContext, ResolvedConfig};

#[derive(Clone, Default)]
pub(in crate::runtime) struct State(Arc<RwLock<BTreeMap<i32, Link>>>);

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Endpoint {
    pub address: SocketAddr,
    port: u16,
    name: String,
    pub tls: bool,
}

impl Endpoint {
    #[cfg(any(target_os = "linux", test))]
    fn new(address: SocketAddr, port: u16, name: String) -> Self {
        Self {
            address,
            port,
            name,
            tls: false,
        }
    }

    pub fn server_name(&self) -> String {
        if self.name.is_empty() {
            self.address.ip().to_string()
        } else {
            self.name.clone()
        }
    }

    fn with_tls(mut self, enabled: bool) -> Self {
        self.tls = enabled;
        self.address.set_port(if self.port != 0 {
            self.port
        } else if enabled {
            853
        } else {
            53
        });
        self
    }
}

#[derive(Default, Hash)]
struct Link {
    servers: Vec<Endpoint>,
    domains: Vec<String>,
    default: Option<bool>,
    tls: bool,
}

impl State {
    pub(super) fn select(&self, name: &str, accept_default: bool) -> Vec<Endpoint> {
        let links = self.0.read().unwrap_or_else(|poison| poison.into_inner());
        let specificity = |link: &Link| {
            link.domains
                .iter()
                .filter(|domain| {
                    (domain.is_empty() && accept_default)
                        || name == *domain
                        || name
                            .strip_suffix(domain.as_str())
                            .is_some_and(|stem| stem.ends_with('.'))
                })
                .map(String::len)
                .max()
        };
        let longest = links
            .values()
            .filter(|link| !link.servers.is_empty())
            .filter_map(specificity)
            .max();
        links
            .values()
            .filter(|link| match longest {
                Some(longest) => specificity(link) == Some(longest),
                None => accept_default && link.default.unwrap_or(link.domains.is_empty()),
            })
            .flat_map(|link| {
                link.servers
                    .iter()
                    .cloned()
                    .map(|server| server.with_tls(link.tls))
            })
            .collect()
    }

    pub(super) fn prefers(&self, name: &str) -> bool {
        self.0.read().unwrap().values().any(|link| {
            link.domains
                .iter()
                .any(|domain| !domain.is_empty() && super::matches_domain(name, domain))
        })
    }

    pub(super) fn cache_environment(&self) -> u64 {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut hash = DefaultHasher::new();
        self.0.read().unwrap().hash(&mut hash);
        hash.finish()
    }

    #[cfg(any(target_os = "linux", test))]
    fn update(&self, index: i32, update: impl FnOnce(&mut Link)) {
        update(
            self.0
                .write()
                .unwrap_or_else(|poison| poison.into_inner())
                .entry(index)
                .or_default(),
        );
    }
}

#[cfg(target_os = "linux")]
mod query;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::net::IpAddr;
    use zbus::fdo;

    struct Manager(State, query::Resolver);

    fn address(family: i32, bytes: Vec<u8>) -> fdo::Result<IpAddr> {
        match family {
            2 => <[u8; 4]>::try_from(bytes)
                .ok()
                .map(|bytes| IpAddr::from(bytes)),
            10 => <[u8; 16]>::try_from(bytes)
                .ok()
                .map(|bytes| IpAddr::from(bytes)),
            _ => None,
        }
        .ok_or_else(|| fdo::Error::InvalidArgs("invalid DNS server address".into()))
    }

    fn endpoint(
        index: i32,
        family: i32,
        bytes: Vec<u8>,
        port: u16,
        name: String,
    ) -> fdo::Result<Endpoint> {
        let mut address = SocketAddr::new(address(family, bytes)?, port);
        if let SocketAddr::V6(address) = &mut address
            && address.ip().is_unicast_link_local()
        {
            address.set_scope_id(
                u32::try_from(index)
                    .map_err(|_| fdo::Error::InvalidArgs("invalid link index".into()))?,
            );
        }
        Ok(Endpoint::new(address, port, name))
    }

    #[zbus::interface(name = "org.freedesktop.resolve1.Manager")]
    impl Manager {
        #[zbus(name = "ResolveHostname", out_args("addresses", "canonical", "flags"))]
        async fn resolve_hostname(
            &self,
            index: i32,
            name: &str,
            family: i32,
            _flags: u64,
        ) -> fdo::Result<query::HostnameReply> {
            let addresses = self.1.addresses(index, name, family).await?;
            Ok((addresses, query::canonical(name), 0))
        }

        #[zbus(name = "ResolveAddress", out_args("names", "flags"))]
        async fn resolve_address(
            &self,
            index: i32,
            family: i32,
            bytes: Vec<u8>,
            _flags: u64,
        ) -> fdo::Result<(Vec<(i32, String)>, u64)> {
            self.1.reverse(index, address(family, bytes)?).await
        }

        #[zbus(name = "ResolveRecord", out_args("records", "flags"))]
        async fn resolve_record(
            &self,
            index: i32,
            name: &str,
            class: u16,
            kind: u16,
            _flags: u64,
        ) -> fdo::Result<query::RecordReply> {
            self.1.records(index, name, class, kind).await
        }

        #[zbus(
            name = "ResolveService",
            out_args("srv", "txt", "name", "type", "domain", "flags")
        )]
        async fn resolve_service(
            &self,
            index: i32,
            name: &str,
            kind: &str,
            domain: &str,
            family: i32,
            _flags: u64,
        ) -> fdo::Result<query::ServiceReply> {
            self.1.service(index, name, kind, domain, family).await
        }

        #[zbus(name = "FlushCaches")]
        async fn flush_caches(&self) {
            self.1.flush().await;
        }

        #[zbus(name = "ResetStatistics")]
        fn reset_statistics(&self) {}

        #[zbus(name = "ResetServerFeatures")]
        fn reset_server_features(&self) {}

        #[zbus(name = "SetLinkDNS")]
        fn set_dns(&self, index: i32, servers: Vec<(i32, Vec<u8>)>) -> fdo::Result<()> {
            let servers = servers
                .into_iter()
                .map(|(family, bytes)| endpoint(index, family, bytes, 0, String::new()))
                .collect::<fdo::Result<_>>()?;
            self.0.update(index, |link| link.servers = servers);
            Ok(())
        }

        #[zbus(name = "SetLinkDNSEx")]
        fn set_dns_ex(
            &self,
            index: i32,
            servers: Vec<(i32, Vec<u8>, u16, String)>,
        ) -> fdo::Result<()> {
            let servers = servers
                .into_iter()
                .map(|(family, bytes, port, name)| endpoint(index, family, bytes, port, name))
                .collect::<fdo::Result<_>>()?;
            self.0.update(index, |link| link.servers = servers);
            Ok(())
        }

        #[zbus(name = "SetLinkDomains")]
        fn set_domains(&self, index: i32, domains: Vec<(String, bool)>) {
            let domains = domains
                .into_iter()
                .map(|(domain, _)| {
                    domain
                        .trim_start_matches('~')
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                })
                .collect();
            self.0.update(index, |link| link.domains = domains);
        }

        #[zbus(name = "SetLinkDefaultRoute")]
        fn set_default(&self, index: i32, enabled: bool) {
            self.0.update(index, |link| link.default = Some(enabled));
        }

        #[zbus(name = "SetLinkLLMNR")]
        fn set_llmnr(&self, _index: i32, _mode: String) {}

        #[zbus(name = "SetLinkMulticastDNS")]
        fn set_multicast_dns(&self, _index: i32, _mode: String) {}

        #[zbus(name = "SetLinkDNSSEC")]
        fn set_dnssec(&self, _index: i32, _mode: String) {}

        #[zbus(name = "SetLinkDNSOverTLS")]
        fn set_dns_over_tls(&self, index: i32, mode: String) {
            match mode.as_str() {
                "yes" => self.0.update(index, |link| link.tls = true),
                "" | "no" | "opportunistic" => self.0.update(index, |link| link.tls = false),
                _ => {}
            }
        }

        #[zbus(name = "SetLinkDNSSECNegativeTrustAnchors")]
        fn set_trust_anchors(&self, _index: i32, _domains: Vec<String>) {}

        #[zbus(name = "RevertLink")]
        fn revert(&self, index: i32) {
            self.0
                .0
                .write()
                .unwrap_or_else(|poison| poison.into_inner())
                .remove(&index);
        }
    }

    pub(super) async fn serve(
        config: ResolvedConfig,
        state: State,
        runtime: Arc<DnsRuntime>,
        outbounds: Arc<dyn NetworkContext>,
        mut shutdown: tokio::sync::watch::Receiver<()>,
    ) -> io::Result<()> {
        use cheese_transport::dns::{Listener, Protocol};
        let listener = Listener::bind(
            config.address,
            &[Protocol::Tcp, Protocol::Udp],
            None,
            "/dns-query".into(),
        )
        .await?;
        let _bus = zbus::connection::Builder::system()
            .map_err(io::Error::other)?
            .name("org.freedesktop.resolve1")
            .map_err(io::Error::other)?
            .serve_at(
                "/org/freedesktop/resolve1",
                Manager(
                    state,
                    query::Resolver::new(runtime.clone(), outbounds.clone(), config.tag.clone()),
                ),
            )
            .map_err(io::Error::other)?
            .build()
            .await
            .map_err(io::Error::other)?;
        tracing::info!(service = "resolved", tag = %config.tag, listen = %listener.local_addr(), "DNS service started");
        listener
            .serve(
                move |peer, protocol, packet| {
                    let outbounds = outbounds.clone();
                    let tag = config.tag.clone();
                    let runtime = runtime.clone();
                    async move {
                        let udp = protocol == Protocol::Udp;
                        let context = cheese_rules::MatchContext {
                            inbound: Some(&tag),
                            source_ip: Some(peer.ip()),
                            source_port: peer.port(),
                            network: Some(if udp {
                                cheese_rules::Network::Udp
                            } else {
                                cheese_rules::Network::Tcp
                            }),
                            protocol: Some("dns"),
                            ..Default::default()
                        };
                        crate::runtime::answer_wire(
                            Some(&runtime),
                            outbounds.as_ref(),
                            &packet,
                            &context,
                            udp,
                        )
                        .await
                    }
                },
                async move {
                    let _ = shutdown.changed().await;
                },
            )
            .await
    }
}

pub(super) async fn serve(
    config: ResolvedConfig,
    state: State,
    runtime: Arc<DnsRuntime>,
    outbounds: Arc<dyn NetworkContext>,
    shutdown: tokio::sync::watch::Receiver<()>,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::serve(config, state, runtime, outbounds, shutdown).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config.address, state, runtime, outbounds, shutdown);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "resolved service requires Linux",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_longest_matching_link_suffix_and_optional_default() {
        let state = State::default();
        let fallback = Endpoint::new(([192, 0, 2, 1], 0).into(), 0, String::new());
        let internal = Endpoint::new(([192, 0, 2, 2], 0).into(), 0, String::new());
        let more_specific = Endpoint::new(([192, 0, 2, 3], 0).into(), 0, "office.test".into());
        state.update(1, |link| {
            link.servers.push(fallback.clone());
            link.default = Some(true);
        });
        state.update(2, |link| {
            link.servers.push(internal.clone());
            link.domains.push("internal.test".into());
        });
        state.update(3, |link| {
            link.servers.push(more_specific.clone());
            link.tls = true;
            link.domains.push("office.internal.test".into());
        });
        assert_eq!(
            state.select("api.office.internal.test", false),
            vec![more_specific.with_tls(true)]
        );
        assert_eq!(
            state.select("api.internal.test", false),
            vec![internal.with_tls(false)]
        );
        assert!(state.select("notinternal.test", false).is_empty());
        assert_eq!(
            state.select("other.test", true),
            vec![fallback.with_tls(false)]
        );
    }
}
