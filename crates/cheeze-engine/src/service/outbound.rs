use std::{
    borrow::Cow,
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use cheeze_dns::ExchangeOptions;
use cheeze_rules::MatchContext;
use cheeze_tls::{Client, TimeProvider};
use cheeze_transport::{
    http, hysteria2, socks5,
    stream::{DialOptions, Open, StreamDialer, TlsDialer},
    tcp::{Destination, Dialer, Session},
    trojan, udp,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::lookup_host,
    time::timeout,
};

use crate::config::{
    Config, DomainResolverConfig, DomainStrategy, OutboundConfig, OutboundKind, Socks5Network,
};

use super::{dns::DnsRuntime, invalid};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(super) struct Outbounds(Arc<Graph>);
struct Graph {
    entries: Vec<Outbound>,
    dns: Option<DnsRuntime>,
    direct: Arc<dyn StreamDialer>,
}

mod graph;
use graph::Outbound;

fn hysteria_client_options(
    server: &Destination,
    options: &crate::config::Hysteria2Outbound,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<hysteria2::ClientOptions> {
    let name = tls_name(options.tls.server_name.as_deref(), server);
    let mut tls = cheeze_tls::client_config_with_verification(
        options.tls.certificate.as_ref().map(|pem| pem.as_pem()),
        clock,
        options.tls.insecure,
        options.tls.pins.clone(),
    )?;
    tls.enable_sni = !options.tls.disable_sni;
    Ok(hysteria2::ClientOptions {
        tls,
        server_name: name.into_owned(),
        password: options.password.clone(),
        bandwidth: options.bandwidth,
        quic: options.quic.clone(),
        obfs: options.obfs.clone(),
        hopping: options.hopping.clone(),
    })
}
fn http_tls(
    server: &Destination,
    tls: Option<crate::config::OutboundTlsConfig>,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<Option<Client>> {
    tls.map(|tls| {
        http::client_tls_with_time(
            &tls_name(tls.server_name.as_deref(), server),
            tls.certificate_path.as_deref(),
            clock,
        )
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
            let name = tls_name(tls.server_name.as_deref(), server);
            let mut config = cheeze_tls::client_config_with_versions(
                tls.certificate.as_ref().map(|pem| pem.as_pem()),
                clock,
                tls.insecure,
                tls.pins.clone(),
                tls.versions,
            )?;
            config.enable_sni = !tls.disable_sni;
            config.alpn_protocols.clone_from(&tls.alpn);
            Client::new(config, &name)
        })
        .transpose()
}
fn tls_name<'a>(name: Option<&'a str>, server: &'a Destination) -> Cow<'a, str> {
    match (name, server) {
        (Some(name), _) => Cow::Borrowed(name),
        (None, Destination::Ip(address)) => Cow::Owned(address.ip().to_string()),
        (None, Destination::Domain(host, _)) => Cow::Borrowed(host),
    }
}

impl Outbounds {
    pub fn new(configs: Vec<OutboundConfig>, config: Option<&Config>) -> io::Result<Self> {
        Self::with_dialer(
            configs,
            config,
            None,
            Arc::new(cheeze_transport::tcp::SystemDialer),
        )
    }

    pub fn with_dialer<D: Dialer + 'static>(
        mut configs: Vec<OutboundConfig>,
        config: Option<&Config>,
        clock: Option<Arc<dyn TimeProvider>>,
        dialer: Arc<D>,
    ) -> io::Result<Self> {
        let mut dns = config.map(DnsRuntime::new).transpose()?;
        if configs.is_empty() {
            configs.push(OutboundConfig {
                tag: "direct".into(),
                kind: OutboundKind::Direct,
                detour: None,
                domain_resolver: None,
            });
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
        let detours = configs
            .iter()
            .enumerate()
            .map(|(index, outbound)| {
                let Some(tag) = outbound.detour.as_deref() else {
                    return Ok(None);
                };
                if matches!(outbound.kind, OutboundKind::Direct) {
                    return Err(invalid(format!(
                        "outbounds[{index}].detour: direct cannot use a detour"
                    )));
                }
                tags.get(tag).copied().map(Some).ok_or_else(|| {
                    invalid(format!(
                        "outbounds[{index}].detour: outbound {tag:?} not found"
                    ))
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let order = dependency_order(&configs, &detours)?;
        if let Some(runtime) = &mut dns {
            runtime.bind_detours(&tags)?;
        }
        graph::assemble(configs, &detours, order, dialer, dns, clock)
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
        network: cheeze_rules::Network,
    ) -> io::Result<()> {
        let hop = &self.0.entries[index];
        match network {
            cheeze_rules::Network::Tcp => hop.stream().map(drop),
            cheeze_rules::Network::Udp => hop.datagram().map(drop),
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
        hop.datagram()?
            .open_datagram(target, opts)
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

    pub async fn exchange_dns(
        &self,
        packet: &[u8],
        context: &MatchContext<'_>,
    ) -> io::Result<Vec<u8>> {
        let query = cheeze_dns::Message::from_vec(packet).map_err(io::Error::other)?;
        if !cheeze_dns::is_query(&query) {
            return Err(invalid("expected one DNS question"));
        }
        let response = if let Some(dns) = &self.0.dns {
            dns.exchange(self, &query, context).await?
        } else {
            super::dns::local_resolver().exchange(&query).await?
        };
        response.to_vec().map_err(io::Error::other)
    }

    pub fn dns_stream(
        &self,
        inbound: &str,
        peer: SocketAddr,
        auth_user: Option<String>,
    ) -> Session {
        let outbounds = self.clone();
        let inbound = inbound.to_owned();
        super::session::bridge(|mut dns| async move {
            let context = MatchContext {
                inbound: Some(&inbound),
                source_ip: Some(peer.ip()),
                source_port: peer.port(),
                auth_user: auth_user.as_deref(),
                network: Some(cheeze_rules::Network::Tcp),
                protocol: Some("dns"),
                ..Default::default()
            };
            while let Ok(size) = timeout(CONNECT_TIMEOUT, dns.read_u16()).await {
                let Ok(size) = size else { break };
                let mut packet = vec![0; usize::from(size)];
                if !matches!(
                    timeout(CONNECT_TIMEOUT, dns.read_exact(&mut packet)).await,
                    Ok(Ok(_))
                ) {
                    break;
                }
                match outbounds.exchange_dns(&packet, &context).await {
                    Ok(reply) => {
                        let Ok(size) = u16::try_from(reply.len()) else {
                            break;
                        };
                        if dns.write_u16(size).await.is_err()
                            || dns.write_all(&reply).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, "intercepted TCP DNS query failed");
                        break;
                    }
                }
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
        strategy: Option<DomainStrategy>,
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
                Some(DomainStrategy::Ipv4Only) => ip.is_ipv4(),
                Some(DomainStrategy::Ipv6Only) => ip.is_ipv6(),
                _ => true,
            })
            .collect::<Vec<_>>();
        match strategy {
            Some(DomainStrategy::PreferIpv4) => addresses.sort_by_key(IpAddr::is_ipv6),
            Some(DomainStrategy::PreferIpv6) => addresses.sort_by_key(IpAddr::is_ipv4),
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
        timeout(
            CONNECT_TIMEOUT,
            hop.stream()?.open_stream(
                target,
                DialOptions {
                    socket_timeout: CONNECT_TIMEOUT,
                    handshake_timeout: CONNECT_TIMEOUT,
                },
            ),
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
        hop.stream()?
            .open_stream(target, opts)
            .await
            .map_err(|e| hop_error(e, hop.policy.tag(), "TCP"))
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
) -> io::Result<Vec<usize>> {
    let mut order = Vec::with_capacity(configs.len());
    let mut visited = vec![Visit::New; detours.len()];
    let mut path = Vec::new();
    for start in 0..detours.len() {
        let mut current = Some(start);
        while let Some(index) = current {
            match visited[index] {
                Visit::Done => break,
                Visit::InPath => {
                    let tags = path
                        .iter()
                        .copied()
                        .skip_while(|member| *member != index)
                        .chain([index])
                        .map(|member| configs[member].tag.as_str())
                        .collect::<Vec<_>>();
                    return Err(invalid(format!(
                        "circular outbound detour: {}",
                        tags.join(" -> ")
                    )));
                }
                Visit::New => {
                    visited[index] = Visit::InPath;
                    path.push(index);
                    current = detours[index];
                }
            }
        }
        for index in path.drain(..).rev() {
            order.push(index);
            visited[index] = Visit::Done;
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
            },
            detour: detour.map(str::to_owned),
            domain_resolver: None,
        }
    }

    #[tokio::test]
    async fn direct_dns_errors_identify_the_resolving_hop() {
        let config = Config::parse(r#"{
            "dns":{"servers":[{"type":"https","tag":"unimplemented"}]},
            "outbounds":[
                {"type":"direct","tag":"entry","domain_resolver":"unimplemented"},
                {"type":"http","tag":"exit","server":"proxy.test","server_port":8080,"detour":"entry"}
            ]
        }"#).unwrap();
        let configs = crate::config::decode_outbounds(config.document()).unwrap();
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
        let configs = crate::config::decode_outbounds(config.document()).unwrap();
        let outbounds = Outbounds::new(configs, Some(&config)).unwrap();
        let exit = outbounds.index(Some("exit")).unwrap();
        assert!(outbounds.0.entries[exit].stream().is_ok());

        let target = Destination::Ip(([127, 0, 0, 1], 53).into());
        let Err(error) = outbounds.open_udp(exit, &target).await else {
            panic!("expected UDP ASSOCIATE to require a native TCP control connection");
        };
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("outbound \"exit\""), "{error}");
        assert!(
            error.to_string().contains("native TCP control connection"),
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
                    },
                    detour: None,
                    domain_resolver: None,
                },
                OutboundConfig {
                    tag: "direct".into(),
                    kind: OutboundKind::Direct,
                    detour: None,
                    domain_resolver: None,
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
