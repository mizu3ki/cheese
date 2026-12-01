use std::{
    borrow::Cow,
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use cheeze_rules::MatchContext;
use cheeze_tls::{Client, TimeProvider};
use cheeze_transport::{
    http, socks5,
    tcp::{Destination, Dialer, Session},
    udp,
};
use serde_json::Value;
use tokio::{net::lookup_host, time::timeout};

use crate::config::{
    Config, DomainStrategy, OutboundConfig, OutboundKind, Socks5Network, section_field,
};

use super::{
    dns::{ConfiguredResolver, DnsRuntime},
    invalid,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const FETCH_SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const FETCH_PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) struct Outbounds(Vec<Outbound>, Option<DnsRuntime>);

struct Outbound {
    tag: String,
    kind: OutboundKind,
    detour: Option<usize>,
    tls: Option<Client>,
    resolver: Option<ConfiguredResolver>,
}

impl Outbound {
    fn prepare(
        config: OutboundConfig,
        detour: Option<usize>,
        dns: Option<&Value>,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let resolver = config
            .domain_resolver
            .map(|resolver| ConfiguredResolver::new(resolver, dns))
            .transpose()
            .map_err(|error| hop_error(error, &config.tag, "domain_resolver"))?;
        let tls = config
            .tls
            .map(|tls| {
                let OutboundKind::Http { server, .. } = &config.kind else {
                    return Err(invalid("TLS is only supported on HTTP outbounds"));
                };
                let name = match tls.server_name.as_deref() {
                    Some(name) => Cow::Borrowed(name),
                    None => match server {
                        Destination::Ip(address) => Cow::Owned(address.ip().to_string()),
                        Destination::Domain(host, _) => Cow::Borrowed(host.as_str()),
                    },
                };
                http::client_tls_with_time(&name, tls.certificate_path.as_deref(), clock)
                    .map_err(|error| hop_error(error, &config.tag, "TLS"))
            })
            .transpose()?;
        Ok(Self {
            tag: config.tag,
            kind: config.kind,
            detour,
            tls,
            resolver,
        })
    }

    async fn handshake(&self, session: Session, destination: &Destination) -> io::Result<Session> {
        match &self.kind {
            OutboundKind::Direct => Ok(session),
            OutboundKind::Socks5 { credentials, .. } => {
                socks5::connect_over_with_auth(session, destination, credentials.as_ref()).await
            }
            OutboundKind::Http { credentials, .. } => match &self.tls {
                Some(tls) => {
                    http::connect_over_tls(session, destination, credentials.as_ref(), tls).await
                }
                None => {
                    http::connect_over_with_auth(session, destination, credentials.as_ref()).await
                }
            },
        }
    }

    async fn dial(
        &self,
        dialer: &impl Dialer,
        target: &Destination,
        socket_timeout: Duration,
        dns: Option<&DnsRuntime>,
    ) -> io::Result<Session> {
        let result = async {
            if matches!(target, Destination::Domain(..))
                && (self.resolver.is_some() || dns.is_some())
            {
                let addresses = self
                    .udp_addresses(
                        target,
                        dns,
                        &MatchContext {
                            outbound: Some(&self.tag),
                            network: Some(cheeze_rules::Network::Tcp),
                            ..Default::default()
                        },
                    )
                    .await?;
                timeout(socket_timeout, dial_addresses(dialer, addresses)).await?
            } else {
                timeout(socket_timeout, dialer.connect(target)).await?
            }
        }
        .await;
        result.map_err(|error| hop_error(error, &self.tag, "dial"))
    }

    async fn udp_addresses(
        &self,
        target: &Destination,
        dns: Option<&DnsRuntime>,
        context: &MatchContext<'_>,
    ) -> io::Result<Vec<SocketAddr>> {
        match target {
            Destination::Ip(address) => Ok(vec![*address]),
            Destination::Domain(host, port) => match (&self.resolver, dns) {
                (Some(resolver), _) => resolver.lookup(host, *port).await,
                (None, Some(dns)) => {
                    let context = MatchContext {
                        destination_domain: Some(host),
                        destination_port: *port,
                        ..context.clone()
                    };
                    Ok(dns
                        .lookup(host, None, None, &context)
                        .await?
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, *port))
                        .collect())
                }
                (None, None) => Ok(lookup_host((host.as_str(), *port)).await?.collect()),
            },
        }
    }
}

impl Outbounds {
    pub fn new(configs: Vec<OutboundConfig>, config: Option<&Config>) -> io::Result<Self> {
        Self::with_time(configs, config, None)
    }

    pub fn with_time(
        mut configs: Vec<OutboundConfig>,
        config: Option<&Config>,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let dns = config.and_then(|config| section_field(config.document(), "dns"));
        if configs.is_empty() {
            configs.push(OutboundConfig {
                tag: "direct".into(),
                kind: OutboundKind::Direct,
                detour: None,
                tls: None,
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
        validate_detours(&configs, &detours)?;
        let entries = configs
            .into_iter()
            .zip(detours)
            .map(|(config, detour)| Outbound::prepare(config, detour, dns, clock.clone()))
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self(
            entries,
            config.map(DnsRuntime::new).transpose()?.flatten(),
        ))
    }

    pub fn index(&self, tag: Option<&str>) -> Option<usize> {
        match tag {
            Some(tag) => self.0.iter().position(|outbound| outbound.tag == tag),
            None => (!self.0.is_empty()).then_some(0),
        }
    }

    pub async fn open_udp(
        &self,
        dialer: &impl Dialer,
        index: usize,
        target: &Destination,
    ) -> io::Result<udp::Outbound> {
        let outbound = &self.0[index];
        match &outbound.kind {
            OutboundKind::Direct => Ok(udp::Outbound::Direct(
                outbound
                    .udp_addresses(
                        target,
                        self.1.as_ref(),
                        &MatchContext {
                            outbound: Some(&outbound.tag),
                            network: Some(cheeze_rules::Network::Udp),
                            ..Default::default()
                        },
                    )
                    .await?,
            )),
            OutboundKind::Socks5 {
                server,
                credentials,
                network,
            } if *network != Socks5Network::Tcp
                && outbound
                    .detour
                    .is_none_or(|index| matches!(self.0[index].kind, OutboundKind::Direct)) =>
            {
                tracing::debug!(outbound = outbound.tag, "opening SOCKS5 UDP association");
                let entry = outbound.detour.map_or(outbound, |index| &self.0[index]);
                let control = entry
                    .dial(dialer, server, FETCH_SOCKET_TIMEOUT, self.1.as_ref())
                    .await?;
                let association = timeout(
                    FETCH_PROXY_HANDSHAKE_TIMEOUT,
                    socks5::udp_associate(control, credentials.as_ref()),
                )
                .await?
                .map_err(|error| hop_error(error, &outbound.tag, "UDP association"))?;
                Ok(udp::Outbound::Socks5(association, target.clone()))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "outbound {:?} does not support UDP on this path",
                    outbound.tag
                ),
            )),
        }
    }

    pub async fn resolve(
        &self,
        host: &str,
        tag: Option<&str>,
        strategy: Option<DomainStrategy>,
        context: &MatchContext<'_>,
    ) -> io::Result<Vec<IpAddr>> {
        if let Some(dns) = &self.1 {
            return dns.lookup(host, tag, strategy, context).await;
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
        let outbound = &self.0[index];
        if !matches!(outbound.kind, OutboundKind::Direct)
            || (outbound.resolver.is_none() && self.1.is_none())
        {
            return Ok(Vec::new());
        }
        let context = MatchContext {
            outbound: Some(&outbound.tag),
            ..context.clone()
        };
        Ok(outbound
            .udp_addresses(target, self.1.as_ref(), &context)
            .await?
            .into_iter()
            .map(|addr| addr.ip())
            .collect())
    }

    pub async fn connect_tcp(
        &self,
        dialer: &impl Dialer,
        index: usize,
        target: &Destination,
    ) -> io::Result<Session> {
        timeout(
            CONNECT_TIMEOUT,
            self.connect_chain(dialer, index, target, CONNECT_TIMEOUT, CONNECT_TIMEOUT),
        )
        .await?
    }

    pub async fn connect_tcp_for_fetch(
        &self,
        dialer: &impl Dialer,
        index: usize,
        target: &Destination,
    ) -> io::Result<Session> {
        self.connect_chain(
            dialer,
            index,
            target,
            FETCH_SOCKET_TIMEOUT,
            FETCH_PROXY_HANDSHAKE_TIMEOUT,
        )
        .await
    }

    async fn connect_chain(
        &self,
        dialer: &impl Dialer,
        index: usize,
        target: &Destination,
        socket_timeout: Duration,
        handshake_timeout: Duration,
    ) -> io::Result<Session> {
        // Walk from the selected outbound back to the socket dial, then apply
        // handshakes in wire order on that same connection.
        let mut hops = Vec::new();
        let mut outbound = &self.0[index];
        let mut destination = target;
        loop {
            if matches!(
                outbound.kind,
                OutboundKind::Socks5 {
                    network: Socks5Network::Udp,
                    ..
                }
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("outbound {:?} does not support TCP", outbound.tag),
                ));
            }
            if let OutboundKind::Socks5 { server, .. } | OutboundKind::Http { server, .. } =
                &outbound.kind
            {
                hops.push((outbound, destination));
                destination = server;
            }
            let Some(detour) = outbound.detour else {
                break;
            };
            outbound = &self.0[detour];
        }
        tracing::debug!(outbound = outbound.tag, "dialing outbound socket");
        let mut session = outbound
            .dial(dialer, destination, socket_timeout, self.1.as_ref())
            .await?;
        for (hop, destination) in hops.into_iter().rev() {
            tracing::debug!(outbound = hop.tag, "establishing outbound tunnel");
            session = timeout(handshake_timeout, hop.handshake(session, destination))
                .await?
                .map_err(|error| hop_error(error, &hop.tag, "handshake"))?;
        }
        Ok(session)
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

fn validate_detours(configs: &[OutboundConfig], detours: &[Option<usize>]) -> io::Result<()> {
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
        for index in path.drain(..) {
            visited[index] = Visit::Done;
        }
    }
    Ok(())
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
                server: Destination::Domain("proxy.example".into(), 8080),
                credentials: None,
            },
            detour: detour.map(str::to_owned),
            tls: None,
            domain_resolver: None,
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
        assert_eq!(outbounds.0[0].detour, Some(2));
        assert_eq!(outbounds.0[1].detour, Some(2));
    }

    #[tokio::test]
    async fn dials_the_chain_entry_or_the_direct_target() {
        let entry = SocketAddr::from(([127, 0, 0, 1], 4567));
        let target = SocketAddr::from(([127, 0, 0, 1], 9876));
        let outbounds = Outbounds::new(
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
                    tls: None,
                    domain_resolver: None,
                },
                OutboundConfig {
                    tag: "direct".into(),
                    kind: OutboundKind::Direct,
                    detour: None,
                    tls: None,
                    domain_resolver: None,
                },
            ],
            None,
        )
        .unwrap();
        let dialer = RecordingDialer::default();
        for (tag, failed_outbound) in [("exit", "entry"), ("direct", "direct")] {
            let index = outbounds.index(Some(tag)).unwrap();
            let Err(error) = outbounds
                .connect_tcp(&dialer, index, &Destination::Ip(target))
                .await
            else {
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
