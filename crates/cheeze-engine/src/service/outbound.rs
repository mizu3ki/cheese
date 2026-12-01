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
const FETCH_SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const FETCH_PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub(super) struct Outbounds(Arc<[Outbound]>, Option<Arc<DnsRuntime>>);

struct Outbound {
    tag: String,
    kind: OutboundKind,
    detour: Option<usize>,
    tls: Option<Client>,
    hysteria2: Option<hysteria2::Client>,
    resolver: Option<DomainResolverConfig>,
}

/// Opens a stream to this hop's server using the hop's DNS policy and detour.
struct HopDialer<'a, D> {
    outbounds: &'a Outbounds,
    hop: &'a Outbound,
    dialer: &'a D,
}

impl<D: Dialer> HopDialer<'_, D> {
    async fn open_trojan(
        &self,
        server: &Destination,
        key: &trojan::Key,
        target: &Destination,
        opts: DialOptions,
    ) -> io::Result<Session> {
        let secure = self
            .hop
            .tls
            .as_ref()
            .map(|tls| TlsDialer { lower: self, tls });
        let lower: &dyn StreamDialer = match &secure {
            Some(tls) => tls,
            None => self,
        };
        let client = trojan::Client { lower, server, key };
        client.open_stream(target, opts).await
    }
}

impl<D: Dialer> StreamDialer for HopDialer<'_, D> {
    fn open_stream<'a>(&'a self, server: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let resolver = self.hop.resolver.as_ref();
            match self.hop.detour {
                Some(index) => {
                    self.outbounds
                        .connect_from(self.dialer, index, server, opts, resolver)
                        .await
                }
                None => {
                    self.hop
                        .dial(
                            self.dialer,
                            server,
                            opts.socket_timeout,
                            self.outbounds,
                            resolver,
                        )
                        .await
                }
            }
        })
    }
}

impl Outbound {
    fn prepare(
        config: OutboundConfig,
        detour: Option<usize>,
        dns: Option<&DnsRuntime>,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        if let Some(resolver) = &config.domain_resolver {
            dns.ok_or_else(|| invalid("domain_resolver requires a dns configuration"))?
                .validate_tag(&resolver.server)
                .map_err(|error| hop_error(error, &config.tag, "domain_resolver"))?;
        }
        let (tls, hysteria2) =
            prepare_tls(&config, clock).map_err(|error| hop_error(error, &config.tag, "TLS"))?;
        Ok(Self {
            tag: config.tag,
            kind: config.kind,
            detour,
            tls,
            hysteria2,
            resolver: config.domain_resolver,
        })
    }

    async fn handshake(&self, session: Session, destination: &Destination) -> io::Result<Session> {
        match &self.kind {
            OutboundKind::Direct => Ok(session),
            OutboundKind::Hysteria2 { .. } => unreachable!("QUIC opens its own TCP tunnel"),
            OutboundKind::Trojan { .. } => {
                unreachable!("Trojan opens its carrier through StreamDialer")
            }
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
        outbounds: &Outbounds,
        resolver: Option<&DomainResolverConfig>,
    ) -> io::Result<Session> {
        let result = async {
            if matches!(target, Destination::Domain(..)) && outbounds.1.is_some() {
                let addresses = self
                    .dial_addresses(
                        target,
                        outbounds,
                        resolver.or(self.resolver.as_ref()),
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

    async fn dial_addresses(
        &self,
        target: &Destination,
        outbounds: &Outbounds,
        resolver: Option<&DomainResolverConfig>,
        context: &MatchContext<'_>,
    ) -> io::Result<Vec<SocketAddr>> {
        match target {
            Destination::Ip(address) => Ok(vec![*address]),
            Destination::Domain(host, port) => {
                let context = MatchContext {
                    destination_domain: Some(host),
                    destination_port: *port,
                    ..context.clone()
                };
                Ok(outbounds
                    .lookup_dial(host, resolver, &context)
                    .await?
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, *port))
                    .collect())
            }
        }
    }
}

fn prepare_tls(
    config: &OutboundConfig,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<(Option<Client>, Option<hysteria2::Client>)> {
    if let OutboundKind::Hysteria2 { server, options } = &config.kind {
        let name = tls_name(options.tls.server_name.as_deref(), server);
        let mut tls = cheeze_tls::client_config_with_verification(
            options.tls.certificate.as_ref().map(|pem| pem.as_pem()),
            clock,
            options.tls.insecure,
            options.tls.pins.clone(),
        )?;
        tls.enable_sni = !options.tls.disable_sni;
        let client = hysteria2::Client::new(
            tls,
            name.into_owned(),
            &options.password,
            options.bandwidth,
            options.quic.clone(),
            options.obfs.clone(),
            options.hopping.clone(),
        )?;
        return Ok((None, Some(client)));
    }
    if let OutboundKind::Trojan { server, options } = &config.kind {
        let client = options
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
            .transpose()?;
        return Ok((client, None));
    }
    let Some(tls) = &config.tls else {
        return Ok((None, None));
    };
    let OutboundKind::Http { server, .. } = &config.kind else {
        return Err(invalid("unsupported outbound TLS"));
    };
    let name = tls_name(tls.server_name.as_deref(), server);
    Ok((
        Some(http::client_tls_with_time(
            &name,
            tls.certificate_path.as_deref(),
            clock,
        )?),
        None,
    ))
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
        Self::with_time(configs, config, None)
    }

    pub fn with_time(
        mut configs: Vec<OutboundConfig>,
        config: Option<&Config>,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let dns = config.map(DnsRuntime::new).transpose()?;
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
            .map(|(config, detour)| Outbound::prepare(config, detour, dns.as_ref(), clock.clone()))
            .collect::<io::Result<Vec<_>>>()?;
        let outbounds = Self(entries.into(), dns.map(Arc::new));
        if let Some(dns) = &outbounds.1 {
            dns.validate_detours(&outbounds)?;
        }
        Ok(outbounds)
    }

    pub fn index(&self, tag: Option<&str>) -> Option<usize> {
        match tag {
            Some(tag) => self.0.iter().position(|outbound| outbound.tag == tag),
            None => (!self.0.is_empty()).then_some(0),
        }
    }

    pub(super) async fn connect_direct(
        &self,
        dialer: &impl Dialer,
        target: &Destination,
    ) -> io::Result<Session> {
        let Destination::Domain(host, port) = target else {
            return dialer.connect(target).await;
        };
        let addresses = self
            .lookup_dial(
                host,
                None,
                &MatchContext {
                    network: Some(cheeze_rules::Network::Tcp),
                    destination_domain: Some(host),
                    destination_port: *port,
                    ..Default::default()
                },
            )
            .await?;
        dial_addresses(
            dialer,
            addresses
                .into_iter()
                .map(|ip| SocketAddr::new(ip, *port))
                .collect(),
        )
        .await
    }

    pub(super) fn tag(&self, index: usize) -> &str {
        &self.0[index].tag
    }

    pub async fn open_udp(
        &self,
        dialer: &impl Dialer,
        index: usize,
        target: &Destination,
    ) -> io::Result<udp::Outbound> {
        let outbound = &self.0[index];
        if let OutboundKind::Hysteria2 { server, options } = &outbound.kind {
            if options.network == Socks5Network::Tcp {
                return Err(unsupported_network(&outbound.tag, "UDP"));
            }
            let client = outbound.hysteria2.as_ref().expect("prepared Hysteria 2");
            let session = client
                .open_udp(target.clone(), async || {
                    self.carrier(dialer, outbound, server).await
                })
                .await
                .map_err(|error| hop_error(error, &outbound.tag, "Hysteria 2 UDP"))?;
            return Ok(udp::Outbound::Hysteria2(session));
        }
        if let OutboundKind::Trojan { server, options } = &outbound.kind {
            if options.network == Socks5Network::Tcp {
                return Err(unsupported_network(&outbound.tag, "UDP"));
            }
            let carrier = self.trojan_carrier(dialer, outbound, server).await?;
            let session = timeout(FETCH_PROXY_HANDSHAKE_TIMEOUT, async {
                let carrier = match &outbound.tls {
                    Some(tls) => cheeze_transport::stream::connect_tls(carrier, tls).await?,
                    None => carrier,
                };
                Ok(trojan::udp_over(carrier, &options.key, target.clone()))
            })
            .await?
            .map_err(|error| hop_error(error, &outbound.tag, "Trojan UDP"))?;
            return Ok(udp::Outbound::Trojan(session));
        }
        self.open_udp_base(dialer, index, target).await
    }

    async fn trojan_carrier(
        &self,
        dialer: &impl Dialer,
        outbound: &Outbound,
        server: &Destination,
    ) -> io::Result<Session> {
        if let Some(detour) = outbound.detour {
            let resolved = self
                .resolve_tunnel_target(outbound, server, outbound.resolver.as_ref())
                .await?;
            let server = resolved.as_ref().unwrap_or(server);
            return Box::pin(self.connect_chain(
                dialer,
                detour,
                server,
                FETCH_SOCKET_TIMEOUT,
                FETCH_PROXY_HANDSHAKE_TIMEOUT,
            ))
            .await;
        }
        outbound
            .dial(
                dialer,
                server,
                FETCH_SOCKET_TIMEOUT,
                self,
                outbound.resolver.as_ref(),
            )
            .await
    }

    async fn carrier(
        &self,
        dialer: &impl Dialer,
        outbound: &Outbound,
        server: &Destination,
    ) -> io::Result<udp::Outbound> {
        if let Some(detour) = outbound.detour {
            return Box::pin(self.open_udp(dialer, detour, server)).await;
        }
        let addresses = outbound
            .dial_addresses(
                server,
                self,
                outbound.resolver.as_ref(),
                &MatchContext {
                    outbound: Some(&outbound.tag),
                    network: Some(cheeze_rules::Network::Udp),
                    ..Default::default()
                },
            )
            .await?;
        Ok(udp::Outbound::Direct(addresses))
    }

    async fn open_udp_base(
        &self,
        dialer: &impl Dialer,
        index: usize,
        target: &Destination,
    ) -> io::Result<udp::Outbound> {
        let outbound = &self.0[index];
        match &outbound.kind {
            OutboundKind::Direct => Ok(udp::Outbound::Direct(
                outbound
                    .dial_addresses(
                        target,
                        self,
                        outbound.resolver.as_ref(),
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
                    .dial(
                        dialer,
                        server,
                        FETCH_SOCKET_TIMEOUT,
                        self,
                        outbound.resolver.as_ref(),
                    )
                    .await?;
                let association = timeout(
                    FETCH_PROXY_HANDSHAKE_TIMEOUT,
                    socks5::udp_associate_with(
                        control,
                        credentials.as_ref(),
                        async |host, port| {
                            let addresses = self
                                .lookup_dial(
                                    host,
                                    outbound.resolver.as_ref(),
                                    &MatchContext {
                                        outbound: Some(&outbound.tag),
                                        network: Some(cheeze_rules::Network::Udp),
                                        destination_domain: Some(host),
                                        destination_port: port,
                                        ..Default::default()
                                    },
                                )
                                .await?;
                            Ok(addresses
                                .into_iter()
                                .map(|ip| SocketAddr::new(ip, port))
                                .collect())
                        },
                    ),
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

    pub fn fake_domain(&self, address: IpAddr) -> io::Result<Option<String>> {
        match &self.1 {
            Some(dns) => dns.fake_domain(address),
            None => Ok(None),
        }
    }

    pub fn reverse_domain(&self, address: IpAddr) -> Option<String> {
        self.1.as_ref()?.reverse_domain(address)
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
        let response = if let Some(dns) = &self.1 {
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
        if let Some(dns) = &self.1 {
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
        if let Some(dns) = &self.1 {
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
            .dial_addresses(target, self, outbound.resolver.as_ref(), &context)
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
        self.connect_from(
            dialer,
            index,
            target,
            DialOptions {
                socket_timeout,
                handshake_timeout,
            },
            None,
        )
        .await
    }

    async fn connect_from(
        &self,
        dialer: &impl Dialer,
        index: usize,
        target: &Destination,
        opts: DialOptions,
        mut resolver: Option<&DomainResolverConfig>,
    ) -> io::Result<Session> {
        let DialOptions {
            socket_timeout,
            handshake_timeout,
        } = opts;
        // Walk from the selected outbound back to the socket dial, then apply
        // handshakes in wire order on that same connection.
        let mut hops = Vec::new();
        let mut outbound = &self.0[index];
        let mut destination = target;
        let mut session = loop {
            if let OutboundKind::Trojan { server, options } = &outbound.kind {
                if options.network == Socks5Network::Udp {
                    return Err(unsupported_network(&outbound.tag, "TCP"));
                }
                let resolved = self
                    .resolve_tunnel_target(outbound, destination, resolver)
                    .await?;
                let lower = HopDialer {
                    outbounds: self,
                    hop: outbound,
                    dialer,
                };
                break lower
                    .open_trojan(
                        server,
                        &options.key,
                        resolved.as_ref().unwrap_or(destination),
                        opts,
                    )
                    .await
                    .map_err(|error| hop_error(error, &outbound.tag, "Trojan TCP"))?;
            }
            if let OutboundKind::Hysteria2 { server, options } = &outbound.kind {
                if options.network == Socks5Network::Udp {
                    return Err(unsupported_network(&outbound.tag, "TCP"));
                }
                let client = outbound.hysteria2.as_ref().expect("prepared Hysteria 2");
                let target = if let Some(resolver) = resolver {
                    self.resolve_tunnel_target(outbound, destination, Some(resolver))
                        .await?
                } else {
                    None
                };
                break client
                    .connect_tcp(target.as_ref().unwrap_or(destination), async || {
                        self.carrier(dialer, outbound, server).await
                    })
                    .await
                    .map_err(|error| hop_error(error, &outbound.tag, "Hysteria 2 TCP"))?;
            }
            let proxy = match &outbound.kind {
                OutboundKind::Socks5 {
                    server, network, ..
                } if *network != Socks5Network::Udp => Some(server),
                OutboundKind::Socks5 { .. } => {
                    return Err(unsupported_network(&outbound.tag, "TCP"));
                }
                OutboundKind::Http { server, .. } => Some(server),
                _ => None,
            };
            if let Some(server) = proxy {
                hops.push((outbound, destination, resolver));
                destination = server;
                resolver = outbound.resolver.as_ref();
            }
            let Some(detour) = outbound.detour else {
                tracing::debug!(outbound = outbound.tag, target = ?destination, "dialing outbound socket");
                break outbound
                    .dial(dialer, destination, socket_timeout, self, resolver)
                    .await?;
            };
            outbound = &self.0[detour];
        };
        for (hop, destination, resolver) in hops.into_iter().rev() {
            session = self
                .handshake_hop(hop, session, destination, resolver, handshake_timeout)
                .await?;
        }
        Ok(session)
    }

    async fn handshake_hop(
        &self,
        hop: &Outbound,
        session: Session,
        destination: &Destination,
        resolver: Option<&DomainResolverConfig>,
        handshake_timeout: Duration,
    ) -> io::Result<Session> {
        tracing::debug!(outbound = hop.tag, target = ?destination, "establishing outbound tunnel");
        let resolved = self
            .resolve_tunnel_target(hop, destination, resolver)
            .await?;
        timeout(
            handshake_timeout,
            hop.handshake(session, resolved.as_ref().unwrap_or(destination)),
        )
        .await?
        .map_err(|error| hop_error(error, &hop.tag, "handshake"))
    }

    async fn resolve_tunnel_target(
        &self,
        hop: &Outbound,
        target: &Destination,
        resolver: Option<&DomainResolverConfig>,
    ) -> io::Result<Option<Destination>> {
        let (Destination::Domain(..), Some(resolver)) = (target, resolver) else {
            return Ok(None);
        };
        let addresses = hop
            .dial_addresses(
                target,
                self,
                Some(resolver),
                &MatchContext {
                    outbound: Some(&hop.tag),
                    network: Some(cheeze_rules::Network::Tcp),
                    ..Default::default()
                },
            )
            .await?;
        addresses
            .first()
            .copied()
            .map(Destination::Ip)
            .map(Some)
            .ok_or_else(|| invalid("DNS returned no proxy addresses"))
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
