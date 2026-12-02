use super::*;
use cheeze_rules::Network;
use cheeze_transport::udp::{DatagramDialer, DatagramPath};
use std::sync::{OnceLock, Weak};

type Stream = Arc<dyn StreamDialer>;
type Datagram = Arc<dyn DatagramDialer>;

pub(super) enum Access {
    Stream(Stream),
    Datagram(Datagram),
    Both(Stream, Datagram),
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
    access: Access,
    native_udp_missing: bool,
}

impl Outbound {
    pub(super) fn stream(&self) -> io::Result<&Stream> {
        match &self.access {
            Access::Stream(s) | Access::Both(s, _) => Ok(s),
            _ => Err(unsupported_network(self.policy.tag(), "TCP")),
        }
    }
    pub(super) fn datagram(&self) -> io::Result<&Datagram> {
        match &self.access {
            Access::Datagram(d) | Access::Both(_, d) => Ok(d),
            _ if self.native_udp_missing => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "outbound {:?} does not support UDP on this path: SOCKS5 UDP ASSOCIATE requires a native TCP control connection",
                    self.policy.tag()
                ),
            )),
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
    policy: Policy,
}

impl<D: Dialer> StreamDialer for Direct<D> {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let result = if self.policy.resolve_domains && matches!(target, Destination::Domain(..))
            {
                let addresses = self.policy.resolve(target, Network::Tcp).await?;
                timeout(
                    opts.socket_timeout,
                    dial_addresses(self.dialer.as_ref(), addresses),
                )
                .await
            } else {
                timeout(opts.socket_timeout, self.dialer.connect(target)).await
            };
            result
                .map_err(io::Error::from)
                .and_then(|r| r)
                .map_err(|e| hop_error(e, self.policy.tag(), "dial"))
        })
    }
}
impl<D: Dialer> DatagramDialer for Direct<D> {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        _: DialOptions,
    ) -> Open<'a, DatagramPath> {
        Box::pin(async move {
            Ok(DatagramPath::Direct(
                self.policy.resolve(target, Network::Udp).await?,
            ))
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

pub(super) fn assemble<D: Dialer + 'static>(
    configs: Vec<OutboundConfig>,
    detours: &[Option<usize>],
    order: Vec<usize>,
    dialer: Arc<D>,
    dns: Option<DnsRuntime>,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<Outbounds> {
    let graph = Arc::new(OnceLock::new());
    let mut entries: Vec<Option<Outbound>> = (0..configs.len()).map(|_| None).collect();
    let mut configs: Vec<_> = configs.into_iter().map(Some).collect();
    for index in order {
        let config = configs[index]
            .take()
            .expect("dependency order visits each tag once");
        let detour = detours[index].map(|i| entries[i].as_ref().expect("assembled detour"));
        let entry = prepare(
            config,
            detour,
            dialer.clone(),
            dns.as_ref(),
            graph.clone(),
            clock.clone(),
        )
        .map_err(|e| io::Error::new(e.kind(), format!("outbounds[{index}]: {e}")))?;
        entries[index] = Some(entry);
    }
    let direct = Arc::new(Direct {
        dialer,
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
    }));
    graph.set(Arc::downgrade(&result.0)).expect("new graph");
    if let Some(dns) = &result.0.dns {
        dns.validate_networks(&result)?;
    }
    Ok(result)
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
        credentials: Option<cheeze_transport::auth::Credentials>,
        network: Socks5Network,
        native_udp_missing: bool,
    ) -> io::Result<Access> {
        if native_udp_missing && network == Socks5Network::Udp {
            return Err(invalid(format!(
                "outbound {:?} requires native TCP for SOCKS5 UDP ASSOCIATE via {:?}",
                self.policy.tag(),
                self.detour.map(|d| d.policy.tag())
            )));
        }
        Ok(Access::dual(
            stage(
                socks5::Client {
                    lower: self.stream()?,
                    server,
                    credentials,
                    resolver: Arc::new(self.policy.clone()),
                },
                self.policy,
                "SOCKS5",
            ),
            if native_udp_missing {
                Socks5Network::Tcp
            } else {
                network
            },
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
    fn secure(&self, tls: Option<Client>) -> io::Result<Stream> {
        let lower = self.stream()?;
        Ok(match tls {
            Some(tls) => Arc::new(stage(
                TlsDialer { lower, tls },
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
    let native = detour.is_none_or(|d| d.direct);
    let layers = Layers {
        base: base.clone(),
        detour,
        policy: &policy,
    };
    let mut native_udp_missing = false;
    let access = match config.kind {
        OutboundKind::Direct => Access::Both(base.clone(), base),
        OutboundKind::Tuic { server, options } => {
            let lower = layers.datagram()?;
            let client = options
                .client_options(&server, clock)
                .and_then(|config| cheeze_transport::tuic::Client::new(server, lower, config))
                .map_err(|error| hop_error(error, policy.tag(), "QUIC TLS"))?;
            Access::dual(stage(client, &policy, "TUIC"), options.network)
        }
        OutboundKind::Hysteria2 { server, options } => {
            let lower = layers.datagram()?;
            let client = hysteria_client_options(&server, &options, clock)
                .and_then(|opts| hysteria2::Client::new(server, lower, opts))
                .map_err(|e| hop_error(e, policy.tag(), "QUIC TLS"))?;
            Access::dual(stage(client, &policy, "Hysteria 2"), options.network)
        }
        OutboundKind::Http {
            tls,
            server,
            credentials,
        } => {
            let tls = http_tls(&server, tls, clock)
                .map_err(|e| hop_error(e, policy.tag(), "HTTP TLS"))?;
            Access::Stream(Arc::new(stage(
                http::Connect {
                    lower: layers.secure(tls)?,
                    server,
                    credentials,
                },
                &policy,
                "HTTP CONNECT",
            )))
        }
        OutboundKind::Trojan { server, options } => {
            let tls = trojan_tls(&server, &options, clock)
                .map_err(|e| hop_error(e, policy.tag(), "Trojan TLS"))?;
            Access::dual(
                stage(
                    trojan::Client {
                        lower: layers.secure(tls)?,
                        server,
                        key: options.key,
                    },
                    &policy,
                    "Trojan",
                ),
                options.network,
            )
        }
        OutboundKind::Socks5 {
            server,
            credentials,
            network,
        } => {
            native_udp_missing = !native && network != Socks5Network::Tcp;
            layers.socks(server, credentials, network, native_udp_missing)?
        }
    };
    Ok(Outbound {
        policy,
        direct,
        access,
        native_udp_missing,
    })
}
