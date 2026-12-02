use std::{collections::HashMap, fmt, net::IpAddr, path::PathBuf, sync::Arc};

use cheese_transport::{dns::Protocol, tcp::Destination};
use serde::Deserialize;

use super::DomainResolverConfig;
use super::input::{OneOrMany, present};
use super::service::proxy_tls::{ClientInput, PemData, ServerTlsInput, versions};
use super::service::{DecodeResult, ResolverInput, ServerInput, StrategyInput, invalid, resolver};

#[derive(Default, Deserialize)]
pub(super) struct DnsInput {
    servers: Option<Vec<ServerOptions>>,
    strategy: Option<StrategyInput>,
    #[serde(flatten)]
    rules: cheese_rules::RuleSection,
    reverse_mapping: Option<bool>,
    disable_cache: Option<bool>,
    cache_capacity: Option<u32>,
    disable_expire: Option<bool>,
    #[serde(rename = "independent_cache")]
    _independent_cache: Option<bool>,
    optimistic: Option<Optimistic>,
    timeout: Option<String>,
    client_subnet: Option<String>,
}

#[derive(Deserialize)]
struct ServerOptions {
    #[serde(rename = "type")]
    kind: String,
    tag: Option<String>,
    #[serde(flatten)]
    server: ServerInput,
    detour: Option<String>,
    domain_resolver: Option<ResolverInput>,
    #[serde(flatten)]
    dial: super::service::socket::DialInput,
    #[serde(flatten)]
    socket: super::service::socket::SocketInput,
    inet4_range: Option<String>,
    inet6_range: Option<String>,
    tls: Option<ClientInput>,
    path: Option<OneOrMany<String>>,
    method: Option<String>,
    headers: Option<indexmap::IndexMap<String, OneOrMany<String>>>,
    predefined: Option<HashMap<String, OneOrMany<IpAddr>>>,
    interface: Option<OneOrMany<String>>,
    service: Option<String>,
    accept_default_resolvers: Option<bool>,
    prefer_go: Option<bool>,
    neighbor_domain: Option<OneOrMany<String>>,
}

#[derive(Default, Deserialize)]
pub(super) struct ExperimentalInput {
    pub(super) cache_file: Option<CacheFileInput>,
}

#[derive(Deserialize)]
pub(super) struct CacheFileInput {
    pub(super) enabled: Option<bool>,
    pub(super) store_dns: Option<bool>,
    pub(super) store_rdrc: Option<bool>,
    pub(super) rdrc_timeout: Option<String>,
    pub(super) store_fakeip: Option<bool>,
    pub(super) path: Option<PathBuf>,
    pub(super) cache_id: Option<String>,
}

pub(crate) struct CacheFile {
    pub path: Option<PathBuf>,
    pub namespace: Vec<u8>,
    pub id: String,
    pub store_dns: bool,
    pub rdrc_timeout: Option<std::time::Duration>,
    pub fakeip_namespace: Option<String>,
}

pub(crate) struct DnsConfig {
    pub servers: Vec<(String, DnsServer)>,
    pub strategy: cheese_dns::Strategy,
    pub rules: cheese_rules::RuleSection,
    pub reverse_mapping: bool,
    pub disable_cache: bool,
    pub cache_capacity: u64,
    pub exchange: cheese_dns::ExchangeOptions,
    pub cache_policy: cheese_dns::CachePolicy,
}

pub(crate) enum DnsServer {
    Local {
        prefer_go: bool,
        neighbor_domain: Vec<String>,
        detour: Option<String>,
    },
    FakeIp {
        v4: Option<ipnet::IpNet>,
        v6: Option<ipnet::IpNet>,
    },
    Remote(Box<RemoteDns>),
    Hosts {
        paths: Vec<PathBuf>,
        predefined: HashMap<String, Vec<IpAddr>>,
    },
    Dhcp {
        interface: Option<String>,
        detour: Option<String>,
    },
    Mdns {
        interfaces: Vec<String>,
    },
    Resolved {
        service: String,
        accept_default: bool,
    },
}

pub(crate) struct RemoteDns {
    pub protocol: Protocol,
    pub target: Destination,
    pub detour: Option<String>,
    pub bootstrap: Option<DomainResolverConfig>,
    pub secure: Option<SecureDns>,
    pub socket: cheese_transport::socket::Options,
    pub connect_timeout: Option<std::time::Duration>,
}

pub(crate) struct SecureDns {
    certificate: Option<PemData>,
    client_identity: Option<super::service::proxy_tls::ClientIdentity>,
    pins: cheese_tls::CertificatePins,
    insecure: bool,
    disable_sni: bool,
    versions: cheese_tls::Versions,
    crypto: cheese_tls::CryptoOptions,
    name: String,
    handshake_timeout: Option<std::time::Duration>,
    uri: http::Uri,
    method: http::Method,
    headers: http::HeaderMap,
}

impl SecureDns {
    pub fn build(
        &self,
        clock: Option<Arc<dyn cheese_tls::TimeProvider>>,
    ) -> std::io::Result<cheese_transport::dns::SecureOptions> {
        let mut tls = cheese_tls::client_config_with_crypto(
            self.certificate.as_ref().map(PemData::as_pem),
            clock,
            self.insecure,
            self.pins.clone(),
            self.versions,
            &self.crypto,
        )?;
        if let Some(identity) = &self.client_identity {
            identity.apply(&mut tls)?;
        }
        tls.enable_sni = !self.disable_sni;
        Ok(cheese_transport::dns::SecureOptions {
            tls,
            server_name: self.name.clone(),
            handshake_timeout: self.handshake_timeout,
            uri: self.uri.clone(),
            method: self.method.clone(),
            headers: self.headers.clone(),
        })
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum TransportInput {
    Udp,
    Tcp,
    Tls,
    Https,
    H3,
    Quic,
}

impl From<TransportInput> for Protocol {
    fn from(value: TransportInput) -> Self {
        match value {
            TransportInput::Udp => Self::Udp,
            TransportInput::Tcp => Self::Tcp,
            TransportInput::Tls => Self::Tls,
            TransportInput::Https => Self::Https,
            TransportInput::H3 => Self::H3,
            TransportInput::Quic => Self::Quic,
        }
    }
}

#[derive(Deserialize)]
pub(super) struct InboundDnsInput {
    #[serde(alias = "network", alias = "protocol")]
    transport: Option<OneOrMany<TransportInput>>,
    tls: Option<ServerTlsInput>,
    path: Option<String>,
}

/// Settings for a local DNS listener.
#[derive(Clone)]
pub struct InboundDns {
    /// Application protocols accepted on this listener.
    pub protocols: Vec<Protocol>,
    /// URI path accepted by HTTPS and HTTP/3 listeners.
    pub path: String,
    /// Optional deadline for encrypted connections to this listener.
    pub handshake_timeout: Option<std::time::Duration>,
    tls: Option<super::InboundTlsConfig>,
}

impl fmt::Debug for InboundDns {
    fn fmt(&self, format: &mut fmt::Formatter<'_>) -> fmt::Result {
        format
            .debug_struct("InboundDns")
            .field("protocols", &self.protocols)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl InboundDnsInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<InboundDns> {
        let protocols: Vec<_> = match self.transport {
            Some(protocols) => OneOrMany::into_vec(Some(protocols))
                .into_iter()
                .map(Protocol::from)
                .collect(),
            None => vec![Protocol::Tcp, Protocol::Udp],
        };
        let udp = protocols
            .iter()
            .filter(|protocol| protocol.datagram())
            .count();
        let tcp = protocols.len() - udp;
        if protocols.is_empty() || udp > 1 || tcp > 1 {
            return Err(invalid(format!(
                "{path}.transport: select at most one TCP and one UDP protocol per listener"
            )));
        }
        let needs_tls = protocols
            .iter()
            .any(|protocol| !matches!(protocol, Protocol::Tcp | Protocol::Udp));
        let handshake_timeout = self
            .tls
            .as_ref()
            .map(|tls| tls.handshake_timeout(path))
            .transpose()?
            .flatten();
        let tls = if needs_tls {
            let mut tls = self
                .tls
                .filter(|tls| tls.enabled != Some(false))
                .ok_or_else(|| {
                    invalid(format!("{path}.tls: encrypted DNS listener requires TLS"))
                })?;
            let (certificate, key) = tls.identity(path)?;
            let versions = versions(tls.min_version.as_deref(), tls.max_version.as_deref(), path)?;
            Some(super::InboundTlsConfig {
                certificate,
                key,
                versions,
                client_auth: tls.client_auth(path)?,
                crypto: tls.crypto(),
                handshake_timeout,
                alpn: Vec::new(),
            })
        } else {
            None
        };
        let uri_path = present(self.path).unwrap_or_else(|| "/dns-query".into());
        if !uri_path.starts_with('/') || uri_path.contains('?') {
            return Err(invalid(format!(
                "{path}.path: expected an absolute HTTP path"
            )));
        }
        Ok(InboundDns {
            protocols,
            tls,
            path: uri_path,
            handshake_timeout,
        })
    }
}

impl InboundDns {
    pub(crate) fn tls_config(
        &self,
        clock: Option<Arc<dyn cheese_tls::TimeProvider>>,
    ) -> std::io::Result<Option<cheese_tls::ServerConfig>> {
        self.tls
            .as_ref()
            .map(|tls| {
                cheese_tls::server_config_with_crypto(
                    tls.certificate.as_pem(),
                    tls.key.as_pem(),
                    clock,
                    tls.versions,
                    tls.client_auth.as_ref(),
                    &tls.crypto,
                )
            })
            .transpose()
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Optimistic {
    Enabled(bool),
    Options {
        enabled: Option<bool>,
        timeout: Option<String>,
    },
}

impl Optimistic {
    fn stale_for(self) -> DecodeResult<std::time::Duration> {
        let (enabled, window) = match self {
            Self::Enabled(enabled) => (enabled, None),
            Self::Options { enabled, timeout } => (enabled.unwrap_or_default(), timeout),
        };
        if !enabled {
            return Ok(std::time::Duration::ZERO);
        }
        Ok(duration(window.as_deref(), "dns.optimistic.timeout")?
            .unwrap_or(std::time::Duration::from_secs(3 * 86_400)))
    }
}

pub(crate) fn duration(
    value: Option<&str>,
    path: &str,
) -> DecodeResult<Option<std::time::Duration>> {
    value
        .filter(|value| !value.is_empty())
        .map(|value| {
            super::parse_duration(value).ok_or_else(|| invalid(format!("{path}: invalid duration")))
        })
        .transpose()
        .map(|duration| duration.filter(|duration| !duration.is_zero()))
}

pub(super) fn subnet(
    value: Option<&str>,
    remove: bool,
    path: &str,
) -> DecodeResult<Option<cheese_dns::Subnet>> {
    let value = value.filter(|value| !value.is_empty());
    if remove {
        if value.is_some() {
            return Err(invalid(format!(
                "{path}: conflicting client subnet options"
            )));
        }
        return Ok(Some(cheese_dns::Subnet::Remove));
    }
    value
        .map(|value| {
            cheese_dns::Subnet::parse(value)
                .map_err(|error| invalid(format!("{path}.client_subnet: {error}")))
        })
        .transpose()
}

impl DnsInput {
    pub(super) fn build(self) -> DecodeResult<DnsConfig> {
        let mut tags = std::collections::HashSet::new();
        let servers = self
            .servers
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(index, options)| {
                let tag = present(options.tag.clone()).unwrap_or_else(|| index.to_string());
                if !tags.insert(tag.clone()) {
                    return Err(invalid(format!("duplicate DNS server tag {tag:?}")));
                }
                let server = options.build(&tag)?;
                Ok((tag, server))
            })
            .collect::<DecodeResult<_>>()?;
        let stale_for = self
            .optimistic
            .map(Optimistic::stale_for)
            .transpose()?
            .unwrap_or_default();
        let disable_cache = self.disable_cache.unwrap_or_default();
        let disable_expire = self.disable_expire.unwrap_or_default();
        if !stale_for.is_zero() && (disable_cache || disable_expire) {
            return Err(invalid(
                "dns.optimistic conflicts with disable_cache or disable_expire",
            ));
        }
        let strategy = self.strategy.and_then(StrategyInput::strategy);
        Ok(DnsConfig {
            servers,
            strategy: strategy.unwrap_or_default(),
            rules: self.rules,
            reverse_mapping: self.reverse_mapping.unwrap_or_default(),
            disable_cache,
            cache_capacity: u64::from(self.cache_capacity.unwrap_or_default()).max(1024),
            cache_policy: cheese_dns::CachePolicy {
                stale_for,
                disable_expire,
            },
            exchange: cheese_dns::ExchangeOptions {
                strategy,
                timeout: duration(self.timeout.as_deref(), "dns.timeout")?,
                client_subnet: subnet(self.client_subnet.as_deref(), false, "dns")?,
                ..Default::default()
            },
        })
    }
}

impl ServerOptions {
    fn build(self, tag: &str) -> DecodeResult<DnsServer> {
        match self.kind.as_str() {
            "local" => {
                let mut neighbor_domain = OneOrMany::into_vec(self.neighbor_domain);
                for suffix in &mut neighbor_domain {
                    if !suffix.starts_with('.') || suffix.contains("..") {
                        return Err(invalid(format!(
                            "DNS server {tag:?}.neighbor_domain: invalid suffix {suffix:?}"
                        )));
                    }
                    if suffix != "." {
                        *suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
                    }
                }
                Ok(DnsServer::Local {
                    prefer_go: self.prefer_go.unwrap_or_default(),
                    neighbor_domain,
                    detour: present(self.detour),
                })
            }
            "hosts" => Ok(DnsServer::Hosts {
                paths: OneOrMany::into_vec(self.path)
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
                predefined: self
                    .predefined
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(key, value)| (key, OneOrMany::into_vec(Some(value))))
                    .collect(),
            }),
            "dhcp" => Ok(DnsServer::Dhcp {
                interface: OneOrMany::into_vec(self.interface).into_iter().next(),
                detour: present(self.detour),
            }),
            "mdns" => Ok(DnsServer::Mdns {
                interfaces: OneOrMany::into_vec(self.interface),
            }),
            "resolved" => Ok(DnsServer::Resolved {
                service: present(self.service).ok_or_else(|| {
                    invalid(format!(
                        "DNS server {tag:?}.service: expected a resolved service tag"
                    ))
                })?,
                accept_default: self.accept_default_resolvers.unwrap_or_default(),
            }),
            "fakeip" => fakeip(self.inet4_range, self.inet6_range),
            "udp" => self.remote(Protocol::Udp, tag),
            "tcp" => self.remote(Protocol::Tcp, tag),
            "tls" => self.remote(Protocol::Tls, tag),
            "https" => self.remote(Protocol::Https, tag),
            "h3" => self.remote(Protocol::H3, tag),
            "quic" => self.remote(Protocol::Quic, tag),
            _ => Err(invalid(format!(
                "DNS server {tag:?}: unsupported DNS server type {:?}",
                self.kind
            ))),
        }
    }

    fn remote(mut self, protocol: Protocol, tag: &str) -> DecodeResult<DnsServer> {
        let path = format!("DNS server {tag:?}");
        let (socket, connect_timeout) =
            std::mem::take(&mut self.dial).build(std::mem::take(&mut self.socket), &path)?;
        let target = std::mem::take(&mut self.server).destination(&path, Some(protocol.port()))?;
        let bootstrap = resolver(
            self.domain_resolver.take(),
            &format!("{path}.domain_resolver"),
        )?;
        let detour = present(self.detour.take());
        if matches!(target, Destination::Domain(..)) && bootstrap.is_none() && detour.is_none() {
            return Err(invalid(format!(
                "{path}: missing domain_resolver for DNS server host"
            )));
        }
        let secure = if matches!(protocol, Protocol::Tcp | Protocol::Udp) {
            None
        } else {
            Some(self.secure(&target, &path)?)
        };
        Ok(DnsServer::Remote(Box::new(RemoteDns {
            protocol,
            target,
            detour,
            bootstrap,
            secure,
            socket,
            connect_timeout,
        })))
    }

    fn secure(self, target: &Destination, context: &str) -> DecodeResult<SecureDns> {
        let (host, authority) = match target {
            Destination::Ip(address) => (address.ip().to_string(), address.to_string()),
            Destination::Domain(host, port) => (host.clone(), format!("{host}:{port}")),
        };
        let mut tls = self.tls.unwrap_or_default();
        if tls.enabled == Some(false) {
            return Err(invalid(format!("{context}.tls: secure DNS requires TLS")));
        }
        let (certificate, pins) = tls.trust(context)?;
        let client_identity = tls.client_identity(context)?;
        let handshake_timeout = tls.handshake_timeout(context)?;
        let crypto = tls.crypto(context)?;
        let name = present(tls.server_name).unwrap_or(host);
        let path = OneOrMany::into_vec(self.path)
            .into_iter()
            .next()
            .unwrap_or_else(|| "/dns-query".into());
        if !path.starts_with('/') {
            return Err(invalid(format!(
                "{context}.path: expected an absolute HTTP path"
            )));
        }
        let uri = format!("https://{authority}{path}")
            .parse()
            .map_err(|error| invalid(format!("{context}.path: {error}")))?;
        let method = match self.method.as_deref() {
            None | Some("" | "POST") => http::Method::POST,
            Some("GET") => http::Method::GET,
            _ => return Err(invalid(format!("{context}.method: expected GET or POST"))),
        };
        let mut headers = http::HeaderMap::new();
        for (key, values) in self.headers.unwrap_or_default() {
            let key = http::HeaderName::from_bytes(key.as_bytes())
                .map_err(|error| invalid(format!("{context}.headers: {error}")))?;
            for value in OneOrMany::into_vec(Some(values)) {
                headers.append(
                    key.clone(),
                    value
                        .parse()
                        .map_err(|error| invalid(format!("{context}.headers: {error}")))?,
                );
            }
        }
        Ok(SecureDns {
            name,
            uri,
            method,
            headers,
            handshake_timeout,
            certificate,
            client_identity,
            crypto,
            pins,
            insecure: tls.insecure.unwrap_or_default(),
            disable_sni: tls.disable_sni.unwrap_or_default(),
            versions: versions(
                tls.min_version.as_deref(),
                tls.max_version.as_deref(),
                context,
            )?,
        })
    }
}

fn fakeip(v4: Option<String>, v6: Option<String>) -> DecodeResult<DnsServer> {
    let range = |text: Option<String>, name, ipv4| {
        text.map(|text| {
            text.parse::<ipnet::IpNet>()
                .ok()
                .filter(|prefix| prefix.addr().is_ipv4() == ipv4)
                .ok_or_else(|| invalid(format!("FakeIP {name}: invalid prefix")))
        })
        .transpose()
    };
    Ok(DnsServer::FakeIp {
        v4: range(v4, "inet4_range", true)?,
        v6: range(v6, "inet6_range", false)?,
    })
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub(super) enum ServiceInput {
    Resolved {
        tag: Option<String>,
        listen: Option<IpAddr>,
        listen_port: Option<u16>,
    },
}

#[derive(Clone)]
pub(crate) struct ResolvedConfig {
    pub tag: String,
    pub address: std::net::SocketAddr,
}

pub(super) fn build_services(services: Vec<ServiceInput>) -> DecodeResult<Vec<ResolvedConfig>> {
    let mut tags = std::collections::HashSet::new();
    services
        .into_iter()
        .enumerate()
        .map(|(index, service)| {
            let ServiceInput::Resolved {
                tag,
                listen,
                listen_port,
            } = service;
            let tag = present(tag).unwrap_or_else(|| index.to_string());
            if !tags.insert(tag.clone()) {
                return Err(invalid(format!(
                    "services[{index}].tag: duplicate service tag {tag:?}"
                )));
            }
            Ok(ResolvedConfig {
                tag,
                address: (
                    listen.unwrap_or_else(|| std::net::Ipv4Addr::new(127, 0, 0, 53).into()),
                    listen_port.unwrap_or(53),
                )
                    .into(),
            })
        })
        .collect()
}
