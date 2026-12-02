use std::{
    collections::HashSet,
    error::Error,
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
};

pub use cheeze_dns::Strategy as DomainStrategy;
use cheeze_transport::{auth::Credentials, tcp::Destination};
use serde_json::{Map, Value};

use super::section_field;

mod hysteria2;
mod ntp;
mod proxy_tls;
mod trojan;
pub use hysteria2::{Hysteria2Inbound, Hysteria2Outbound};
pub(crate) use ntp::NtpConfig;
pub use trojan::{TrojanInbound, TrojanOutbound};

/// The inbound and outbound settings understood by the proxy service.
#[derive(Debug)]
pub struct ServiceConfig {
    /// Listeners to bind, in configuration order.
    pub inbounds: Vec<InboundConfig>,
    /// Outbounds available to routing, in configuration order.
    pub outbounds: Vec<OutboundConfig>,
}

/// Address, protocol settings, and routing identity for one inbound listener.
#[derive(Debug)]
pub struct InboundConfig {
    /// Local socket address to bind. Port zero requests a system-assigned port.
    pub listen: SocketAddr,
    /// Protocol and its listener-specific settings.
    pub kind: InboundKind,
    /// Inbound tag attached to client traffic for routing.
    pub tag: String,
}

/// Supported protocols for accepting proxy traffic.
#[derive(Debug)]
pub enum InboundKind {
    /// SOCKS5 proxy with the supplied users. An empty list permits anonymous clients.
    Socks(Vec<Credentials>),
    /// HTTP proxy with optional TLS and Basic authentication.
    Http {
        /// Accepted users. An empty list permits anonymous clients.
        users: Vec<Credentials>,
        /// Server TLS settings. When absent, the listener accepts plain HTTP.
        tls: Option<InboundTlsConfig>,
    },
    /// Hysteria 2 over QUIC with its required TLS and server settings.
    Hysteria2(Box<Hysteria2Inbound>),
    /// Trojan over TCP, with optional TLS on the carrier.
    Trojan(TrojanInbound),
}
impl InboundKind {
    /// Returns the protocol name used in the configuration.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Socks(_) => "socks",
            Self::Http { .. } => "http",
            Self::Hysteria2(_) => "hysteria2",
            Self::Trojan(_) => "trojan",
        }
    }
}

/// Settings for one outbound that the engine can select by tag.
#[derive(Debug)]
pub struct OutboundConfig {
    /// Tag referenced by routing rules, the default route, or another outbound.
    pub tag: String,
    /// Protocol and its outbound-specific settings.
    pub kind: OutboundKind,
    /// The configured tag of the upstream outbound.
    pub detour: Option<String>,
    /// Optional resolver policy for domain targets dialed by this outbound.
    pub domain_resolver: Option<DomainResolverConfig>,
}

/// Selects a configured DNS upstream and query options for a domain lookup.
#[derive(Clone, Debug)]
pub struct DomainResolverConfig {
    /// Tag of the DNS upstream to query.
    pub server: String,
    /// Optional IP address-family policy for host lookups.
    pub strategy: Option<DomainStrategy>,
    /// Cache and TTL settings applied to the DNS exchange.
    pub exchange: cheeze_dns::ExchangeOptions,
}

pub(crate) fn parse_domain_strategy(value: &str) -> Option<DomainStrategy> {
    match value {
        "prefer_ipv4" => Some(DomainStrategy::PreferIpv4),
        "prefer_ipv6" => Some(DomainStrategy::PreferIpv6),
        "ipv4_only" => Some(DomainStrategy::Ipv4Only),
        "ipv6_only" => Some(DomainStrategy::Ipv6Only),
        _ => None,
    }
}

/// PEM files used to terminate TLS on an HTTP proxy listener.
#[derive(Debug)]
pub struct InboundTlsConfig {
    /// Path to the PEM-encoded certificate chain.
    pub certificate_path: PathBuf,
    /// Path to the PEM-encoded private key for the certificate.
    pub key_path: PathBuf,
}

/// Settings for TLS on an outbound HTTP proxy connection.
#[derive(Debug)]
pub struct OutboundTlsConfig {
    /// TLS peer name. The proxy host is used when this is absent.
    pub server_name: Option<String>,
    /// Optional path to a PEM bundle that supplies the trusted roots.
    pub certificate_path: Option<PathBuf>,
}

/// Supported ways to reach a routed destination.
#[derive(Debug)]
pub enum OutboundKind {
    /// Open a system-backed path to the destination without a proxy hop.
    Direct,
    /// Reach the destination through a SOCKS5 proxy.
    Socks5 {
        /// Address of the SOCKS5 proxy server.
        server: Destination,
        /// Optional username and password for SOCKS5 authentication.
        credentials: Option<Credentials>,
        /// Requested TCP and UDP capabilities. UDP also requires a native control socket.
        network: Socks5Network,
    },
    /// Reach the destination through an HTTP CONNECT proxy.
    Http {
        /// Optional TLS for the carrier stream to the HTTP proxy.
        tls: Option<OutboundTlsConfig>,
        /// Address of the HTTP proxy server.
        server: Destination,
        /// Optional HTTP Basic proxy credentials.
        credentials: Option<Credentials>,
    },
    /// Reach the destination through a Hysteria 2 proxy over QUIC.
    Hysteria2 {
        /// Address of the Hysteria 2 proxy server.
        server: Destination,
        /// Hysteria 2 authentication, transport, and TLS settings.
        options: Box<Hysteria2Outbound>,
    },
    /// Reach the destination through a Trojan proxy over a byte stream.
    Trojan {
        /// Address of the Trojan proxy server.
        server: Destination,
        /// Trojan authentication, network, and TLS settings.
        options: Box<TrojanOutbound>,
    },
}

/// Traffic types requested for a SOCKS5, Trojan, or Hysteria 2 outbound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Socks5Network {
    /// Enable only TCP streams.
    Tcp,
    /// Enable only UDP datagrams.
    Udp,
    /// Enable both TCP streams and UDP datagrams when the underlying path allows them.
    Both,
}

/// Error decoding proxy settings or validating their configuration fields.
#[derive(Debug)]
pub struct ServiceConfigError(String);

impl fmt::Display for ServiceConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for ServiceConfigError {}

type DecodeResult<T> = Result<T, ServiceConfigError>;

impl ServiceConfig {
    pub(super) fn decode(document: &Map<String, Value>) -> DecodeResult<Self> {
        if !components(document, "endpoints")?.is_empty() {
            return Err(invalid("endpoints are not supported by the proxy service"));
        }
        let entries = components(document, "inbounds")?;
        if entries.is_empty() {
            return Err(invalid("expected at least one inbound"));
        }
        let inbounds = entries
            .iter()
            .enumerate()
            .map(|(index, value)| InboundConfig::decode(value, index))
            .collect::<DecodeResult<Vec<_>>>()?;
        let mut tags = HashSet::new();
        for (index, inbound) in inbounds.iter().enumerate() {
            if !tags.insert(inbound.tag.as_str()) {
                return Err(invalid(format!(
                    "inbounds[{index}].tag: duplicate inbound tag {:?}",
                    inbound.tag
                )));
            }
        }
        Ok(Self {
            inbounds,
            outbounds: decode_outbounds(document)?,
        })
    }
}

pub(crate) fn decode_outbounds(document: &Map<String, Value>) -> DecodeResult<Vec<OutboundConfig>> {
    components(document, "outbounds")?
        .iter()
        .enumerate()
        .map(|(index, value)| OutboundConfig::decode(value, index))
        .collect()
}

pub(crate) fn route_final(document: &Map<String, Value>) -> DecodeResult<Option<&str>> {
    let Some(route) = section_field(document, "route").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    string(object(route, "route")?, "final")
        .map(|tag| tag.filter(|tag| !tag.is_empty()))
        .map_err(|error| invalid(format!("route.{error}")))
}

impl InboundConfig {
    fn decode(value: &Value, index: usize) -> DecodeResult<Self> {
        let path = format!("inbounds[{index}]");
        let inbound = object(value, &path)?;
        let string = |key| string(inbound, key).map_err(|error| invalid(format!("{path}.{error}")));
        let protocol = string("type")?;
        let supported: &[&str] = match protocol {
            Some("socks") => &["type", "tag", "listen", "listen_port", "users"],
            Some("http") => &["type", "tag", "listen", "listen_port", "users", "tls"],
            Some("hysteria2") => hysteria2::INBOUND_FIELDS,
            Some("trojan") => trojan::INBOUND_FIELDS,
            _ => {
                return Err(invalid(format!(
                    "{path}.type: expected socks, http, trojan or hysteria2"
                )));
            }
        };
        validate_fields(inbound, &path, supported)?;
        let kind = match protocol {
            Some("socks") => {
                InboundKind::Socks(users(inbound, &path, Credentials::validate_socks5)?)
            }
            Some("http") => InboundKind::Http {
                users: users(inbound, &path, Credentials::validate_http_basic)?,
                tls: inbound_tls(inbound, &path)?,
            },
            Some("trojan") => InboundKind::Trojan(trojan::inbound(inbound, &path)?),
            Some("hysteria2") => {
                InboundKind::Hysteria2(Box::new(hysteria2::inbound(inbound, &path)?))
            }
            _ => unreachable!(),
        };
        let ip = string("listen")?
            .map(str::parse::<IpAddr>)
            .transpose()
            .map_err(|_| invalid(format!("{path}.listen: expected an IP address")))?
            .unwrap_or(Ipv4Addr::LOCALHOST.into());
        let port = port(inbound, "listen_port")
            .ok_or_else(|| invalid(format!("{path}.listen_port: expected a port")))?;
        let tag = string("tag")?
            .filter(|tag| !tag.is_empty())
            .map_or_else(|| index.to_string(), str::to_owned);
        Ok(Self {
            listen: SocketAddr::new(ip, port),
            kind,
            tag,
        })
    }
}

impl OutboundConfig {
    fn decode(outbound: &Value, index: usize) -> DecodeResult<Self> {
        let path = format!("outbounds[{index}]");
        let fields = object(outbound, &path)?;
        let kind = outbound_kind(fields, &path)?;
        let tag = string(fields, "tag")?
            .filter(|tag| !tag.is_empty())
            .map_or_else(|| index.to_string(), str::to_owned);
        let detour = string(fields, "detour")
            .map_err(|error| invalid(format!("{path}.{error}")))?
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned);
        let domain_resolver = decode_domain_resolver(fields, &path)?;
        Ok(Self {
            tag,
            kind,
            detour,
            domain_resolver,
        })
    }
}

fn decode_domain_resolver(
    fields: &Map<String, Value>,
    path: &str,
) -> DecodeResult<Option<DomainResolverConfig>> {
    domain_resolver(fields, "domain_resolver", path)
}

pub(crate) fn domain_resolver(
    fields: &Map<String, Value>,
    key: &str,
    path: &str,
) -> DecodeResult<Option<DomainResolverConfig>> {
    let Some(value) = section_field(fields, key).filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let path = format!("{path}.{key}");
    let (server, strategy, exchange) = match value {
        Value::String(server) if server.is_empty() => return Ok(None),
        Value::String(server) => (
            Some(server.as_str()),
            None,
            cheeze_dns::ExchangeOptions::default(),
        ),
        _ => {
            let fields = object(value, &path)?;
            validate_fields(
                fields,
                &path,
                &[
                    "server",
                    "strategy",
                    "disable_cache",
                    "disable_optimistic_cache",
                    "rewrite_ttl",
                ],
            )?;
            let server =
                string(fields, "server").map_err(|error| invalid(format!("{path}.{error}")))?;
            let strategy =
                string(fields, "strategy").map_err(|error| invalid(format!("{path}.{error}")))?;
            let strategy = strategy
                .filter(|value| !value.is_empty())
                .map(|value| {
                    parse_domain_strategy(value)
                        .ok_or_else(|| invalid(format!("{path}.strategy: invalid DNS strategy")))
                })
                .transpose()?;
            (server, strategy, dns_exchange_options(fields, &path)?)
        }
    };
    let server = server
        .filter(|server| !server.is_empty())
        .ok_or_else(|| invalid(format!("{path}.server: expected a DNS server tag")))?;
    Ok(Some(DomainResolverConfig {
        server: server.to_owned(),
        strategy,
        exchange,
    }))
}

pub(crate) fn dns_exchange_options(
    fields: &Map<String, Value>,
    path: &str,
) -> DecodeResult<cheeze_dns::ExchangeOptions> {
    let disable_cache = match section_field(fields, "disable_cache") {
        None | Some(Value::Null) => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| invalid(format!("{path}.disable_cache: expected a boolean")))?,
    };
    let rewrite_ttl = match section_field(fields, "rewrite_ttl") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|ttl| u32::try_from(ttl).ok())
                .ok_or_else(|| {
                    invalid(format!(
                        "{path}.rewrite_ttl: expected a nonnegative integer"
                    ))
                })?,
        ),
    };
    Ok(cheeze_dns::ExchangeOptions {
        disable_cache,
        rewrite_ttl,
    })
}

fn outbound_kind(fields: &Map<String, Value>, path: &str) -> DecodeResult<OutboundKind> {
    match string(fields, "type")? {
        Some("direct") => {
            validate_fields(fields, path, &["type", "tag", "detour", "domain_resolver"])?;
            Ok(OutboundKind::Direct)
        }
        Some("socks") => {
            validate_fields(
                fields,
                path,
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "version",
                    "network",
                    "detour",
                    "domain_resolver",
                    "username",
                    "password",
                ],
            )?;
            if !matches!(string(fields, "version")?, None | Some("" | "5")) {
                return Err(invalid(format!("{path}.version: expected SOCKS version 5")));
            }
            Ok(OutboundKind::Socks5 {
                server: server(fields, path)?,
                credentials: credentials(fields, path, Credentials::validate_socks5)?,
                network: socks_network(section_field(fields, "network"), path)?,
            })
        }
        Some("http") => {
            validate_fields(
                fields,
                path,
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "detour",
                    "domain_resolver",
                    "username",
                    "password",
                    "tls",
                ],
            )?;
            Ok(OutboundKind::Http {
                tls: outbound_tls(fields, path)?,
                server: server(fields, path)?,
                credentials: credentials(fields, path, Credentials::validate_http_basic)?,
            })
        }
        Some("hysteria2") => hysteria2::outbound(fields, path),
        Some("trojan") => trojan::outbound(fields, path),
        _ => Err(invalid(format!(
            "{path}.type: expected direct, socks, http, trojan or hysteria2"
        ))),
    }
}

fn socks_network(value: Option<&Value>, path: &str) -> DecodeResult<Socks5Network> {
    let invalid_network = || {
        invalid(format!(
            "{path}.network: expected tcp, udp, or an array of both"
        ))
    };
    let entries = match value {
        None | Some(Value::Null) => &[],
        Some(Value::String(name)) if name.is_empty() => &[],
        Some(value @ Value::String(_)) => std::slice::from_ref(value),
        Some(Value::Array(entries)) => entries,
        _ => return Err(invalid_network()),
    };
    let mut tcp = false;
    let mut udp = false;
    for entry in entries {
        match entry.as_str() {
            Some("tcp") => tcp = true,
            Some("udp") => udp = true,
            _ => return Err(invalid_network()),
        }
    }
    Ok(match (tcp, udp) {
        (true, false) => Socks5Network::Tcp,
        (false, true) => Socks5Network::Udp,
        _ => Socks5Network::Both,
    })
}

fn inbound_tls(fields: &Map<String, Value>, path: &str) -> DecodeResult<Option<InboundTlsConfig>> {
    let path = format!("{path}.tls");
    let Some(tls) = enabled_tls(fields, &path, &["enabled", "certificate_path", "key_path"])?
    else {
        return Ok(None);
    };
    let required = |name| {
        tls_string(tls, &path, name)?
            .map(PathBuf::from)
            .ok_or_else(|| invalid(format!("{path}.{name}: expected a PEM file path")))
    };
    Ok(Some(InboundTlsConfig {
        certificate_path: required("certificate_path")?,
        key_path: required("key_path")?,
    }))
}

fn outbound_tls(
    fields: &Map<String, Value>,
    path: &str,
) -> DecodeResult<Option<OutboundTlsConfig>> {
    let path = format!("{path}.tls");
    let Some(tls) = enabled_tls(
        fields,
        &path,
        &["enabled", "server_name", "certificate_path"],
    )?
    else {
        return Ok(None);
    };
    Ok(Some(OutboundTlsConfig {
        server_name: tls_string(tls, &path, "server_name")?.map(str::to_owned),
        certificate_path: tls_string(tls, &path, "certificate_path")?.map(PathBuf::from),
    }))
}

fn enabled_tls<'a>(
    fields: &'a Map<String, Value>,
    path: &str,
    supported: &[&str],
) -> DecodeResult<Option<&'a Map<String, Value>>> {
    let Some(value) = section_field(fields, "tls").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let tls = object(value, path)?;
    validate_fields(tls, path, supported)?;
    match section_field(tls, "enabled") {
        None | Some(Value::Null | Value::Bool(false)) => Ok(None),
        Some(Value::Bool(true)) => Ok(Some(tls)),
        _ => Err(invalid(format!("{path}.enabled: expected a boolean"))),
    }
}

fn tls_string<'a>(
    fields: &'a Map<String, Value>,
    path: &str,
    name: &str,
) -> DecodeResult<Option<&'a str>> {
    string(fields, name)
        .map_err(|error| invalid(format!("{path}.{error}")))
        .map(|value| value.filter(|value| !value.is_empty()))
}

fn users(
    fields: &Map<String, Value>,
    path: &str,
    validate: fn(&Credentials) -> std::io::Result<()>,
) -> DecodeResult<Vec<Credentials>> {
    let users = components(fields, "users")
        .map_err(|error| invalid(format!("{path}.{error}")))?
        .iter()
        .enumerate()
        .map(|(index, user)| {
            let path = format!("{path}.users[{index}]");
            let user = object(user, &path)?;
            validate_fields(user, &path, &["username", "password"])?;
            credentials(user, &path, validate)?
                .ok_or_else(|| invalid(format!("{path}.username: expected a username")))
        })
        .collect::<DecodeResult<Vec<_>>>()?;
    let mut names = HashSet::new();
    for (index, user) in users.iter().enumerate() {
        if !names.insert(&user.username) {
            return Err(invalid(format!(
                "{path}.users[{index}].username: duplicate username"
            )));
        }
    }
    Ok(users)
}

fn credentials(
    fields: &Map<String, Value>,
    path: &str,
    validate: fn(&Credentials) -> std::io::Result<()>,
) -> DecodeResult<Option<Credentials>> {
    let string = |key| string(fields, key).map_err(|error| invalid(format!("{path}.{error}")));
    let username = string("username")?.unwrap_or_default();
    let password = string("password")?.unwrap_or_default();
    if username.is_empty() && password.is_empty() {
        return Ok(None);
    }
    if username.is_empty() {
        return Err(invalid(format!("{path}.username: expected a username")));
    }
    let credentials = Credentials {
        username: username.to_owned(),
        password: password.to_owned(),
    };
    validate(&credentials).map_err(|error| invalid(format!("{path}: {error}")))?;
    Ok(Some(credentials))
}

fn server(fields: &Map<String, Value>, path: &str) -> DecodeResult<Destination> {
    server_with_port(fields, path, port(fields, "server_port"))
}

fn server_with_port(
    fields: &Map<String, Value>,
    path: &str,
    port: Option<u16>,
) -> DecodeResult<Destination> {
    let host = string(fields, "server")?
        .filter(|host| !host.is_empty() && !host.contains('\0'))
        .ok_or_else(|| invalid(format!("{path}.server: expected a host")))?;
    let port = port
        .filter(|port| *port != 0)
        .ok_or_else(|| invalid(format!("{path}.server_port: expected a nonzero port")))?;
    let ip = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    Ok(match ip.parse::<IpAddr>() {
        Ok(ip) => Destination::Ip(SocketAddr::new(ip, port)),
        Err(_) => Destination::Domain(host.to_owned(), port),
    })
}

fn port(fields: &Map<String, Value>, key: &str) -> Option<u16> {
    section_field(fields, key)
        .and_then(Value::as_u64)
        .and_then(|number| u16::try_from(number).ok())
}

fn components<'a>(fields: &'a Map<String, Value>, key: &str) -> DecodeResult<&'a [Value]> {
    match section_field(fields, key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        _ => Err(invalid(format!("{key}: expected an array"))),
    }
}

fn object<'a>(value: &'a Value, path: &str) -> DecodeResult<&'a Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| invalid(format!("{path}: expected an object")))
}

fn validate_fields(
    fields: &Map<String, Value>,
    path: &str,
    supported: &[&str],
) -> DecodeResult<()> {
    if let Some(field) = fields
        .keys()
        .find(|key| !supported.iter().any(|name| key.eq_ignore_ascii_case(name)))
    {
        return Err(invalid(format!("{path}.{field}: unsupported option")));
    }
    Ok(())
}

fn string<'a>(fields: &'a Map<String, Value>, key: &str) -> DecodeResult<Option<&'a str>> {
    match section_field(fields, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        _ => Err(invalid(format!("{key}: expected a string"))),
    }
}

fn invalid(message: impl Into<String>) -> ServiceConfigError {
    ServiceConfigError(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn decodes_inbounds_in_config_order_with_distinct_default_tags() {
        let config = Config::parse(
            r#"{"inbounds":[
            {"type":"socks","listen_port":9000},
            {"type":"http","tag":"web","listen_port":8080},
            {"type":"socks","listen_port":9001}
        ]}"#,
        )
        .unwrap();
        let options = config.service_config().unwrap();
        let settings: Vec<_> = options
            .inbounds
            .iter()
            .map(|inbound| {
                (
                    inbound.kind.name(),
                    inbound.tag.as_str(),
                    inbound.listen.port(),
                )
            })
            .collect();
        assert_eq!(
            settings,
            [
                ("socks", "0", 9000),
                ("http", "web", 8080),
                ("socks", "2", 9001)
            ]
        );
        assert!(options.outbounds.is_empty());
    }

    #[test]
    fn rejects_duplicate_tags_including_implicit_tags() {
        let config = Config::parse(
            r#"{"inbounds":[
            {"type":"socks","listen_port":9000},
            {"type":"http","tag":"0","listen_port":8080}
        ]}"#,
        )
        .unwrap();
        let Err(error) = config.service_config() else {
            panic!("expected a duplicate tag error");
        };
        assert_eq!(
            error.to_string(),
            "inbounds[1].tag: duplicate inbound tag \"0\""
        );
    }

    #[test]
    fn decodes_merged_outbounds_without_resolving_detour_tags() {
        let base = Config::parse(r#"{"inbounds":[{"type":"socks","listen_port":1080}]}"#).unwrap();
        let extra = Config::parse(
            r#"{"OUTBOUNDS":[
            {"type":"http","tag":"exit","server":"[::1]","server_port":8080,"detour":"unresolved"},
            {"type":"socks","server":"proxy.example","server_port":1080,"network":["tcp"]}
        ]}"#,
        )
        .unwrap();
        let merged = Config::merge([("base.json", &base), ("extra.json", &extra)]).unwrap();
        let config = merged.service_config().unwrap();
        let [exit, socks] = config.outbounds.as_slice() else {
            panic!("expected both outbounds");
        };
        assert_eq!(exit.tag, "exit");
        assert_eq!(exit.detour.as_deref(), Some("unresolved"));
        assert!(matches!(
            &exit.kind,
            OutboundKind::Http { server: Destination::Ip(address), credentials: None, .. }
                if *address == "[::1]:8080".parse::<SocketAddr>().unwrap()
        ));
        assert_eq!(socks.tag, "1");
        assert!(matches!(
            &socks.kind,
            OutboundKind::Socks5 { server: Destination::Domain(host, 1080), credentials: None, .. }
                if host == "proxy.example"
        ));
    }

    #[test]
    fn validates_credentials_for_each_protocol() {
        let config = Config::parse(
            r#"{
            "inbounds":[{"type":"socks","listen_port":1080,
                         "users":[{"username":"alice","password":"socks-pass"}]}],
            "outbounds":[{"type":"http","server":"proxy.example","server_port":8080,
                          "username":"bob","password":""}]
        }"#,
        )
        .unwrap()
        .service_config()
        .unwrap();
        assert!(
            matches!(&config.inbounds[0].kind,InboundKind::Socks(users) if users[0].username=="alice")
        );
        assert!(matches!(&config.outbounds[0].kind,
            OutboundKind::Http { credentials: Some(user), .. } if user.username == "bob" && user.password.is_empty()
        ));
        for (proxy, username, password, error) in [
            ("socks", "alice", "", "password must be 1 to 255 bytes"),
            (
                "http",
                "alice:other",
                "password",
                "invalid HTTP Basic username",
            ),
            ("http", "", "password", "expected a username"),
        ] {
            let source = format!(
                r#"{{
                "inbounds":[{{"type":"socks","listen_port":1080}}],
                "outbounds":[{{"type":"{proxy}","server":"proxy.example","server_port":1080,
                              "username":"{username}","password":"{password}"}}]
            }}"#
            );
            let actual = Config::parse(source).unwrap().service_config().unwrap_err();
            assert!(actual.to_string().contains(error), "{actual}");
        }
    }

    #[test]
    fn decodes_http_tls_paths_and_server_name_without_reading_files() {
        let config = Config::parse(
            r#"{
            "inbounds":[{"type":"http","listen_port":8080,"TLS":{
                "ENABLED":true,"certificate_path":"proxy.pem","key_path":"proxy-key.pem"
            }}],
            "outbounds":[{"type":"http","server":"127.0.0.1","server_port":8081,"tls":{
                "enabled":true,"server_name":"proxy.example","certificate_path":"root.pem"
            }}]
        }"#,
        )
        .unwrap()
        .service_config()
        .unwrap();

        let InboundKind::Http {
            tls: Some(inbound), ..
        } = &config.inbounds[0].kind
        else {
            panic!("expected HTTPS inbound")
        };
        assert_eq!(inbound.certificate_path.to_str(), Some("proxy.pem"));
        assert_eq!(inbound.key_path.to_str(), Some("proxy-key.pem"));
        let OutboundKind::Http {
            tls: Some(outbound),
            ..
        } = &config.outbounds[0].kind
        else {
            panic!("expected HTTPS outbound")
        };
        assert_eq!(outbound.server_name.as_deref(), Some("proxy.example"));
        assert_eq!(
            outbound.certificate_path.as_deref(),
            Some(std::path::Path::new("root.pem"))
        );
    }

    #[test]
    fn only_enabled_http_tls_requires_credentials() {
        let disabled = Config::parse(
            r#"{
            "inbounds":[{"type":"http","listen_port":8080,"tls":{"enabled":false}}]
        }"#,
        )
        .unwrap();
        assert!(matches!(
            disabled.service_config().unwrap().inbounds[0].kind,
            InboundKind::Http { tls: None, .. }
        ));
        let missing = Config::parse(
            r#"{
            "inbounds":[{"type":"http","listen_port":8080,"tls":{"enabled":true}}]
        }"#,
        )
        .unwrap();
        assert!(
            missing
                .service_config()
                .unwrap_err()
                .to_string()
                .contains("tls.certificate_path")
        );
        let socks = Config::parse(
            r#"{
            "inbounds":[{"type":"socks","listen_port":1080,"tls":{"enabled":true}}]
        }"#,
        )
        .unwrap();
        assert!(
            socks
                .service_config()
                .unwrap_err()
                .to_string()
                .contains("tls: unsupported option")
        );
    }
}
