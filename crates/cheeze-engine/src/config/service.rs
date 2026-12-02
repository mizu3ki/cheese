use std::{
    collections::HashSet,
    error::Error,
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
};

pub use cheeze_dns::Strategy as DomainStrategy;
use cheeze_transport::{auth::Credentials, tcp::Destination};
use serde::Deserialize;

use super::input::{OneOrMany, Unsupported, present, reject_extra};

mod hysteria2;
mod ntp;
pub(super) mod proxy_tls;
mod quic;
mod trojan;
mod tuic;
pub use hysteria2::{Hysteria2Inbound, Hysteria2Outbound};
pub(crate) use ntp::NtpConfig;
pub(super) use ntp::NtpInput;
pub use trojan::{TrojanInbound, TrojanOutbound};
pub use tuic::{TuicInbound, TuicOutbound};

/// The inbound and outbound settings understood by the proxy service.
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    /// Listeners to bind, in configuration order.
    pub inbounds: Vec<InboundConfig>,
    /// Outbounds available to routing, in configuration order.
    pub outbounds: Vec<OutboundConfig>,
}

/// Address, protocol settings, and routing identity for one inbound listener.
#[derive(Clone, Debug)]
pub struct InboundConfig {
    /// Local socket address to bind. Port zero requests a system-assigned port.
    pub listen: SocketAddr,
    /// Protocol and its listener-specific settings.
    pub kind: InboundKind,
    /// Inbound tag attached to client traffic for routing.
    pub tag: String,
}

/// Supported protocols for accepting proxy traffic.
#[derive(Clone, Debug)]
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
    /// TUIC v5 over QUIC with TLS and per-user credentials.
    Tuic(Box<TuicInbound>),
    /// Trojan over TCP, with optional TLS on the carrier.
    Trojan(TrojanInbound),
    /// Standalone DNS listener over plain or encrypted transports.
    Dns(Box<super::dns::InboundDns>),
}
impl InboundKind {
    /// Returns the protocol name used in the configuration.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Socks(_) => "socks",
            Self::Http { .. } => "http",
            Self::Hysteria2(_) => "hysteria2",
            Self::Tuic(_) => "tuic",
            Self::Trojan(_) => "trojan",
            Self::Dns(_) => "dns",
        }
    }
}

/// Settings for one outbound that the engine can select by tag.
#[derive(Clone, Debug)]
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

/// PEM files used to terminate TLS on an HTTP proxy listener.
#[derive(Clone, Debug)]
pub struct InboundTlsConfig {
    /// Path to the PEM-encoded certificate chain.
    pub certificate_path: PathBuf,
    /// Path to the PEM-encoded private key for the certificate.
    pub key_path: PathBuf,
}

/// Settings for TLS on an outbound HTTP proxy connection.
#[derive(Clone, Debug)]
pub struct OutboundTlsConfig {
    /// TLS peer name. The proxy host is used when this is absent.
    pub server_name: Option<String>,
    /// Optional path to a PEM bundle that supplies the trusted roots.
    pub certificate_path: Option<PathBuf>,
}

/// Supported ways to reach a routed destination.
#[derive(Clone, Debug)]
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
    /// Reach the destination through a TUIC v5 proxy over QUIC.
    Tuic {
        /// Address of the TUIC server.
        server: Destination,
        /// TUIC authentication, network, and TLS settings.
        options: Box<TuicOutbound>,
    },
    /// Reach the destination through a Trojan proxy over a byte stream.
    Trojan {
        /// Address of the Trojan proxy server.
        server: Destination,
        /// Trojan authentication, network, and TLS settings.
        options: Box<TrojanOutbound>,
    },
}

/// Traffic types requested for a SOCKS5, Trojan, Hysteria 2, or TUIC outbound.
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
#[derive(Clone, Debug)]
pub struct ServiceConfigError(String);

impl fmt::Display for ServiceConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for ServiceConfigError {}

pub(super) type DecodeResult<T> = Result<T, ServiceConfigError>;

#[derive(Deserialize)]
pub(super) struct InboundInput {
    tag: Option<String>,
    listen: Option<IpAddr>,
    listen_port: u16,
    #[serde(flatten)]
    protocol: InboundProtocol,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum InboundProtocol {
    Socks {
        users: Option<Vec<AuthInput>>,
    },
    Http {
        users: Option<Vec<AuthInput>>,
        tls: Option<HttpServerTls>,
    },
    Hysteria2(Box<hysteria2::InboundInput>),
    Tuic(Box<tuic::InboundInput>),
    Trojan(Box<trojan::InboundInput>),
    Dns(Box<super::dns::InboundDnsInput>),
}

impl InboundInput {
    pub(super) fn build(self, index: usize) -> DecodeResult<InboundConfig> {
        let path = format!("inbounds[{index}]");
        let kind = match self.protocol {
            InboundProtocol::Socks { users } => {
                InboundKind::Socks(auth_users(users, &path, Credentials::validate_socks5)?)
            }
            InboundProtocol::Http { users, tls } => InboundKind::Http {
                users: auth_users(users, &path, Credentials::validate_http_basic)?,
                tls: tls.map(|tls| tls.build(&path)).transpose()?.flatten(),
            },
            InboundProtocol::Hysteria2(options) => {
                InboundKind::Hysteria2(Box::new(options.build(&path)?))
            }
            InboundProtocol::Tuic(options) => InboundKind::Tuic(Box::new(options.build(&path)?)),
            InboundProtocol::Trojan(options) => InboundKind::Trojan(options.build(&path)?),
            InboundProtocol::Dns(options) => InboundKind::Dns(Box::new(options.build(&path)?)),
        };
        Ok(InboundConfig {
            kind,
            tag: present(self.tag).unwrap_or_else(|| index.to_string()),
            listen: SocketAddr::new(
                self.listen.unwrap_or(Ipv4Addr::LOCALHOST.into()),
                self.listen_port,
            ),
        })
    }
}

#[derive(Deserialize)]
pub(super) struct OutboundInput {
    tag: Option<String>,
    detour: Option<String>,
    domain_resolver: Option<ResolverInput>,
    #[serde(flatten)]
    protocol: OutboundProtocol,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum OutboundProtocol {
    Direct {
        #[serde(flatten)]
        extra: Unsupported,
    },
    Socks {
        #[serde(flatten)]
        server: ServerInput,
        username: Option<String>,
        password: Option<String>,
        version: Option<String>,
        network: Option<OneOrMany<NetworkInput>>,
        #[serde(flatten)]
        extra: Unsupported,
    },
    Http {
        #[serde(flatten)]
        server: ServerInput,
        username: Option<String>,
        password: Option<String>,
        tls: Option<HttpClientTls>,
        #[serde(flatten)]
        extra: Unsupported,
    },
    Trojan(Box<trojan::OutboundInput>),
    Hysteria2(Box<hysteria2::OutboundInput>),
    Tuic(Box<tuic::OutboundInput>),
}

impl OutboundInput {
    pub(super) fn build(self, index: usize) -> DecodeResult<OutboundConfig> {
        let path = format!("outbounds[{index}]");
        let kind = match self.protocol {
            OutboundProtocol::Direct { extra } => {
                reject_extra(extra, &path)?;
                OutboundKind::Direct
            }
            OutboundProtocol::Socks {
                server,
                username,
                password,
                version,
                network,
                extra,
            } => {
                reject_extra(extra, &path)?;
                if !matches!(version.as_deref(), None | Some("" | "5")) {
                    return Err(invalid(format!("{path}.version: expected SOCKS version 5")));
                }
                OutboundKind::Socks5 {
                    server: server.destination(&path, None)?,
                    credentials: AuthInput { username, password }
                        .build(&path, Credentials::validate_socks5)?,
                    network: network_value(network),
                }
            }
            OutboundProtocol::Http {
                server,
                username,
                password,
                tls,
                extra,
            } => {
                reject_extra(extra, &path)?;
                OutboundKind::Http {
                    server: server.destination(&path, None)?,
                    credentials: AuthInput { username, password }
                        .build(&path, Credentials::validate_http_basic)?,
                    tls: tls.and_then(HttpClientTls::build),
                }
            }
            OutboundProtocol::Trojan(options) => options.build(&path)?,
            OutboundProtocol::Hysteria2(options) => options.build(&path)?,
            OutboundProtocol::Tuic(options) => options.build(&path)?,
        };
        Ok(OutboundConfig {
            kind,
            tag: present(self.tag).unwrap_or_else(|| index.to_string()),
            detour: present(self.detour),
            domain_resolver: resolver(self.domain_resolver, &format!("{path}.domain_resolver"))?,
        })
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum ResolverInput {
    Tag(String),
    Options(ResolverOptions),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResolverOptions {
    server: String,
    strategy: Option<StrategyInput>,
    disable_cache: Option<bool>,
    disable_optimistic_cache: Option<bool>,
    rewrite_ttl: Option<u32>,
    timeout: Option<String>,
    client_subnet: Option<String>,
    remove_client_subnet: Option<bool>,
}

#[derive(Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub(super) enum StrategyInput {
    #[default]
    #[serde(rename = "")]
    Default,
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

impl StrategyInput {
    pub(super) fn strategy(self) -> Option<DomainStrategy> {
        match self {
            Self::Default => None,
            Self::PreferIpv4 => Some(DomainStrategy::PreferIpv4),
            Self::PreferIpv6 => Some(DomainStrategy::PreferIpv6),
            Self::Ipv4Only => Some(DomainStrategy::Ipv4Only),
            Self::Ipv6Only => Some(DomainStrategy::Ipv6Only),
        }
    }
}

pub(super) fn resolver(
    input: Option<ResolverInput>,
    path: &str,
) -> DecodeResult<Option<DomainResolverConfig>> {
    let (server, strategy, exchange) = match input {
        None => return Ok(None),
        Some(ResolverInput::Tag(tag)) if tag.is_empty() => return Ok(None),
        Some(ResolverInput::Tag(tag)) => (tag, None, cheeze_dns::ExchangeOptions::default()),
        Some(ResolverInput::Options(options)) => (
            options.server,
            options.strategy.and_then(StrategyInput::strategy),
            cheeze_dns::ExchangeOptions {
                disable_cache: options.disable_cache.unwrap_or_default(),
                disable_optimistic_cache: options.disable_optimistic_cache.unwrap_or_default(),
                rewrite_ttl: options.rewrite_ttl,
                timeout: super::dns::duration(
                    options.timeout.as_deref(),
                    &format!("{path}.timeout"),
                )?,
                client_subnet: super::dns::subnet(
                    options.client_subnet.as_deref(),
                    options.remove_client_subnet.unwrap_or_default(),
                    path,
                )?,
                ..Default::default()
            },
        ),
    };
    if server.is_empty() {
        return Err(invalid(format!("{path}.server: expected a DNS server tag")));
    }
    Ok(Some(DomainResolverConfig {
        server,
        strategy,
        exchange,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum NetworkInput {
    #[serde(rename = "")]
    Default,
    Tcp,
    Udp,
}

fn network_value(network: Option<OneOrMany<NetworkInput>>) -> Socks5Network {
    let list = OneOrMany::into_vec(network);
    let tcp = list.iter().any(|value| matches!(value, NetworkInput::Tcp));
    let udp = list.iter().any(|value| matches!(value, NetworkInput::Udp));
    match (tcp, udp) {
        (true, false) => Socks5Network::Tcp,
        (false, true) => Socks5Network::Udp,
        _ => Socks5Network::Both,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpServerTls {
    enabled: Option<bool>,
    certificate_path: Option<String>,
    key_path: Option<String>,
}

impl HttpServerTls {
    fn build(self, path: &str) -> DecodeResult<Option<InboundTlsConfig>> {
        if !self.enabled.unwrap_or_default() {
            return Ok(None);
        }
        let pem_path = |value, name| {
            present(value)
                .map(PathBuf::from)
                .ok_or_else(|| invalid(format!("{path}.tls.{name}: expected a PEM file path")))
        };
        Ok(Some(InboundTlsConfig {
            certificate_path: pem_path(self.certificate_path, "certificate_path")?,
            key_path: pem_path(self.key_path, "key_path")?,
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpClientTls {
    enabled: Option<bool>,
    server_name: Option<String>,
    certificate_path: Option<String>,
}

impl HttpClientTls {
    fn build(self) -> Option<OutboundTlsConfig> {
        self.enabled.unwrap_or_default().then(|| OutboundTlsConfig {
            server_name: present(self.server_name),
            certificate_path: present(self.certificate_path).map(PathBuf::from),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordUser {
    name: Option<String>,
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthInput {
    username: Option<String>,
    password: Option<String>,
}

fn auth_users(
    users: Option<Vec<AuthInput>>,
    path: &str,
    validate: fn(&Credentials) -> std::io::Result<()>,
) -> DecodeResult<Vec<Credentials>> {
    let mut names = HashSet::new();
    users
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .map(|(index, user)| {
            let path = format!("{path}.users[{index}]");
            let user = user
                .build(&path, validate)?
                .ok_or_else(|| invalid(format!("{path}.username: expected a username")))?;
            if !names.insert(user.username.clone()) {
                return Err(invalid(format!("{path}.username: duplicate username")));
            }
            Ok(user)
        })
        .collect()
}

impl AuthInput {
    fn build(
        self,
        path: &str,
        validate: fn(&Credentials) -> std::io::Result<()>,
    ) -> DecodeResult<Option<Credentials>> {
        let username = self.username.unwrap_or_default();
        let password = self.password.unwrap_or_default();
        if username.is_empty() {
            return if password.is_empty() {
                Ok(None)
            } else {
                Err(invalid(format!("{path}.username: expected a username")))
            };
        }
        let credentials = Credentials { username, password };
        validate(&credentials).map_err(|error| invalid(format!("{path}: {error}")))?;
        Ok(Some(credentials))
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ServerInput {
    pub(super) server: Option<String>,
    pub(super) server_port: Option<u16>,
}

impl ServerInput {
    pub(super) fn destination(
        self,
        path: &str,
        fallback_port: Option<u16>,
    ) -> DecodeResult<Destination> {
        let host = present(self.server)
            .filter(|host| !host.contains('\0'))
            .ok_or_else(|| invalid(format!("{path}.server: expected a host")))?;
        let port = self
            .server_port
            .filter(|port| *port != 0)
            .or(fallback_port)
            .ok_or_else(|| invalid(format!("{path}.server_port: expected a nonzero port")))?;
        let ip = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(&host);
        Ok(match ip.parse::<IpAddr>() {
            Ok(ip) => Destination::Ip(SocketAddr::new(ip, port)),
            Err(_) => Destination::Domain(host, port),
        })
    }
}

pub(super) fn invalid(message: impl Into<String>) -> ServiceConfigError {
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
        let error = Config::parse(
            r#"{"inbounds":[
            {"type":"socks","listen_port":9000},
            {"type":"http","tag":"0","listen_port":8080}
        ]}"#,
        )
        .unwrap_err();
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
            let actual = Config::parse(source).unwrap_err();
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
            r#"{"inbounds":[{"type":"http","listen_port":8080,"tls":{"enabled":true}}]}"#,
        )
        .unwrap_err();
        assert!(
            missing.to_string().contains("tls.certificate_path"),
            "{missing}"
        );
        let socks = Config::parse(
            r#"{"inbounds":[{"type":"socks","listen_port":1080,"tls":{"enabled":true}}]}"#,
        )
        .unwrap_err();
        assert!(socks.to_string().contains("tls"), "{socks}");
        let direct =
            Config::parse(r#"{"outbounds":[{"type":"direct","server":"unused"}]}"#).unwrap_err();
        assert!(direct.to_string().contains("server"), "{direct}");
    }
}
