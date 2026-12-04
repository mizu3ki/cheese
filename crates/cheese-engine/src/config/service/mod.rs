use std::{
    collections::HashSet,
    error::Error,
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use cheese_dns::{Strategy, runtime::DomainResolverConfig};
use cheese_transport::{auth::Credentials, tcp::Destination};
use serde::Deserialize;

use super::input::{OneOrMany, Unsupported, present, reject_extra};

mod group;
mod hysteria2;
mod multiplex;
#[cfg(feature = "naiveproxy")]
mod naiveproxy;
mod ntp;
pub(super) mod proxy_tls;
mod quic;
mod shadowsocks;
mod sip003;
pub(super) mod socket;
mod trojan;
mod tuic;
mod tun;
pub use group::{GroupConfig, UrlTestConfig};
pub use hysteria2::{Hysteria2Inbound, Hysteria2Outbound};
#[cfg(feature = "naiveproxy")]
pub use naiveproxy::NaiveOutbound;
pub(crate) use ntp::NtpConfig;
pub(super) use ntp::NtpInput;
pub use shadowsocks::{ShadowsocksInbound, ShadowsocksOutbound};
pub use sip003::{ShadowsocksPlugin, ShadowsocksPluginTls};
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
    /// Socket options applied before binding the listener.
    pub socket: cheese_transport::socket::Options,
    /// Idle timeout for incoming datagram associations.
    pub udp_timeout: Option<std::time::Duration>,
    /// Inbound that receives the established TCP stream after initial protocol handling.
    pub detour: Option<String>,
    /// Protocol and its listener-specific settings.
    pub kind: InboundKind,
    /// Inbound tag attached to client traffic for routing.
    pub tag: String,
}

/// Supported protocols for accepting proxy traffic.
#[derive(Clone, Debug)]
pub enum InboundKind {
    /// Forward TCP or UDP received at a local listener.
    Direct {
        /// Networks on which the listener accepts traffic.
        network: Socks5Network,
        /// Optional address override. The original address is retained when absent.
        override_address: Option<String>,
        /// Optional port override. The listening port is retained when absent.
        override_port: Option<u16>,
    },
    /// SOCKS5 proxy with the supplied users. An empty list permits anonymous clients.
    Socks(Vec<Credentials>),
    /// HTTP proxy with optional TLS and Basic authentication.
    Http {
        /// Accepted users. An empty list permits anonymous clients.
        users: Vec<Credentials>,
        /// Server TLS settings. When absent, the listener accepts plain HTTP.
        tls: Option<Box<InboundTlsConfig>>,
        /// Direct the local desktop system proxy to this listener while running.
        set_system_proxy: bool,
    },
    /// HTTP, SOCKS4 and SOCKS5 proxy sharing a TCP listener.
    Mixed {
        /// Accepted users. An empty list permits anonymous clients.
        users: Vec<Credentials>,
        /// Optional server TLS for both protocols.
        tls: Option<Box<InboundTlsConfig>>,
        /// Direct the local desktop system proxy to this listener while running.
        set_system_proxy: bool,
    },
    /// A TCP listener using the destination recovered from OS NAT state.
    Redirect,
    /// A Linux transparent listener preserving original TCP and UDP destinations.
    Tproxy {
        /// Networks on which the transparent listener accepts packets.
        network: Socks5Network,
        /// Number of recent UDP flows to retain.
        limit: std::num::NonZeroUsize,
        /// Outbound association sharing and remote reply admission policies.
        nat: cheese_transport::inbound::UdpNat,
    },
    /// IP traffic received on a platform TUN interface.
    Tun(Box<cheese_tun::Options>),
    /// Hysteria 2 over QUIC with its required TLS and server settings.
    Hysteria2(Box<Hysteria2Inbound>),
    /// TUIC v5 over QUIC with TLS and per-user credentials.
    Tuic(Box<TuicInbound>),
    /// Trojan over TCP, with optional TLS on the carrier.
    Trojan(Box<TrojanInbound>),
    /// Shadowsocks AEAD or Shadowsocks 2022 over TCP and UDP.
    Shadowsocks(Box<ShadowsocksInbound>),
    /// Standalone DNS listener over plain or encrypted transports.
    Dns(Box<super::dns::InboundDns>),
    /// NaiveProxy authenticated CONNECT over TLS or QUIC.
    #[cfg(feature = "naiveproxy")]
    Naive {
        /// Permitted HTTP Basic users.
        users: Vec<Credentials>,
        /// Server certificate, key and TLS settings.
        tls: Box<InboundTlsConfig>,
        /// Whether to listen for HTTP/2, HTTP/3, or both.
        network: Socks5Network,
    },
}
impl InboundKind {
    /// Returns the protocol name used in the configuration.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Direct { .. } => "direct",
            Self::Socks(_) => "socks",
            Self::Http { .. } => "http",
            Self::Mixed { .. } => "mixed",
            Self::Tun(_) => "tun",
            Self::Redirect => "redirect",
            Self::Tproxy { .. } => "tproxy",
            Self::Hysteria2(_) => "hysteria2",
            Self::Tuic(_) => "tuic",
            Self::Trojan(_) => "trojan",
            Self::Shadowsocks(_) => "shadowsocks",
            Self::Dns(_) => "dns",
            #[cfg(feature = "naiveproxy")]
            Self::Naive { .. } => "naive",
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
    /// Socket options for this outbound when it opens a native path.
    pub socket: cheese_transport::socket::Options,
    /// Time budget for TCP socket establishment.
    pub connect_timeout: Option<std::time::Duration>,
}

/// TLS identity and protocol versions for an HTTP proxy listener.
pub type InboundTlsConfig = trojan::ServerTls;

/// TLS trust policy and peer identity for an HTTP proxy connection.
pub type OutboundTlsConfig = trojan::ClientTls;

/// Supported ways to reach a routed destination.
#[derive(Clone, Debug)]
pub enum OutboundKind {
    /// Open a system-backed path to the destination without a proxy hop.
    Direct,
    /// Route full packets from a TUN into the native forwarding path.
    Bridge(cheese_tun::bridge::Options),
    /// Manually select the member used for new streams and datagrams.
    Selector {
        /// Members and interruption behavior.
        group: GroupConfig,
        /// Initial tag before any persisted or manual selection.
        default: Option<String>,
    },
    /// Select a member using periodic HTTP delay probes.
    UrlTest {
        /// Members and interruption behavior.
        group: GroupConfig,
        /// Probe options and switching tolerance.
        test: UrlTestConfig,
    },
    /// Reach the destination through a SOCKS proxy.
    Socks5 {
        /// Address of the SOCKS5 proxy server.
        server: Destination,
        /// Optional username and password for SOCKS5 authentication.
        credentials: Option<Credentials>,
        /// Requested TCP and UDP capabilities. UDP also requires a native control socket.
        network: Socks5Network,
        /// SOCKS handshake version for outbound connections.
        version: cheese_transport::socks5::Version,
        /// Optional UDP-over-TCP protocol extension.
        udp_over_tcp: Option<cheese_transport::uot::Version>,
    },
    /// Reach the destination through an HTTP CONNECT proxy.
    Http {
        /// Optional TLS for the carrier stream to the HTTP proxy.
        tls: Option<Box<OutboundTlsConfig>>,
        /// Optional custom CONNECT request target.
        path: Option<http::uri::PathAndQuery>,
        /// Additional headers for the CONNECT request.
        headers: http::HeaderMap,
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
    /// Reach a destination through a Shadowsocks server.
    Shadowsocks {
        /// Address of the Shadowsocks server.
        server: Destination,
        /// Credentials and carrier settings.
        options: Box<ShadowsocksOutbound>,
    },
    /// Reach the destination through a Trojan proxy over a byte stream.
    Trojan {
        /// Address of the Trojan proxy server.
        server: Destination,
        /// Trojan authentication, network, and TLS settings.
        options: Box<TrojanOutbound>,
    },
    /// Reach a TCP destination through a NaiveProxy server.
    #[cfg(feature = "naiveproxy")]
    Naive(Box<NaiveOutbound>),
}

impl OutboundKind {
    /// Returns outbound group settings for a selector or URL test group.
    pub fn group(&self) -> Option<&GroupConfig> {
        match self {
            Self::Selector { group, .. } | Self::UrlTest { group, .. } => Some(group),
            _ => None,
        }
    }

    pub(crate) const fn display_name(&self) -> &'static str {
        match self {
            Self::Direct => "Direct",
            Self::Bridge(_) => "Bridge",
            Self::Selector { .. } => "Selector",
            Self::UrlTest { .. } => "URLTest",
            Self::Socks5 { .. } => "SOCKS",
            Self::Http { .. } => "HTTP",
            Self::Hysteria2 { .. } => "Hysteria2",
            Self::Tuic { .. } => "TUIC",
            Self::Trojan { .. } => "Trojan",
            Self::Shadowsocks { .. } => "Shadowsocks",
            #[cfg(feature = "naiveproxy")]
            Self::Naive(_) => "Naive",
        }
    }
}

/// TCP and UDP traffic types requested for a proxy.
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
    listen_port: Option<u16>,
    #[serde(flatten)]
    socket: socket::SocketInput,
    udp_timeout: Option<socket::UdpTimeout>,
    detour: Option<String>,
    #[serde(flatten)]
    protocol: InboundProtocol,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum InboundProtocol {
    Direct {
        network: Option<OneOrMany<NetworkInput>>,
        override_address: Option<String>,
        override_port: Option<u16>,
    },
    Socks {
        users: Option<Vec<AuthInput>>,
        domain_resolver: Option<ResolverInput>,
    },
    Http {
        users: Option<Vec<AuthInput>>,
        tls: Option<Box<proxy_tls::ServerTlsInput>>,
        set_system_proxy: Option<bool>,
        domain_resolver: Option<ResolverInput>,
    },
    Mixed {
        users: Option<Vec<AuthInput>>,
        tls: Option<Box<proxy_tls::ServerTlsInput>>,
        set_system_proxy: Option<bool>,
        domain_resolver: Option<ResolverInput>,
    },
    Tun(Box<tun::Input>),
    Redirect {},
    Tproxy(TproxyInput),
    Hysteria2(Box<hysteria2::InboundInput>),
    Tuic(Box<tuic::InboundInput>),
    Trojan(Box<trojan::InboundInput>),
    Shadowsocks(Box<shadowsocks::InboundInput>),
    Dns(Box<super::dns::InboundDnsInput>),
    #[cfg(feature = "naiveproxy")]
    Naive(Box<naiveproxy::InboundInput>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TproxyInput {
    network: Option<OneOrMany<NetworkInput>>,
    udp_nat_max: Option<usize>,
    udp_mapping: Option<cheese_transport::inbound::NatBehavior>,
    udp_filtering: Option<cheese_transport::inbound::NatBehavior>,
}

impl TproxyInput {
    fn build(self, path: &str) -> DecodeResult<InboundKind> {
        if !cfg!(target_os = "linux") {
            return Err(invalid(format!("{path}: tproxy requires Linux")));
        }
        Ok(InboundKind::Tproxy {
            network: network_value(self.network),
            limit: tun::nat_limit(self.udp_nat_max),
            nat: cheese_transport::inbound::UdpNat {
                mapping: self.udp_mapping.unwrap_or_default(),
                filtering: self.udp_filtering.unwrap_or_default(),
            },
        })
    }
}

impl InboundProtocol {
    fn validate_domain_resolver(&self, path: &str) -> DecodeResult<()> {
        if let InboundProtocol::Socks {
            domain_resolver, ..
        }
        | InboundProtocol::Http {
            domain_resolver, ..
        }
        | InboundProtocol::Mixed {
            domain_resolver, ..
        } = self
            && domain_resolver.as_ref().is_some_and(|input| match input {
                ResolverInput::Tag(tag) => !tag.is_empty(),
                ResolverInput::Options(_) => true,
            })
        {
            return Err(invalid(format!(
                "{path}.domain_resolver: use a route.rules entry matching this inbound with action \"resolve\" and a DNS server tag"
            )));
        }
        Ok(())
    }
}

impl InboundInput {
    pub(super) fn build(self, index: usize) -> DecodeResult<InboundConfig> {
        let path = format!("inbounds[{index}]");
        self.protocol.validate_domain_resolver(&path)?;
        let udp_timeout = self
            .udp_timeout
            .map(|timeout| timeout.build(&path))
            .transpose()?
            .flatten();
        let kind = match self.protocol {
            InboundProtocol::Direct {
                network,
                override_address,
                override_port,
            } => direct_kind(network, override_address, override_port, &path)?,
            InboundProtocol::Socks { users, .. } => {
                InboundKind::Socks(auth_users(users, &path, Credentials::validate_socks5)?)
            }
            InboundProtocol::Http {
                users,
                tls,
                set_system_proxy,
                ..
            } => InboundKind::Http {
                set_system_proxy: set_system_proxy.unwrap_or(false),
                users: auth_users(users, &path, Credentials::validate_http_basic)?,
                tls: proxy_inbound_tls(tls, &path)?,
            },
            InboundProtocol::Mixed {
                users,
                tls,
                set_system_proxy,
                ..
            } => InboundKind::Mixed {
                users: auth_users(users, &path, validate_mixed_user)?,
                tls: proxy_inbound_tls(tls, &path)?,
                set_system_proxy: set_system_proxy.unwrap_or(false),
            },
            InboundProtocol::Redirect {} => redirect_kind(&path)?,
            InboundProtocol::Tproxy(options) => options.build(&path)?,
            InboundProtocol::Tun(options)
                if self.listen.is_none() && self.listen_port.is_none() =>
            {
                InboundKind::Tun(Box::new(options.build(&path, udp_timeout)?))
            }
            InboundProtocol::Tun(_) => {
                return Err(invalid(format!(
                    "{path}: TUN uses address instead of listen or listen_port"
                )));
            }
            InboundProtocol::Hysteria2(options) => {
                InboundKind::Hysteria2(Box::new(options.build(&path, udp_timeout)?))
            }
            InboundProtocol::Tuic(options) => {
                InboundKind::Tuic(Box::new(options.build(&path, udp_timeout)?))
            }
            InboundProtocol::Trojan(options) => {
                InboundKind::Trojan(Box::new(options.build(&path)?))
            }
            InboundProtocol::Shadowsocks(options) => {
                InboundKind::Shadowsocks(Box::new(options.build(&path)?))
            }
            InboundProtocol::Dns(options) => InboundKind::Dns(Box::new(options.build(&path)?)),
            #[cfg(feature = "naiveproxy")]
            InboundProtocol::Naive(options) => options.build(&path)?,
        };
        Ok(InboundConfig {
            kind,
            tag: present(self.tag).unwrap_or_else(|| index.to_string()),
            listen: SocketAddr::new(
                self.listen.unwrap_or(Ipv4Addr::LOCALHOST.into()),
                self.listen_port.unwrap_or_default(),
            ),
            socket: self.socket.build(&path)?,
            udp_timeout,
            detour: present(self.detour),
        })
    }
}

fn proxy_inbound_tls(
    tls: Option<Box<proxy_tls::ServerTlsInput>>,
    path: &str,
) -> DecodeResult<Option<Box<InboundTlsConfig>>> {
    tls.filter(|tls| tls.enabled == Some(true))
        .map(|tls| http_inbound_tls(*tls, path).map(Box::new))
        .transpose()
}

fn validate_mixed_user(credentials: &Credentials) -> std::io::Result<()> {
    credentials.validate_socks5()?;
    credentials.validate_http_basic()
}

fn direct_kind(
    network: Option<OneOrMany<NetworkInput>>,
    override_address: Option<String>,
    override_port: Option<u16>,
    path: &str,
) -> DecodeResult<InboundKind> {
    let override_address = present(override_address);
    if override_address
        .as_ref()
        .is_some_and(|host| host.contains('\0'))
    {
        return Err(invalid(format!("{path}.override_address: invalid host")));
    }
    Ok(InboundKind::Direct {
        network: network_value(network),
        override_address,
        override_port: override_port.filter(|port| *port != 0),
    })
}

fn redirect_kind(path: &str) -> DecodeResult<InboundKind> {
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        Ok(InboundKind::Redirect)
    } else {
        Err(invalid(format!("{path}: redirect requires Linux or macOS")))
    }
}

#[derive(Deserialize)]
pub(super) struct OutboundInput {
    tag: Option<String>,
    detour: Option<String>,
    domain_resolver: Option<ResolverInput>,
    #[serde(flatten)]
    dial: socket::DialInput,
    #[serde(flatten)]
    socket: socket::SocketInput,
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
    Bridge(BridgeInput),
    Selector(group::SelectorInput),
    #[serde(rename = "urltest")]
    UrlTest(group::UrlTestInput),
    Socks {
        #[serde(flatten)]
        server: ServerInput,
        username: Option<String>,
        password: Option<String>,
        version: Option<String>,
        udp_over_tcp: Option<UdpOverTcpInput>,
        network: Option<OneOrMany<NetworkInput>>,
        #[serde(flatten)]
        extra: Unsupported,
    },
    Http {
        #[serde(flatten)]
        server: ServerInput,
        username: Option<String>,
        password: Option<String>,
        tls: Option<Box<proxy_tls::ClientInput>>,
        path: Option<String>,
        headers: Option<indexmap::IndexMap<String, OneOrMany<String>>>,
        #[serde(flatten)]
        extra: Unsupported,
    },
    Trojan(Box<trojan::OutboundInput>),
    Shadowsocks(Box<shadowsocks::OutboundInput>),
    Hysteria2(Box<hysteria2::OutboundInput>),
    Tuic(Box<tuic::OutboundInput>),
    #[cfg(feature = "naiveproxy")]
    Naive(Box<naiveproxy::OutboundInput>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeInput {
    interface: Option<String>,
    bridge_name: Option<String>,
    iproute2_table_index: Option<u32>,
    iproute2_rule_index: Option<u32>,
}

impl BridgeInput {
    fn build(self, path: &str) -> DecodeResult<cheese_tun::bridge::Options> {
        if !cfg!(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, target_arch = "x86_64")
        )) {
            return Err(invalid(format!(
                "{path}: bridge requires Linux, macOS or Windows AMD64"
            )));
        }
        if !cfg!(target_os = "linux")
            && (self.iproute2_table_index.is_some() || self.iproute2_rule_index.is_some())
        {
            return Err(invalid(format!("{path}: iproute2 options require Linux")));
        }
        if self
            .iproute2_table_index
            .is_some_and(|table| matches!(table, 0 | 253..=255))
            || self
                .iproute2_rule_index
                .is_some_and(|index| !(1..9000).contains(&index))
        {
            return Err(invalid(format!(
                "{path}: invalid bridge routing table or priority"
            )));
        }
        Ok(cheese_tun::bridge::Options {
            interface: present(self.interface),
            name: present(self.bridge_name),
            table: self.iproute2_table_index,
            priority: self.iproute2_rule_index,
        })
    }
}

impl OutboundProtocol {
    fn build(self, path: &str) -> DecodeResult<OutboundKind> {
        Ok(match self {
            Self::Bridge(options) => OutboundKind::Bridge(options.build(path)?),
            Self::Direct { extra } => {
                reject_extra(extra, path)?;
                OutboundKind::Direct
            }
            Self::Socks {
                server,
                username,
                password,
                version,
                udp_over_tcp,
                network,
                extra,
            } => {
                reject_extra(extra, path)?;
                use cheese_transport::socks5::Version;
                let version = match version.as_deref() {
                    None | Some("" | "5") => Version::V5,
                    Some("4") => Version::V4,
                    Some("4a") => Version::V4a,
                    _ => return Err(invalid(format!("{path}.version: expected 4, 4a, or 5"))),
                };
                let udp_over_tcp = udp_over_tcp
                    .map(|options| options.build(path))
                    .transpose()?
                    .flatten();
                let network = network_value(network);
                if network == Socks5Network::Udp && version != Version::V5 && udp_over_tcp.is_none()
                {
                    return Err(invalid(format!("{path}: SOCKS4 native UDP is unavailable")));
                }
                OutboundKind::Socks5 {
                    server: server.destination(path, None)?,
                    credentials: AuthInput { username, password }
                        .build(path, Credentials::validate_socks5)?,
                    network,
                    version,
                    udp_over_tcp,
                }
            }
            Self::Http {
                server,
                username,
                password,
                tls,
                path: request_path,
                headers,
                extra,
            } => {
                reject_extra(extra, path)?;
                let headers = http_headers(headers, path)?;
                let request_path = connect_path(request_path, &headers, path)?;
                OutboundKind::Http {
                    server: server.destination(path, None)?,
                    credentials: AuthInput { username, password }
                        .build(path, Credentials::validate_http_basic)?,
                    tls: tls
                        .filter(|tls| tls.enabled == Some(true))
                        .map(|tls| http_outbound_tls(*tls, path).map(Box::new))
                        .transpose()?,
                    path: request_path,
                    headers,
                }
            }
            Self::Selector(options) => options.build(path)?,
            Self::UrlTest(options) => options.build(path)?,
            Self::Trojan(options) => options.build(path)?,
            Self::Shadowsocks(options) => options.build(path)?,
            Self::Hysteria2(options) => options.build(path)?,
            Self::Tuic(options) => options.build(path)?,
            #[cfg(feature = "naiveproxy")]
            Self::Naive(options) => OutboundKind::Naive(Box::new(options.build(path)?)),
        })
    }
}

impl OutboundInput {
    pub(super) fn build(self, index: usize) -> DecodeResult<OutboundConfig> {
        let path = format!("outbounds[{index}]");
        let kind = self.protocol.build(&path)?;
        if kind.group().is_some() && (self.detour.is_some() || self.domain_resolver.is_some()) {
            return Err(invalid(format!(
                "{path}: group dial options are configured on its members"
            )));
        }
        let (socket, connect_timeout) = self.dial.build(self.socket, &path)?;
        Ok(OutboundConfig {
            kind,
            tag: present(self.tag).unwrap_or_else(|| index.to_string()),
            detour: present(self.detour),
            socket,
            connect_timeout,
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
    pub(super) fn strategy(self) -> Option<Strategy> {
        match self {
            Self::Default => None,
            Self::PreferIpv4 => Some(Strategy::PreferIpv4),
            Self::PreferIpv6 => Some(Strategy::PreferIpv6),
            Self::Ipv4Only => Some(Strategy::Ipv4Only),
            Self::Ipv6Only => Some(Strategy::Ipv6Only),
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
        Some(ResolverInput::Tag(tag)) => (tag, None, cheese_dns::ExchangeOptions::default()),
        Some(ResolverInput::Options(options)) => (
            options.server,
            options.strategy.and_then(StrategyInput::strategy),
            cheese_dns::ExchangeOptions {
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

fn http_inbound_tls(
    mut tls: proxy_tls::ServerTlsInput,
    path: &str,
) -> DecodeResult<InboundTlsConfig> {
    let (certificate, key) = tls.identity(path)?;
    let versions =
        proxy_tls::versions(tls.min_version.as_deref(), tls.max_version.as_deref(), path)?;
    let alpn = http_alpn(tls.alpn.take(), path)?;
    Ok(InboundTlsConfig {
        certificate,
        key,
        client_auth: tls.client_auth(path)?,
        handshake_timeout: tls.handshake_timeout(path)?,
        crypto: tls.crypto(),
        versions,
        alpn,
    })
}

fn http_outbound_tls(
    mut tls: proxy_tls::ClientInput,
    path: &str,
) -> DecodeResult<OutboundTlsConfig> {
    let (certificate, pins) = tls.trust(path)?;
    let versions =
        proxy_tls::versions(tls.min_version.as_deref(), tls.max_version.as_deref(), path)?;
    let alpn = http_alpn(tls.alpn.take(), path)?;
    Ok(OutboundTlsConfig {
        server_name: present(tls.server_name.take()),
        certificate,
        client_identity: tls.client_identity(path)?,
        insecure: tls.insecure.unwrap_or_default(),
        disable_sni: tls.disable_sni.unwrap_or_default(),
        handshake_timeout: tls.handshake_timeout(path)?,
        crypto: tls.crypto(path)?,
        pins,
        versions,
        alpn,
    })
}

fn connect_path(
    input: Option<String>,
    headers: &http::HeaderMap,
    path: &str,
) -> DecodeResult<Option<http::uri::PathAndQuery>> {
    let parsed = present(input)
        .map(|value| {
            let encoded = encode_connect_path(&value)
                .ok_or_else(|| invalid(format!("{path}.path: invalid percent encoding")))?;
            encoded
                .parse::<http::uri::PathAndQuery>()
                .map_err(|_| invalid(format!("{path}.path: invalid CONNECT request path")))
        })
        .transpose()?;
    if parsed.is_some() && headers.contains_key(http::header::HOST) {
        return Err(invalid(format!("{path}: cannot set both path and Host")));
    }
    Ok(parsed)
}

fn encode_connect_path(path: &str) -> Option<String> {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(path.len());
    for (index, byte) in path.bytes().enumerate() {
        if byte == b'%' {
            if !path
                .as_bytes()
                .get(index + 1..index + 3)?
                .iter()
                .all(u8::is_ascii_hexdigit)
            {
                return None;
            }
            result.push('%');
        } else if byte.is_ascii_alphanumeric() || b"/-_.~$&+,;=:@".contains(&byte) {
            result.push(char::from(byte));
        } else {
            write!(result, "%{byte:02X}").expect("writing to String");
        }
    }
    Some(result)
}

fn http_alpn(input: Option<OneOrMany<String>>, path: &str) -> DecodeResult<Vec<Vec<u8>>> {
    match input {
        None => Ok(vec![b"http/1.1".to_vec()]),
        Some(values) => proxy_tls::alpn(Some(values), path),
    }
}

fn http_headers(
    input: Option<indexmap::IndexMap<String, OneOrMany<String>>>,
    path: &str,
) -> DecodeResult<http::HeaderMap> {
    let mut headers = http::HeaderMap::new();
    for (name, values) in input.unwrap_or_default() {
        let name = http::HeaderName::try_from(name)
            .map_err(|_| invalid(format!("{path}: invalid HTTP header name")))?;
        for value in OneOrMany::into_vec(Some(values)) {
            let value = http::HeaderValue::try_from(value)
                .map_err(|_| invalid(format!("{path}.headers.{name}: invalid header value")))?;
            headers.append(name.clone(), value);
        }
    }
    Ok(headers)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordUser {
    name: Option<String>,
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum UdpOverTcpInput {
    Enabled(bool),
    Options(UdpOverTcpOptions),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UdpOverTcpOptions {
    enabled: Option<bool>,
    version: Option<u8>,
}

impl UdpOverTcpInput {
    fn build(self, path: &str) -> DecodeResult<Option<cheese_transport::uot::Version>> {
        use cheese_transport::uot::Version;
        let (enabled, version) = match self {
            Self::Enabled(enabled) => (enabled, 0),
            Self::Options(options) => (
                options.enabled.unwrap_or(false),
                options.version.unwrap_or(0),
            ),
        };
        let version = match version {
            0 | 2 => Version::V2,
            1 => Version::Legacy,
            _ => {
                return Err(invalid(format!(
                    "{path}.udp_over_tcp.version: expected 1 or 2"
                )));
            }
        };
        Ok(enabled.then_some(version))
    }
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
    fn rejects_inbound_resolver_settings_with_a_route_hint() {
        for protocol in ["socks", "http", "mixed"] {
            for resolver in [
                r#""dns-tag""#,
                r#"{"server":"dns-tag","strategy":"ipv4_only"}"#,
            ] {
                let source = format!(
                    r#"{{"inbounds":[{{"type":"{protocol}","domain_resolver":{resolver}}}]}}"#
                );
                let error = Config::parse(source).unwrap_err().to_string();
                assert!(
                    error.contains("inbounds[0].domain_resolver: use a route.rules entry"),
                    "{error}"
                );
            }
            for resolver in ["null", r#""""#] {
                let source = format!(
                    r#"{{"inbounds":[{{"type":"{protocol}","domain_resolver":{resolver}}}]}}"#
                );
                Config::parse(source).unwrap();
            }
        }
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
        let overlong = "x".repeat(256);
        for (proxy, username, password, error) in [
            (
                "socks",
                "alice",
                overlong.as_str(),
                "password must be at most 255 bytes",
            ),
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
        assert!(
            matches!(&inbound.certificate, proxy_tls::PemData::File(path) if path == std::path::Path::new("proxy.pem"))
        );
        assert!(
            matches!(&inbound.key, proxy_tls::PemData::File(path) if path == std::path::Path::new("proxy-key.pem"))
        );
        let OutboundKind::Http {
            tls: Some(outbound),
            ..
        } = &config.outbounds[0].kind
        else {
            panic!("expected HTTPS outbound")
        };
        assert_eq!(outbound.server_name.as_deref(), Some("proxy.example"));
        assert!(
            matches!(&outbound.certificate, Some(proxy_tls::PemData::File(path)) if path == std::path::Path::new("root.pem"))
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
        assert!(missing.to_string().contains("tls.certificate"), "{missing}");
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
