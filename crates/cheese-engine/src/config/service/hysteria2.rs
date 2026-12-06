use super::proxy_tls::{ClientInput, PemData, ServerTlsInput};
use super::quic::{Window, window};
use super::{
    DecodeResult, NetworkInput, OutboundKind, PasswordUser, ServerInput, Socks5Network, invalid,
    network_value,
};
use crate::config::{
    input::{OneOrMany, Unsupported, reject_extra},
    parse_duration,
};
use cheese_transport::hysteria2::{
    Bandwidth, BbrProfile, Masquerade, Obfuscation, PortHopping, QuicOptions, ServerOptions, User,
};
use indexmap::IndexMap;
use serde::Deserialize;
use std::{fmt, path::PathBuf, time::Duration};

/// Decoded settings for a Hysteria 2 proxy client.
#[derive(Clone)]
pub struct Hysteria2Outbound {
    /// Password used to authenticate to the Hysteria 2 server.
    pub password: String,
    /// Traffic types enabled on the outbound.
    pub network: Socks5Network,
    /// Local bandwidth parameters for congestion negotiation.
    pub bandwidth: Bandwidth,
    /// QUIC connection and transport limits.
    pub quic: QuicOptions,
    /// Enable Chrome Parrot for the Hysteria 2 outbound.
    ///
    /// In JSON, omit `disable_chrome_parrot` or set it to `false` to enable
    /// Chrome Parrot. Setting `disable_chrome_parrot: true` is recommended
    /// and uses the regular Quinn backend.
    ///
    /// The default Cheese Box build uses Cronet when Chrome Parrot is enabled.
    /// The `hysteria2-cronet` Cargo feature selects this backend. Builds
    /// without that feature use the Quinn Chrome Parrot profile.
    ///
    /// Cronet applies its own QUIC parameters and congestion control. To
    /// customize these or use advanced TLS settings, set
    /// `disable_chrome_parrot: true`.
    ///
    /// **Chrome Parrot deliberately omits `SETTINGS_H3_DATAGRAM`
    /// (`0x33`), which ordinary Chrome 154 advertises.** Enabling this
    /// HTTP/3 setting can route datagrams to the HTTP/3 reader on some
    /// Hysteria 2 servers and break UDP proxying after authentication.
    /// Hysteria 2 UDP uses [QUIC DATAGRAM frames] directly and still
    /// negotiates the `max_datagram_frame_size` transport parameter.
    ///
    /// [QUIC DATAGRAM frames]: https://www.rfc-editor.org/rfc/rfc9221.html
    pub chrome_parrot: bool,
    /// Optional packet obfuscation, which must match the server settings.
    pub obfs: Option<Obfuscation>,
    /// Optional rotation of the server's UDP destination port.
    pub hopping: Option<PortHopping>,
    /// Connect via a Hysteria Realm service.
    pub realm: Option<cheese_transport::hysteria2::RealmOptions>,
    /// TLS settings for the QUIC handshake. Includes the peer name, trust
    /// roots or certificate pins, and controls for verification and SNI.
    pub tls: Hysteria2ClientTls,
}

impl fmt::Debug for Hysteria2Outbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hysteria2Outbound")
            .field("network", &self.network)
            .field("bandwidth", &self.bandwidth)
            .field("quic", &self.quic)
            .finish_non_exhaustive()
    }
}

/// Decoded settings for a Hysteria 2 inbound listener.
#[derive(Clone)]
pub struct Hysteria2Inbound {
    /// Hysteria 2 authentication, masquerade, and QUIC transport settings.
    pub server: ServerOptions,
    /// Certificate chain and private key presented by the QUIC endpoint.
    pub tls: Hysteria2ServerTls,
    /// Resolver for the STUN servers used by the Realm listener.
    pub stun_resolver: Option<super::DomainResolverConfig>,
}

impl fmt::Debug for Hysteria2Inbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hysteria2Inbound")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

/// TLS identity for a Hysteria 2 QUIC endpoint.
#[derive(Clone)]
pub struct Hysteria2ServerTls {
    /// PEM certificate chain presented to clients.
    pub certificate: PemData,
    /// PEM private key corresponding to the leaf certificate.
    pub key: PemData,
    /// TLS client authentication policy.
    pub client_auth: super::proxy_tls::ClientAuth,
    /// Allowed TLS cipher suites and key exchange groups.
    pub crypto: cheese_tls::CryptoOptions,
}

/// TLS settings for connecting to a Hysteria 2 QUIC endpoint.
#[derive(Clone)]
pub struct Hysteria2ClientTls {
    /// TLS peer name. The proxy host is used when this is absent.
    pub server_name: Option<String>,
    /// Optional deadline for the QUIC handshake.
    pub handshake_timeout: Option<Duration>,
    /// Allowed TLS cipher suites and key exchange groups.
    pub crypto: cheese_tls::CryptoOptions,
    /// Optional PEM trust roots to use in place of the system roots.
    pub certificate: Option<PemData>,
    /// Optional TLS identity offered to the server.
    pub client_identity: Option<super::proxy_tls::ClientIdentity>,
    /// Bypasses certificate chain and hostname validation. Pins still apply when set.
    pub insecure: bool,
    /// Suppresses the TLS Server Name Indication extension.
    pub disable_sni: bool,
    /// Alternative certificate or public-key pins for verifying the server.
    pub pins: cheese_tls::CertificatePins,
}

#[derive(Deserialize)]
pub(super) struct InboundInput {
    users: Option<Vec<PasswordUser>>,
    tls: Option<ServerTlsInput>,
    ignore_client_bandwidth: Option<bool>,
    masquerade: Option<MasqueradeInput>,
    realm: Option<RealmInput>,
    #[serde(flatten)]
    common: CommonInput,
    #[serde(flatten)]
    extra: Unsupported,
}

#[derive(Deserialize)]
pub(super) struct OutboundInput {
    #[serde(flatten)]
    server: ServerInput,
    tls: Option<ClientInput>,
    password: Option<String>,
    network: Option<OneOrMany<NetworkInput>>,
    server_ports: Option<OneOrMany<String>>,
    hop_interval: Option<String>,
    hop_interval_max: Option<String>,
    /// Disable the Chrome Parrot profile. Setting `true` is recommended.
    ///
    /// Defaults to `false`.
    /// See [the decoded option](Hysteria2Outbound::chrome_parrot).
    disable_chrome_parrot: Option<bool>,
    realm: Option<RealmInput>,
    #[serde(flatten)]
    common: CommonInput,
    #[serde(flatten)]
    extra: Unsupported,
}

#[derive(Deserialize)]
struct CommonInput {
    obfs: Option<ObfsInput>,
    up_mbps: Option<u64>,
    down_mbps: Option<u64>,
    idle_timeout: Option<String>,
    keep_alive_period: Option<String>,
    stream_receive_window: Option<Window>,
    connection_receive_window: Option<Window>,
    max_concurrent_streams: Option<u32>,
    initial_packet_size: Option<u16>,
    disable_path_mtu_discovery: Option<bool>,
    bbr_profile: Option<BbrInput>,
    brutal_debug: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "lowercase")]
enum BbrInput {
    #[default]
    #[serde(alias = "")]
    Standard,
    Conservative,
    Aggressive,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum ObfsInput {
    Salamander {
        password: String,
    },
    Gecko {
        password: String,
        min_packet_size: Option<u16>,
        max_packet_size: Option<u16>,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MasqueradeInput {
    Url(String),
    Settings(MasqueradeSettings),
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum MasqueradeSettings {
    File {
        directory: PathBuf,
    },
    Proxy {
        url: String,
        rewrite_host: Option<bool>,
    },
    String {
        status_code: Option<u16>,
        content: Option<String>,
        headers: Option<IndexMap<String, OneOrMany<String>>>,
    },
}

impl InboundInput {
    pub(super) fn build(
        self,
        path: &str,
        udp_timeout: Option<Duration>,
    ) -> DecodeResult<Hysteria2Inbound> {
        reject_extra(self.extra, path)?;
        let mut tls = self
            .tls
            .ok_or_else(|| invalid(format!("{path}.tls: Hysteria 2 requires TLS")))?;
        validate_tls(
            tls.enabled,
            tls.alpn.take(),
            tls.min_version.as_deref(),
            tls.max_version.as_deref(),
            path,
        )?;
        let (certificate, key) = tls.identity(path)?;
        let users = self
            .users
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(index, user)| {
                Ok(User {
                    name: user.name.unwrap_or_default(),
                    password: required(user.password, &format!("{path}.users[{index}].password"))?,
                })
            })
            .collect::<DecodeResult<_>>()?;
        let quic = self.common.quic(path)?;
        let bandwidth = self.common.bandwidth(path)?;
        let obfs = self
            .common
            .obfs
            .map(|options| options.build(path))
            .transpose()?;
        let mut realm = self.realm;
        let stun_resolver = super::resolver(
            realm
                .as_mut()
                .and_then(|realm| realm.stun_domain_resolver.take()),
            &format!("{path}.realm.stun_domain_resolver"),
        )?;
        Ok(Hysteria2Inbound {
            stun_resolver,
            server: ServerOptions {
                users,
                handshake_timeout: tls.handshake_timeout(path)?,
                bandwidth,
                ignore_client_bandwidth: self.ignore_client_bandwidth.unwrap_or_default(),
                udp_timeout: Some(udp_timeout.unwrap_or(Duration::from_secs(300))),
                realm: realm
                    .map(|realm| realm.build(&format!("{path}.realm")))
                    .transpose()?,
                masquerade: self
                    .masquerade
                    .map(|options| options.build(path))
                    .transpose()?
                    .unwrap_or_default(),
                quic,
                obfs,
            },
            tls: Hysteria2ServerTls {
                certificate,
                key,
                client_auth: tls.client_auth(path)?,
                crypto: tls.crypto(),
            },
        })
    }
}

impl OutboundInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<OutboundKind> {
        reject_extra(self.extra, path)?;
        let mut tls = self
            .tls
            .ok_or_else(|| invalid(format!("{path}.tls: Hysteria 2 requires TLS")))?;
        validate_tls(
            tls.enabled,
            tls.alpn.take(),
            tls.min_version.as_deref(),
            tls.max_version.as_deref(),
            path,
        )?;
        let (certificate, pins) = tls.trust(path)?;
        let realm = self
            .realm
            .map(|realm| realm.build(&format!("{path}.realm")))
            .transpose()?;
        if realm.is_some()
            && (self.server.server.is_some()
                || self.server.server_port.is_some()
                || self.server_ports.is_some())
        {
            return Err(invalid(format!(
                "{path}.realm conflicts with server, server_port and server_ports"
            )));
        }
        let hopping = hopping(
            self.server_ports,
            self.hop_interval.as_deref(),
            self.hop_interval_max.as_deref(),
            path,
        )?;
        let fallback_port = hopping
            .as_ref()
            .and_then(|config| config.ports.first().map(|range| range.0));
        let quic = self.common.quic(path)?;
        let bandwidth = self.common.bandwidth(path)?;
        let chrome_parrot = !self.disable_chrome_parrot.unwrap_or_default();
        #[cfg(feature = "hysteria2-cronet")]
        if chrome_parrot {
            validate_cronet_quic(path, bandwidth, &quic)?;
        }
        let obfs = self
            .common
            .obfs
            .map(|options| options.build(path))
            .transpose()?;
        let server = if let Some(realm) = &realm {
            address(
                realm
                    .url
                    .host_str()
                    .ok_or_else(|| invalid("invalid Realm URL"))?,
                realm.url.port_or_known_default().unwrap_or(443),
            )?
        } else {
            self.server.destination(path, fallback_port)?
        };
        Ok(OutboundKind::Hysteria2 {
            server,
            options: Box::new(Hysteria2Outbound {
                password: required(self.password, &format!("{path}.password"))?,
                network: network_value(self.network),
                bandwidth,
                quic,
                chrome_parrot,
                obfs,
                hopping,
                realm,
                tls: Hysteria2ClientTls {
                    server_name: crate::config::input::present(tls.server_name.take()),
                    handshake_timeout: tls.handshake_timeout(path)?,
                    crypto: tls.quic_crypto(path)?,
                    certificate,
                    client_identity: tls.client_identity(path)?,
                    insecure: tls.insecure.unwrap_or_default(),
                    disable_sni: tls.disable_sni.unwrap_or_default(),
                    pins,
                },
            }),
        })
    }
}

fn required(value: Option<String>, path: &str) -> DecodeResult<String> {
    crate::config::input::present(value)
        .ok_or_else(|| invalid(format!("{path}: expected a nonempty string")))
}

fn validate_tls(
    enabled: Option<bool>,
    alpn: Option<OneOrMany<String>>,
    min: Option<&str>,
    max: Option<&str>,
    path: &str,
) -> DecodeResult<()> {
    if enabled != Some(true) {
        return Err(invalid(format!("{path}.tls: Hysteria 2 requires TLS")));
    }
    let alpn = OneOrMany::into_vec(alpn);
    if !alpn.is_empty() && !alpn.iter().any(|value| value == "h3") {
        return Err(invalid(format!("{path}.tls.alpn: Hysteria 2 requires h3")));
    }
    if !matches!(max, None | Some("" | "1.3"))
        || !matches!(min, None | Some("" | "1.0" | "1.1" | "1.2" | "1.3"))
    {
        return Err(invalid(format!("{path}.tls: Hysteria 2 requires TLS 1.3")));
    }
    Ok(())
}

impl ObfsInput {
    fn build(self, path: &str) -> DecodeResult<Obfuscation> {
        let path = format!("{path}.obfs");
        let key = |value| required(Some(value), &format!("{path}.password"));
        match self {
            Self::Salamander { password } => Ok(Obfuscation::Salamander(key(password)?)),
            Self::Gecko {
                password,
                min_packet_size,
                max_packet_size,
            } => {
                let min_packet_size = min_packet_size.filter(|n| *n != 0).unwrap_or(512);
                let max_packet_size = max_packet_size.filter(|n| *n != 0).unwrap_or(1200);
                if max_packet_size > 2048 || min_packet_size > max_packet_size {
                    return Err(invalid(format!("{path}: invalid Gecko packet size range")));
                }
                Ok(Obfuscation::Gecko {
                    password: key(password)?,
                    min_packet_size,
                    max_packet_size,
                })
            }
        }
    }
}

fn hopping(
    ports: Option<OneOrMany<String>>,
    interval: Option<&str>,
    max: Option<&str>,
    path: &str,
) -> DecodeResult<Option<PortHopping>> {
    let ports = OneOrMany::into_vec(ports)
        .iter()
        .map(|value| {
            let bad = || invalid(format!("{path}.server_ports: invalid port range"));
            let (first, last) = value.split_once(':').unwrap_or((value, value));
            let first = if first.is_empty() {
                1
            } else {
                first.parse::<u16>().map_err(|_| bad())?
            };
            let last = if last.is_empty() {
                u16::MAX
            } else {
                last.parse::<u16>().map_err(|_| bad())?
            };
            if first == 0 || last < first {
                return Err(bad());
            }
            Ok((first, last))
        })
        .collect::<DecodeResult<Vec<_>>>()?;
    if ports.is_empty() {
        return Ok(None);
    }
    let interval = duration(interval, Duration::from_secs(30), path, "hop_interval")?;
    let interval_max = duration(max, interval, path, "hop_interval_max")?;
    if interval < Duration::from_millis(1) || interval_max < interval {
        return Err(invalid(format!("{path}: invalid port hopping interval")));
    }
    Ok(Some(PortHopping {
        ports,
        interval,
        interval_max,
    }))
}

fn duration(
    value: Option<&str>,
    default: Duration,
    path: &str,
    key: &str,
) -> DecodeResult<Duration> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(default);
    };
    parse_duration(value)
        .map(|value| if value.is_zero() { default } else { value })
        .ok_or_else(|| invalid(format!("{path}.{key}: expected a duration")))
}

#[cfg(feature = "hysteria2-cronet")]
fn validate_cronet_quic(path: &str, bandwidth: Bandwidth, quic: &QuicOptions) -> DecodeResult<()> {
    if bandwidth.up != 0 {
        return Err(invalid(format!(
            "{path}.up_mbps: Chrome Parrot uses Cronet congestion control. Set disable_chrome_parrot to true to configure the send rate."
        )));
    }
    // Chrome Parrot already supplied its own idle timeout, stream count and
    // Initial size. Only check tuning that the previous profile applied.
    let defaults = QuicOptions::default();
    if quic.keep_alive != defaults.keep_alive
        || quic.stream_receive_window != defaults.stream_receive_window
        || quic.connection_receive_window != defaults.connection_receive_window
        || quic.disable_mtu_discovery
        || !matches!(quic.bbr_profile, BbrProfile::Standard)
        || quic.brutal_debug
    {
        return Err(invalid(format!(
            "{path}: Chrome Parrot uses Cronet QUIC transport defaults. Set disable_chrome_parrot to true to configure QUIC transport tuning."
        )));
    }
    Ok(())
}

impl CommonInput {
    fn quic(&self, path: &str) -> DecodeResult<QuicOptions> {
        let defaults = QuicOptions::default();
        let initial_mtu = self
            .initial_packet_size
            .filter(|size| *size != 0)
            .unwrap_or(defaults.initial_mtu);
        if initial_mtu < 1200 {
            return Err(invalid(format!(
                "{path}.initial_packet_size: expected a QUIC packet size"
            )));
        }
        Ok(QuicOptions {
            initial_mtu,
            bbr_profile: match self.bbr_profile {
                None | Some(BbrInput::Standard) => BbrProfile::Standard,
                Some(BbrInput::Conservative) => BbrProfile::Conservative,
                Some(BbrInput::Aggressive) => BbrProfile::Aggressive,
            },
            brutal_debug: self.brutal_debug.unwrap_or_default(),
            idle_timeout: duration(
                self.idle_timeout.as_deref(),
                defaults.idle_timeout,
                path,
                "idle_timeout",
            )?,
            keep_alive: duration(
                self.keep_alive_period.as_deref(),
                defaults.keep_alive,
                path,
                "keep_alive_period",
            )?,
            stream_receive_window: window(
                self.stream_receive_window.as_ref(),
                defaults.stream_receive_window,
                path,
                "stream_receive_window",
            )?,
            connection_receive_window: window(
                self.connection_receive_window.as_ref(),
                defaults.connection_receive_window,
                path,
                "connection_receive_window",
            )?,
            max_streams: self
                .max_concurrent_streams
                .filter(|n| *n != 0)
                .unwrap_or(defaults.max_streams),
            disable_mtu_discovery: self.disable_path_mtu_discovery.unwrap_or_default(),
        })
    }

    fn bandwidth(&self, path: &str) -> DecodeResult<Bandwidth> {
        let bytes = |mbps: Option<u64>, field| {
            mbps.unwrap_or_default()
                .checked_mul(125_000)
                .ok_or_else(|| invalid(format!("{path}.{field}: bandwidth too large")))
        };
        Ok(Bandwidth {
            up: bytes(self.up_mbps, "up_mbps")?,
            down: bytes(self.down_mbps, "down_mbps")?,
        })
    }
}

impl MasqueradeInput {
    fn build(self, path: &str) -> DecodeResult<Masquerade> {
        let path = format!("{path}.masquerade");
        match self {
            Self::Url(url) => match url.strip_prefix("file://").filter(|path| !path.is_empty()) {
                Some(directory) => Ok(Masquerade::Files(directory.into())),
                None => proxy(&url, false, &path),
            },
            Self::Settings(settings) => match settings {
                MasqueradeSettings::File { directory } if !directory.as_os_str().is_empty() => {
                    Ok(Masquerade::Files(directory))
                }
                MasqueradeSettings::File { .. } => Err(invalid(format!(
                    "{path}.directory: expected a nonempty path"
                ))),
                MasqueradeSettings::Proxy { url, rewrite_host } => {
                    proxy(&url, rewrite_host.unwrap_or_default(), &path)
                }
                MasqueradeSettings::String {
                    status_code,
                    content,
                    headers: fields,
                } => {
                    let status =
                        http::StatusCode::from_u16(status_code.filter(|n| *n != 0).unwrap_or(200))
                            .map_err(|_| {
                                invalid(format!("{path}.status_code: invalid HTTP status"))
                            })?;
                    let mut headers = http::HeaderMap::new();
                    for (name, values) in fields.unwrap_or_default() {
                        let header = http::header::HeaderName::from_bytes(name.as_bytes())
                            .map_err(|_| invalid(format!("{path}.headers: invalid header name")))?;
                        for value in OneOrMany::into_vec(Some(values)) {
                            let value = http::HeaderValue::from_str(&value).map_err(|_| {
                                invalid(format!("{path}.headers.{name}: invalid header value"))
                            })?;
                            headers.append(header.clone(), value);
                        }
                    }
                    Ok(Masquerade::String {
                        status,
                        headers,
                        content: content.unwrap_or_default().into(),
                    })
                }
            },
        }
    }
}

fn proxy(url: &str, rewrite_host: bool, path: &str) -> DecodeResult<Masquerade> {
    let url = url
        .parse::<http::Uri>()
        .ok()
        .filter(|uri| {
            matches!(uri.scheme_str(), Some("http" | "https"))
                && uri
                    .authority()
                    .is_some_and(|authority| !authority.as_str().contains('@'))
        })
        .ok_or_else(|| invalid(format!("{path}: expected an HTTP or HTTPS URL")))?;
    Ok(Masquerade::Proxy { url, rewrite_host })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RealmInput {
    server_url: String,
    token: Option<String>,
    realm_id: String,
    stun_servers: OneOrMany<String>,
    ip_version: Option<u8>,
    port_mapping: Option<RealmPortMapping>,
    http_client: Option<RealmHttp>,
    stun_domain_resolver: Option<super::ResolverInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RealmPortMapping {
    enabled: Option<bool>,
    timeout: Option<String>,
    lifetime: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RealmHttp {
    tls: Option<RealmHttpTls>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RealmHttpTls {
    enabled: Option<bool>,
    certificate_path: Option<PathBuf>,
}

impl RealmInput {
    fn build(self, path: &str) -> DecodeResult<cheese_transport::hysteria2::RealmOptions> {
        if self.stun_domain_resolver.is_some() {
            return Err(invalid(format!(
                "{path}.stun_domain_resolver is only available on inbounds"
            )));
        }
        let url = self
            .server_url
            .parse::<url::Url>()
            .map_err(|_| invalid(format!("{path}.server_url: invalid URL")))?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid(format!(
                "{path}.server_url: expected HTTP or HTTPS base URL"
            )));
        }
        let ip_version = match self.ip_version {
            Some(0) | None => None,
            Some(version @ (4 | 6)) => Some(version),
            Some(_) => return Err(invalid(format!("{path}.ip_version: expected 4 or 6"))),
        };
        let port_mapping = self
            .port_mapping
            .filter(|mapping| mapping.enabled == Some(true))
            .map(|mapping| {
                if ip_version == Some(6) {
                    return Err(invalid(format!("{path}.port_mapping requires IPv4")));
                }
                let path = format!("{path}.port_mapping");
                Ok(cheese_transport::hysteria2::RealmPortMappingOptions {
                    timeout: super::socket::duration(mapping.timeout.as_deref(), &path, "timeout")?
                        .unwrap_or(Duration::from_secs(10)),
                    lifetime: super::socket::duration(
                        mapping.lifetime.as_deref(),
                        &path,
                        "lifetime",
                    )?
                    .unwrap_or(Duration::from_secs(600)),
                })
            })
            .transpose()?;
        let stun_servers = OneOrMany::into_vec(Some(self.stun_servers))
            .into_iter()
            .map(|server| {
                if let Ok(ip) = server.parse::<std::net::IpAddr>() {
                    return Ok(cheese_transport::tcp::Destination::Ip((ip, 3478).into()));
                }
                let server = server
                    .parse::<http::uri::Authority>()
                    .map_err(|_| invalid(format!("{path}.stun_servers: invalid address")))?;
                address(server.host(), server.port_u16().unwrap_or(3478))
            })
            .collect::<DecodeResult<Vec<_>>>()?;
        if stun_servers.is_empty() || stun_servers.len() > 32 {
            return Err(invalid(format!(
                "{path}.stun_servers: expected 1 to 32 STUN servers"
            )));
        }
        let certificate_path = self
            .http_client
            .and_then(|client| client.tls)
            .filter(|tls| tls.enabled != Some(false))
            .and_then(|tls| tls.certificate_path);
        Ok(cheese_transport::hysteria2::RealmOptions {
            url,
            token: self.token.unwrap_or_default(),
            id: required(Some(self.realm_id), &format!("{path}.realm_id"))?,
            stun_servers,
            ip_version,
            certificate_path,
            port_mapping,
        })
    }
}

fn address(host: &str, port: u16) -> DecodeResult<cheese_transport::tcp::Destination> {
    use cheese_transport::tcp::Destination;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host.contains('@') || port == 0 {
        return Err(invalid("invalid Realm address"));
    }
    Ok(match host.parse::<std::net::IpAddr>() {
        Ok(ip) => Destination::Ip((ip, port).into()),
        Err(_) => Destination::Domain(host.into(), port),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_port_ranges_tls_and_network_from_sing_box_fields() {
        let input = serde_json::json!({
            "type": "hysteria2",
            "server": "example.test",
            "server_ports": ["2000:2020", "3100:"],
            "hop_interval": "2.5s",
            "hop_interval_max": "5s",
            "password": "password",
            "network": ["udp"],
            "tls": {"enabled": true, "alpn": ["h3"], "server_name": "proxy.test"},
            "obfs": {"type": "gecko", "password": "another secret"},
        });
        let OutboundKind::Hysteria2 { server, options } =
            serde_json::from_value::<super::super::OutboundInput>(input)
                .unwrap()
                .build(0)
                .unwrap()
                .kind
        else {
            panic!("expected a Hysteria 2 outbound");
        };
        assert_eq!(
            server,
            cheese_transport::tcp::Destination::Domain("example.test".into(), 2000)
        );
        assert_eq!(options.network, Socks5Network::Udp);
        assert_eq!(options.tls.server_name.as_deref(), Some("proxy.test"));
        let hopping = options.hopping.unwrap();
        assert_eq!(hopping.ports, vec![(2000, 2020), (3100, u16::MAX)]);
        assert_eq!(hopping.interval, Duration::from_millis(2500));
        assert_eq!(hopping.interval_max, Duration::from_secs(5));
    }
}
