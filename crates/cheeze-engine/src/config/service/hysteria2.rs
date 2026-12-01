use std::{fmt, path::PathBuf, time::Duration};

use cheeze_transport::hysteria2::{
    Bandwidth, BbrProfile, Masquerade, Obfuscation, PortHopping, QuicOptions, ServerOptions, User,
};
use serde_json::{Map, Value};

use super::{
    DecodeResult, OutboundKind, Socks5Network, components, invalid, object, section_field,
    socks_network, string, validate_fields,
};
use crate::config::parse_duration;

pub(super) const INBOUND_FIELDS: &[&str] = &[
    "type",
    "tag",
    "listen",
    "listen_port",
    "users",
    "tls",
    "obfs",
    "up_mbps",
    "down_mbps",
    "ignore_client_bandwidth",
    "udp_timeout",
    "masquerade",
    "idle_timeout",
    "keep_alive_period",
    "stream_receive_window",
    "connection_receive_window",
    "max_concurrent_streams",
    "initial_packet_size",
    "disable_path_mtu_discovery",
    "bbr_profile",
    "brutal_debug",
];

const OUTBOUND_FIELDS: &[&str] = &[
    "type",
    "tag",
    "server",
    "server_port",
    "server_ports",
    "hop_interval",
    "hop_interval_max",
    "detour",
    "domain_resolver",
    "tls",
    "password",
    "obfs",
    "up_mbps",
    "down_mbps",
    "network",
    "idle_timeout",
    "keep_alive_period",
    "stream_receive_window",
    "connection_receive_window",
    "max_concurrent_streams",
    "initial_packet_size",
    "disable_path_mtu_discovery",
    "bbr_profile",
    "brutal_debug",
    "disable_chrome_parrot",
];

pub struct Hysteria2Outbound {
    pub password: String,
    pub network: Socks5Network,
    pub bandwidth: Bandwidth,
    pub quic: QuicOptions,
    pub obfs: Option<Obfuscation>,
    pub hopping: Option<PortHopping>,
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

pub struct Hysteria2Inbound {
    pub server: ServerOptions,
    pub tls: Hysteria2ServerTls,
}

impl fmt::Debug for Hysteria2Inbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hysteria2Inbound")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

pub struct Hysteria2ServerTls {
    pub certificate: PemData,
    pub key: PemData,
}

pub struct Hysteria2ClientTls {
    pub server_name: Option<String>,
    pub certificate: Option<PemData>,
    pub insecure: bool,
    pub disable_sni: bool,
    pub pins: cheeze_tls::CertificatePins,
}

pub enum PemData {
    File(PathBuf),
    Inline(String),
}

impl PemData {
    pub fn as_pem(&self) -> cheeze_tls::Pem<'_> {
        match self {
            Self::File(path) => cheeze_tls::Pem::File(path),
            Self::Inline(pem) => cheeze_tls::Pem::Inline(pem.as_bytes()),
        }
    }
}

pub(super) fn inbound(fields: &Map<String, Value>, path: &str) -> DecodeResult<Hysteria2Inbound> {
    let users = components(fields, "users")?
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let path = format!("{path}.users[{index}]");
            let user = object(entry, &path)?;
            validate_fields(user, &path, &["name", "password"])?;
            Ok(User {
                name: string(user, "name")?.unwrap_or_default().to_owned(),
                password: required(user, &path, "password")?.to_owned(),
            })
        })
        .collect::<DecodeResult<Vec<_>>>()?;
    let tls = tls(
        fields,
        path,
        &[
            "enabled",
            "alpn",
            "certificate",
            "certificate_path",
            "key",
            "key_path",
        ],
    )?;
    let pem = |key| {
        pem(tls, path, key)?
            .ok_or_else(|| invalid(format!("{path}.tls.{key}: expected PEM material")))
    };
    Ok(Hysteria2Inbound {
        server: ServerOptions {
            users,
            bandwidth: bandwidth(fields, path)?,
            ignore_client_bandwidth: flag(fields, path, "ignore_client_bandwidth")?,
            udp_timeout: Some(duration(
                fields,
                path,
                "udp_timeout",
                Duration::from_secs(300),
            )?),
            masquerade: masquerade(fields, path)?,
            quic: quic(fields, path)?,
            obfs: obfs(fields, path)?,
        },
        tls: Hysteria2ServerTls {
            certificate: pem("certificate")?,
            key: pem("key")?,
        },
    })
}

pub(super) fn outbound(fields: &Map<String, Value>, path: &str) -> DecodeResult<OutboundKind> {
    validate_fields(fields, path, OUTBOUND_FIELDS)?;
    let tls = client_tls(fields, path)?;
    if section_field(fields, "disable_chrome_parrot").and_then(Value::as_bool) == Some(false) {
        tracing::debug!("Hysteria 2 uses native Quinn Initial packets");
    }
    flag(fields, path, "disable_chrome_parrot")?;
    let hopping = hopping(fields, path)?;
    let fallback = hopping
        .as_ref()
        .and_then(|config| config.ports.first().map(|range| range.0));
    Ok(OutboundKind::Hysteria2 {
        server: super::server_with_port(
            fields,
            path,
            super::port(fields, "server_port")
                .filter(|port| *port != 0)
                .or(fallback),
        )?,
        options: Box::new(Hysteria2Outbound {
            password: required(fields, path, "password")?.to_owned(),
            network: socks_network(section_field(fields, "network"), path)?,
            bandwidth: bandwidth(fields, path)?,
            quic: quic(fields, path)?,
            obfs: obfs(fields, path)?,
            hopping,
            tls,
        }),
    })
}

fn client_tls(fields: &Map<String, Value>, path: &str) -> DecodeResult<Hysteria2ClientTls> {
    let fields = tls(
        fields,
        path,
        &[
            "enabled",
            "alpn",
            "server_name",
            "insecure",
            "disable_sni",
            "certificate",
            "certificate_path",
            "certificate_sha256",
            "certificate_public_key_sha256",
            "min_version",
            "max_version",
        ],
    )?;
    let certificate = pem(fields, path, "certificate")?;
    let pins = cheeze_tls::CertificatePins {
        certificate: pins(fields, path, "certificate_sha256")?,
        public_key: pins(fields, path, "certificate_public_key_sha256")?,
    };
    if certificate.is_some() && !pins.is_empty() {
        return Err(invalid(format!(
            "{path}.tls: certificate pins conflict with custom roots"
        )));
    }
    Ok(Hysteria2ClientTls {
        server_name: string(fields, "server_name")?
            .filter(|name| !name.is_empty())
            .map(str::to_owned),
        certificate,
        insecure: flag(fields, path, "insecure")?,
        disable_sni: flag(fields, path, "disable_sni")?,
        pins,
    })
}

fn pins(fields: &Map<String, Value>, path: &str, key: &str) -> DecodeResult<Vec<[u8; 32]>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let Some(value) = section_field(fields, key).filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .map_or(std::slice::from_ref(value), Vec::as_slice)
        .iter()
        .map(|value| {
            value
                .as_str()
                .and_then(|value| STANDARD.decode(value).ok())
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| {
                    invalid(format!(
                        "{path}.tls.{key}: expected a base64 SHA-256 digest"
                    ))
                })
        })
        .collect()
}

fn tls<'a>(
    fields: &'a Map<String, Value>,
    path: &str,
    allowed: &[&str],
) -> DecodeResult<&'a Map<String, Value>> {
    let path = format!("{path}.tls");
    let tls = super::enabled_tls(fields, &path, allowed)?
        .ok_or_else(|| invalid(format!("{path}: Hysteria 2 requires TLS")))?;
    if let Some(value) = section_field(tls, "alpn").filter(|value| !value.is_null()) {
        let entries = value
            .as_array()
            .map_or(std::slice::from_ref(value), Vec::as_slice);
        if !entries.is_empty() && !entries.iter().any(|value| value.as_str() == Some("h3")) {
            return Err(invalid(format!("{path}.alpn: Hysteria 2 requires h3")));
        }
    }
    if !matches!(string(tls, "max_version")?, None | Some("" | "1.3"))
        || !matches!(
            string(tls, "min_version")?,
            None | Some("" | "1.0" | "1.1" | "1.2" | "1.3")
        )
    {
        return Err(invalid(format!("{path}: Hysteria 2 requires TLS 1.3")));
    }
    Ok(tls)
}

fn pem(fields: &Map<String, Value>, path: &str, key: &str) -> DecodeResult<Option<PemData>> {
    let key_path = format!("{key}_path");
    let filename = string(fields, &key_path)?.filter(|value| !value.is_empty());
    let inline = section_field(fields, key).filter(|value| !value.is_null());
    if filename.is_some() && inline.is_some() {
        return Err(invalid(format!(
            "{path}.tls.{key}: cannot combine inline PEM and a file"
        )));
    }
    if let Some(filename) = filename {
        return Ok(Some(PemData::File(filename.into())));
    }
    let Some(inline) = inline else {
        return Ok(None);
    };
    let lines = inline
        .as_array()
        .map_or(std::slice::from_ref(inline), Vec::as_slice);
    let mut pem = String::new();
    for value in lines {
        pem.push_str(
            value
                .as_str()
                .ok_or_else(|| invalid(format!("{path}.tls.{key}: expected a PEM string")))?,
        );
        pem.push('\n');
    }
    Ok(Some(PemData::Inline(pem)))
}

fn obfs(fields: &Map<String, Value>, path: &str) -> DecodeResult<Option<Obfuscation>> {
    let Some(value) = section_field(fields, "obfs").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let path = format!("{path}.obfs");
    let fields = object(value, &path)?;
    let password = required(fields, &path, "password")?.to_owned();
    let obfs = match string(fields, "type")? {
        Some("salamander") => {
            validate_fields(fields, &path, &["type", "password"])?;
            Obfuscation::Salamander(password)
        }
        Some("gecko") => {
            validate_fields(
                fields,
                &path,
                &["type", "password", "min_packet_size", "max_packet_size"],
            )?;
            let size = |key, default| {
                number(fields, &path, key)?
                    .filter(|size| *size != 0)
                    .map_or(Ok(default), |size| {
                        u16::try_from(size)
                            .ok()
                            .filter(|size| *size <= 2048)
                            .ok_or_else(|| {
                                invalid(format!("{path}.{key}: packet size exceeds 2048"))
                            })
                    })
            };
            let min_packet_size = size("min_packet_size", 512)?;
            let max_packet_size = size("max_packet_size", 1200)?;
            if min_packet_size > max_packet_size {
                return Err(invalid(format!(
                    "{path}: minimum packet size exceeds maximum"
                )));
            }
            Obfuscation::Gecko {
                password,
                min_packet_size,
                max_packet_size,
            }
        }
        _ => {
            return Err(invalid(format!(
                "{path}.type: expected salamander or gecko"
            )));
        }
    };
    Ok(Some(obfs))
}

fn hopping(fields: &Map<String, Value>, path: &str) -> DecodeResult<Option<PortHopping>> {
    let ports = match section_field(fields, "server_ports") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Array(values)) => values.as_slice(),
        Some(value @ Value::String(_)) => std::slice::from_ref(value),
        _ => {
            return Err(invalid(format!(
                "{path}.server_ports: expected port ranges"
            )));
        }
    };
    if ports.is_empty() {
        return Ok(None);
    }
    let ports = ports
        .iter()
        .map(|value| {
            let bad = || invalid(format!("{path}.server_ports: invalid port range"));
            let value = value.as_str().ok_or_else(bad)?;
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
    let interval = duration(fields, path, "hop_interval", Duration::from_secs(30))?;
    let interval_max = duration(fields, path, "hop_interval_max", interval)?;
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
    fields: &Map<String, Value>,
    path: &str,
    key: &str,
    default: Duration,
) -> DecodeResult<Duration> {
    match string(fields, key)? {
        None | Some("") => Ok(default),
        Some(value) => parse_duration(value)
            .map(|value| if value.is_zero() { default } else { value })
            .ok_or_else(|| invalid(format!("{path}.{key}: expected a duration"))),
    }
}

fn quic(fields: &Map<String, Value>, path: &str) -> DecodeResult<QuicOptions> {
    let defaults = QuicOptions::default();
    let mtu = number(fields, path, "initial_packet_size")?
        .filter(|mtu| *mtu != 0)
        .map_or(Ok(defaults.initial_mtu), |mtu| {
            u16::try_from(mtu)
                .ok()
                .filter(|mtu| *mtu >= 1200)
                .ok_or_else(|| {
                    invalid(format!(
                        "{path}.initial_packet_size: expected a QUIC packet size"
                    ))
                })
        })?;
    let max_streams = number(fields, path, "max_concurrent_streams")?
        .filter(|streams| *streams != 0)
        .map(u32::try_from)
        .transpose()
        .map_err(|_| {
            invalid(format!(
                "{path}.max_concurrent_streams: exceeds stream limit"
            ))
        })?;
    let bbr_profile = match string(fields, "bbr_profile")? {
        None | Some("" | "standard") => BbrProfile::Standard,
        Some("conservative") => BbrProfile::Conservative,
        Some("aggressive") => BbrProfile::Aggressive,
        _ => return Err(invalid(format!("{path}.bbr_profile: unknown profile"))),
    };
    Ok(QuicOptions {
        bbr_profile,
        brutal_debug: flag(fields, path, "brutal_debug")?,
        idle_timeout: duration(fields, path, "idle_timeout", defaults.idle_timeout)?,
        keep_alive: duration(fields, path, "keep_alive_period", defaults.keep_alive)?,
        stream_receive_window: window(
            fields,
            path,
            "stream_receive_window",
            defaults.stream_receive_window,
        )?,
        connection_receive_window: window(
            fields,
            path,
            "connection_receive_window",
            defaults.connection_receive_window,
        )?,
        max_streams: max_streams.unwrap_or(defaults.max_streams),
        initial_mtu: mtu,
        disable_mtu_discovery: flag(fields, path, "disable_path_mtu_discovery")?,
    })
}

fn window(fields: &Map<String, Value>, path: &str, key: &str, default: u64) -> DecodeResult<u64> {
    match section_field(fields, key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::String(value)) => {
            let value = value.trim();
            let split = value
                .find(|c: char| !c.is_ascii_digit() && c != '.')
                .unwrap_or(value.len());
            let (amount, unit) = value.split_at(split);
            let scale = match unit.trim().to_ascii_lowercase().as_str() {
                "" | "b" => 1,
                "kb" => 1000,
                "kib" => 1 << 10,
                "mb" => 1_000_000,
                "mib" => 1 << 20,
                "gb" => 1_000_000_000,
                "gib" => 1 << 30,
                _ => return Err(invalid(format!("{path}.{key}: invalid byte unit"))),
            };
            let bytes = amount
                .parse::<f64>()
                .ok()
                .map(|amount| amount * f64::from(scale))
                .filter(|bytes| (0.0..(1u64 << 62) as f64).contains(bytes))
                .ok_or_else(|| invalid(format!("{path}.{key}: invalid receive window")))?
                as u64;
            Ok(if bytes == 0 { default } else { bytes })
        }
        _ => Ok(number(fields, path, key)?
            .filter(|value| *value != 0)
            .unwrap_or(default)),
    }
}

fn bandwidth(fields: &Map<String, Value>, path: &str) -> DecodeResult<Bandwidth> {
    let parse = |key| {
        number(fields, path, key)?
            .unwrap_or_default()
            .checked_mul(125_000)
            .ok_or_else(|| invalid(format!("{path}.{key}: bandwidth too large")))
    };
    Ok(Bandwidth {
        up: parse("up_mbps")?,
        down: parse("down_mbps")?,
    })
}

fn masquerade(fields: &Map<String, Value>, path: &str) -> DecodeResult<Masquerade> {
    let Some(value) = section_field(fields, "masquerade").filter(|value| !value.is_null()) else {
        return Ok(Masquerade::NotFound);
    };
    let path = format!("{path}.masquerade");
    if let Some(url) = value.as_str() {
        if let Some(directory) = url.strip_prefix("file://").filter(|path| !path.is_empty()) {
            return Ok(Masquerade::Files(PathBuf::from(directory)));
        }
        return proxy(url, false, &path);
    }
    let fields = object(value, &path)?;
    match string(fields, "type")? {
        Some("file") => {
            validate_fields(fields, &path, &["type", "directory"])?;
            Ok(Masquerade::Files(
                required(fields, &path, "directory")?.into(),
            ))
        }
        Some("proxy") => {
            validate_fields(fields, &path, &["type", "url", "rewrite_host"])?;
            proxy(
                required(fields, &path, "url")?,
                flag(fields, &path, "rewrite_host")?,
                &path,
            )
        }
        Some("string") => {
            validate_fields(
                fields,
                &path,
                &["type", "status_code", "content", "headers"],
            )?;
            let status = number(fields, &path, "status_code")?
                .filter(|status| *status > 0)
                .unwrap_or(200);
            let status = http::StatusCode::from_u16(u16::try_from(status).unwrap_or_default())
                .map_err(|_| invalid(format!("{path}.status_code: invalid HTTP status")))?;
            Ok(Masquerade::String {
                status,
                headers: headers(fields, &path)?,
                content: string(fields, "content")?
                    .unwrap_or_default()
                    .to_owned()
                    .into(),
            })
        }
        _ => Err(invalid(format!("{path}.type: unsupported masquerade type"))),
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

fn headers(fields: &Map<String, Value>, path: &str) -> DecodeResult<http::HeaderMap> {
    let mut headers = http::HeaderMap::new();
    if let Some(value) = section_field(fields, "headers").filter(|value| !value.is_null()) {
        for (name, value) in object(value, &format!("{path}.headers"))? {
            let header = http::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| invalid(format!("{path}.headers: invalid header name")))?;
            for value in value
                .as_array()
                .map_or(std::slice::from_ref(value), Vec::as_slice)
            {
                let text = value
                    .as_str()
                    .and_then(|value| http::header::HeaderValue::from_str(value).ok())
                    .ok_or_else(|| {
                        invalid(format!("{path}.headers.{name}: invalid header value"))
                    })?;
                headers.append(header.clone(), text);
            }
        }
    }
    Ok(headers)
}

fn required<'a>(fields: &'a Map<String, Value>, path: &str, key: &str) -> DecodeResult<&'a str> {
    string(fields, key)?
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid(format!("{path}.{key}: expected a nonempty string")))
}

fn number(fields: &Map<String, Value>, path: &str, key: &str) -> DecodeResult<Option<u64>> {
    section_field(fields, key)
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| invalid(format!("{path}.{key}: expected a nonnegative integer")))
        })
        .transpose()
}

fn flag(fields: &Map<String, Value>, path: &str, key: &str) -> DecodeResult<bool> {
    section_field(fields, key)
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| invalid(format!("{path}.{key}: expected a boolean")))
        })
        .transpose()
        .map(Option::unwrap_or_default)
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
            outbound(input.as_object().unwrap(), "outbounds[0]").unwrap()
        else {
            panic!("expected a Hysteria 2 outbound");
        };
        assert_eq!(
            server,
            cheeze_transport::tcp::Destination::Domain("example.test".into(), 2000)
        );
        assert_eq!(options.network, Socks5Network::Udp);
        assert_eq!(options.tls.server_name.as_deref(), Some("proxy.test"));
        let hopping = options.hopping.unwrap();
        assert_eq!(hopping.ports, vec![(2000, 2020), (3100, u16::MAX)]);
        assert_eq!(hopping.interval, Duration::from_millis(2500));
        assert_eq!(hopping.interval_max, Duration::from_secs(5));
    }
}
