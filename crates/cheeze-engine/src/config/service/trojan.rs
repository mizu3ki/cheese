use std::{collections::HashSet, fmt};

use cheeze_tls::{CertificatePins, Versions};
use cheeze_transport::trojan::{Fallback, Key, User};
use serde_json::{Map, Value};

use super::{
    DecodeResult, OutboundKind, Socks5Network, components, enabled_tls, invalid, object,
    proxy_tls::{PemData, pem, pins},
    section_field, server, socks_network, string, validate_fields,
};

pub(super) const INBOUND_FIELDS: &[&str] = &[
    "type",
    "tag",
    "listen",
    "listen_port",
    "tls",
    "users",
    "fallback",
    "fallback_for_alpn",
    "multiplex",
    "transport",
];

const OUTBOUND_FIELDS: &[&str] = &[
    "type",
    "tag",
    "server",
    "server_port",
    "password",
    "network",
    "detour",
    "domain_resolver",
    "tls",
    "multiplex",
    "transport",
];

/// Decoded settings for a Trojan listener.
pub struct TrojanInbound {
    /// Accepted credentials and their routing identities.
    pub users: Vec<User>,
    /// Optional targets for connections that fail Trojan authentication.
    pub fallback: Fallback,
    /// Optional TLS certificate chain, private key, ALPN list, and versions
    /// for this listener. When absent, it accepts raw TCP streams.
    pub tls: Option<ServerTls>,
}

impl fmt::Debug for TrojanInbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanInbound")
            .field("users", &self.users)
            .field("fallback", &self.fallback)
            .field("tls_enabled", &self.tls.is_some())
            .finish()
    }
}

/// Decoded settings for a Trojan outbound proxy.
pub struct TrojanOutbound {
    /// Password-derived credential sent to the Trojan server.
    pub key: Key,
    /// Traffic types enabled on the outbound.
    pub network: Socks5Network,
    /// Optional TLS settings for the stream to the Trojan server. Includes
    /// the peer name, trust roots or pins, SNI, ALPN, and protocol versions.
    pub tls: Option<ClientTls>,
}

impl fmt::Debug for TrojanOutbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanOutbound")
            .field("network", &self.network)
            .field("tls_enabled", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

/// TLS settings for a Trojan listener.
pub struct ServerTls {
    /// PEM certificate chain presented to clients.
    pub certificate: PemData,
    /// PEM private key corresponding to the leaf certificate.
    pub key: PemData,
    /// Raw ALPN identifiers offered to clients, also used to select fallbacks.
    pub alpn: Vec<Vec<u8>>,
    /// Accepted TLS protocol versions.
    pub versions: Versions,
}

/// TLS settings for the carrier to an outbound Trojan proxy.
pub struct ClientTls {
    /// TLS peer name. The proxy host is used when this is absent.
    pub server_name: Option<String>,
    /// Optional PEM trust roots to use in place of the system roots.
    pub certificate: Option<PemData>,
    /// Bypasses certificate chain and hostname validation. Pins still apply when set.
    pub insecure: bool,
    /// Suppresses the TLS Server Name Indication extension.
    pub disable_sni: bool,
    /// Alternative certificate or public-key pins for verifying the server.
    pub pins: CertificatePins,
    /// Raw ALPN identifiers advertised to the proxy server.
    pub alpn: Vec<Vec<u8>>,
    /// Accepted TLS protocol versions.
    pub versions: Versions,
}

pub(super) fn inbound(fields: &Map<String, Value>, path: &str) -> DecodeResult<TrojanInbound> {
    extensions(fields, path)?;
    let tls = server_tls(fields, path)?;
    let fallback = fallback(fields, path)?;
    if tls.is_none() && !fallback.by_alpn.is_empty() {
        return Err(invalid(format!("{path}.fallback_for_alpn requires TLS")));
    }
    Ok(TrojanInbound {
        users: users(fields, path)?,
        fallback,
        tls,
    })
}

pub(super) fn outbound(fields: &Map<String, Value>, path: &str) -> DecodeResult<OutboundKind> {
    validate_fields(fields, path, OUTBOUND_FIELDS)?;
    extensions(fields, path)?;
    Ok(OutboundKind::Trojan {
        server: server(fields, path)?,
        options: Box::new(TrojanOutbound {
            key: key(fields, path)?,
            network: socks_network(section_field(fields, "network"), path)?,
            tls: client_tls(fields, path)?,
        }),
    })
}

fn users(fields: &Map<String, Value>, path: &str) -> DecodeResult<Vec<User>> {
    let mut keys = HashSet::new();
    components(fields, "users")?
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let path = format!("{path}.users[{index}]");
            let fields = object(value, &path)?;
            validate_fields(fields, &path, &["name", "password"])?;
            let key = key(fields, &path)?;
            if !keys.insert(key.clone()) {
                return Err(invalid(format!(
                    "{path}.password: duplicate Trojan password"
                )));
            }
            Ok(User {
                name: string(fields, "name")?.unwrap_or_default().to_owned(),
                key,
            })
        })
        .collect()
}

fn key(fields: &Map<String, Value>, path: &str) -> DecodeResult<Key> {
    let password = string(fields, "password")?
        .filter(|password| !password.is_empty())
        .ok_or_else(|| invalid(format!("{path}.password: expected a nonempty password")))?;
    Ok(Key::new(password))
}

fn fallback(fields: &Map<String, Value>, path: &str) -> DecodeResult<Fallback> {
    let decode = |value, path: &str| {
        let values = object(value, path)?;
        validate_fields(values, path, &["server", "server_port"])?;
        server(values, path)
    };
    let default = section_field(fields, "fallback")
        .filter(|value| !value.is_null())
        .map(|value| decode(value, &format!("{path}.fallback")))
        .transpose()?;
    let by_alpn = section_field(fields, "fallback_for_alpn")
        .filter(|value| !value.is_null())
        .map(|value| {
            object(value, &format!("{path}.fallback_for_alpn"))?
                .iter()
                .map(|(name, value)| {
                    Ok((
                        name.as_bytes().to_vec(),
                        decode(value, &format!("{path}.fallback_for_alpn.{name}"))?,
                    ))
                })
                .collect()
        })
        .transpose()?
        .unwrap_or_default();
    Ok(Fallback { default, by_alpn })
}

fn extensions(fields: &Map<String, Value>, path: &str) -> DecodeResult<()> {
    if let Some(value) = section_field(fields, "multiplex").filter(|value| !value.is_null()) {
        let options = object(value, &format!("{path}.multiplex"))?;
        if !matches!(
            section_field(options, "enabled"),
            None | Some(Value::Null | Value::Bool(false))
        ) {
            return Err(invalid(format!(
                "{path}.multiplex: Trojan multiplex is unsupported"
            )));
        }
    }
    if let Some(value) = section_field(fields, "transport").filter(|value| !value.is_null()) {
        let options = object(value, &format!("{path}.transport"))?;
        if !options.is_empty() {
            return Err(invalid(format!(
                "{path}.transport: Trojan V2Ray transport is unsupported"
            )));
        }
    }
    Ok(())
}

fn server_tls(fields: &Map<String, Value>, path: &str) -> DecodeResult<Option<ServerTls>> {
    let Some(fields) = enabled_tls(
        fields,
        &format!("{path}.tls"),
        &[
            "enabled",
            "certificate",
            "certificate_path",
            "key",
            "key_path",
            "alpn",
            "min_version",
            "max_version",
        ],
    )?
    else {
        return Ok(None);
    };
    let required = |key| {
        pem(fields, path, key)?
            .ok_or_else(|| invalid(format!("{path}.tls.{key}: expected PEM material")))
    };
    Ok(Some(ServerTls {
        certificate: required("certificate")?,
        key: required("key")?,
        alpn: alpn(fields, path)?,
        versions: versions(fields, path)?,
    }))
}

fn client_tls(fields: &Map<String, Value>, path: &str) -> DecodeResult<Option<ClientTls>> {
    let tls_path = format!("{path}.tls");
    let Some(fields) = enabled_tls(
        fields,
        &tls_path,
        &[
            "enabled",
            "server_name",
            "insecure",
            "disable_sni",
            "certificate",
            "certificate_path",
            "certificate_sha256",
            "certificate_public_key_sha256",
            "alpn",
            "min_version",
            "max_version",
        ],
    )?
    else {
        return Ok(None);
    };
    let certificate = pem(fields, path, "certificate")?;
    let pins = CertificatePins {
        certificate: pins(fields, path, "certificate_sha256")?,
        public_key: pins(fields, path, "certificate_public_key_sha256")?,
    };
    if certificate.is_some() && !pins.is_empty() {
        return Err(invalid(format!(
            "{tls_path}: certificate pins conflict with custom roots"
        )));
    }
    let flag = |key| match section_field(fields, key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        _ => Err(invalid(format!("{tls_path}.{key}: expected a boolean"))),
    };
    Ok(Some(ClientTls {
        server_name: string(fields, "server_name")?
            .filter(|name| !name.is_empty())
            .map(str::to_owned),
        certificate,
        insecure: flag("insecure")?,
        disable_sni: flag("disable_sni")?,
        pins,
        alpn: alpn(fields, path)?,
        versions: versions(fields, path)?,
    }))
}

fn alpn(fields: &Map<String, Value>, path: &str) -> DecodeResult<Vec<Vec<u8>>> {
    let Some(value) = section_field(fields, "alpn").filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .map_or(std::slice::from_ref(value), Vec::as_slice)
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .filter(|name| (1..=255).contains(&name.len()))
                .map(|name| name.as_bytes().to_vec())
                .ok_or_else(|| invalid(format!("{path}.tls.alpn: expected a protocol name")))
        })
        .collect()
}

fn versions(fields: &Map<String, Value>, path: &str) -> DecodeResult<Versions> {
    let minimum = string(fields, "min_version")?.unwrap_or_default();
    let maximum = string(fields, "max_version")?.unwrap_or_default();
    match (minimum, maximum) {
        ("" | "1.0" | "1.1" | "1.2", "" | "1.3") => Ok(Versions::Both),
        ("" | "1.0" | "1.1" | "1.2", "1.2") => Ok(Versions::Tls12),
        ("1.3", "" | "1.3") => Ok(Versions::Tls13),
        _ => Err(invalid(format!(
            "{path}.tls: expected a TLS version range including 1.2 or 1.3"
        ))),
    }
}
