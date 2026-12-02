use std::{
    collections::{HashMap, HashSet},
    fmt,
};

use cheeze_tls::Versions;
use cheeze_transport::trojan::{Fallback, Key, User};
use serde::Deserialize;
use serde::de::IgnoredAny;

use super::proxy_tls::{ClientInput, PemData, ServerTlsInput, versions};
use super::{
    DecodeResult, NetworkInput, OutboundKind, PasswordUser, ServerInput, Socks5Network, invalid,
    network_value,
};
use crate::config::input::{OneOrMany, Unsupported, reject_extra};

/// Decoded settings for a Trojan listener.
#[derive(Clone)]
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
#[derive(Clone)]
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
#[derive(Clone)]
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
#[derive(Clone)]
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
    pub pins: cheeze_tls::CertificatePins,
    /// Raw ALPN identifiers advertised to the proxy server.
    pub alpn: Vec<Vec<u8>>,
    /// Accepted TLS protocol versions.
    pub versions: Versions,
}

#[derive(Deserialize)]
pub(super) struct InboundInput {
    users: Option<Vec<PasswordUser>>,
    tls: Option<ServerTlsInput>,
    fallback: Option<ServerInput>,
    fallback_for_alpn: Option<HashMap<String, ServerInput>>,
    #[serde(flatten)]
    extensions: Extensions,
}

#[derive(Deserialize)]
pub(super) struct OutboundInput {
    #[serde(flatten)]
    server: ServerInput,
    password: Option<String>,
    network: Option<OneOrMany<NetworkInput>>,
    tls: Option<ClientInput>,
    #[serde(flatten)]
    extensions: Extensions,
}

#[derive(Deserialize)]
struct Extensions {
    multiplex: Option<Multiplex>,
    transport: Option<HashMap<String, IgnoredAny>>,
    #[serde(flatten)]
    extra: Unsupported,
}

#[derive(Deserialize)]
struct Multiplex {
    enabled: Option<bool>,
}

impl Extensions {
    fn validate(self, path: &str) -> DecodeResult<()> {
        reject_extra(self.extra, path)?;
        if self
            .multiplex
            .and_then(|options| options.enabled)
            .unwrap_or_default()
        {
            return Err(invalid(format!(
                "{path}.multiplex: Trojan multiplex is unsupported"
            )));
        }
        if self.transport.is_some_and(|options| !options.is_empty()) {
            return Err(invalid(format!(
                "{path}.transport: Trojan V2Ray transport is unsupported"
            )));
        }
        Ok(())
    }
}

impl InboundInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<TrojanInbound> {
        self.extensions.validate(path)?;
        let tls = self
            .tls
            .filter(|tls| tls.enabled == Some(true))
            .map(|mut tls| {
                let (certificate, key) = tls.identity(path)?;
                Ok(ServerTls {
                    certificate,
                    key,
                    alpn: alpn(tls.alpn, path)?,
                    versions: versions(
                        tls.min_version.as_deref(),
                        tls.max_version.as_deref(),
                        path,
                    )?,
                })
            })
            .transpose()?;
        let by_alpn: HashMap<_, _> = self
            .fallback_for_alpn
            .unwrap_or_default()
            .into_iter()
            .map(|(tag, server)| {
                let target =
                    server.destination(&format!("{path}.fallback_for_alpn.{tag}"), None)?;
                Ok((tag.into_bytes(), target))
            })
            .collect::<DecodeResult<_>>()?;
        if tls.is_none() && !by_alpn.is_empty() {
            return Err(invalid(format!("{path}.fallback_for_alpn requires TLS")));
        }
        let default = self
            .fallback
            .map(|server| server.destination(&format!("{path}.fallback"), None))
            .transpose()?;
        let mut keys = HashSet::new();
        let users = self
            .users
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(index, user)| {
                let path = format!("{path}.users[{index}]");
                let key = password(user.password, &path)?;
                if !keys.insert(key.clone()) {
                    return Err(invalid(format!(
                        "{path}.password: duplicate Trojan password"
                    )));
                }
                Ok(User {
                    key,
                    name: user.name.unwrap_or_default(),
                })
            })
            .collect::<DecodeResult<_>>()?;
        Ok(TrojanInbound {
            users,
            fallback: Fallback { default, by_alpn },
            tls,
        })
    }
}

impl OutboundInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<OutboundKind> {
        self.extensions.validate(path)?;
        let tls = self
            .tls
            .filter(|tls| tls.enabled == Some(true))
            .map(|mut tls| {
                let (certificate, pins) = tls.trust(path)?;
                Ok(ClientTls {
                    server_name: crate::config::input::present(tls.server_name),
                    certificate,
                    insecure: tls.insecure.unwrap_or_default(),
                    disable_sni: tls.disable_sni.unwrap_or_default(),
                    pins,
                    alpn: alpn(tls.alpn, path)?,
                    versions: versions(
                        tls.min_version.as_deref(),
                        tls.max_version.as_deref(),
                        path,
                    )?,
                })
            })
            .transpose()?;
        Ok(OutboundKind::Trojan {
            server: self.server.destination(path, None)?,
            options: Box::new(TrojanOutbound {
                key: password(self.password, path)?,
                network: network_value(self.network),
                tls,
            }),
        })
    }
}

fn password(password: Option<String>, path: &str) -> DecodeResult<Key> {
    crate::config::input::present(password)
        .map(|password| Key::new(&password))
        .ok_or_else(|| invalid(format!("{path}.password: expected a nonempty password")))
}

fn alpn(input: Option<OneOrMany<String>>, path: &str) -> DecodeResult<Vec<Vec<u8>>> {
    OneOrMany::into_vec(input)
        .into_iter()
        .map(|name| {
            if !(1..=255).contains(&name.len()) {
                return Err(invalid(format!(
                    "{path}.tls.alpn: expected a protocol name"
                )));
            }
            Ok(name.into_bytes())
        })
        .collect()
}
