use std::{
    collections::{HashMap, HashSet},
    fmt,
    time::Duration,
};

use cheese_tls::Versions;
use cheese_transport::trojan::{Fallback, Key, Transport, User};
use serde::Deserialize;

use super::proxy_tls::{
    ClientAuth, ClientIdentity, ClientInput, PemData, ServerTlsInput, alpn, versions,
};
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
    /// Optional HTTP-based carrier.
    pub transport: Option<Transport>,
    /// Optional sing-box multiplex settings accepted on this listener.
    pub multiplex: Option<cheese_transport::trojan::MultiplexOptions>,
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
    /// Optional HTTP-based carrier.
    pub transport: Option<Transport>,
    /// Optional H2 multiplex connection pool.
    pub multiplex: Option<cheese_transport::trojan::MultiplexOptions>,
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
#[derive(Clone, Debug)]
pub struct ServerTls {
    /// PEM certificate chain presented to clients.
    pub certificate: PemData,
    /// PEM private key corresponding to the leaf certificate.
    pub key: PemData,
    /// Policy for authenticating TLS clients.
    pub client_auth: ClientAuth,
    /// Raw ALPN identifiers offered to clients, also used to select fallbacks.
    pub alpn: Vec<Vec<u8>>,
    /// Accepted TLS protocol versions.
    pub versions: Versions,
    /// Deadline for this TLS handshake.
    pub handshake_timeout: Option<Duration>,
    /// Allowed TLS cipher suites and key exchange groups.
    pub crypto: cheese_tls::CryptoOptions,
}

/// TLS settings for the carrier to an outbound Trojan proxy.
#[derive(Clone, Debug)]
pub struct ClientTls {
    /// TLS peer name. The proxy host is used when this is absent.
    pub server_name: Option<String>,
    /// Optional PEM trust roots to use in place of the system roots.
    pub certificate: Option<PemData>,
    /// Optional TLS identity offered to the server.
    pub client_identity: Option<ClientIdentity>,
    /// Bypasses certificate chain and hostname validation. Pins still apply when set.
    pub insecure: bool,
    /// Suppresses the TLS Server Name Indication extension.
    pub disable_sni: bool,
    /// Alternative certificate or public-key pins for verifying the server.
    pub pins: cheese_tls::CertificatePins,
    /// Raw ALPN identifiers advertised to the proxy server.
    pub alpn: Vec<Vec<u8>>,
    /// Accepted TLS protocol versions.
    pub versions: Versions,
    /// Deadline for this TLS handshake.
    pub handshake_timeout: Option<Duration>,
    /// Allowed TLS cipher suites and key exchange groups.
    pub crypto: cheese_tls::CryptoOptions,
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
    transport: Option<TransportInput>,
    #[serde(flatten)]
    extra: Unsupported,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum TransportInput {
    Quic,
    Http {
        path: Option<String>,
        host: Option<OneOrMany<String>>,
        method: Option<String>,
        headers: Option<indexmap::IndexMap<String, OneOrMany<String>>>,
        idle_timeout: Option<String>,
        ping_timeout: Option<String>,
    },
    Grpc {
        service_name: Option<String>,
        idle_timeout: Option<String>,
        ping_timeout: Option<String>,
        permit_without_stream: Option<bool>,
    },
    Ws {
        path: Option<String>,
        headers: Option<indexmap::IndexMap<String, OneOrMany<String>>>,
        max_early_data: Option<usize>,
        early_data_header_name: Option<String>,
    },
    HttpUpgrade {
        path: Option<String>,
        host: Option<String>,
        headers: Option<indexmap::IndexMap<String, OneOrMany<String>>>,
    },
}

impl TransportInput {
    fn build(self, context: &str) -> DecodeResult<Transport> {
        let context = format!("{context}.transport");
        let duration = |value: Option<String>, field| {
            super::socket::duration(value.as_deref(), &context, field)
        };
        match self {
            Self::Http {
                path,
                host,
                method,
                headers,
                idle_timeout,
                ping_timeout,
            } => {
                let method = crate::config::input::present(method)
                    .map(|value| {
                        value
                            .parse::<http::Method>()
                            .map_err(|_| invalid(format!("{context}.method: invalid HTTP method")))
                    })
                    .transpose()?;
                Ok(Transport::Http {
                    path: transport_path(path, &context)?,
                    hosts: OneOrMany::into_vec(host),
                    method,
                    headers: super::http_headers(headers, &context)?,
                    idle_timeout: duration(idle_timeout, "idle_timeout")?,
                    ping_timeout: duration(ping_timeout, "ping_timeout")?,
                })
            }
            Self::Grpc {
                service_name,
                idle_timeout,
                ping_timeout,
                permit_without_stream,
            } => {
                let path = grpc_path(service_name.as_deref().unwrap_or_default());
                Ok(Transport::Grpc {
                    path,
                    idle_timeout: duration(idle_timeout, "idle_timeout")?,
                    ping_timeout: duration(ping_timeout, "ping_timeout")?,
                    permit_without_stream: permit_without_stream.unwrap_or(false),
                })
            }
            Self::Quic => Ok(Transport::Quic),
            Self::Ws {
                path,
                headers,
                max_early_data,
                early_data_header_name,
            } => {
                let early_data_header = crate::config::input::present(early_data_header_name)
                    .map(|header| {
                        header.parse::<http::HeaderName>().map_err(|_| {
                            invalid(format!(
                                "{context}.early_data_header_name: invalid HTTP header"
                            ))
                        })
                    })
                    .transpose()?;
                Ok(Transport::WebSocket {
                    path: transport_path(path, &context)?,
                    headers: super::http_headers(headers, &context)?,
                    max_early_data: max_early_data.unwrap_or_default(),
                    early_data_header,
                })
            }
            Self::HttpUpgrade {
                path,
                host,
                headers,
            } => Ok(Transport::HttpUpgrade {
                path: transport_path(path, &context)?,
                host: crate::config::input::present(host),
                headers: super::http_headers(headers, &context)?,
            }),
        }
    }
}

fn transport_path(input: Option<String>, context: &str) -> DecodeResult<String> {
    let mut path = input.unwrap_or_default();
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    path.parse::<http::uri::PathAndQuery>()
        .map_err(|_| invalid(format!("{context}.path: expected an HTTP path")))?;
    Ok(path)
}

fn grpc_path(name: &str) -> String {
    use std::fmt::Write as _;
    let mut path = String::from("/");
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            path.push(char::from(byte));
        } else {
            write!(path, "%{byte:02X}").expect("writing to String");
        }
    }
    path.push_str("/Tun");
    path
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Multiplex {
    enabled: Option<bool>,
    protocol: Option<String>,
    max_connections: Option<usize>,
    min_streams: Option<usize>,
    max_streams: Option<usize>,
    padding: Option<bool>,
    brutal: Option<Brutal>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Brutal {
    enabled: Option<bool>,
    up_mbps: Option<u64>,
    down_mbps: Option<u64>,
}

impl Brutal {
    fn build(self, path: &str) -> DecodeResult<cheese_transport::trojan::BrutalBandwidth> {
        let speed = |mbps: Option<u64>, field| {
            mbps.filter(|mbps| *mbps > 0)
                .and_then(|mbps| mbps.checked_mul(125_000))
                .ok_or_else(|| invalid(format!("{path}.multiplex.brutal.{field}: invalid speed")))
        };
        Ok(cheese_transport::trojan::BrutalBandwidth {
            send: speed(self.up_mbps, "up_mbps")?,
            receive: speed(self.down_mbps, "down_mbps")?,
        })
    }
}

impl Multiplex {
    fn build(self, path: &str) -> DecodeResult<Option<cheese_transport::trojan::MultiplexOptions>> {
        if self.enabled != Some(true) {
            return Ok(None);
        }
        use cheese_transport::trojan::MultiplexProtocol;
        let protocol = match self.protocol.as_deref() {
            None | Some("" | "h2mux") => MultiplexProtocol::H2mux,
            Some("smux") => MultiplexProtocol::Smux,
            Some("yamux") => MultiplexProtocol::Yamux,
            _ => {
                return Err(invalid(format!(
                    "{path}.multiplex.protocol: expected h2mux, smux, or yamux"
                )));
            }
        };
        Ok(Some(cheese_transport::trojan::MultiplexOptions {
            protocol,
            min_streams: self.min_streams.filter(|value| *value > 0),
            max_streams: self.max_streams.filter(|value| *value > 0),
            max_connections: self.max_connections.filter(|value| *value > 0),
            padding: self.padding.unwrap_or(false),
            brutal: self
                .brutal
                .filter(|brutal| brutal.enabled == Some(true))
                .map(|brutal| brutal.build(path))
                .transpose()?,
        }))
    }
}

type ExtensionsConfig = (
    Option<Transport>,
    Option<cheese_transport::trojan::MultiplexOptions>,
);

impl Extensions {
    fn build(self, path: &str) -> DecodeResult<ExtensionsConfig> {
        reject_extra(self.extra, path)?;
        Ok((
            self.transport
                .map(|transport| transport.build(path))
                .transpose()?,
            self.multiplex
                .map(|mux| mux.build(path))
                .transpose()?
                .flatten(),
        ))
    }
}

impl InboundInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<TrojanInbound> {
        let (transport, multiplex) = self.extensions.build(path)?;
        if !cfg!(target_os = "linux") && multiplex.is_some_and(|options| options.brutal.is_some()) {
            return Err(invalid(format!("{path}.multiplex.brutal requires Linux")));
        }
        let tls = self
            .tls
            .filter(|tls| tls.enabled == Some(true))
            .map(|mut tls| {
                let (certificate, key) = tls.identity(path)?;
                Ok(ServerTls {
                    certificate,
                    key,
                    client_auth: tls.client_auth(path)?,
                    handshake_timeout: tls.handshake_timeout(path)?,
                    crypto: tls.crypto(),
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
        if tls.is_none() && matches!(transport, Some(Transport::Quic)) {
            return Err(invalid(format!("{path}.tls: Trojan QUIC requires TLS")));
        }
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
            transport,
            multiplex,
        })
    }
}

impl OutboundInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<OutboundKind> {
        let (transport, multiplex) = self.extensions.build(path)?;
        let tls = self
            .tls
            .filter(|tls| tls.enabled == Some(true))
            .map(|mut tls| {
                let (certificate, pins) = tls.trust(path)?;
                Ok(ClientTls {
                    server_name: crate::config::input::present(tls.server_name.take()),
                    certificate,
                    client_identity: tls.client_identity(path)?,
                    insecure: tls.insecure.unwrap_or_default(),
                    disable_sni: tls.disable_sni.unwrap_or_default(),
                    handshake_timeout: tls.handshake_timeout(path)?,
                    crypto: tls.crypto(path)?,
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
        if tls.is_none() && matches!(transport, Some(Transport::Quic)) {
            return Err(invalid(format!("{path}.tls: Trojan QUIC requires TLS")));
        }
        Ok(OutboundKind::Trojan {
            server: self.server.destination(path, None)?,
            options: Box::new(TrojanOutbound {
                key: password(self.password, path)?,
                network: network_value(self.network),
                tls,
                transport,
                multiplex,
            }),
        })
    }
}

fn password(password: Option<String>, path: &str) -> DecodeResult<Key> {
    crate::config::input::present(password)
        .map(|password| Key::new(&password))
        .ok_or_else(|| invalid(format!("{path}.password: expected a nonempty password")))
}
