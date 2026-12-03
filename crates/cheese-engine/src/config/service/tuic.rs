use std::{fmt, io, sync::Arc, time::Duration};

use cheese_transport::{
    tcp::Destination,
    tuic::{self, Congestion, Credential, RelayMode},
};
use serde::Deserialize;

use crate::config::{
    input::{OneOrMany, Unsupported, present, reject_extra},
    parse_duration,
};

use super::{
    DecodeResult, NetworkInput, OutboundKind, ServerInput, Socks5Network, invalid, network_value,
    proxy_tls::{ClientInput, PemData, ServerTlsInput, versions},
    quic::{Window, window},
};

/// TUIC inbound settings, including the TLS identity and accepted users.
#[derive(Clone)]
pub struct TuicInbound {
    /// Authentication, heartbeat, and QUIC settings.
    pub server: tuic::ServerOptions,
    certificate: PemData,
    key: PemData,
    client_auth: super::proxy_tls::ClientAuth,
    alpn: Vec<Vec<u8>>,
    versions: cheese_tls::Versions,
    crypto: cheese_tls::CryptoOptions,
}

impl fmt::Debug for TuicInbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TuicInbound")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl TuicInbound {
    pub(crate) fn tls_config(
        &self,
        clock: Option<Arc<dyn cheese_tls::TimeProvider>>,
    ) -> io::Result<cheese_tls::ServerConfig> {
        let mut config = cheese_tls::server_config_with_crypto(
            self.certificate.as_pem(),
            self.key.as_pem(),
            clock,
            self.versions,
            self.client_auth.as_ref(),
            &self.crypto,
        )?;
        config.alpn_protocols.clone_from(&self.alpn);
        Ok(config)
    }
}

/// TUIC outbound settings, including the TLS trust policy.
#[derive(Clone)]
pub struct TuicOutbound {
    /// Traffic types enabled on the outbound.
    pub network: Socks5Network,
    /// Mode used to relay UDP packets.
    pub relay_mode: RelayMode,
    /// Use the sing-box UDP-over-stream extension.
    pub udp_over_stream: bool,
    /// QUIC and heartbeat settings.
    pub transport: tuic::Options,
    credential: Credential,
    server_name: Option<String>,
    handshake_timeout: Option<Duration>,
    certificate: Option<PemData>,
    client_identity: Option<super::proxy_tls::ClientIdentity>,
    insecure: bool,
    disable_sni: bool,
    pins: cheese_tls::CertificatePins,
    alpn: Vec<Vec<u8>>,
    versions: cheese_tls::Versions,
    crypto: cheese_tls::CryptoOptions,
}

impl fmt::Debug for TuicOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TuicOutbound")
            .field("network", &self.network)
            .field("relay_mode", &self.relay_mode)
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl TuicOutbound {
    pub(crate) fn client_options(
        &self,
        server: &Destination,
        clock: Option<Arc<dyn cheese_tls::TimeProvider>>,
    ) -> io::Result<tuic::ClientOptions> {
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
        tls.alpn_protocols.clone_from(&self.alpn);
        let server_name = self.server_name.clone().unwrap_or_else(|| match server {
            Destination::Ip(address) => address.ip().to_string(),
            Destination::Domain(host, _) => host.clone(),
        });
        Ok(tuic::ClientOptions {
            tls,
            server_name,
            handshake_timeout: self.handshake_timeout,
            credential: self.credential.clone(),
            relay_mode: self.relay_mode,
            udp_over_stream: self.udp_over_stream,
            transport: self.transport.clone(),
        })
    }
}

#[derive(Deserialize)]
pub(super) struct InboundInput {
    users: Vec<UserInput>,
    tls: Option<ServerTlsInput>,
    auth_timeout: Option<String>,
    #[serde(flatten)]
    common: CommonInput,
    #[serde(flatten)]
    extra: Unsupported,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserInput {
    name: Option<String>,
    uuid: String,
    password: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct OutboundInput {
    #[serde(flatten)]
    server: ServerInput,
    tls: Option<ClientInput>,
    uuid: String,
    password: Option<String>,
    network: Option<OneOrMany<NetworkInput>>,
    udp_relay_mode: Option<RelayInput>,
    udp_over_stream: Option<bool>,
    #[serde(flatten)]
    common: CommonInput,
    #[serde(flatten)]
    extra: Unsupported,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RelayInput {
    #[serde(alias = "")]
    Native,
    Quic,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum CongestionInput {
    #[serde(alias = "")]
    Cubic,
    NewReno,
    Bbr,
}

#[derive(Deserialize)]
struct CommonInput {
    congestion_control: Option<CongestionInput>,
    heartbeat: Option<String>,
    zero_rtt_handshake: Option<bool>,
    idle_timeout: Option<String>,
    keep_alive_period: Option<String>,
    stream_receive_window: Option<Window>,
    connection_receive_window: Option<Window>,
    max_concurrent_streams: Option<u32>,
    initial_packet_size: Option<u16>,
    disable_path_mtu_discovery: Option<bool>,
}

impl InboundInput {
    pub(super) fn build(
        self,
        path: &str,
        udp_timeout: Option<Duration>,
    ) -> DecodeResult<TuicInbound> {
        reject_extra(self.extra, path)?;
        let mut tls = self
            .tls
            .filter(|tls| tls.enabled == Some(true))
            .ok_or_else(|| invalid(format!("{path}.tls: TUIC requires TLS")))?;
        let (certificate, key) = tls.identity(path)?;
        let versions = versions(tls.min_version.as_deref(), tls.max_version.as_deref(), path)?;
        let mut known_users = std::collections::HashSet::new();
        let mut users = Vec::new();
        for (index, user) in self.users.into_iter().enumerate() {
            let location = format!("{path}.users[{index}]");
            let credential = credential(&user.uuid, user.password, &location)?;
            if !known_users.insert(credential.uuid) {
                return Err(invalid(format!("{location}.uuid: duplicate TUIC user")));
            }
            users.push(tuic::User {
                name: user.name.unwrap_or_default(),
                credential,
            });
        }
        if users.is_empty() {
            return Err(invalid(format!(
                "{path}.users: expected at least one TUIC user"
            )));
        }
        Ok(TuicInbound {
            server: tuic::ServerOptions {
                users,
                auth_timeout: duration(self.auth_timeout.as_deref(), path, "auth_timeout")?
                    .unwrap_or(Duration::from_secs(3)),
                handshake_timeout: tls.handshake_timeout(path)?,
                udp_timeout: udp_timeout.unwrap_or(Duration::from_secs(300)),
                transport: self.common.build(path)?,
            },
            certificate,
            key,
            client_auth: tls.client_auth(path)?,
            crypto: tls.crypto(),
            alpn: alpn(tls.alpn, path)?,
            versions,
        })
    }
}

impl OutboundInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<OutboundKind> {
        reject_extra(self.extra, path)?;
        let udp_over_stream = self.udp_over_stream.unwrap_or(false);
        if udp_over_stream && self.udp_relay_mode.is_some() {
            return Err(invalid(format!(
                "{path}.udp_over_stream conflicts with udp_relay_mode"
            )));
        }
        let mut tls = self
            .tls
            .filter(|tls| tls.enabled == Some(true))
            .ok_or_else(|| invalid(format!("{path}.tls: TUIC requires TLS")))?;
        let (certificate, pins) = tls.trust(path)?;
        let versions = versions(tls.min_version.as_deref(), tls.max_version.as_deref(), path)?;
        Ok(OutboundKind::Tuic {
            server: self.server.destination(path, None)?,
            options: Box::new(TuicOutbound {
                network: network_value(self.network),
                udp_over_stream,
                relay_mode: match self.udp_relay_mode {
                    None | Some(RelayInput::Native) => RelayMode::Native,
                    Some(RelayInput::Quic) => RelayMode::Quic,
                },
                transport: self.common.build(path)?,
                credential: credential(&self.uuid, self.password, path)?,
                server_name: present(tls.server_name.take()),
                handshake_timeout: tls.handshake_timeout(path)?,
                certificate,
                client_identity: tls.client_identity(path)?,
                crypto: tls.quic_crypto(path)?,
                insecure: tls.insecure.unwrap_or_default(),
                disable_sni: tls.disable_sni.unwrap_or_default(),
                pins,
                alpn: alpn(tls.alpn, path)?,
                versions,
            }),
        })
    }
}

impl CommonInput {
    fn build(self, path: &str) -> DecodeResult<tuic::Options> {
        let initial_mtu = self.initial_packet_size.filter(|size| *size != 0);
        if initial_mtu.is_some_and(|size| size < 1200) {
            return Err(invalid(format!(
                "{path}.initial_packet_size: expected a QUIC packet size"
            )));
        }
        Ok(tuic::Options {
            zero_rtt_handshake: self.zero_rtt_handshake.unwrap_or(false),
            heartbeat: duration(self.heartbeat.as_deref(), path, "heartbeat")?
                .unwrap_or(Duration::from_secs(10)),
            congestion: match self.congestion_control {
                None | Some(CongestionInput::Cubic) => Congestion::Cubic,
                Some(CongestionInput::NewReno) => Congestion::NewReno,
                Some(CongestionInput::Bbr) => Congestion::Bbr,
            },
            idle_timeout: duration(self.idle_timeout.as_deref(), path, "idle_timeout")?,
            keep_alive: duration(self.keep_alive_period.as_deref(), path, "keep_alive_period")?,
            stream_receive_window: nonzero(window(
                self.stream_receive_window.as_ref(),
                0,
                path,
                "stream_receive_window",
            )?),
            connection_receive_window: nonzero(window(
                self.connection_receive_window.as_ref(),
                0,
                path,
                "connection_receive_window",
            )?),
            max_streams: self.max_concurrent_streams.filter(|value| *value != 0),
            initial_mtu,
            disable_mtu_discovery: self.disable_path_mtu_discovery.unwrap_or_default(),
        })
    }
}

fn nonzero(value: u64) -> Option<u64> {
    (value != 0).then_some(value)
}

fn credential(uuid: &str, password: Option<String>, path: &str) -> DecodeResult<Credential> {
    let uuid =
        uuid::Uuid::parse_str(uuid).map_err(|error| invalid(format!("{path}.uuid: {error}")))?;
    Ok(Credential {
        uuid: *uuid.as_bytes(),
        password: password.unwrap_or_default(),
    })
}

fn duration(value: Option<&str>, path: &str, key: &str) -> DecodeResult<Option<Duration>> {
    value
        .filter(|value| !value.is_empty())
        .map(|value| {
            parse_duration(value)
                .ok_or_else(|| invalid(format!("{path}.{key}: expected a duration")))
        })
        .transpose()
        .map(|value| value.filter(|duration| !duration.is_zero()))
}

fn alpn(input: Option<OneOrMany<String>>, path: &str) -> DecodeResult<Vec<Vec<u8>>> {
    OneOrMany::into_vec(input)
        .into_iter()
        .map(|value| {
            if value.is_empty() || value.len() > 255 {
                return Err(invalid(format!(
                    "{path}.tls.alpn: invalid ALPN identifier length"
                )));
            }
            Ok(value.into_bytes())
        })
        .collect()
}
