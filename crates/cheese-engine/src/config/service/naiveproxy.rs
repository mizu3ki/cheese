use std::{path::PathBuf, time::Duration};

use cheese_transport::{auth::Credentials, tcp::Destination};
use serde::Deserialize;

use super::{
    AuthInput, DecodeResult, InboundKind, NetworkInput, OneOrMany, ServerInput, Socks5Network,
    UdpOverTcpInput, auth_users, http_inbound_tls, invalid, network_value, present, proxy_tls,
};

/// Settings for a NaiveProxy outbound.
#[derive(Clone, Debug)]
pub struct NaiveOutbound {
    pub(crate) server: Destination,
    pub(crate) credentials: Credentials,
    pub(crate) server_name: Option<String>,
    pub(crate) certificate: Option<proxy_tls::PemData>,
    pub(crate) handshake_timeout: Option<Duration>,
    pub(crate) quic: Option<cheese_transport::naiveproxy::QuicOptions>,
    pub(crate) udp_over_tcp: Option<cheese_transport::uot::Version>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InboundInput {
    users: Option<Vec<AuthInput>>,
    network: Option<OneOrMany<NetworkInput>>,
    tls: Option<Box<proxy_tls::ServerTlsInput>>,
}

impl InboundInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<InboundKind> {
        let network = network_value(self.network);
        let users = auth_users(self.users, path, Credentials::validate_http_basic)?;
        if users.is_empty() {
            return Err(invalid(format!(
                "{path}.users: Naive requires authenticated users"
            )));
        }
        let mut tls = self
            .tls
            .filter(|tls| tls.enabled == Some(true))
            .ok_or_else(|| invalid(format!("{path}.tls: Naive requires TLS")))?;
        if let Some(alpn) = tls.alpn.take() {
            let alpn = proxy_tls::alpn(Some(alpn), path)?;
            let valid = alpn.iter().all(|name| match name.as_slice() {
                b"h2" => network != Socks5Network::Udp,
                b"h3" => network != Socks5Network::Tcp,
                _ => false,
            });
            if !valid {
                return Err(invalid(format!(
                    "{path}.tls.alpn: use h2 for TCP and h3 for UDP"
                )));
            }
        }
        let mut tls = http_inbound_tls(*tls, path)?;
        tls.alpn = vec![b"h2".to_vec()];
        Ok(InboundKind::Naive {
            users,
            tls: Box::new(tls),
            network,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OutboundInput {
    #[serde(flatten)]
    server: ServerInput,
    username: Option<String>,
    password: Option<String>,
    tls: Option<ClientTls>,
    #[serde(default)]
    quic: bool,
    quic_congestion_control: Option<String>,
    udp_over_tcp: Option<UdpOverTcpInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientTls {
    enabled: Option<bool>,
    server_name: Option<String>,
    certificate: Option<OneOrMany<String>>,
    certificate_path: Option<PathBuf>,
    handshake_timeout: Option<String>,
}

impl OutboundInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<NaiveOutbound> {
        let quic = self.quic.then(|| self.quic_options(path)).transpose()?;
        let udp_over_tcp = self
            .udp_over_tcp
            .map(|options| options.build(path))
            .transpose()?
            .flatten();
        let credentials = AuthInput {
            username: self.username,
            password: self.password,
        }
        .build(path, Credentials::validate_http_basic)?
        .ok_or_else(|| invalid(format!("{path}: Naive requires username and password")))?;
        let tls = self
            .tls
            .filter(|tls| tls.enabled == Some(true))
            .ok_or_else(|| invalid(format!("{path}.tls: Naive requires TLS")))?;
        Ok(NaiveOutbound {
            server: self.server.destination(path, None)?,
            credentials,
            server_name: present(tls.server_name),
            certificate: proxy_tls::pem(
                tls.certificate,
                tls.certificate_path,
                path,
                "certificate",
            )?,
            handshake_timeout: proxy_tls::handshake_timeout(
                tls.handshake_timeout.as_deref(),
                path,
            )?,
            quic,
            udp_over_tcp,
        })
    }

    fn quic_options(&self, path: &str) -> DecodeResult<cheese_transport::naiveproxy::QuicOptions> {
        let algorithm = match self.quic_congestion_control.as_deref() {
            None | Some("") => "",
            Some("bbr") => "TBBR",
            Some("bbr2") => "B2ON",
            Some("cubic") => "QBIC",
            Some("reno") => "RENO",
            Some(_) => {
                return Err(invalid(format!(
                    "{path}.quic_congestion_control: expected bbr, bbr2, cubic, or reno"
                )));
            }
        };
        Ok(cheese_transport::naiveproxy::QuicOptions {
            algorithm,
            session_window: None,
        })
    }
}
