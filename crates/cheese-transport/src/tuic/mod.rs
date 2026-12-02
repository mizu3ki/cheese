//! TUIC v5 TCP and UDP proxying over QUIC.

mod client;
mod packet;
mod server;
mod wire;

use std::{io, sync::Arc, time::Duration};

use quinn::Connection;
use quinn_proto::congestion::{BbrConfig, CubicConfig, NewRenoConfig};

pub use client::{Client, ClientOptions};
pub use server::{Server, ServerOptions};

/// How a TUIC association carries UDP packets across QUIC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RelayMode {
    /// Use unreliable QUIC DATAGRAM frames with TUIC fragmentation.
    #[default]
    Native,
    /// Send each packet on a reliable QUIC unidirectional stream.
    Quic,
}

/// QUIC congestion controller for a TUIC connection.
#[derive(Clone, Copy, Debug, Default)]
pub enum Congestion {
    /// CUBIC congestion control.
    #[default]
    Cubic,
    /// NewReno congestion control.
    NewReno,
    /// BBR congestion control.
    Bbr,
}

/// An authentication credential bound to a TUIC v5 TLS session.
#[derive(Clone)]
pub struct Credential {
    /// UUID in its 16-byte network representation.
    pub uuid: [u8; 16],
    /// Password used as the TLS exporter context.
    pub password: String,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Credential").finish_non_exhaustive()
    }
}

/// An accepted TUIC credential and its routing identity.
#[derive(Clone, Debug)]
pub struct User {
    /// Username made available to the inbound routing handler.
    pub name: String,
    /// Credential presented by the client.
    pub credential: Credential,
}

/// QUIC and heartbeat settings shared by TUIC clients and servers.
#[derive(Clone, Debug)]
pub struct Options {
    /// TUIC heartbeat interval.
    pub heartbeat: Duration,
    /// Enable TLS resumption with early QUIC stream data.
    pub zero_rtt_handshake: bool,
    /// Congestion controller to use for each QUIC connection.
    pub congestion: Congestion,
    /// Maximum duration of QUIC inactivity.
    pub idle_timeout: Option<Duration>,
    /// Interval for optional transport-level keep-alive.
    pub keep_alive: Option<Duration>,
    /// Receive flow-control window per stream, in bytes.
    pub stream_receive_window: Option<u64>,
    /// Receive flow-control window per connection, in bytes.
    pub connection_receive_window: Option<u64>,
    /// Limit on peer-initiated streams in each stream direction.
    pub max_streams: Option<u32>,
    /// Initial QUIC UDP payload size.
    pub initial_mtu: Option<u16>,
    /// Disables QUIC path MTU discovery.
    pub disable_mtu_discovery: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            heartbeat: Duration::from_secs(10),
            zero_rtt_handshake: false,
            congestion: Congestion::Cubic,
            idle_timeout: None,
            keep_alive: None,
            stream_receive_window: None,
            connection_receive_window: None,
            max_streams: None,
            initial_mtu: None,
            disable_mtu_discovery: false,
        }
    }
}

impl Options {
    fn transport(&self) -> io::Result<Arc<quinn::TransportConfig>> {
        use quinn_proto::congestion::ControllerFactory;
        let factory: Arc<dyn ControllerFactory + Send + Sync> = match self.congestion {
            Congestion::Cubic => Arc::new(CubicConfig::default()),
            Congestion::NewReno => Arc::new(NewRenoConfig::default()),
            Congestion::Bbr => Arc::new(BbrConfig::default()),
        };
        if self.heartbeat.is_zero() || self.initial_mtu.is_some_and(|mtu| mtu < 1200) {
            return Err(invalid(
                "invalid TUIC heartbeat or QUIC initial packet size",
            ));
        }
        let mut transport = quinn::TransportConfig::default();
        transport
            .congestion_controller_factory(factory)
            .max_concurrent_bidi_streams(self.max_streams.unwrap_or(256).into())
            .max_concurrent_uni_streams(self.max_streams.unwrap_or(256).into())
            .datagram_receive_buffer_size(Some(2 * 1024 * 1024))
            .datagram_send_buffer_size(2 * 1024 * 1024)
            .keep_alive_interval(self.keep_alive);
        if let Some(timeout) = self.idle_timeout {
            transport.max_idle_timeout(Some(timeout.try_into().map_err(invalid)?));
        }
        if let Some(bytes) = self.stream_receive_window {
            transport.stream_receive_window(quinn::VarInt::from_u64(bytes).map_err(invalid)?);
        }
        if let Some(bytes) = self.connection_receive_window {
            transport.receive_window(quinn::VarInt::from_u64(bytes).map_err(invalid)?);
        }
        if let Some(mtu) = self.initial_mtu {
            transport.initial_mtu(mtu);
        }
        if self.disable_mtu_discovery {
            transport.mtu_discovery_config(None);
        }
        Ok(Arc::new(transport))
    }
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn token(connection: &Connection, credential: &Credential) -> io::Result<[u8; 32]> {
    let mut token = [0; 32];
    connection
        .export_keying_material(&mut token, &credential.uuid, credential.password.as_bytes())
        .map_err(|_| invalid("TUIC TLS exporter unavailable"))?;
    Ok(token)
}

async fn heartbeat(connection: &Connection, period: Duration) -> io::Result<()> {
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        connection
            .send_datagram(bytes::Bytes::from_static(&[wire::VERSION, wire::HEARTBEAT]))
            .map_err(io::Error::other)?;
    }
}
