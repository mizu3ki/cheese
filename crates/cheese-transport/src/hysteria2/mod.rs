//! Hysteria 2 TCP and UDP proxying over QUIC.
//!
//! The [Hysteria 2 protocol] uses an [HTTP/3] `POST /auth` exchange to
//! authenticate one [QUIC] connection. Status `233` enables proxy traffic on
//! that connection. Each TCP tunnel uses a bidirectional stream. UDP sessions
//! share the connection's [QUIC DATAGRAM] channel, with Hysteria session IDs for
//! demultiplexing. Oversized UDP payloads are split at the Hysteria layer and
//! delivered only after all fragments have arrived.
//!
//! Keeping the application and transport state on the same connection lets
//! later tunnels reuse authentication while QUIC handles stream ordering and
//! transport flow control. [`Client`] obtains the underlying packet path
//! through [`crate::udp::DatagramDialer`], so the same authentication and proxy
//! logic works with direct UDP or a proxied carrier. [`Bandwidth`] controls the
//! rate negotiation specified by Hysteria.
//!
//! Use `cargo xtask test-compat hysteria2` for TCP and UDP interoperability
//! against the pinned sing-box reference.
//!
//! # ChromeParrot
//!
//! [`ClientOptions::chrome_parrot`] selects a QUIC handshake profile based on
//! sing-box 1.14.6 and its quic-go fork.
//! The CLI test `hysteria2_chrome_parrot_selects_the_initial_packet_format`
//! checks the first Initial's UDP payload size and source connection ID length
//! with the option enabled and disabled.
//!
//! [Hysteria 2 protocol]: https://v2.hysteria.network/docs/developers/Protocol/
//! [HTTP/3]: https://www.rfc-editor.org/rfc/rfc9114.html
//! [QUIC]: https://www.rfc-editor.org/rfc/rfc9000.html
//! [QUIC DATAGRAM]: https://www.rfc-editor.org/rfc/rfc9221.html

mod chrome_parrot;
mod client;
mod congestion;
#[cfg(feature = "hysteria2-cronet")]
mod cronet;
#[cfg(feature = "hysteria2-cronet")]
pub use cronet::{Client as CronetClient, ClientOptions as CronetClientOptions};
mod obfs;
mod packet;
mod realm;
mod server;
pub use realm::{Options as RealmOptions, PortMappingOptions as RealmPortMappingOptions};
mod socket;
mod wire;

use std::{io, time::Duration};

pub use client::{Client, ClientOptions};
pub use congestion::BbrProfile;
pub use obfs::Obfuscation;
pub use server::{Masquerade, Server, ServerOptions, User};
pub use socket::PortHopping;

const AUTH_URL: &str = "https://hysteria/auth";
const AUTH: &str = "hysteria-auth";
const BANDWIDTH: &str = "hysteria-cc-rx";
const UDP: &str = "hysteria-udp";
const ALPN: &[u8] = b"h3";
const AUTH_OK: u16 = 233;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_TIMEOUT: Duration = Duration::from_secs(300);

/// Bandwidth parameters for Hysteria 2 congestion negotiation.
#[derive(Clone, Copy, Debug, Default)]
pub struct Bandwidth {
    /// Maximum transmission rate in bytes per second, or zero for automatic control.
    pub up: u64,
    /// Maximum reception rate in bytes per second, or zero when unknown.
    pub down: u64,
}

/// Transport settings applied to the QUIC endpoint.
#[derive(Clone, Debug)]
pub struct QuicOptions {
    /// Maximum duration of QUIC inactivity before the connection closes.
    pub idle_timeout: Duration,
    /// Interval at which QUIC sends keep-alive packets when idle.
    pub keep_alive: Duration,
    /// Receive flow-control window per QUIC stream, in bytes.
    ///
    /// Chrome Parrot starts at 6 MiB and uses this value as its auto-tuning limit,
    /// with a minimum limit of 6 MiB.
    pub stream_receive_window: u64,
    /// Aggregate receive flow-control window per QUIC connection, in bytes.
    ///
    /// Chrome Parrot starts at 15 MiB and uses this value as its auto-tuning limit,
    /// with a minimum limit of 15 MiB.
    pub connection_receive_window: u64,
    /// Maximum number of concurrently open bidirectional streams initiated by the peer.
    pub max_streams: u32,
    /// Initial UDP payload size for QUIC path MTU, in bytes.
    pub initial_mtu: u16,
    /// Disables QUIC path MTU discovery.
    pub disable_mtu_discovery: bool,
    /// BBR profile used when no fixed sending rate is negotiated.
    pub bbr_profile: BbrProfile,
    /// Enables debug logging for fixed-rate Brutal congestion control.
    pub brutal_debug: bool,
}

impl Default for QuicOptions {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(30),
            keep_alive: Duration::from_secs(10),
            stream_receive_window: 8 * 1024 * 1024,
            connection_receive_window: 20 * 1024 * 1024,
            max_streams: 1024,
            initial_mtu: 1200,
            disable_mtu_discovery: false,
            bbr_profile: BbrProfile::Standard,
            brutal_debug: false,
        }
    }
}

impl QuicOptions {
    fn receive_windows(&self) -> io::Result<(quinn::VarInt, quinn::VarInt)> {
        Ok((
            quinn::VarInt::from_u64(self.stream_receive_window).map_err(invalid)?,
            quinn::VarInt::from_u64(self.connection_receive_window).map_err(invalid)?,
        ))
    }

    fn transport(&self) -> io::Result<quinn::TransportConfig> {
        let (stream_window, connection_window) = self.receive_windows()?;
        let mut transport = quinn::TransportConfig::default();
        transport
            .congestion_controller_factory(std::sync::Arc::new(congestion::Factory(
                self.bbr_profile,
                self.brutal_debug,
            )))
            .max_idle_timeout(Some(self.idle_timeout.try_into().map_err(invalid)?))
            .keep_alive_interval(Some(self.keep_alive))
            .stream_receive_window(stream_window)
            .receive_window(connection_window)
            .max_concurrent_bidi_streams(self.max_streams.into())
            .initial_mtu(self.initial_mtu)
            .datagram_receive_buffer_size(Some(2 * 1024 * 1024))
            .datagram_send_buffer_size(2 * 1024 * 1024);
        if self.disable_mtu_discovery {
            transport.mtu_discovery_config(None);
        }
        Ok(transport)
    }
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
