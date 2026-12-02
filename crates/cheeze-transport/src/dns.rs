//! DNS request and listener transports over framed streams, HTTPS and QUIC.

mod client;
mod server;

use std::{io, time::Duration};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub use client::{SecureClient, SecureOptions};
pub use server::{Listener, Reply, serve_frames};

/// DNS application protocol used by a configured upstream or listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// DNS over UDP, with TCP fallback on a truncated reply.
    Udp,
    /// Length-prefixed DNS over TCP.
    Tcp,
    /// DNS over TLS.
    Tls,
    /// DNS over HTTPS.
    Https,
    /// DNS over HTTP/3.
    H3,
    /// DNS over dedicated QUIC streams.
    Quic,
}

impl Protocol {
    /// Returns the name used in configuration.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Https => "https",
            Self::H3 => "h3",
            Self::Quic => "quic",
        }
    }

    /// Returns the default remote port for this application protocol.
    pub const fn port(self) -> u16 {
        match self {
            Self::Udp | Self::Tcp => 53,
            Self::Tls | Self::Quic => 853,
            Self::Https | Self::H3 => 443,
        }
    }

    /// Indicates that the carrier is UDP, including QUIC-based protocols.
    pub const fn datagram(self) -> bool {
        matches!(self, Self::Udp | Self::H3 | Self::Quic)
    }
}

const MEDIA_TYPE: &str = "application/dns-message";
const MAX_MESSAGE: usize = u16::MAX as usize;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Reads one length-prefixed DNS message from a stream.
pub async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let size = reader.read_u16().await?;
    if size < 12 {
        return Err(invalid("short DNS message"));
    }
    let mut packet = vec![0; usize::from(size)];
    reader.read_exact(&mut packet).await?;
    Ok(packet)
}

/// Writes one length-prefixed DNS message to a stream.
pub async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), packet: &[u8]) -> io::Result<()> {
    writer
        .write_u16(u16::try_from(packet.len()).map_err(invalid)?)
        .await?;
    writer.write_all(packet).await
}
