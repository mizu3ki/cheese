//! Inspection of TCP prefixes and UDP datagrams for routing metadata.

mod hello;
mod packet;
mod quic;
mod stream;

pub use packet::inspect_datagram;
pub use quic::Initials;
pub use stream::inspect_stream;

/// Maximum size of a prefix or reassembled handshake to inspect.
pub const MAX_PREFIX: usize = u16::MAX as usize + 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Protocol recognized by the traffic inspector.
pub enum Protocol {
    /// Http traffic.
    Http,
    /// Tls traffic.
    Tls,
    /// Dns traffic.
    Dns,
    /// Bittorrent traffic.
    Bittorrent,
    /// Ssh traffic.
    Ssh,
    /// Rdp traffic.
    Rdp,
    /// Quic traffic.
    Quic,
    /// Stun traffic.
    Stun,
    /// Dtls traffic.
    Dtls,
    /// Ntp traffic.
    Ntp,
}

impl Protocol {
    /// Ordered default protocol probes for byte streams.
    pub const TCP: [Self; 6] = [
        Self::Tls,
        Self::Http,
        Self::Dns,
        Self::Bittorrent,
        Self::Ssh,
        Self::Rdp,
    ];
    /// Ordered default protocol probes for datagrams.
    pub const UDP: [Self; 6] = [
        Self::Dns,
        Self::Quic,
        Self::Stun,
        Self::Bittorrent,
        Self::Dtls,
        Self::Ntp,
    ];

    /// Name used by routing rules.
    pub fn name(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Dns => "dns",
            Self::Bittorrent => "bittorrent",
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Quic => "quic",
            Self::Stun => "stun",
            Self::Dtls => "dtls",
            Self::Ntp => "ntp",
        }
    }

    /// Parses a routing protocol name.
    pub fn parse(name: &str) -> Option<Self> {
        Self::TCP
            .into_iter()
            .chain(Self::UDP)
            .find(|protocol| protocol.name() == name)
    }
}

#[derive(Debug)]
/// Metadata extracted from traffic without changing the input bytes.
pub struct Sniffed {
    /// Recognized protocol.
    pub protocol: Protocol,
    /// Hostname advertised by the application, when present.
    pub domain: Option<String>,
    /// Recognized client signature, when present.
    pub client: Option<String>,
}

impl From<Protocol> for Sniffed {
    fn from(protocol: Protocol) -> Self {
        Self {
            protocol,
            domain: None,
            client: None,
        }
    }
}

/// Result of inspecting the available bytes.
pub enum Probe<T = Sniffed> {
    /// The protocol was identified.
    Hit(T),
    /// Additional bytes may complete the probe.
    More,
    /// The input does not match an enabled protocol.
    Miss,
}

fn signature(bytes: &[u8], expected: &[u8]) -> Probe<()> {
    if bytes.starts_with(expected) {
        Probe::Hit(())
    } else if expected.starts_with(bytes) {
        Probe::More
    } else {
        Probe::Miss
    }
}

fn dns_header(header: &[u8]) -> bool {
    header.get(2).is_none_or(|flags| flags & 0xfe == 0)
        && header.get(3).is_none_or(|flags| flags & 0xcf == 0)
        && header.get(4..6).is_none_or(|count| count != [0, 0])
        && header.get(6..8).is_none_or(|count| count == [0, 0])
        && header.get(8..10).is_none_or(|count| count == [0, 0])
}

fn is_dns(packet: &[u8]) -> bool {
    use hickory_proto::{
        op::Message,
        serialize::binary::{BinDecodable, BinDecoder},
    };
    let mut decoder = BinDecoder::new(packet);
    packet.len() >= 12
        && dns_header(packet)
        && Message::read(&mut decoder).is_ok()
        && decoder.is_empty()
}
