mod hello;
mod packet;
mod quic;
mod stream;

#[cfg(test)]
mod tests;

use std::{future::Future, time::Duration};

use cheeze_rules::{Action, Network};
use serde_json::Value;

pub(super) use packet::DatagramSniffer;
pub(super) use stream::StreamSniffer;

const MAX_PREFIX: usize = u16::MAX as usize + 2;
const DEFAULT_TIMEOUT: Duration = Duration::from_millis(300);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Protocol {
    Http,
    Tls,
    Dns,
    Bittorrent,
    Ssh,
    Rdp,
    Quic,
    Stun,
    Dtls,
    Ntp,
}

impl Protocol {
    const TCP: [Self; 6] = [
        Self::Tls,
        Self::Http,
        Self::Dns,
        Self::Bittorrent,
        Self::Ssh,
        Self::Rdp,
    ];
    const UDP: [Self; 6] = [
        Self::Dns,
        Self::Quic,
        Self::Stun,
        Self::Bittorrent,
        Self::Dtls,
        Self::Ntp,
    ];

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

    fn parse(name: &str) -> Option<Self> {
        Self::TCP
            .into_iter()
            .chain(Self::UDP)
            .find(|protocol| protocol.name() == name)
    }

    fn on(network: &Network) -> &'static [Self] {
        match network {
            Network::Tcp => &Self::TCP,
            Network::Udp => &Self::UDP,
            _ => &[],
        }
    }
}

#[derive(Debug)]
pub(super) struct Sniffed {
    pub protocol: Protocol,
    pub domain: Option<String>,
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

pub(super) struct Plan {
    protocols: Vec<Protocol>,
    timeout: Duration,
}

impl Plan {
    pub fn from_action(action: &Action, network: &Network) -> Option<Self> {
        let parameters = action.parameters();
        let mut protocols = match parameters.get("sniffer") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::String(name)) => vec![Protocol::parse(name)?],
            Some(Value::Array(names)) => names
                .iter()
                .map(|name| Protocol::parse(name.as_str()?))
                .collect::<Option<Vec<_>>>()?,
            _ => return None,
        };
        if protocols.is_empty() {
            protocols.extend_from_slice(Protocol::on(network));
        } else {
            protocols.retain(|protocol| Protocol::on(network).contains(protocol));
        }
        let timeout = match parameters.get("timeout") {
            None | Some(Value::Null) => DEFAULT_TIMEOUT,
            Some(Value::String(value)) => {
                let parsed = crate::config::parse_duration(value)?;
                if parsed.is_zero() {
                    DEFAULT_TIMEOUT
                } else {
                    parsed
                }
            }
            _ => return None,
        };
        Some(Self { protocols, timeout })
    }

    pub fn is_empty(&self) -> bool {
        self.protocols.is_empty()
    }
}

pub(super) trait Sniffer {
    fn sniff(&mut self, plan: Plan) -> impl Future<Output = Option<Sniffed>> + Send;
}

impl Sniffer for Option<Protocol> {
    async fn sniff(&mut self, plan: Plan) -> Option<Sniffed> {
        self.filter(|protocol| plan.protocols.contains(protocol))
            .map(Into::into)
    }
}

enum Probe<T = Sniffed> {
    Hit(T),
    More,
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
    packet.len() >= 12 && dns_header(packet) && cheeze_dns::is_complete_message(packet)
}
