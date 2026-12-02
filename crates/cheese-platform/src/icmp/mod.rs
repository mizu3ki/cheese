//! Native ICMP echo forwarding.

use std::{io, net::SocketAddr, time::Duration};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

/// Sends an ICMP echo through the selected native interface and waits for a matching reply.
pub fn echo(
    destination: SocketAddr,
    source: Option<SocketAddr>,
    interface: Option<&str>,
    egress: Option<&super::Egress>,
    mark: Option<u32>,
    data: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    platform::echo(destination, source, interface, egress, mark, data, timeout)
}

/// Computes the Internet one's-complement checksum over successive byte slices.
pub fn checksum(parts: &[&[u8]]) -> u16 {
    let mut bytes = parts.iter().flat_map(|part| part.iter().copied());
    let mut sum = 0_u32;
    while let Some(high) = bytes.next() {
        let low = bytes.next().unwrap_or_default();
        sum += u32::from(u16::from_be_bytes([high, low]));
    }
    while sum > u32::from(u16::MAX) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
