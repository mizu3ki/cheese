//! Kernel-backed forwarding from a TUN capture interface into a native network.
//!
//! Linux uses policy routing and nftables. macOS uses Packet Filter.
//! Windows AMD64 uses the official WinDivert distribution. Place `WinDivert.dll`
//! and `WinDivert64.sys` next to the executable.

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
))]
use std::{io, net::IpAddr};

use std::net::SocketAddr;

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
))]
use etherparse::{NetSlice, SlicedPacket, TransportSlice};

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
))]
mod flow;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
))]
mod icmp;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod runtime;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use runtime::Bridge;

#[cfg(target_os = "linux")]
mod linux_rules;
#[cfg(target_os = "linux")]
use linux_rules as kernel;
#[cfg(target_os = "macos")]
mod macos_rules;
#[cfg(target_os = "macos")]
use macos_rules as kernel;

#[cfg(all(windows, target_arch = "x86_64"))]
mod windows;
#[cfg(all(windows, target_arch = "x86_64"))]
pub use windows::Bridge;

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
)))]
mod unsupported;
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
)))]
pub use unsupported::Bridge;

/// Bridge interface and Linux policy routing settings.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Interface used to send native packets, or the active default.
    pub interface: Option<String>,
    /// Name prefix for the bridge-owned TUN adapter.
    pub name: Option<String>,
    /// Optional Linux table for routes pinned to an uplink.
    pub table: Option<u32>,
    /// Optional priority for the Linux bridge routing rule.
    pub priority: Option<u32>,
}

/// Packet endpoints used to select a native bridge.
#[derive(Clone, Copy)]
pub struct Endpoints {
    /// Original source address and transport port or ICMP echo identifier.
    pub source: SocketAddr,
    /// Original destination address and transport port.
    pub destination: SocketAddr,
    /// TCP, UDP, or ICMP.
    pub network: crate::PacketNetwork,
}

/// Extracts source and destination endpoints from a complete IP packet.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
))]
pub fn endpoints(bytes: &[u8]) -> Option<Endpoints> {
    if let Some(frame) = frame(bytes) {
        return Some(frame.endpoints);
    }
    let error = icmp::ErrorPacket::parse(bytes)?;
    let quoted = error.quote().endpoints;
    Some(Endpoints {
        source: quoted.destination,
        destination: quoted.source,
        network: quoted.network,
    })
}

/// Reports that this platform has no native bridge decoder.
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
)))]
pub fn endpoints(_: &[u8]) -> Option<Endpoints> {
    None
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
))]
struct Frame {
    endpoints: Endpoints,
    section: usize,
    protocol: Protocol,
    reply: bool,
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
))]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Protocol {
    Tcp,
    Udp,
    Icmp4,
    Icmp6,
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
))]
fn frame(bytes: &[u8]) -> Option<Frame> {
    let packet = SlicedPacket::from_ip(bytes).ok()?;
    let (src, dest, section) = match packet.net? {
        NetSlice::Ipv4(ip) => {
            let header = ip.header();
            let section = ip.payload().payload.as_ptr() as usize - bytes.as_ptr() as usize;
            (
                IpAddr::V4(header.source_addr()),
                IpAddr::V4(header.destination_addr()),
                section,
            )
        }
        NetSlice::Ipv6(ip) => {
            let header = ip.header();
            let section = ip.payload().payload.as_ptr() as usize - bytes.as_ptr() as usize;
            (
                IpAddr::V6(header.source_addr()),
                IpAddr::V6(header.destination_addr()),
                section,
            )
        }
    };
    let (src_id, dest_id, protocol, network, reply) = match packet.transport? {
        TransportSlice::Tcp(tcp) => (
            tcp.source_port(),
            tcp.destination_port(),
            Protocol::Tcp,
            crate::PacketNetwork::Tcp,
            false,
        ),
        TransportSlice::Udp(udp) => (
            udp.source_port(),
            udp.destination_port(),
            Protocol::Udp,
            crate::PacketNetwork::Udp,
            false,
        ),
        TransportSlice::Icmpv4(_) if bytes.get(section + 1) == Some(&0) => {
            icmp_ids(bytes, section, Protocol::Icmp4, 8, 0)?
        }
        TransportSlice::Icmpv6(_) if bytes.get(section + 1) == Some(&0) => {
            icmp_ids(bytes, section, Protocol::Icmp6, 128, 129)?
        }
        _ => return None,
    };
    Some(Frame {
        endpoints: Endpoints {
            source: SocketAddr::new(src, src_id),
            destination: SocketAddr::new(dest, dest_id),
            network,
        },
        section,
        protocol,
        reply,
    })
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
))]
fn icmp_ids(
    bytes: &[u8],
    offset: usize,
    protocol: Protocol,
    request: u8,
    response: u8,
) -> Option<(u16, u16, Protocol, crate::PacketNetwork, bool)> {
    let id = u16::from_be_bytes(bytes.get(offset + 4..offset + 6)?.try_into().ok()?);
    let (source, dest, reply) = match *bytes.get(offset)? {
        kind if kind == request => (id, 0, false),
        kind if kind == response => (0, id, true),
        _ => return None,
    };
    Some((source, dest, protocol, crate::PacketNetwork::Icmp, reply))
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, target_arch = "x86_64")
))]
fn rewrite(bytes: &mut [u8], frame: &Frame, addr: SocketAddr, source: bool) -> io::Result<()> {
    let checksum = cheese_platform::icmp::checksum;
    let ipv4 = addr.is_ipv4();
    let offset = frame.section;
    let transport = bytes
        .get_mut(offset..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "split IP packet"))?;
    let port_offset = match frame.protocol {
        Protocol::Tcp | Protocol::Udp if source => 0,
        Protocol::Tcp | Protocol::Udp => 2,
        Protocol::Icmp4 | Protocol::Icmp6 => 4,
    };
    if matches!(frame.protocol, Protocol::Tcp | Protocol::Udp) || source != frame.reply {
        transport[port_offset..port_offset + 2].copy_from_slice(&addr.port().to_be_bytes());
    }
    let checksum_offset = match frame.protocol {
        Protocol::Tcp => 16,
        Protocol::Udp => 6,
        Protocol::Icmp4 | Protocol::Icmp6 => 2,
    };
    let (header, data) = bytes.split_at_mut(offset);
    let (addr_at, protocol) = if ipv4 {
        let addr_at = if source { 12 } else { 16 };
        let IpAddr::V4(ip) = addr.ip() else {
            unreachable!()
        };
        header[addr_at..addr_at + 4].copy_from_slice(&ip.octets());
        header[10..12].fill(0);
        let check = checksum(&[header]).to_be_bytes();
        header[10..12].copy_from_slice(&check);
        (12..20, header[9])
    } else {
        let addr_at = if source { 8 } else { 24 };
        let IpAddr::V6(ip) = addr.ip() else {
            unreachable!()
        };
        header[addr_at..addr_at + 16].copy_from_slice(&ip.octets());
        let protocol = match frame.protocol {
            Protocol::Tcp => 6,
            Protocol::Udp => 17,
            _ => 58,
        };
        (8..40, protocol)
    };
    data[checksum_offset..checksum_offset + 2].fill(0);
    let check = if frame.protocol == Protocol::Icmp4 {
        checksum(&[data])
    } else if ipv4 {
        checksum(&[
            &header[addr_at],
            &[0, protocol],
            &(data.len() as u16).to_be_bytes(),
            data,
        ])
    } else {
        checksum(&[
            &header[addr_at],
            &(data.len() as u32).to_be_bytes(),
            &[0, 0, 0, protocol],
            data,
        ])
    };
    let check = if frame.protocol == Protocol::Udp && check == 0 {
        u16::MAX
    } else {
        check
    };
    data[checksum_offset..checksum_offset + 2].copy_from_slice(&check.to_be_bytes());
    Ok(())
}
