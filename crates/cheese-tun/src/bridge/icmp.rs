use std::net::{IpAddr, SocketAddr};

use cheese_platform::icmp::checksum;
use etherparse::{IpSlice, LaxIpSlice, ip_number};

use super::{Endpoints, Frame, Protocol, icmp_ids};
use crate::PacketNetwork;

pub(super) struct ErrorPacket {
    pub(super) source: IpAddr,
    section: usize,
    end: usize,
    quoted_end: usize,
    quote: Frame,
}

impl ErrorPacket {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let outer = IpSlice::from_slice(bytes).ok()?;
        let (source, destination): (IpAddr, IpAddr) = match &outer {
            IpSlice::Ipv4(ip) => {
                let header = ip.header();
                (
                    header.source_addr().into(),
                    header.destination_addr().into(),
                )
            }
            IpSlice::Ipv6(ip) => {
                let header = ip.header();
                (
                    header.source_addr().into(),
                    header.destination_addr().into(),
                )
            }
        };
        let payload = outer.payload();
        let data = payload.payload;
        if payload.fragmented
            || !matches!(
                (source.is_ipv4(), payload.ip_number, *data.first()?),
                (true, ip_number::ICMP, 3 | 11 | 12) | (false, ip_number::IPV6_ICMP, 1..=4)
            )
        {
            return None;
        }
        let section = offset(bytes, data);
        let quoted = data.get(8..)?;
        let (quote, quoted_end) = parse_quote(quoted)?;
        if quote.endpoints.source.ip() != destination {
            return None;
        }
        Some(Self {
            source,
            section,
            end: section + data.len(),
            quoted_end,
            quote,
        })
    }

    pub(super) fn quote(&self) -> &Frame {
        &self.quote
    }

    pub(super) fn translate(
        &self,
        bytes: &mut [u8],
        quoted_source: SocketAddr,
        quoted_destination: SocketAddr,
        source: IpAddr,
    ) {
        let (outer, error) = bytes[..self.end].split_at_mut(self.section);
        let quoted = &mut error[8..8 + self.quoted_end];
        let (header, transport) = quoted.split_at_mut(self.quote.section);
        let old = self.quote.endpoints;
        let ipv4 = quoted_source.is_ipv4();
        let addresses = if ipv4 { 12..20 } else { 8..40 };
        let mut before = [0; 32];
        let before = &mut before[..addresses.len()];
        before.copy_from_slice(&header[addresses.clone()]);
        set_address(header, quoted_source.ip(), true);
        set_address(header, quoted_destination.ip(), false);
        let mut delta = 0;
        if self.quote.protocol != Protocol::Icmp4 {
            let (before, _) = before.as_chunks::<2>();
            let (after, _) = header[addresses.clone()].as_chunks::<2>();
            for (&before, &after) in before.iter().zip(after) {
                delta += difference(u16::from_be_bytes(before), u16::from_be_bytes(after));
            }
        }
        let check_at = match self.quote.protocol {
            Protocol::Tcp | Protocol::Udp => {
                write_word(transport, 0, quoted_source.port());
                write_word(transport, 2, quoted_destination.port());
                delta += difference(old.source.port(), quoted_source.port());
                delta += difference(old.destination.port(), quoted_destination.port());
                if self.quote.protocol == Protocol::Tcp {
                    16
                } else {
                    6
                }
            }
            Protocol::Icmp4 | Protocol::Icmp6 => {
                let (before, after) = if self.quote.reply {
                    (old.destination.port(), quoted_destination.port())
                } else {
                    (old.source.port(), quoted_source.port())
                };
                write_word(transport, 4, after);
                delta += difference(before, after);
                2
            }
        };
        if let Some(previous) = word(transport, check_at)
            && !(ipv4 && self.quote.protocol == Protocol::Udp && previous == 0)
        {
            // The peer can quote only the first eight transport bytes. Adjust the
            // checksum using only words we changed, without needing the payload.
            let mut sum = u32::from(!previous) + delta;
            while sum > u32::from(u16::MAX) {
                sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
            }
            let adjusted = !(sum as u16);
            let adjusted = if adjusted == 0 && self.quote.protocol == Protocol::Udp {
                u16::MAX
            } else {
                adjusted
            };
            write_word(transport, check_at, adjusted);
        }
        set_address(outer, quoted_source.ip(), false);
        set_address(outer, source, true);
        if ipv4 {
            ipv4_checksum(header);
            ipv4_checksum(outer);
        }
        write_word(error, 2, 0);
        let check = if ipv4 {
            checksum(&[error])
        } else {
            checksum(&[
                &outer[addresses],
                &(error.len() as u32).to_be_bytes(),
                &[0, 0, 0, 58],
                error,
            ])
        };
        write_word(error, 2, check);
    }
}

fn parse_quote(quoted: &[u8]) -> Option<(Frame, usize)> {
    let (inner, extension_error) = LaxIpSlice::from_slice(quoted).ok()?;
    let inner_payload = inner.payload();
    if extension_error.is_some() || inner_payload.fragmented {
        return None;
    }
    let (src, dst): (IpAddr, IpAddr) = match inner {
        LaxIpSlice::Ipv4(ref ip) => {
            let header = ip.header();
            (
                header.source_addr().into(),
                header.destination_addr().into(),
            )
        }
        LaxIpSlice::Ipv6(ref ip) => {
            let header = ip.header();
            (
                header.source_addr().into(),
                header.destination_addr().into(),
            )
        }
    };
    let transport = inner_payload.payload;
    transport.get(..8)?;
    let ports = || Some((word(transport, 0)?, word(transport, 2)?));
    let (src_id, dst_id, protocol, network, reply) = match inner_payload.ip_number {
        ip_number::TCP => {
            let (src, dst) = ports()?;
            (src, dst, Protocol::Tcp, PacketNetwork::Tcp, false)
        }
        ip_number::UDP => {
            let (src, dst) = ports()?;
            (src, dst, Protocol::Udp, PacketNetwork::Udp, false)
        }
        ip_number::ICMP if src.is_ipv4() => icmp_ids(transport, 0, Protocol::Icmp4, 8, 0)?,
        ip_number::IPV6_ICMP if src.is_ipv6() => icmp_ids(transport, 0, Protocol::Icmp6, 128, 129)?,
        _ => return None,
    };
    let quoted_section = offset(quoted, transport);
    Some((
        Frame {
            endpoints: Endpoints {
                source: SocketAddr::new(src, src_id),
                destination: SocketAddr::new(dst, dst_id),
                network,
            },
            section: quoted_section,
            protocol,
            reply,
        },
        quoted_section + transport.len(),
    ))
}

fn offset(packet: &[u8], section: &[u8]) -> usize {
    section.as_ptr() as usize - packet.as_ptr() as usize
}

fn word(packet: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        packet.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn write_word(packet: &mut [u8], offset: usize, value: u16) {
    packet[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn difference(before: u16, after: u16) -> u32 {
    if before == after {
        0
    } else {
        u32::from(!before) + u32::from(after)
    }
}

fn set_address(header: &mut [u8], address: IpAddr, source: bool) {
    match address {
        IpAddr::V4(ip) => {
            let start = if source { 12 } else { 16 };
            header[start..start + 4].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            let start = if source { 8 } else { 24 };
            header[start..start + 16].copy_from_slice(&ip.octets());
        }
    }
}

fn ipv4_checksum(header: &mut [u8]) {
    let size = usize::from(header[0] & 15) * 4;
    write_word(header, 10, 0);
    let check = checksum(&[&header[..size]]);
    write_word(header, 10, check);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::{flow::Flows, frame, rewrite};
    use etherparse::{Icmpv4Type, Icmpv6Type, PacketBuilder};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn udp(source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
        let mut bytes = Vec::new();
        match (source.ip(), destination.ip()) {
            (IpAddr::V4(source_ip), IpAddr::V4(destination_ip)) => {
                PacketBuilder::ipv4(source_ip.octets(), destination_ip.octets(), 64)
                    .udp(source.port(), destination.port())
                    .write(&mut bytes, b"quoted UDP payload")
                    .unwrap();
            }
            (IpAddr::V6(source_ip), IpAddr::V6(destination_ip)) => {
                PacketBuilder::ipv6(source_ip.octets(), destination_ip.octets(), 64)
                    .udp(source.port(), destination.port())
                    .write(&mut bytes, b"quoted UDP payload")
                    .unwrap();
            }
            _ => unreachable!(),
        }
        bytes
    }

    #[test]
    fn restores_truncated_ipv4_udp_quote_and_reports_the_router() {
        let client = "198.18.4.9:7910".parse().unwrap();
        let remote = "203.0.113.57:53".parse().unwrap();
        let target = "192.0.2.60:5500".parse().unwrap();
        let router = Ipv4Addr::new(192, 0, 2, 1);
        let guest = Ipv4Addr::new(198, 19, 255, 2);
        let original = udp(client, remote);
        let outbound = frame(&original).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let mut flows = Flows::default();
        let local = flows
            .remember(&outbound, guest.into(), target, tx, 32768..=32770)
            .unwrap();
        let mut translated = original.clone();
        rewrite(&mut translated, &outbound, target, false).unwrap();
        rewrite(&mut translated, &outbound, local, true).unwrap();

        let mut error = Vec::new();
        PacketBuilder::ipv4(router.octets(), guest.octets(), 55)
            .icmpv4(Icmpv4Type::TimeExceeded(
                etherparse::icmpv4::TimeExceededCode::TtlExceededInTransit,
            ))
            .write(&mut error, &translated[..28])
            .unwrap();
        let sink = flows.translate_reply(&mut error).unwrap().unwrap();
        sink.try_send(error.clone()).unwrap();
        assert_eq!(rx.try_recv().unwrap(), error);
        assert_eq!(&error[12..16], &router.octets());
        assert_eq!(
            &error[16..20],
            &client
                .ip()
                .to_string()
                .parse::<Ipv4Addr>()
                .unwrap()
                .octets()
        );
        assert_eq!(&error[28..], &original[..28]);
        assert_eq!(checksum(&[&error[..20]]), 0);
        assert_eq!(checksum(&[&error[20..]]), 0);
    }

    #[test]
    fn restores_ipv6_packet_too_big_with_route_override_and_preserves_mtu() {
        let client = "[2001:db8:1::9]:7890".parse().unwrap();
        let remote = "[2001:db8:2::5]:53".parse::<SocketAddr>().unwrap();
        let target = "[2001:db8:3::5]:853".parse::<SocketAddr>().unwrap();
        let guest = "fd90::2".parse::<Ipv6Addr>().unwrap();
        let SocketAddr::V6(target_ip) = target else {
            unreachable!()
        };
        let original = udp(client, remote);
        let outbound = frame(&original).unwrap();
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let mut flows = Flows::default();
        let local = flows
            .remember(&outbound, guest.into(), target, tx, 32768..=32770)
            .unwrap();
        let mut translated = udp(local, target);

        let compose = |quote: &[u8]| {
            let mut error = Vec::new();
            PacketBuilder::ipv6(target_ip.ip().octets(), guest.octets(), 55)
                .icmpv6(Icmpv6Type::PacketTooBig { mtu: 1280 })
                .write(&mut error, quote)
                .unwrap();
            error
        };
        let mut error = compose(&translated[..48]);
        assert!(flows.translate_reply(&mut error).unwrap().is_some());
        assert_eq!(&error[8..24], &original[24..40]);
        assert_eq!(&error[24..40], &original[8..24]);
        assert_eq!(&error[44..48], &1280_u32.to_be_bytes());
        assert_eq!(&error[48..], &original[..48]);
        assert_eq!(
            checksum(&[
                &error[8..40],
                &56_u32.to_be_bytes(),
                &[0, 0, 0, 58],
                &error[40..]
            ]),
            0
        );

        // An unrelated quoted UDP port must be left untouched for reinjection.
        translated[40..42].copy_from_slice(&32769_u16.to_be_bytes());
        let mut error = compose(&translated[..48]);
        let before = error.clone();
        assert!(flows.translate_reply(&mut error).unwrap().is_none());
        assert_eq!(error, before);
    }
    #[test]
    fn forwards_a_client_udp_error_only_for_an_existing_bridge_mapping() {
        let client = "198.18.4.9:7910".parse::<SocketAddr>().unwrap();
        let remote = "203.0.113.57:53".parse::<SocketAddr>().unwrap();
        let target = "192.0.2.60:5500".parse::<SocketAddr>().unwrap();
        let guest = Ipv4Addr::new(198, 19, 255, 2);
        let (SocketAddr::V4(client_ip), SocketAddr::V4(remote_ip)) = (client, remote) else {
            unreachable!()
        };
        let reply = udp(remote, client);
        let mut packet = Vec::new();
        PacketBuilder::ipv4(client_ip.ip().octets(), remote_ip.ip().octets(), 64)
            .icmpv4(Icmpv4Type::DestinationUnreachable(
                etherparse::icmpv4::DestUnreachableHeader::Port,
            ))
            .write(&mut packet, &reply[..28])
            .unwrap();
        let error = ErrorPacket::parse(&packet).unwrap();

        let mut flows = Flows::default();
        assert!(
            flows
                .forward_error(&error, &packet, guest.into(), target)
                .is_none()
        );
        let original = udp(client, remote);
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let local = flows
            .remember(
                &frame(&original).unwrap(),
                guest.into(),
                target,
                tx,
                32768..=32770,
            )
            .unwrap();
        let sent = flows
            .forward_error(&error, &packet, guest.into(), target)
            .unwrap();
        let expected = udp(target, local);
        assert_eq!(&sent[12..16], &guest.octets());
        assert_eq!(&sent[16..20], &expected[12..16]);
        assert_eq!(&sent[28..], &expected[..28]);
        assert_eq!(checksum(&[&sent[..20]]), 0);
        assert_eq!(checksum(&[&sent[20..]]), 0);
    }
}
