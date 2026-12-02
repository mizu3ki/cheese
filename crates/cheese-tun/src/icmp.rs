use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use cheese_platform::icmp::checksum;

use crate::Echo;

pub(super) fn is_icmp(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.get(9) == Some(&1),
        Some(6) => packet.get(6) == Some(&58),
        _ => false,
    }
}

pub(super) fn request(packet: &[u8]) -> Option<(Echo, Vec<u8>)> {
    match packet.first()? >> 4 {
        4 => v4(packet),
        6 => v6(packet),
        _ => None,
    }
}

fn v4(packet: &[u8]) -> Option<(Echo, Vec<u8>)> {
    let header = usize::from(packet[0] & 15) * 4;
    let size = u16::from_be_bytes(packet.get(2..4)?.try_into().ok()?) as usize;
    let fragment = u16::from_be_bytes(packet.get(6..8)?.try_into().ok()?);
    if header < 20 || size < header + 8 || fragment & 0x3fff != 0 {
        return None;
    }
    let request = packet.get(header..size)?;
    if request[..2] != [8, 0] || checksum(&[request]) != 0 {
        return None;
    }
    let source = Ipv4Addr::from(<[u8; 4]>::try_from(packet.get(12..16)?).ok()?);
    let destination = Ipv4Addr::from(<[u8; 4]>::try_from(packet.get(16..20)?).ok()?);
    let echo = Echo {
        source: source.into(),
        destination: destination.into(),
        payload: request[8..].to_vec(),
    };
    let mut response = vec![0; size];
    response[0] = 0x45;
    let reply_size = u16::try_from(20 + request.len()).ok()?;
    response.truncate(reply_size.into());
    response[2..4].copy_from_slice(&reply_size.to_be_bytes());
    response[8..10].copy_from_slice(&[64, 1]);
    response[12..16].copy_from_slice(&destination.octets());
    response[16..20].copy_from_slice(&source.octets());
    write_checksum(&mut response[..20], 10, &[]);
    response[20..].copy_from_slice(request);
    response[20] = 0;
    write_checksum(&mut response[20..], 2, &[]);
    Some((echo, response))
}

fn v6(packet: &[u8]) -> Option<(Echo, Vec<u8>)> {
    let size = u16::from_be_bytes(packet.get(4..6)?.try_into().ok()?) as usize;
    let request = packet.get(40..40 + size)?;
    if request.len() < 8 || request[..2] != [128, 0] {
        return None;
    }
    let source: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
    let destination: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
    let size_bytes = (size as u32).to_be_bytes();
    let protocol = [0, 0, 0, 58];
    if checksum(&[&source, &destination, &size_bytes, &protocol, request]) != 0 {
        return None;
    }
    let echo = Echo {
        source: IpAddr::V6(Ipv6Addr::from(source)),
        destination: IpAddr::V6(Ipv6Addr::from(destination)),
        payload: request[8..].to_vec(),
    };
    let mut response = packet[..40 + size].to_vec();
    response[..4].copy_from_slice(&[0x60, 0, 0, 0]);
    response[7] = 64;
    response[8..24].copy_from_slice(&destination);
    response[24..40].copy_from_slice(&source);
    response[40] = 129;
    write_checksum(
        &mut response[40..],
        2,
        &[&destination, &source, &size_bytes, &protocol],
    );
    Some((echo, response))
}

fn write_checksum(header: &mut [u8], offset: usize, prefix: &[&[u8]]) {
    header[offset..offset + 2].fill(0);
    let checksum = {
        let mut parts = prefix.to_vec();
        parts.push(header);
        checksum(&parts)
    };
    header[offset..offset + 2].copy_from_slice(&checksum.to_be_bytes());
}
