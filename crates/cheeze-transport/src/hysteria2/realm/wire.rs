use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::invalid;

const COOKIE: [u8; 4] = 0x2112a442u32.to_be_bytes();
const MAGIC: &[u8; 8] = b"HYRLMv1\0";
pub(super) const HELLO: u8 = 1;
pub(super) const ACK: u8 = 2;

#[derive(Serialize)]
pub(super) struct Addresses<'a> {
    pub addresses: &'a [SocketAddr],
}

#[derive(Deserialize)]
pub(super) struct Registration {
    pub session_id: String,
    pub ttl: u64,
}

#[derive(Deserialize)]
pub(super) struct Lifetime {
    pub ttl: u64,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Challenge {
    pub addresses: Vec<SocketAddr>,
    pub nonce: String,
    pub obfs: String,
}

impl Challenge {
    pub fn new(addresses: Vec<SocketAddr>) -> io::Result<Self> {
        Ok(Self {
            addresses,
            nonce: hex(&random::<16>()?),
            obfs: hex(&random::<32>()?),
        })
    }

    pub fn keys(&self) -> io::Result<Keys> {
        Ok(Keys {
            nonce: unhex(&self.nonce)?,
            mask: unhex(&self.obfs)?,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct Keys {
    nonce: [u8; 16],
    mask: [u8; 32],
}

impl Keys {
    pub fn build(self, kind: u8) -> io::Result<Vec<u8>> {
        let salt: [u8; 8] = random()?;
        let key = self.key(&salt);
        let mut result = Vec::with_capacity(33 + 128);
        result.extend_from_slice(&salt);
        result.extend_from_slice(MAGIC);
        result.push(kind);
        result.extend_from_slice(&self.nonce);
        result.extend_from_slice(&random::<128>()?);
        for (offset, byte) in result[8..].iter_mut().enumerate() {
            *byte ^= key[offset % key.len()];
        }
        Ok(result)
    }

    pub fn decode(self, packet: &[u8]) -> Option<u8> {
        if !(33..=1057).contains(&packet.len()) {
            return None;
        }
        let key = self.key(&packet[..8]);
        let mut decoded = [0; 25];
        for (index, byte) in decoded.iter_mut().enumerate() {
            *byte = packet[8 + index] ^ key[index];
        }
        (decoded[..8] == *MAGIC && decoded[9..] == self.nonce && matches!(decoded[8], HELLO | ACK))
            .then_some(decoded[8])
    }

    fn key(self, salt: &[u8]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(self.mask);
        hash.update(salt);
        hash.finalize().into()
    }
}

pub(super) fn stun_request() -> io::Result<([u8; 20], [u8; 12])> {
    let transaction = random()?;
    let mut packet = [0; 20];
    packet[1] = 1;
    packet[4..8].copy_from_slice(&COOKIE);
    packet[8..].copy_from_slice(&transaction);
    Ok((packet, transaction))
}

pub(super) fn is_stun(packet: &[u8]) -> bool {
    packet.len() >= 20 && packet[..2] == [1, 1] && packet[4..8] == COOKIE
}

pub(super) fn stun_address(packet: &[u8], transaction: &[u8; 12]) -> Option<SocketAddr> {
    if !is_stun(packet) || &packet[8..20] != transaction {
        return None;
    }
    let mut attributes = packet.get(20..20 + word(packet.get(2..4)?)?)?;
    let mut mapped = None;
    while attributes.len() >= 4 {
        let kind = word(&attributes[..2])?;
        let length = word(&attributes[2..4])?;
        let data = attributes.get(4..4 + length)?;
        match kind {
            0x20 => return address(data, transaction, true),
            1 if mapped.is_none() => mapped = address(data, transaction, false),
            _ => {}
        }
        attributes = attributes.get(4 + length.next_multiple_of(4)..)?;
    }
    mapped
}

fn word(bytes: &[u8]) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes(bytes.try_into().ok()?)))
}

fn address(data: &[u8], transaction: &[u8; 12], xor: bool) -> Option<SocketAddr> {
    let mut port = u16::from_be_bytes(data.get(2..4)?.try_into().ok()?);
    let mut ip = match *data.get(1)? {
        1 => data.get(4..8)?.to_vec(),
        2 => data.get(4..20)?.to_vec(),
        _ => return None,
    };
    if xor {
        port ^= u16::from_be_bytes([COOKIE[0], COOKIE[1]]);
        for (byte, mask) in ip.iter_mut().zip(COOKIE.into_iter().chain(*transaction)) {
            *byte ^= mask;
        }
    }
    let ip = if ip.len() == 4 {
        IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(ip).ok()?))
    } else {
        IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(ip).ok()?))
    };
    Some(SocketAddr::new(ip, port))
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

fn hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(2 * data.len());
    for byte in data {
        write!(encoded, "{byte:02x}").expect("String write");
    }
    encoded
}

fn unhex<const N: usize>(text: &str) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    if text.len() != 2 * N || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("invalid Realm challenge encoding"));
    }
    for (index, output) in bytes.iter_mut().enumerate() {
        *output =
            u8::from_str_radix(&text[2 * index..2 * index + 2], 16).map_err(io::Error::other)?;
    }
    Ok(bytes)
}
