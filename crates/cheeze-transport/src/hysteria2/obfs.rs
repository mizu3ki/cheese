use std::{
    collections::HashMap,
    fmt, io,
    net::SocketAddr,
    sync::atomic::{AtomicU8, Ordering},
    time::{Duration, Instant},
};

use blake2::{Blake2b, Digest, digest::consts::U32};

const SALT_LEN: usize = 8;
const GECKO_HEADER: usize = 5;
const MAX_PEERS: usize = 256;
const MAX_FRAGMENTS_PER_PEER: usize = 8;
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(8);
type Blake2b256 = Blake2b<U32>;

/// Packet obfuscation applied around the QUIC transport.
#[derive(Clone)]
pub enum Obfuscation {
    /// Salamander packet obfuscation with the supplied password.
    Salamander(String),
    /// Gecko packet obfuscation with padding and fragmentation.
    Gecko {
        /// Shared Gecko password.
        password: String,
        /// Lower bound for the configured obfuscated packet size, in bytes.
        min_packet_size: u16,
        /// Upper bound for the configured obfuscated packet size, in bytes.
        max_packet_size: u16,
    },
}

impl fmt::Debug for Obfuscation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Salamander(_) => f.debug_struct("Salamander").finish_non_exhaustive(),
            Self::Gecko {
                min_packet_size,
                max_packet_size,
                ..
            } => f
                .debug_struct("Gecko")
                .field("min_packet_size", min_packet_size)
                .field("max_packet_size", max_packet_size)
                .finish_non_exhaustive(),
        }
    }
}

pub(super) struct Codec {
    obfs: Obfuscation,
    next: AtomicU8,
}

#[derive(Default)]
pub(super) struct Fragments {
    pending: HashMap<(SocketAddr, u8), Fragmented>,
}

struct Fragmented {
    created: Instant,
    chunks: Vec<Option<Vec<u8>>>,
}

impl Codec {
    pub fn new(obfs: Obfuscation) -> Self {
        Self {
            obfs,
            next: AtomicU8::new(1),
        }
    }

    fn password(&self) -> &[u8] {
        match &self.obfs {
            Obfuscation::Salamander(password) | Obfuscation::Gecko { password, .. } => {
                password.as_bytes()
            }
        }
    }

    pub fn encode(&self, packet: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let Obfuscation::Gecko {
            min_packet_size,
            max_packet_size,
            ..
        } = self.obfs
        else {
            return Ok(vec![self.salamander(packet)?]);
        };
        if packet.first().is_none_or(|byte| byte & 0x80 == 0) {
            return Ok(vec![self.salamander(packet)?]);
        }
        let count = fastrand::usize(2..=8);
        let chunk_len = packet.len() / count;
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        (0..count)
            .map(|index| {
                let begin = index * chunk_len;
                let end = if index + 1 == count {
                    packet.len()
                } else {
                    begin + chunk_len
                };
                let chunk = &packet[begin..end];
                let base = SALT_LEN + GECKO_HEADER + chunk.len();
                let min = usize::from(min_packet_size).max(base);
                let max = usize::from(max_packet_size);
                let padding = if min <= max {
                    fastrand::usize(min..=max) - base
                } else {
                    0
                };
                let mut frame = vec![0x80, id, ((index << 4) | count) as u8];
                frame.extend_from_slice(&(padding as u16).to_be_bytes());
                frame.resize(GECKO_HEADER + padding, 0);
                getrandom::fill(&mut frame[GECKO_HEADER..]).map_err(io::Error::other)?;
                frame.extend_from_slice(chunk);
                self.salamander(&frame)
            })
            .collect()
    }

    pub(super) fn salamander(&self, packet: &[u8]) -> io::Result<Vec<u8>> {
        let mut salt = [0; SALT_LEN];
        getrandom::fill(&mut salt).map_err(io::Error::other)?;
        let mut covered = Vec::with_capacity(SALT_LEN + packet.len());
        covered.extend_from_slice(&salt);
        covered.extend_from_slice(packet);
        xor(self.password(), &salt, &mut covered[SALT_LEN..]);
        Ok(covered)
    }

    pub fn decode(
        &self,
        bytes: &mut [u8],
        peer: SocketAddr,
        fragments: &mut Fragments,
    ) -> Option<Vec<u8>> {
        let (salt, packet) = bytes.split_at_mut_checked(SALT_LEN)?;
        xor(self.password(), salt, packet);
        let first = *packet.first()?;
        if first & 0x80 == 0 || matches!(self.obfs, Obfuscation::Salamander(_)) {
            return Some(packet.to_vec());
        }
        let [_, id, segment, high, low] = *packet.first_chunk::<GECKO_HEADER>()?;
        let count = segment & 0x0f;
        let index = segment >> 4;
        if !(2..=8).contains(&count) || index >= count {
            return None;
        }
        let offset = GECKO_HEADER + usize::from(u16::from_be_bytes([high, low]));
        fragments.accept(peer, id, index, count, packet.get(offset..)?)
    }
}

impl Fragments {
    fn accept(
        &mut self,
        peer: SocketAddr,
        id: u8,
        index: u8,
        count: u8,
        data: &[u8],
    ) -> Option<Vec<u8>> {
        self.pending
            .retain(|_, entry| entry.created.elapsed() < REASSEMBLY_TIMEOUT);
        let key = (peer, id);
        if !self.pending.contains_key(&key)
            && (self.pending.len() >= MAX_PEERS
                || self
                    .pending
                    .keys()
                    .filter(|(source, _)| *source == peer)
                    .count()
                    >= MAX_FRAGMENTS_PER_PEER)
        {
            return None;
        }
        let entry = self.pending.entry(key).or_insert_with(|| Fragmented {
            created: Instant::now(),
            chunks: vec![None; count.into()],
        });
        if entry.chunks.len() != usize::from(count) || data.len() > 65527 {
            return None;
        }
        entry.chunks[usize::from(index)].get_or_insert_with(|| data.to_vec());
        if entry.chunks.iter().any(Option::is_none) {
            return None;
        }
        let entry = self.pending.remove(&key)?;
        (entry.chunks.iter().flatten().map(Vec::len).sum::<usize>() <= 65527)
            .then(|| entry.chunks.into_iter().flatten().flatten().collect())
    }
}

fn xor(password: &[u8], salt: &[u8], bytes: &mut [u8]) {
    let mut digest = Blake2b256::new();
    digest.update(password);
    digest.update(salt);
    for (byte, key) in bytes.iter_mut().zip(digest.finalize().iter().cycle()) {
        *byte ^= *key;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gecko_reassembles_reverse_order_and_passes_short_headers() {
        let codec = Codec::new(Obfuscation::Gecko {
            password: "test secret".to_owned(),
            min_packet_size: 512,
            max_packet_size: 1200,
        });
        let mut packet = vec![42; 1200];
        packet[0] = 0xc0;
        let peer = "127.0.0.1:9000".parse().unwrap();
        let mut fragments = Fragments::default();
        let mut encoded = codec.encode(&packet).unwrap();
        assert!((2..=8).contains(&encoded.len()));
        assert!(
            encoded
                .iter()
                .all(|frame| (512..=1200).contains(&frame.len()))
        );
        let decoded = encoded
            .iter_mut()
            .rev()
            .find_map(|frame| codec.decode(frame, peer, &mut fragments));
        assert_eq!(decoded.as_deref(), Some(packet.as_slice()));
        let mut short = codec.encode(b"@short").unwrap().pop().unwrap();
        assert_eq!(short.len(), 8 + b"@short".len());
        assert_eq!(
            codec.decode(&mut short, peer, &mut fragments).as_deref(),
            Some(b"@short".as_slice())
        );
    }
}
