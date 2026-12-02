use std::{
    collections::HashMap,
    io,
    sync::atomic::{AtomicU16, Ordering},
    time::{Duration, Instant},
};

use bytes::{BufMut, Bytes, BytesMut};
use quinn::Connection;

use crate::tcp::Destination;

use super::{
    RelayMode, invalid,
    wire::{self, Fragment, MAX_PAYLOAD},
};

pub(super) type Packet = (Destination, Bytes);

pub(super) struct Sender {
    id: u16,
    sequence: AtomicU16,
    mode: RelayMode,
}

impl Sender {
    pub fn new(id: u16, mode: RelayMode) -> Self {
        Self {
            id,
            sequence: AtomicU16::new(0),
            mode,
        }
    }

    pub async fn send(
        &self,
        conn: &Connection,
        target: &Destination,
        payload: &[u8],
    ) -> io::Result<()> {
        let mut address = BytesMut::new();
        wire::write_address(&mut address, target)?;
        if payload.len() > MAX_PAYLOAD {
            return Err(invalid("TUIC UDP packet exceeds 65535 bytes"));
        }
        let mtu = match self.mode {
            RelayMode::Native => conn
                .max_datagram_size()
                .ok_or_else(|| invalid("QUIC DATAGRAM unavailable"))?
                .min(1197),
            RelayMode::Quic => usize::MAX,
        };
        let capacity = mtu
            .checked_sub(10 + address.len())
            .filter(|&size| size > 0)
            .ok_or_else(|| invalid("TUIC packet header exceeds QUIC datagram size"))?;
        let total = u8::try_from(payload.len().div_ceil(capacity).max(1)).map_err(invalid)?;
        let packet = self.sequence.fetch_add(1, Ordering::Relaxed);
        for index in 0..total {
            let offset = usize::from(index) * capacity;
            let data = &payload[offset..offset.saturating_add(capacity).min(payload.len())];
            let mut bytes = BytesMut::with_capacity(10 + address.len() + data.len());
            bytes.put_slice(&[wire::VERSION, wire::PACKET]);
            bytes.put_u16(self.id);
            bytes.put_u16(packet);
            bytes.put_u8(total);
            bytes.put_u8(index);
            bytes.put_u16(u16::try_from(data.len()).expect("bounded UDP packet"));
            bytes.put_slice(if index == 0 { &address } else { &[0xff] });
            bytes.put_slice(data);
            match self.mode {
                RelayMode::Native => conn
                    .send_datagram_wait(bytes.freeze())
                    .await
                    .map_err(io::Error::other)?,
                RelayMode::Quic => {
                    tokio::time::timeout(wire::COMMAND_TIMEOUT, wire::send_uni(conn, &bytes))
                        .await??
                }
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Reassembly {
    pending: HashMap<(u16, u16), Assembly>,
}

struct Assembly {
    created: Instant,
    source: Option<Destination>,
    fragments: Vec<Option<Bytes>>,
    count: usize,
    bytes: usize,
}

impl Reassembly {
    pub fn remove_association(&mut self, id: u16) {
        self.pending
            .retain(|(association, _), _| *association != id);
    }

    pub fn insert(&mut self, fragment: Fragment) -> Option<Packet> {
        if fragment.total == 1 {
            return Some((fragment.address?, fragment.bytes));
        }
        let key = (fragment.association, fragment.packet);
        let now = Instant::now();
        self.pending
            .retain(|_, entry| now.duration_since(entry.created) < Duration::from_secs(5));
        if self.pending.len() >= 64
            && !self.pending.contains_key(&key)
            && let Some(oldest) = self
                .pending
                .iter()
                .min_by_key(|(_, value)| value.created)
                .map(|(key, _)| *key)
        {
            self.pending.remove(&oldest);
        }
        let entry = self.pending.entry(key).or_insert_with(|| Assembly {
            created: now,
            fragments: vec![None; usize::from(fragment.total)],
            source: None,
            count: 0,
            bytes: 0,
        });
        if entry.fragments.len() != usize::from(fragment.total) {
            return None;
        }
        let slot = &mut entry.fragments[usize::from(fragment.index)];
        if slot.is_some() {
            return None;
        }
        entry.bytes += fragment.bytes.len();
        if entry.bytes > MAX_PAYLOAD {
            self.pending.remove(&key);
            return None;
        }
        if fragment.index == 0 {
            entry.source = fragment.address;
        }
        *slot = Some(fragment.bytes);
        entry.count += 1;
        if entry.count != entry.fragments.len() {
            return None;
        }
        let entry = self.pending.remove(&key)?;
        let mut packet = BytesMut::with_capacity(entry.bytes);
        for part in entry.fragments.into_iter().flatten() {
            packet.extend_from_slice(&part);
        }
        Some((entry.source?, packet.freeze()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembles_out_of_order_without_mixing_associations() {
        let target = Destination::Domain("fixture.test".into(), 53);
        let fragments = |association, index, payload: &'static [u8]| Fragment {
            association,
            packet: 7,
            total: 2,
            index,
            address: (index == 0).then(|| target.clone()),
            bytes: Bytes::from_static(payload),
        };
        let mut reassembly = Reassembly::default();
        assert!(reassembly.insert(fragments(1, 1, b"end")).is_none());
        assert!(reassembly.insert(fragments(1, 1, b"duplicate")).is_none());
        assert!(reassembly.insert(fragments(2, 0, b"other")).is_none());
        let (destination, payload) = reassembly.insert(fragments(1, 0, b"begin-")).unwrap();
        assert_eq!(destination, target);
        assert_eq!(payload.as_ref(), b"begin-end");
        let (_, payload) = reassembly.insert(fragments(2, 1, b"-packet")).unwrap();
        assert_eq!(payload.as_ref(), b"other-packet");
    }
}
