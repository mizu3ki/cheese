use std::{
    collections::HashMap,
    io,
    sync::atomic::{AtomicU16, Ordering},
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use quinn::Connection;

use crate::tcp::Destination;

use super::{invalid, wire};

const MAX_UDP_PACKET: usize = u16::MAX as usize - 8;
const MAX_PARTIAL: usize = 64;
const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct Packet {
    pub destination: Destination,
    pub payload: Bytes,
}

pub(super) async fn send(
    conn: &Connection,
    session: u32,
    sequence: &AtomicU16,
    target: &Destination,
    data: &[u8],
) -> io::Result<()> {
    send_with(
        conn.max_datagram_size(),
        session,
        sequence,
        target,
        data,
        |bytes| async move {
            conn.send_datagram_wait(bytes)
                .await
                .map_err(io::Error::other)
        },
    )
    .await
}

pub(super) async fn send_with<F: Future<Output = io::Result<()>>>(
    max_datagram_size: Option<usize>,
    session: u32,
    sequence: &AtomicU16,
    target: &Destination,
    data: &[u8],
    mut send: impl FnMut(Bytes) -> F,
) -> io::Result<()> {
    let address = wire::address(target);
    if data.len() > MAX_UDP_PACKET || address.len() > wire::MAX_ADDRESS {
        return Err(invalid("Hysteria 2 datagram exceeds its size limit"));
    }
    let mut field = BytesMut::new();
    wire::put_field(&mut field, address.as_bytes());
    let capacity = max_datagram_size
        .and_then(|max| max.checked_sub(8 + field.len()))
        .filter(|&max| max != 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "Hysteria 2 QUIC datagram unavailable",
            )
        })?;
    let count = u8::try_from(data.len().max(1).div_ceil(capacity))
        .map_err(|_| invalid("Hysteria 2 datagram needs too many fragments"))?;
    let id = if count == 1 {
        0
    } else {
        sequence.fetch_add(1, Ordering::Relaxed)
    };
    for fragment in 0..count {
        let start = usize::from(fragment) * capacity;
        let payload = &data[start..data.len().min(start + capacity)];
        let mut bytes = BytesMut::with_capacity(8 + field.len() + payload.len());
        wire::packet_header(&mut bytes, session, id, fragment, count);
        bytes.extend_from_slice(&field);
        bytes.extend_from_slice(payload);
        send(bytes.freeze()).await?;
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct Reassembly {
    pending: HashMap<(u32, u16), Partial>,
}

struct Partial {
    created: Instant,
    destination: Destination,
    len: usize,
    remaining: u8,
    fragments: Vec<Option<Bytes>>,
}

impl Reassembly {
    pub fn accept(&mut self, bytes: Bytes) -> Option<(u32, Packet)> {
        let mut cursor = bytes.as_ref();
        let (session, packet, index, count) = wire::take_packet_header(&mut cursor)?;
        let len = wire::get_varint(&mut cursor)?;
        if len > wire::MAX_ADDRESS || index >= count {
            return None;
        }
        let (address, payload) = cursor.split_at_checked(len)?;
        let destination = wire::target(address).ok()?;
        let payload = bytes.slice_ref(payload);
        if count == 1 {
            return Some((
                session,
                Packet {
                    destination,
                    payload,
                },
            ));
        }
        self.fragment((session, packet), index, count, destination, payload)
            .map(|packet| (session, packet))
    }

    fn fragment(
        &mut self,
        key: (u32, u16),
        index: u8,
        count: u8,
        destination: Destination,
        payload: Bytes,
    ) -> Option<Packet> {
        self.pending
            .retain(|_, partial| partial.created.elapsed() < FRAGMENT_TIMEOUT);
        if self.pending.len() >= MAX_PARTIAL && !self.pending.contains_key(&key) {
            return None;
        }
        let partial = self.pending.entry(key).or_insert_with(|| Partial {
            created: Instant::now(),
            destination: destination.clone(),
            len: 0,
            remaining: count,
            fragments: vec![None; count.into()],
        });
        if partial.fragments.len() != usize::from(count) || partial.destination != destination {
            return None;
        }
        let slot = &mut partial.fragments[usize::from(index)];
        if slot.is_some() {
            return None;
        }
        partial.len += payload.len();
        if partial.len > MAX_UDP_PACKET {
            self.pending.remove(&key);
            return None;
        }
        *slot = Some(payload);
        partial.remaining -= 1;
        if partial.remaining != 0 {
            return None;
        }
        let partial = self.pending.remove(&key)?;
        let mut payload = BytesMut::with_capacity(partial.len);
        for fragment in partial.fragments.into_iter().flatten() {
            payload.extend_from_slice(&fragment);
        }
        Some(Packet {
            destination: partial.destination,
            payload: payload.freeze(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment(session: u32, index: u8, address: &[u8], payload: &[u8]) -> Bytes {
        let mut msg = BytesMut::new();
        wire::packet_header(&mut msg, session, 37, index, 2);
        wire::put_field(&mut msg, address);
        msg.extend_from_slice(payload);
        msg.freeze()
    }

    #[test]
    fn reassembles_out_of_order_without_mixing_sessions_or_targets() {
        let mut state = Reassembly::default();
        let first = fragment(1, 0, b"[2001:db8::1]:53", b"hello ");
        let second = fragment(1, 1, b"[2001:db8::1]:53", b"world");
        assert!(state.accept(second.clone()).is_none());
        assert!(state.accept(second).is_none());
        assert!(
            state
                .accept(fragment(2, 0, b"[2001:db8::1]:53", b"other session"))
                .is_none()
        );
        assert!(
            state
                .accept(fragment(1, 0, b"example.test:53", b"other target"))
                .is_none()
        );
        let (id, result) = state.accept(first).unwrap();
        assert_eq!(id, 1);
        assert_eq!(
            result.destination,
            Destination::Ip("[2001:db8::1]:53".parse().unwrap())
        );
        assert_eq!(result.payload, b"hello world".as_slice());
    }
}
