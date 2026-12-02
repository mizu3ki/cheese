use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    time::{Duration, Instant},
};

use tokio::sync::mpsc;

use super::{Frame, Protocol, frame, icmp, rewrite};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Flow {
    protocol: Protocol,
    local: SocketAddr,
    remote: SocketAddr,
}

struct Entry {
    flow: Flow,
    original_remote: SocketAddr,
    reply: mpsc::Sender<Vec<u8>>,
    used: Instant,
}

#[derive(Default)]
pub(super) struct Flows {
    forward: HashMap<(Flow, SocketAddr), u16>,
    reverse: HashMap<Flow, Entry>,
    next: u16,
}

pub(super) struct Reply {
    pub(super) client: SocketAddr,
    pub(super) remote: SocketAddr,
    pub(super) sink: mpsc::Sender<Vec<u8>>,
}

impl Flows {
    pub(super) fn remember(
        &mut self,
        frame: &Frame,
        guest: IpAddr,
        target: SocketAddr,
        reply: mpsc::Sender<Vec<u8>>,
        ports: RangeInclusive<u16>,
    ) -> io::Result<SocketAddr> {
        let flow = Flow {
            protocol: frame.protocol,
            local: frame.endpoints.source,
            remote: target,
        };
        let original = (flow, frame.endpoints.destination);
        if let Some(port) = self.forward.get(&original) {
            let translated = SocketAddr::new(guest, *port);
            if let Some(entry) = self.reverse.get_mut(&Flow {
                local: translated,
                ..flow
            }) {
                entry.used = Instant::now();
                entry.reply = reply;
                return Ok(translated);
            }
        }
        if self.reverse.len() >= ports.clone().count().min(4096) {
            self.reverse.retain(|_, entry| {
                let keep =
                    entry.used.elapsed() < Duration::from_secs(300) && !entry.reply.is_closed();
                if !keep {
                    self.forward.remove(&(entry.flow, entry.original_remote));
                }
                keep
            });
        }
        if self.reverse.len() >= 4096 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "bridge flow capacity exceeded",
            ));
        }
        let start = *ports.start();
        let end = *ports.end();
        let (translated, key) = (0..ports.count())
            .find_map(|_| {
                self.next = if self.next < start || self.next >= end {
                    start
                } else {
                    self.next + 1
                };
                let translated = SocketAddr::new(guest, self.next);
                let key = Flow {
                    local: translated,
                    ..flow
                };
                (!self.reverse.contains_key(&key)).then_some((translated, key))
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "no available bridge translation port",
                )
            })?;
        self.forward.insert(original, translated.port());
        self.reverse.insert(
            key,
            Entry {
                flow,
                original_remote: original.1,
                reply,
                used: Instant::now(),
            },
        );
        Ok(translated)
    }

    pub(super) fn find_reply(&mut self, frame: &Frame) -> Option<Reply> {
        self.find(Flow {
            protocol: frame.protocol,
            local: frame.endpoints.destination,
            remote: frame.endpoints.source,
        })
    }

    fn find(&mut self, key: Flow) -> Option<Reply> {
        let entry = self.reverse.get_mut(&key)?;
        if entry.reply.is_closed() || entry.used.elapsed() >= Duration::from_secs(300) {
            return None;
        }
        entry.used = Instant::now();
        Some(Reply {
            client: entry.flow.local,
            remote: entry.original_remote,
            sink: entry.reply.clone(),
        })
    }

    pub(super) fn translate_reply(
        &mut self,
        bytes: &mut [u8],
    ) -> io::Result<Option<mpsc::Sender<Vec<u8>>>> {
        if let Some(error) = icmp::ErrorPacket::parse(bytes) {
            let quote = error.quote();
            if quote.reply {
                return Ok(None);
            }
            let reply = self.find(Flow {
                protocol: quote.protocol,
                local: quote.endpoints.source,
                remote: quote.endpoints.destination,
            });
            return Ok(reply.map(|reply| {
                let source = if error.source == quote.endpoints.destination.ip() {
                    reply.remote.ip()
                } else {
                    error.source
                };
                error.translate(bytes, reply.client, reply.remote, source);
                reply.sink
            }));
        }
        if let Some(frame) = frame(bytes)
            && (frame.reply || matches!(frame.protocol, Protocol::Tcp | Protocol::Udp))
            && let Some(reply) = self.find_reply(&frame)
        {
            rewrite(bytes, &frame, reply.client, false)?;
            if reply.remote != frame.endpoints.source {
                rewrite(bytes, &frame, reply.remote, true)?;
            }
            return Ok(Some(reply.sink));
        }
        Ok(None)
    }
    pub(super) fn forward_error(
        &mut self,
        error: &icmp::ErrorPacket,
        bytes: &[u8],
        guest: IpAddr,
        target: SocketAddr,
    ) -> Option<Vec<u8>> {
        let quote = error.quote();
        if !quote.reply && matches!(quote.protocol, Protocol::Icmp4 | Protocol::Icmp6) {
            return None;
        }
        let original = (
            Flow {
                protocol: quote.protocol,
                local: quote.endpoints.destination,
                remote: target,
            },
            quote.endpoints.source,
        );
        let port = *self.forward.get(&original)?;
        let local = SocketAddr::new(guest, port);
        self.find(Flow {
            local,
            ..original.0
        })?;
        let mut packet = bytes.to_vec();
        error.translate(&mut packet, target, local, local.ip());
        Some(packet)
    }
}
