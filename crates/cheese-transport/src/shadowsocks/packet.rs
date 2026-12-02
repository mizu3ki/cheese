use std::{
    collections::{HashMap, hash_map::Entry},
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::{Buf, Bytes};
use tokio::{
    io::AsyncReadExt,
    net::UdpSocket,
    sync::{Mutex as AsyncMutex, mpsc},
    task::JoinSet,
    time::{Instant, interval},
};

use super::{
    ClientKeys, Clock, Identity, REPLAY_LIFETIME, SaltCache, Server,
    crypto::{Block, Key, Method},
    invalid, legacy, random, random_array, xor,
};
use crate::{
    address::{encode_address, read_address},
    inbound::{Datagram, DatagramSession, Handler},
    stream::Open,
    tcp::Destination,
    udp::{self, Association},
};

const MAX_PACKET: usize = 65_507;
const MAX_SESSIONS: usize = 4_096;
const SESSION_QUEUE: usize = 32;
pub(super) const DEFAULT_IDLE: Duration = Duration::from_secs(300);

#[derive(Clone, Copy)]
struct PacketId {
    session: u64,
    packet: u64,
}

impl PacketId {
    fn encode(self) -> Block {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&self.session.to_be_bytes());
        bytes[8..].copy_from_slice(&self.packet.to_be_bytes());
        bytes
    }

    fn decode(bytes: Block) -> Self {
        Self {
            session: u64::from_be_bytes(bytes[..8].try_into().unwrap()),
            packet: u64::from_be_bytes(bytes[8..].try_into().unwrap()),
        }
    }
}

struct Sender {
    id: u64,
    next: AtomicU64,
}

impl Sender {
    fn new() -> io::Result<Self> {
        Ok(Self {
            id: u64::from_ne_bytes(random_array()?),
            next: AtomicU64::new(0),
        })
    }

    fn next(&self) -> io::Result<PacketId> {
        let packet = self
            .next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |num| {
                num.checked_add(1)
            })
            .map_err(|_| io::Error::other("Shadowsocks UDP packet counter exhausted"))?;
        Ok(PacketId {
            session: self.id,
            packet,
        })
    }
}

#[derive(Default)]
struct PacketWindow {
    highest: u64,
    seen: [u64; 16],
}

impl PacketWindow {
    const SIZE: u64 = 1024;

    fn insert(&mut self, packet: u64) -> bool {
        if self.highest.saturating_sub(packet) >= Self::SIZE {
            return false;
        }
        if packet > self.highest {
            if packet - self.highest >= Self::SIZE {
                self.seen.fill(0);
            } else {
                for expired in self.highest + 1..=packet {
                    let (slot, mask) = Self::bit(expired);
                    self.seen[slot] &= !mask;
                }
            }
            self.highest = packet;
        }
        let (slot, mask) = Self::bit(packet);
        let fresh = self.seen[slot] & mask == 0;
        self.seen[slot] |= mask;
        fresh
    }

    fn bit(packet: u64) -> (usize, u64) {
        (((packet % Self::SIZE) / 64) as usize, 1 << (packet % 64))
    }
}

struct Message<'a> {
    target: &'a Destination,
    data: &'a [u8],
    id: Option<PacketId>,
    response_to: Option<u64>,
}

fn encode(key: &Key, chain: &[Key], message: Message<'_>, clock: &Clock) -> io::Result<Vec<u8>> {
    if message.data.len() > MAX_PACKET {
        return Err(invalid("Shadowsocks UDP packet is too large"));
    }
    if let Some(iv_len) = key.method.legacy_iv_len() {
        let mut payload = Vec::new();
        encode_address(&mut payload, message.target)?;
        payload.extend(message.data);
        if payload.len() + iv_len > MAX_PACKET {
            return Err(invalid("Shadowsocks UDP packet is too large"));
        }
        return legacy::encode_packet(key, iv_len, payload);
    }
    let mut packet = Vec::with_capacity(message.data.len() + 96);
    let method = key.method;
    let mut nonce = [0; 24];
    let mut body = Vec::new();
    let cipher = if let Some(id) = message.id {
        let block = id.encode();
        let cipher = if method.identity() {
            let first = chain.first().unwrap_or(key);
            packet.extend(first.block(block, None, true));
            for pair in chain.windows(2) {
                let mut identity = pair[1].hash();
                xor(&mut identity, &block);
                packet.extend(pair[0].block(identity, None, true));
            }
            nonce[..12].copy_from_slice(&block[4..]);
            key.cipher(&block[..8])?
        } else {
            nonce = random_array()?;
            packet.extend(nonce);
            body.extend(block);
            key.xchacha_packet()?
        };
        body.extend(clock.header(message.response_to.is_some())?);
        if let Some(client_id) = message.response_to {
            body.extend(client_id.to_be_bytes());
        }
        body.extend(0u16.to_be_bytes()); // No UDP padding.
        Some(cipher)
    } else if method != Method::None {
        packet.extend(random(method.key_len())?);
        Some(key.cipher(&packet)?)
    } else {
        None
    };
    encode_address(&mut body, message.target)?;
    body.extend(message.data);
    if let Some(cipher) = cipher {
        let tag = cipher.seal(&nonce, &mut body)?;
        body.extend(tag);
    }
    packet.extend(body);
    if packet.len() > MAX_PACKET {
        return Err(invalid("Shadowsocks UDP packet is too large"));
    }
    Ok(packet)
}

enum Receiving<'a> {
    Client(&'a Key, u64),
    Server(&'a Server),
}

impl Receiving<'_> {
    fn key(&self) -> &Key {
        match self {
            Self::Client(key, _) => key,
            Self::Server(server) => &server.key,
        }
    }
}

struct Decoded {
    target: Destination,
    data: Bytes,
    identity: Identity,
    id: Option<PacketId>,
    salt: Vec<u8>,
}

async fn decode(packet: &mut [u8], receiver: Receiving<'_>, clock: &Clock) -> io::Result<Decoded> {
    let (identity, id, mut body, salt) = if receiver.key().method.modern() {
        let (identity, id, body) = open_modern(packet, &receiver)?;
        let body = verify_header(body, &receiver, clock).await?;
        (identity, Some(id), body, Vec::new())
    } else {
        let (identity, body, salt) = open_classic(packet, &receiver)?;
        (identity, None, body, salt)
    };
    let atyp = body.read_u8().await?;
    let target = read_address(&mut body, atyp).await?;
    Ok(Decoded {
        target,
        data: Bytes::copy_from_slice(body),
        identity,
        id,
        salt,
    })
}

fn open_modern<'a>(
    packet: &'a mut [u8],
    receiver: &Receiving<'_>,
) -> io::Result<(Identity, PacketId, &'a [u8])> {
    let key = receiver.key();
    if !key.method.identity() {
        let (nonce, encrypted) = packet.split_at_mut_checked(24).ok_or_else(truncated)?;
        let body = key
            .xchacha_packet()?
            .open((&*nonce).try_into().unwrap(), encrypted)?;
        let (id, body) = body.split_at_checked(16).ok_or_else(truncated)?;
        return Ok((
            Identity {
                key: key.clone(),
                name: None,
            },
            PacketId::decode(id.try_into().unwrap()),
            body,
        ));
    }
    let (header, mut encrypted) = packet.split_at_mut_checked(16).ok_or_else(truncated)?;
    let separate = key.block((&*header).try_into().unwrap(), None, false);
    let identity = match receiver {
        Receiving::Server(server) if server.has_identity_headers() => {
            let (header, rest) = encrypted.split_at_mut_checked(16).ok_or_else(truncated)?;
            encrypted = rest;
            server.identify(header, None, Some(&separate))?
        }
        _ => Identity {
            key: key.clone(),
            name: None,
        },
    };
    let mut nonce = [0; 24];
    nonce[..12].copy_from_slice(&separate[4..]);
    let body = identity
        .key
        .cipher(&separate[..8])?
        .open(&nonce, encrypted)?;
    Ok((identity, PacketId::decode(separate), body))
}

fn open_classic<'a>(
    packet: &'a mut [u8],
    receiver: &Receiving<'_>,
) -> io::Result<(Identity, &'a [u8], Vec<u8>)> {
    let key = receiver.key();
    let identity = Identity {
        key: key.clone(),
        name: None,
    };
    if key.method == Method::None {
        return Ok((identity, packet, Vec::new()));
    }
    if let Some(iv_len) = key.method.legacy_iv_len() {
        return Ok((
            identity,
            legacy::open_packet(key, iv_len, packet)?,
            Vec::new(),
        ));
    }
    let (salt, encrypted) = packet
        .split_at_mut_checked(key.method.key_len())
        .ok_or_else(truncated)?;
    if let Receiving::Server(server) = receiver
        && !server.users.is_empty()
    {
        let (identity, plaintext) = server.classic_user(|key| {
            let mut body = encrypted.to_vec();
            let len = key.cipher(salt)?.open(&[0; 24], &mut body)?.len();
            body.truncate(len);
            Ok(body)
        })?;
        let body = &mut encrypted[..plaintext.len()];
        body.copy_from_slice(&plaintext);
        return Ok((identity, body, salt.to_vec()));
    }
    let body = key.cipher(salt)?.open(&[0; 24], encrypted)?;
    Ok((identity, body, salt.to_vec()))
}

async fn verify_header<'a>(
    mut body: &'a [u8],
    receiver: &Receiving<'_>,
    clock: &Clock,
) -> io::Result<&'a [u8]> {
    let expected = match receiver {
        Receiving::Client(_, id) => Some(*id),
        Receiving::Server(_) => None,
    };
    clock.check_header(body, expected.is_some())?;
    body.advance(9);
    if let Some(client_id) = expected
        && body.read_u64().await? != client_id
    {
        return Err(invalid(
            "Shadowsocks UDP response does not match client session",
        ));
    }
    let padding = usize::from(body.read_u16().await?);
    body.get(padding..).ok_or_else(truncated)
}

fn truncated() -> io::Error {
    invalid("truncated Shadowsocks UDP packet")
}

pub(super) struct ClientSession {
    carrier: udp::Session,
    keys: ClientKeys,
    clock: Clock,
    sender: Sender,
    receivers: Mutex<HashMap<u64, (Instant, PacketWindow)>>,
}

impl ClientSession {
    pub(super) fn new(carrier: udp::Session, keys: ClientKeys, clock: Clock) -> io::Result<Self> {
        Ok(Self {
            carrier,
            keys,
            clock,
            sender: Sender::new()?,
            receivers: Mutex::default(),
        })
    }

    fn fresh(&self, response: &Decoded) -> bool {
        if let Some(id) = response.id {
            if id.session == self.sender.id {
                return false;
            }
            let mut sessions = self.receivers.lock().unwrap();
            let now = Instant::now();
            sessions.retain(|_, (last, _)| now.duration_since(*last) < REPLAY_LIFETIME);
            if sessions.len() >= 8 && !sessions.contains_key(&id.session) {
                return false;
            }
            let (last, window) = sessions
                .entry(id.session)
                .or_insert_with(|| (now, PacketWindow::default()));
            if !window.insert(id.packet) {
                return false;
            }
            *last = now;
        }
        response.salt.is_empty()
            || self
                .keys
                .salts
                .lock()
                .unwrap()
                .insert(&response.salt, self.keys.key().method)
                .is_ok()
    }
}

impl Association for ClientSession {
    fn supports_multiple_targets(&self) -> bool {
        true
    }
    fn send_to<'a>(&'a self, target: &'a Destination, data: &'a [u8]) -> Open<'a, ()> {
        Box::pin(async move {
            let key = self.keys.key();
            let id = key
                .method
                .modern()
                .then(|| self.sender.next())
                .transpose()?;
            let message = Message {
                target,
                data,
                id,
                response_to: None,
            };
            let packet = encode(key, &self.keys.keys, message, &self.clock)?;
            if !key.method.modern()
                && key.method != Method::None
                && key.method.legacy_iv_len().is_none()
            {
                self.keys
                    .salts
                    .lock()
                    .unwrap()
                    .insert(&packet[..key.method.key_len()], key.method)?;
            }
            self.carrier.send(&packet).await
        })
    }

    fn recv_packet(&self) -> Open<'_, (Destination, Bytes)> {
        Box::pin(async move {
            let mut packet = vec![0; MAX_PACKET + 1];
            loop {
                let n = self.carrier.recv(&mut packet).await?;
                if n > MAX_PACKET {
                    continue;
                }
                let receiver = Receiving::Client(self.keys.key(), self.sender.id);
                if let Ok(response) = decode(&mut packet[..n], receiver, &self.clock).await
                    && self.fresh(&response)
                {
                    return Ok((response.target, response.data));
                }
            }
        })
    }
}

#[derive(Hash, PartialEq, Eq)]
enum SessionKey {
    Peer(SocketAddr, Block),
    Client(u64, Block),
}

struct EntryState {
    origin: SocketAddr,
    reply: Arc<Reply>,
    window: PacketWindow,
    last: Instant,
    tx: Option<mpsc::Sender<Datagram>>,
}

struct Reply {
    socket: Arc<UdpSocket>,
    peer: Mutex<SocketAddr>,
    sender: Sender,
    client: Option<u64>,
    identity: Identity,
    clock: Clock,
    salts: Arc<Mutex<SaltCache>>,
}

struct InboundSession {
    rx: AsyncMutex<mpsc::Receiver<Datagram>>,
    reply: Arc<Reply>,
    idle: Duration,
}

impl DatagramSession for InboundSession {
    fn auth_user(&self) -> Option<&str> {
        self.reply.identity.name.as_deref()
    }

    fn idle_timeout(&self) -> Option<Duration> {
        Some(self.idle)
    }

    async fn recv(&self) -> io::Result<Datagram> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }

    async fn send(&self, _: SocketAddr, source: &Destination, data: &[u8]) -> io::Result<()> {
        let reply = &self.reply;
        let key = &reply.identity.key;
        let id = reply.client.map(|_| reply.sender.next()).transpose()?;
        let message = Message {
            target: source,
            data,
            id,
            response_to: reply.client,
        };
        let packet = encode(key, &[], message, &reply.clock)?;
        if !key.method.modern() && key.method != Method::None {
            reply
                .salts
                .lock()
                .unwrap()
                .insert(&packet[..key.method.key_len()], key.method)?;
        }
        let peer = *reply.peer.lock().unwrap();
        reply.socket.send_to(&packet, peer).await?;
        Ok(())
    }
}

pub(super) async fn serve(
    server: &Server,
    socket: UdpSocket,
    handler: impl Handler + 'static,
    idle: Option<Duration>,
    shutdown: impl std::future::Future<Output = ()>,
) -> io::Result<()> {
    let idle = idle.unwrap_or(DEFAULT_IDLE);
    let retention = if server.key.method.modern() {
        idle.max(REPLAY_LIFETIME)
    } else {
        idle
    };
    let socket = Arc::new(socket);
    let handler = Arc::new(handler);
    let mut sessions = HashMap::<SessionKey, EntryState>::new();
    let mut tasks = JoinSet::new();
    let mut sweep = interval(Duration::from_secs(1));
    let mut buffer = vec![0; MAX_PACKET + 1];
    tokio::pin!(shutdown);
    loop {
        let (size, peer) = tokio::select! {
            _ = &mut shutdown => return Ok(()),
            _ = sweep.tick() => {
                let now = Instant::now();
                sessions.retain(|_, session| now.duration_since(session.last) < retention);
                continue;
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            packet = socket.recv_from(&mut buffer) => packet?,
        };
        if size > MAX_PACKET {
            continue;
        }
        let Ok(packet) = decode(
            &mut buffer[..size],
            Receiving::Server(server),
            &server.clock,
        )
        .await
        else {
            continue;
        };
        if !packet.salt.is_empty()
            && server
                .salts
                .lock()
                .unwrap()
                .insert(&packet.salt, server.key.method)
                .is_err()
        {
            continue;
        }
        let hash = packet.identity.key.hash();
        let key = match packet.id {
            Some(id) => SessionKey::Client(id.session, hash),
            None => SessionKey::Peer(peer, hash),
        };
        let full = sessions.len() >= MAX_SESSIONS;
        let state = match sessions.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) if !full => {
                let state =
                    EntryState::new(server, socket.clone(), peer, packet.id, packet.identity)?;
                entry.insert(state)
            }
            Entry::Vacant(_) => continue,
        };
        if let Some(id) = packet.id
            && !state.window.insert(id.packet)
        {
            continue;
        }
        state.forward(&handler, &mut tasks, idle, peer, packet.target, packet.data);
    }
}

impl EntryState {
    fn new(
        server: &Server,
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        id: Option<PacketId>,
        identity: Identity,
    ) -> io::Result<Self> {
        Ok(Self {
            origin: peer,
            reply: Arc::new(Reply {
                socket,
                peer: Mutex::new(peer),
                sender: distinct_sender(id)?,
                client: id.map(|id| id.session),
                identity,
                clock: server.clock.clone(),
                salts: server.salts.clone(),
            }),
            window: PacketWindow::default(),
            last: Instant::now(),
            tx: None,
        })
    }

    fn forward(
        &mut self,
        handler: &Arc<impl Handler + 'static>,
        tasks: &mut JoinSet<()>,
        idle: Duration,
        peer: SocketAddr,
        target: Destination,
        data: Bytes,
    ) {
        *self.reply.peer.lock().unwrap() = peer;
        self.last = Instant::now();
        if self.tx.as_ref().is_none_or(mpsc::Sender::is_closed) {
            let (tx, rx) = mpsc::channel(SESSION_QUEUE);
            let association = InboundSession {
                rx: AsyncMutex::new(rx),
                reply: self.reply.clone(),
                idle,
            };
            let handler = handler.clone();
            tasks.spawn(async move {
                if let Err(error) = handler.relay_udp(association).await {
                    tracing::debug!(%error, "Shadowsocks UDP association closed");
                }
            });
            self.tx = Some(tx);
        }
        // The flow key keeps the original client address while Reply follows
        // updates from authenticated packets after NAT rebinding.
        let datagram = Datagram {
            source: self.origin,
            destination: target,
            payload: data.to_vec(),
        };
        let _ = self.tx.as_ref().unwrap().try_send(datagram);
    }
}

fn distinct_sender(client: Option<PacketId>) -> io::Result<Sender> {
    loop {
        let sender = Sender::new()?;
        if client.is_none_or(|client| client.session != sender.id) {
            return Ok(sender);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_window_accepts_reordering_and_rejects_stale_ids() {
        let mut window = PacketWindow::default();
        assert!(window.insert(0));
        assert!(window.insert(2));
        assert!(window.insert(1));
        assert!(!window.insert(1));
        assert!(window.insert(1024));
        assert!(!window.insert(0));
        assert!(!window.insert(1));
        assert!(window.insert(2048));
        assert!(window.insert(1025));
        assert!(!window.insert(1024));
        assert!(window.insert(u64::MAX));
        assert!(!window.insert(u64::MAX));
        assert!(window.insert(u64::MAX - 1));
    }

    #[tokio::test]
    async fn modern_udp_reply_requires_the_matching_client_session() {
        let method = Method::Aes128Gcm2022;
        let key = Key::new(method, "MDEyMzQ1Njc4OWFiY2RlZg==").unwrap();
        let clock = Clock::default();
        let target = Destination::Ip(([127, 0, 0, 1], 443).into());
        let message = Message {
            target: &target,
            data: b"payload",
            id: Some(PacketId {
                session: 15,
                packet: 0,
            }),
            response_to: Some(12),
        };
        let packet = encode(&key, &[], message, &clock).unwrap();
        let decoded = decode(&mut packet.clone(), Receiving::Client(&key, 12), &clock)
            .await
            .unwrap();
        assert_eq!(decoded.target, target);
        assert_eq!(decoded.data, b"payload".as_slice());
        let other_session = decode(&mut packet.clone(), Receiving::Client(&key, 13), &clock).await;
        assert!(other_session.is_err());
        let server = Server::new(method, "MDEyMzQ1Njc4OWFiY2RlZg==", Vec::new()).unwrap();
        let reflected = decode(&mut packet.clone(), Receiving::Server(&server), &clock).await;
        assert!(reflected.is_err());
    }
}
