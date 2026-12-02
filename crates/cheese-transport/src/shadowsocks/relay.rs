use std::{
    collections::{HashMap, hash_map::Entry},
    fmt, io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::{Buf, BytesMut};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::{Mutex as AsyncMutex, mpsc},
    task::JoinSet,
    time::{Instant, interval, timeout},
};

use crate::{
    inbound::{Datagram, DatagramSession, Handler},
    tcp::{self, ConnectError, ConnectRequest, Destination, Session},
};

use super::{
    crypto::{Block, Key, Method},
    invalid, xor,
};

/// A configured downstream Shadowsocks 2022 hop.
pub struct RelayDestination {
    /// Destination name exposed to routing as the authenticated user.
    pub name: Option<String>,
    /// Address of the next Shadowsocks server or identity relay.
    pub target: Destination,
    /// Base64 identity or user key of the next hop.
    pub password: String,
}

struct Hop {
    key: Key,
    name: Option<String>,
    target: Destination,
}

/// SIP023 relay that consumes one identity header and forwards the remaining ciphertext.
#[derive(Clone)]
pub struct Relay {
    key: Key,
    hops: Arc<HashMap<Block, Arc<Hop>>>,
}

impl fmt::Debug for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relay")
            .field("method", &self.key.method)
            .field("destinations", &self.hops.len())
            .finish_non_exhaustive()
    }
}

impl Relay {
    /// Builds a TCP and UDP identity relay using a Shadowsocks 2022 AES method.
    pub fn new(
        method: Method,
        password: &str,
        destinations: Vec<RelayDestination>,
    ) -> io::Result<Self> {
        if !method.identity() {
            return Err(invalid(
                "Shadowsocks relay requires a Shadowsocks 2022 AES method",
            ));
        }
        let key = Key::new(method, password)?;
        let mut hops = HashMap::new();
        for destination in destinations {
            let downstream = Key::new(method, &destination.password)?;
            if hops
                .insert(
                    downstream.hash(),
                    Arc::new(Hop {
                        key: downstream,
                        name: destination.name,
                        target: destination.target,
                    }),
                )
                .is_some()
            {
                return Err(invalid("duplicate Shadowsocks relay destination key"));
            }
        }
        if hops.is_empty() {
            return Err(invalid("Shadowsocks relay requires a destination"));
        }
        Ok(Self {
            key,
            hops: Arc::new(hops),
        })
    }

    /// Selects the next hop from the stream's first identity header and forwards ciphertext.
    pub async fn serve_stream(
        &self,
        mut stream: Session,
        peer: SocketAddr,
        handler: &impl Handler,
    ) -> io::Result<()> {
        let salt_len = self.key.method.key_len();
        let mut header = BytesMut::with_capacity(4096);
        // Keep the salt and following header together on the first downstream
        // write. A next-hop endpoint may check its identity and fixed header
        // with a single read.
        let minimum = salt_len + 16 + 16 + 11 + super::crypto::TAG;
        timeout(Duration::from_secs(10), async {
            while header.len() < minimum {
                if stream.read_buf(&mut header).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            Ok::<_, io::Error>(())
        })
        .await??;
        let identity = header[salt_len..salt_len + 16].try_into().unwrap();
        let hash = self.key.block(identity, Some(&header[..salt_len]), false);
        let hop = self
            .hops
            .get(&hash)
            .ok_or_else(|| invalid("unknown Shadowsocks relay identity"))?;
        header.copy_within(..salt_len, 16);
        header.advance(16);
        let mut downstream = match handler
            .connect_tcp(
                peer,
                ConnectRequest {
                    destination: hop.target.clone(),
                    auth_user: hop.name.clone(),
                },
            )
            .await
        {
            Ok(session) => session,
            Err(ConnectError::Dial(error)) => return Err(error),
            Err(_) => return Ok(()),
        };
        downstream.write_all(&header).await?;
        downstream.flush().await?;
        tcp::relay(&mut stream, &mut downstream).await
    }

    fn unwrap_packet(&self, packet: &mut [u8]) -> io::Result<(u64, Block, Arc<Hop>)> {
        let (headers, _) = packet
            .split_at_mut_checked(32)
            .ok_or_else(|| invalid("truncated Shadowsocks relay packet"))?;
        let (header, identity) = headers.split_at_mut(16);
        let header = self.key.block((&*header).try_into().unwrap(), None, false);
        let mut hash = self
            .key
            .block((&*identity).try_into().unwrap(), None, false);
        xor(&mut hash, &header);
        let hop = self
            .hops
            .get(&hash)
            .ok_or_else(|| invalid("unknown Shadowsocks relay identity"))?;
        identity.copy_from_slice(&hop.key.block(header, None, true));
        Ok((
            u64::from_be_bytes(header[..8].try_into().unwrap()),
            hash,
            hop.clone(),
        ))
    }

    /// Relays native UDP packets through the appropriate next hop until shutdown.
    pub async fn serve_udp(
        &self,
        socket: UdpSocket,
        handler: impl Handler + 'static,
        idle: Option<Duration>,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> io::Result<()> {
        let socket = Arc::new(socket);
        let handler = Arc::new(handler);
        let idle = idle.unwrap_or(super::packet::DEFAULT_IDLE);
        let mut sessions = HashMap::<(u64, Block), RelaySession>::new();
        let mut tasks = JoinSet::new();
        let mut sweep = interval(Duration::from_secs(1));
        let mut buffer = vec![0; 65_536];
        tokio::pin!(shutdown);
        loop {
            let (length, peer) = tokio::select! {
                _ = &mut shutdown => return Ok(()),
                _ = sweep.tick() => {
                    sessions.retain(|_, session| session.last.elapsed() < idle && !session.input.is_closed());
                    continue;
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
                result = socket.recv_from(&mut buffer) => result?,
            };
            let packet = &mut buffer[..length];
            let Ok((session, identity, hop)) = self.unwrap_packet(packet) else {
                continue;
            };
            let full = sessions.len() >= 4_096;
            let session = match sessions.entry((session, identity)) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) if !full => entry.insert(RelaySession::start(
                    socket.clone(),
                    handler.clone(),
                    &mut tasks,
                    hop.clone(),
                    peer,
                    idle,
                )),
                Entry::Vacant(_) => continue,
            };
            session.last = Instant::now();
            *session.peer.lock().unwrap() = peer;
            let _ = session.input.try_send(Datagram {
                source: session.origin,
                destination: hop.target.clone(),
                payload: packet[16..].to_vec(),
            });
        }
    }
}

struct RelaySession {
    peer: Arc<Mutex<SocketAddr>>,
    origin: SocketAddr,
    last: Instant,
    input: mpsc::Sender<Datagram>,
}

impl RelaySession {
    fn start(
        socket: Arc<UdpSocket>,
        handler: Arc<impl Handler + 'static>,
        tasks: &mut JoinSet<()>,
        hop: Arc<Hop>,
        peer: SocketAddr,
        idle: Duration,
    ) -> Self {
        let (input, output) = mpsc::channel(32);
        let session = Self {
            peer: Arc::new(Mutex::new(peer)),
            origin: peer,
            last: Instant::now(),
            input,
        };
        let association = RelayAssociation {
            socket,
            hop,
            idle,
            peer: session.peer.clone(),
            output: AsyncMutex::new(output),
        };
        tasks.spawn(async move {
            if let Err(error) = handler.relay_udp(association).await {
                tracing::debug!(%error, "Shadowsocks relay UDP association closed");
            }
        });
        session
    }
}

struct RelayAssociation {
    socket: Arc<UdpSocket>,
    hop: Arc<Hop>,
    peer: Arc<Mutex<SocketAddr>>,
    idle: Duration,
    output: AsyncMutex<mpsc::Receiver<Datagram>>,
}

impl DatagramSession for RelayAssociation {
    fn auth_user(&self) -> Option<&str> {
        self.hop.name.as_deref()
    }

    fn idle_timeout(&self) -> Option<Duration> {
        Some(self.idle)
    }

    async fn recv(&self) -> io::Result<Datagram> {
        self.output
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }

    async fn send(&self, _: SocketAddr, _: &Destination, packet: &[u8]) -> io::Result<()> {
        let peer = *self.peer.lock().unwrap();
        self.socket.send_to(packet, peer).await.map(|_| ())
    }
}
