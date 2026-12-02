use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    io,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use quinn::{Connection, Endpoint, crypto::rustls::QuicServerConfig};
use subtle::ConstantTimeEq;
use tokio::{
    io::join,
    sync::{Mutex, mpsc},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use crate::{
    inbound::{Datagram, DatagramSession, Handler},
    tcp::{self, ConnectRequest, Destination, Session},
};

use super::{
    Options, RelayMode, User, heartbeat, invalid,
    packet::{Packet, Reassembly, Sender},
    token,
    wire::{self, Event, Reader},
};

/// Authentication and transport settings for a TUIC inbound.
#[derive(Clone, Debug)]
pub struct ServerOptions {
    /// Accepted credentials and routing identities.
    pub users: Vec<User>,
    /// Maximum time between QUIC handshake and TUIC authentication.
    pub auth_timeout: Duration,
    /// Optional deadline for the QUIC handshake before TUIC authentication.
    pub handshake_timeout: Option<Duration>,
    /// Maximum inactivity of a UDP association.
    pub udp_timeout: Duration,
    /// QUIC and heartbeat settings.
    pub transport: Options,
}

/// A bound TUIC v5 QUIC endpoint.
pub struct Server {
    endpoint: Endpoint,
    options: Arc<ServerOptions>,
}

impl Server {
    /// Binds the UDP endpoint and configures TLS and QUIC.
    pub fn bind(
        address: SocketAddr,
        tls: cheese_tls::ServerConfig,
        options: ServerOptions,
    ) -> io::Result<Self> {
        Self::bind_with_options(address, tls, options, &Default::default())
    }

    /// Binds the TUIC endpoint using the shared listener socket settings.
    pub fn bind_with_options(
        address: SocketAddr,
        mut tls: cheese_tls::ServerConfig,
        options: ServerOptions,
        socket: &crate::socket::Options,
    ) -> io::Result<Self> {
        if options.transport.zero_rtt_handshake {
            tls.max_early_data_size = u32::MAX;
        }
        let crypto = QuicServerConfig::try_from(tls).map_err(invalid)?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(options.transport.transport()?);
        let endpoint = Endpoint::new(
            Default::default(),
            Some(config),
            socket.bind_std_udp(address)?,
            Arc::new(quinn::TokioRuntime),
        )?;
        Ok(Self {
            endpoint,
            options: Arc::new(options),
        })
    }

    /// Returns the actual bound UDP address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Accepts and routes authenticated connections until shutdown, then closes the endpoint.
    pub async fn serve_until(
        self,
        handler: impl Handler + 'static,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let handler = Arc::new(handler);
        let options = self.options;
        crate::quic::serve_until(
            self.endpoint,
            "tuic",
            Some(512),
            options.handshake_timeout.unwrap_or(wire::COMMAND_TIMEOUT),
            move |conn, _| {
                let options = options.clone();
                let handler = handler.clone();
                async move { serve_connection(conn, &options, handler).await }
            },
            shutdown,
        )
        .await;
        Ok(())
    }
}

async fn serve_connection(
    conn: Connection,
    options: &ServerOptions,
    handler: Arc<impl Handler + 'static>,
) -> io::Result<()> {
    let mut reader = Reader::default();
    let result = async {
        let (user, pending) = timeout(
            options.auth_timeout,
            authenticate(&conn, &mut reader, &options.users),
        )
        .await??;
        let mut packets = RelayTable::new(&conn, user, options.udp_timeout, handler.clone());
        tokio::try_join!(
            serve_tcp(&conn, user, options.udp_timeout, &handler),
            packets.serve(reader, pending),
            heartbeat(&conn, options.transport.heartbeat)
        )?;
        Ok(())
    }
    .await;
    conn.close(0u32.into(), b"");
    result
}

async fn authenticate<'a>(
    conn: &Connection,
    reader: &mut Reader,
    users: &'a [User],
) -> io::Result<(&'a str, VecDeque<Event>)> {
    let mut pending = VecDeque::new();
    loop {
        let event = reader.next(conn).await?;
        if let Event::Authenticate(wire) = event {
            let (uuid, offered) = wire.split_at(16);
            let user = users
                .iter()
                .find(|user| user.credential.uuid == uuid)
                .ok_or_else(|| invalid("TUIC authentication failed"))?;
            if !bool::from(token(conn, &user.credential)?.ct_eq(offered)) {
                return Err(invalid("TUIC authentication failed"));
            }
            return Ok((&user.name, pending));
        }
        // The client can send UDP concurrently with authentication.
        if pending.len() == 64 {
            return Err(invalid("too many TUIC commands before authentication"));
        }
        pending.push_back(event);
    }
}

async fn serve_tcp(
    conn: &Connection,
    user: &str,
    udp_timeout: Duration,
    handler: &Arc<impl Handler + 'static>,
) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            streams = conn.accept_bi(), if tasks.len() < 256 => {
                let (mut send, mut recv) = streams.map_err(io::Error::other)?;
                let peer = conn.remote_address();
                let user = (!user.is_empty()).then(|| user.to_owned());
                let handler = handler.clone();
                tasks.spawn(async move {
                    let target = timeout(wire::COMMAND_TIMEOUT, async {
                        if wire::read_command(&mut recv).await? != wire::CONNECT {
                            return Err(invalid("expected TUIC connect command"));
                        }
                        wire::read_address(&mut recv).await?.ok_or_else(|| invalid("missing TUIC target"))
                    }).await;
                    let Ok(Ok(destination)) = target else {
                        let _ = send.reset(0u32.into());
                        return;
                    };
                    if let Some(version) = crate::uot::Version::inbound(&destination) {
                        let stream = Session::from_stream(join(recv, send), peer);
                        if let Ok(inbound) = crate::uot::Inbound::accept(stream, version, peer, user, Some(udp_timeout)).await {
                            let _ = handler.relay_udp(inbound).await;
                        }
                    } else if let Ok(mut upstream) = handler.connect_tcp(peer, ConnectRequest { destination, auth_user: user }).await {
                        let _ = tcp::relay(&mut join(recv, send), &mut upstream).await;
                    } else {
                        let _ = send.reset(0u32.into());
                    }
                });
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

struct RelayTable<'a, H> {
    conn: &'a Connection,
    user: &'a str,
    idle: Duration,
    handler: Arc<H>,
    routes: HashMap<u16, Route>,
    tasks: JoinSet<u16>,
    native: Reassembly,
    reliable: Reassembly,
}

struct Route {
    mode: RelayMode,
    queue: mpsc::Sender<Packet>,
    closed: CancellationToken,
}

impl<'a, H: Handler + 'static> RelayTable<'a, H> {
    fn new(conn: &'a Connection, user: &'a str, idle: Duration, handler: Arc<H>) -> Self {
        Self {
            conn,
            user,
            idle,
            handler,
            routes: HashMap::new(),
            tasks: JoinSet::new(),
            native: Reassembly::default(),
            reliable: Reassembly::default(),
        }
    }

    async fn serve(&mut self, mut reader: Reader, mut pending: VecDeque<Event>) -> io::Result<()> {
        loop {
            let event = if let Some(event) = pending.pop_front() {
                event
            } else {
                tokio::select! {
                    event = reader.next(self.conn) => event?,
                    Some(finished) = self.tasks.join_next(), if !self.tasks.is_empty() => {
                        if let Ok(id) = finished
                            && self.routes.get(&id).is_some_and(|route| route.queue.is_closed())
                        {
                            self.remove(id);
                        }
                        continue;
                    }
                }
            };
            match event {
                Event::Authenticate(_) => return Err(invalid("duplicate TUIC authentication")),
                Event::Dissociate(id) => self.remove(id),
                Event::Packet(mode, fragment) => {
                    let id = fragment.association;
                    let fragments = match mode {
                        RelayMode::Native => &mut self.native,
                        RelayMode::Quic => &mut self.reliable,
                    };
                    if let Some(packet) = fragments.insert(fragment) {
                        self.deliver(id, mode, packet).await;
                    }
                }
            }
        }
    }

    fn remove(&mut self, id: u16) {
        if let Some(route) = self.routes.remove(&id) {
            route.closed.cancel();
        }
        self.native.remove_association(id);
        self.reliable.remove_association(id);
    }

    async fn deliver(&mut self, id: u16, mode: RelayMode, packet: Packet) {
        if self
            .routes
            .get(&id)
            .is_none_or(|route| route.queue.is_closed())
        {
            if self.routes.len() >= 256 && !self.routes.contains_key(&id) {
                return;
            }
            let (queue, receive) = mpsc::channel(32);
            let closed = CancellationToken::new();
            self.routes.insert(
                id,
                Route {
                    mode,
                    queue,
                    closed: closed.clone(),
                },
            );
            let session = Relay {
                conn: self.conn.clone(),
                user: self.user.to_owned(),
                idle: self.idle,
                sender: Sender::new(id, mode),
                receive: Mutex::new(receive),
                closed,
            };
            let handler = self.handler.clone();
            self.tasks.spawn(async move {
                let _ = handler.relay_udp(session).await;
                id
            });
        }
        let route = &self.routes[&id];
        if route.mode != mode {
            return;
        }
        if mode == RelayMode::Quic {
            let _ = route.queue.send(packet).await;
        } else {
            let _ = route.queue.try_send(packet);
        }
    }
}

struct Relay {
    conn: Connection,
    user: String,
    idle: Duration,
    sender: Sender,
    receive: Mutex<mpsc::Receiver<Packet>>,
    closed: CancellationToken,
}

impl DatagramSession for Relay {
    fn auth_user(&self) -> Option<&str> {
        (!self.user.is_empty()).then_some(&self.user)
    }

    async fn recv(&self) -> io::Result<Datagram> {
        let next = async { self.receive.lock().await.recv().await };
        let packet = tokio::select! {
            biased;
            () = self.closed.cancelled() => None,
            packet = timeout(self.idle, next) => packet?,
        };
        let (destination, data) = packet.ok_or(io::ErrorKind::BrokenPipe)?;
        Ok(Datagram {
            source: self.conn.remote_address(),
            destination,
            payload: data.to_vec(),
        })
    }

    async fn send(
        &self,
        _client: SocketAddr,
        source: &Destination,
        payload: &[u8],
    ) -> io::Result<()> {
        tokio::select! {
            biased;
            () = self.closed.cancelled() => Err(io::ErrorKind::BrokenPipe.into()),
            result = self.sender.send(&self.conn, source, payload) => result,
        }
    }
}
