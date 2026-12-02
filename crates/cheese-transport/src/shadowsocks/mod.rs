//! Shadowsocks TCP and UDP proxying using the AEAD and Shadowsocks 2022 wire formats.

mod crypto;
mod legacy;
mod packet;
pub mod plugin;
mod relay;
mod stream;

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt, io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cheese_tls::TimeProvider;
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout},
};

use crate::{
    inbound::Handler,
    multiplex,
    stream::{DialOptions, Open, StreamDialer},
    tcp::{self, ConnectError, ConnectRequest, Destination, Session},
    udp::{DatagramDialer, DatagramPath},
    uot,
};

pub use crypto::Method;
use crypto::{Block, Key};
pub use relay::{Relay, RelayDestination};

/// Password or identity key chain used by an outbound Shadowsocks client.
#[derive(Clone)]
pub struct ClientKeys {
    keys: Arc<[Key]>,
    salts: Arc<Mutex<SaltCache>>,
}

impl ClientKeys {
    /// Parses a classic password, a Shadowsocks 2022 PSK, or a SIP023 key chain.
    pub fn new(method: Method, password: &str) -> io::Result<Self> {
        let keys = if method.identity() {
            password
                .split(':')
                .map(|key| Key::new(method, key))
                .collect::<io::Result<_>>()?
        } else {
            vec![Key::new(method, password)?]
        };
        Ok(Self {
            keys: keys.into(),
            salts: Arc::default(),
        })
    }

    fn key(&self) -> &Key {
        self.keys.last().unwrap()
    }
}

impl fmt::Debug for ClientKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientKeys")
            .field("method", &self.key().method)
            .finish_non_exhaustive()
    }
}

/// Authenticated client credentials and replay state shared by TCP and UDP listeners.
#[derive(Clone)]
pub struct Server {
    key: Key,
    users: Arc<HashMap<Block, Identity>>,
    salts: Arc<Mutex<SaltCache>>,
    clock: Clock,
}

#[derive(Clone)]
struct Identity {
    key: Key,
    name: Option<String>,
}

impl Server {
    /// Validates a single-user secret or named credentials for an AEAD listener.
    /// A multi-user Shadowsocks 2022 AES listener uses `password` as its identity PSK.
    pub fn new(method: Method, password: &str, users: Vec<(String, String)>) -> io::Result<Self> {
        if method.legacy_iv_len().is_some() {
            return Err(invalid("legacy Shadowsocks methods are outbound-only"));
        }
        if !users.is_empty() && matches!(method, Method::None | Method::ChaCha20_2022) {
            return Err(invalid(
                "Shadowsocks method does not support multiple users",
            ));
        }
        let key = if users.is_empty() || method.modern() {
            Key::new(method, password)?
        } else {
            // A classic multi-user service authenticates each user's own password.
            Key::new(method, &users[0].1)?
        };
        let mut identities = HashMap::new();
        let mut names = HashSet::new();
        for (name, password) in users {
            if name.is_empty() || !names.insert(name.clone()) {
                return Err(invalid("empty or duplicate Shadowsocks username"));
            }
            let user = Key::new(method, &password)?;
            let hash = user.hash();
            if (method.modern() && hash == key.hash())
                || identities
                    .insert(
                        hash,
                        Identity {
                            key: user,
                            name: Some(name),
                        },
                    )
                    .is_some()
            {
                return Err(invalid("duplicate Shadowsocks user key"));
            }
        }
        Ok(Self {
            key,
            users: Arc::new(identities),
            salts: Arc::default(),
            clock: Clock::default(),
        })
    }

    /// Uses the engine's time source to verify and generate Shadowsocks 2022 timestamps.
    #[must_use]
    pub fn with_clock(mut self, clock: Option<Arc<dyn TimeProvider>>) -> Self {
        self.clock = Clock(clock);
        self
    }

    fn single_user(&self) -> Identity {
        Identity {
            key: self.key.clone(),
            name: None,
        }
    }

    fn has_identity_headers(&self) -> bool {
        self.key.method.identity() && !self.users.is_empty()
    }

    fn identify(
        &self,
        identity_header: &[u8],
        salt: Option<&[u8]>,
        separate_header: Option<&Block>,
    ) -> io::Result<Identity> {
        if !self.has_identity_headers() {
            return Ok(self.single_user());
        }
        let bytes = identity_header
            .try_into()
            .map_err(|_| invalid("missing Shadowsocks identity header"))?;
        let mut identity = self.key.block(bytes, salt, false);
        if let Some(header) = separate_header {
            xor(&mut identity, header);
        }
        self.users
            .get(&identity)
            .cloned()
            .ok_or_else(|| invalid("unknown Shadowsocks user"))
    }

    fn classic_user<T>(
        &self,
        mut authenticate: impl FnMut(&Key) -> io::Result<T>,
    ) -> io::Result<(Identity, T)> {
        if self.users.is_empty() {
            return Ok((self.single_user(), authenticate(&self.key)?));
        }
        self.users
            .values()
            .find_map(|user| {
                authenticate(&user.key)
                    .ok()
                    .map(|value| (user.clone(), value))
            })
            .ok_or_else(|| invalid("unknown Shadowsocks user"))
    }

    /// Accepts and routes a stream, including enabled sing-mux and UDP-over-TCP traffic.
    pub async fn serve_stream(
        &self,
        carrier: Session,
        peer: SocketAddr,
        handler: &(impl Handler + Clone + 'static),
        idle: Option<Duration>,
        multiplexer: Option<cheese_multiplex::Options>,
    ) -> io::Result<()> {
        let mut carrier = carrier;
        if multiplexer.is_some_and(|options| options.brutal.is_some()) {
            carrier.retain_tcp_control()?;
        }
        let (mut stream, target, user) = stream::accept(carrier, self).await?;
        if multiplex::is_target(&target) {
            let options =
                multiplexer.ok_or_else(|| invalid("Shadowsocks multiplex is disabled"))?;
            return multiplex::serve(stream, peer, user, handler.clone(), options).await;
        }
        if let Some(version) = uot::Version::inbound(&target) {
            return handler
                .relay_udp(uot::Inbound::accept(stream, version, peer, user, idle).await?)
                .await;
        }
        let mut remote = match handler
            .connect_tcp(
                peer,
                ConnectRequest {
                    destination: target,
                    auth_user: user,
                },
            )
            .await
        {
            Ok(stream) => stream,
            Err(ConnectError::Dial(error)) => return Err(error),
            Err(_) => return Ok(()),
        };
        tcp::relay(&mut stream, &mut remote).await
    }

    /// Relays native UDP on a bound socket until the supplied shutdown signal resolves.
    pub async fn serve_udp(
        &self,
        socket: UdpSocket,
        handler: impl Handler + 'static,
        idle: Option<Duration>,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> io::Result<()> {
        packet::serve(self, socket, handler, idle, shutdown).await
    }
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("method", &self.key.method)
            .field("users", &self.users.len())
            .finish_non_exhaustive()
    }
}

/// Inbound Shadowsocks protocol mode.
#[derive(Clone, Debug)]
pub enum Inbound {
    /// Terminates and authenticates Shadowsocks traffic.
    Server(Server),
    /// Routes encrypted traffic based on a SIP023 identity header.
    Relay(Relay),
}

impl Inbound {
    /// Applies a custom clock to endpoints that verify Shadowsocks 2022 timestamps.
    #[must_use]
    pub fn with_clock(self, clock: Option<Arc<dyn TimeProvider>>) -> Self {
        match self {
            Self::Server(server) => Self::Server(server.with_clock(clock)),
            relay => relay,
        }
    }

    /// Routes a TCP connection using the configured endpoint or relay.
    pub async fn serve_stream(
        &self,
        carrier: Session,
        peer: SocketAddr,
        handler: &(impl Handler + Clone + 'static),
        idle: Option<Duration>,
        multiplexer: Option<cheese_multiplex::Options>,
    ) -> io::Result<()> {
        match self {
            Self::Server(server) => {
                server
                    .serve_stream(carrier, peer, handler, idle, multiplexer)
                    .await
            }
            Self::Relay(relay) => relay.serve_stream(carrier, peer, handler).await,
        }
    }

    /// Routes UDP datagrams on the bound socket until shutdown.
    pub async fn serve_udp(
        &self,
        socket: UdpSocket,
        handler: impl Handler + 'static,
        idle: Option<Duration>,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> io::Result<()> {
        match self {
            Self::Server(server) => server.serve_udp(socket, handler, idle, shutdown).await,
            Self::Relay(relay) => relay.serve_udp(socket, handler, idle, shutdown).await,
        }
    }
}

/// Shadowsocks outbound over composable TCP and UDP carriers.
pub struct Client {
    /// Address of the Shadowsocks server.
    pub server: Destination,
    /// Shared secret or identity key chain.
    pub keys: ClientKeys,
    /// Carrier used for TCP and optional UDP-over-TCP.
    pub tcp: Option<Arc<dyn StreamDialer>>,
    /// Carrier used for native UDP.
    pub udp: Option<Arc<dyn DatagramDialer>>,
    /// Version of the optional sing-box UDP-over-TCP extension.
    pub udp_over_tcp: Option<uot::Version>,
    /// Optional clock for Shadowsocks 2022 timestamps.
    pub clock: Option<Arc<dyn TimeProvider>>,
}

impl multiplex::Proxy for Client {
    fn connect_mux<'a>(
        &'a self,
        target: &'a Destination,
        options: DialOptions,
        brutal: bool,
    ) -> Open<'a> {
        Box::pin(async move {
            let tcp = self
                .tcp
                .as_ref()
                .ok_or_else(|| invalid("Shadowsocks TCP is disabled"))?;
            let mut carrier = tcp.open_stream(&self.server, options).await?;
            if brutal {
                carrier.retain_tcp_control()?;
            }
            let clock = Clock(self.clock.clone());
            timeout(
                options.handshake_timeout,
                stream::connect(carrier, &self.keys, target, clock),
            )
            .await?
        })
    }
}

impl StreamDialer for Client {
    fn open_stream<'a>(&'a self, target: &'a Destination, options: DialOptions) -> Open<'a> {
        multiplex::Proxy::connect_mux(self, target, options, false)
    }
}

impl DatagramDialer for Client {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        options: DialOptions,
    ) -> Open<'a, DatagramPath> {
        Box::pin(async move {
            if let Some(version) = self.udp_over_tcp {
                return uot::open(self, target, options, version).await;
            }
            let udp = self
                .udp
                .as_ref()
                .ok_or_else(|| invalid("Shadowsocks UDP is disabled"))?;
            let carrier = udp
                .open_datagram(&self.server, options)
                .await?
                .connect()
                .await?;
            let association =
                packet::ClientSession::new(carrier, self.keys.clone(), Clock(self.clock.clone()))?;
            Ok(DatagramPath::Proxy(Box::new(association), target.clone()))
        })
    }
}

// The timestamp occupies whole seconds, so retain entries through the final second.
const REPLAY_LIFETIME: Duration = Duration::from_secs(61);

#[derive(Default)]
struct SaltCache {
    salts: HashSet<Arc<[u8]>>,
    expiry: VecDeque<(Instant, Arc<[u8]>)>,
}

impl SaltCache {
    fn insert(&mut self, salt: &[u8], method: Method) -> io::Result<()> {
        let now = Instant::now();
        while self.expiry.front().is_some_and(|(expiry, _)| *expiry < now) {
            self.evict();
        }
        if self.salts.contains(salt) {
            return Err(invalid("replayed Shadowsocks salt"));
        }
        if self.salts.len() >= 262_144 {
            if method.modern() {
                return Err(io::Error::other("Shadowsocks salt cache is full"));
            }
            // Classic AEAD has no expiration timestamp. Use the available
            // replay history without imposing a packet rate limit.
            self.evict();
        }
        let salt = Arc::from(salt);
        self.salts.insert(Arc::clone(&salt));
        self.expiry.push_back((now + REPLAY_LIFETIME, salt));
        Ok(())
    }

    fn evict(&mut self) {
        if let Some((_, expired)) = self.expiry.pop_front() {
            self.salts.remove(&expired);
        }
    }
}

#[derive(Clone, Default)]
struct Clock(Option<Arc<dyn TimeProvider>>);

impl Clock {
    fn seconds(&self) -> io::Result<u64> {
        if let Some(clock) = &self.0 {
            return clock
                .current_time()
                .map(|time| time.as_secs())
                .ok_or_else(|| io::Error::other("Shadowsocks clock unavailable"));
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|time| time.as_secs())
            .map_err(io::Error::other)
    }

    fn header(&self, response: bool) -> io::Result<Vec<u8>> {
        let mut header = vec![u8::from(response)];
        header.extend(self.seconds()?.to_be_bytes());
        Ok(header)
    }

    fn check_header(&self, bytes: &[u8], response: bool) -> io::Result<()> {
        if bytes.first() != Some(&u8::from(response)) {
            return Err(invalid("invalid Shadowsocks 2022 message type"));
        }
        let timestamp = bytes
            .get(1..9)
            .ok_or_else(|| invalid("missing Shadowsocks 2022 timestamp"))?;
        if self
            .seconds()?
            .abs_diff(u64::from_be_bytes(timestamp.try_into().unwrap()))
            > 30
        {
            return Err(invalid("expired Shadowsocks 2022 timestamp"));
        }
        Ok(())
    }
}

fn xor(destination: &mut Block, source: &Block) {
    for (a, b) in destination.iter_mut().zip(source) {
        *a ^= *b;
    }
}

fn random(length: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; length];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

fn random_array<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
