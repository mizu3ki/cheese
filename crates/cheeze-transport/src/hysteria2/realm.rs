use std::{io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use hyper::Method;
use quinn::{AsyncUdpSocket, Runtime, TokioRuntime};
use tokio::{
    net::UdpSocket,
    task::JoinSet,
    time::{interval, timeout},
};

use crate::{
    stream::{DialOptions, StreamDialer},
    tcp::Destination,
    udp::{DatagramDialer, DatagramPath},
};

mod control;
mod server;
mod wire;

use control::Control;
pub(super) use server::Server;
use wire::{ACK, Challenge, HELLO, Keys};

/// Options for discovering a Hysteria 2 peer via an existing Realm service.
#[derive(Clone)]
pub struct Options {
    /// Rendezvous HTTP or HTTPS endpoint.
    pub url: url::Url,
    /// Realm registration and connection token.
    pub token: String,
    /// Rendezvous identifier shared by both Hysteria 2 endpoints.
    pub id: String,
    /// Servers used to discover the public UDP address.
    pub stun_servers: Vec<Destination>,
    /// Select IPv4, IPv6, or both when unset.
    pub ip_version: Option<u8>,
    /// Optional HTTPS trust roots for the rendezvous endpoint.
    pub certificate_path: Option<PathBuf>,
    /// Optional automatic IPv4 gateway mapping.
    pub port_mapping: Option<PortMappingOptions>,
}

/// Options for discovering and maintaining an external UDP port mapping.
#[derive(Clone, Copy, Debug)]
pub struct PortMappingOptions {
    /// How long to wait for the initial mapping attempt before using STUN addresses.
    pub timeout: Duration,
    /// Requested lease duration at the gateway.
    pub lifetime: Duration,
}

impl PortMappingOptions {
    pub(super) fn start(self, local: SocketAddr) -> Option<port_control_client::PortMapping> {
        use port_control_client::{Config, Method, PortMapping, Protocol};
        let port = std::num::NonZeroU16::new(local.port())?;
        let config = Config::new(Protocol::Udp, port)
            .methods([Method::Upnp, Method::NatPmp])
            .description("cheeze-box Hysteria 2")
            .lifetime(self.lifetime);
        Some(PortMapping::start(config))
    }
}

pub(super) async fn add_mapping(
    addresses: &mut Vec<SocketAddr>,
    mapping: Option<&port_control_client::PortMapping>,
    wait: Option<Duration>,
) {
    let Some(mapping) = mapping else { return };
    if let Some(wait) = wait {
        let mut signal = mapping.watch();
        let _ = timeout(wait, signal.wait_for(Option::is_some)).await;
    }
    if let Some(mapping) = mapping.mapping() {
        let external = mapping.external.into();
        if !addresses.contains(&external) {
            addresses.push(external);
        }
    }
}

pub(super) type Rendezvous = (
    Arc<dyn AsyncUdpSocket>,
    SocketAddr,
    Option<port_control_client::PortMapping>,
);

struct Candidate {
    v4: bool,
    socket: UdpSocket,
    mapping: Option<port_control_client::PortMapping>,
}

impl std::fmt::Debug for Options {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RealmOptions")
            .field("id", &self.id)
            .field("ip_version", &self.ip_version)
            .finish_non_exhaustive()
    }
}

pub(super) struct Client {
    options: Options,
    control: Control,
}

impl Client {
    pub(super) fn new(options: Options, stream: Arc<dyn StreamDialer>) -> io::Result<Self> {
        let control = Control::new(&options, stream)?;
        Ok(Self { options, control })
    }

    pub(super) async fn connect(
        &self,
        lower: &dyn DatagramDialer,
        opts: DialOptions,
    ) -> io::Result<Rendezvous> {
        let groups = resolve(&self.options, lower, opts).await?;
        let (sockets, addresses) = self.discover(groups).await?;
        let request = Challenge::new(addresses)?;
        let response: Challenge = self
            .control
            .json(Method::POST, "/connect", &self.options.token, &request)
            .await?;
        if response.addresses.len() > 128 {
            return Err(invalid("Realm response has too many candidates"));
        }
        race_punch(sockets, response).await
    }

    async fn discover(&self, groups: Vec<Group>) -> io::Result<(Vec<Candidate>, Vec<SocketAddr>)> {
        let mut discovery = JoinSet::new();
        for group in groups {
            let mapping = self.options.port_mapping;
            discovery.spawn(async move {
                let address = group.servers[0];
                let socket = group
                    .socket
                    .bind_udp_to(group.socket.source_address(address), address)?;
                let mapping_options = mapping.filter(|_| address.is_ipv4());
                let mapping =
                    mapping_options.and_then(|options| options.start(socket.local_addr().ok()?));
                let mut addresses = discover(&socket, &group.servers, None)
                    .await
                    .unwrap_or_default();
                add_mapping(
                    &mut addresses,
                    mapping.as_ref(),
                    mapping_options.map(|options| options.timeout),
                )
                .await;
                Ok::<_, io::Error>((
                    Candidate {
                        v4: address.is_ipv4(),
                        socket,
                        mapping,
                    },
                    addresses,
                ))
            });
        }
        let mut sockets = Vec::new();
        let mut addresses = Vec::new();
        while let Some(result) = discovery.join_next().await {
            match result.map_err(io::Error::other)? {
                Ok((socket, found)) => {
                    sockets.push(socket);
                    addresses.extend(found);
                }
                Err(error) => tracing::debug!(%error, "Realm STUN family unavailable"),
            }
        }
        if addresses.is_empty() {
            return Err(invalid("Realm has no STUN-discovered addresses"));
        }
        Ok((sockets, addresses))
    }
}

struct Group {
    servers: Vec<SocketAddr>,
    socket: Arc<crate::socket::Options>,
}

async fn resolve(
    options: &Options,
    lower: &dyn DatagramDialer,
    opts: DialOptions,
) -> io::Result<Vec<Group>> {
    let mut groups: Vec<Group> = Vec::new();
    for server in &options.stun_servers {
        let (found, socket) = match lower.open_datagram(server, opts).await? {
            DatagramPath::Direct(found) => (found, Arc::default()),
            DatagramPath::DirectWith(found, socket) => (found, socket),
            DatagramPath::Proxy(..) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Realm requires direct UDP sockets",
                ));
            }
        };
        for address in found
            .into_iter()
            .filter(|address| permits(options, *address))
        {
            if let Some(group) = groups
                .iter_mut()
                .find(|group| group.servers[0].is_ipv4() == address.is_ipv4())
            {
                if !group.servers.contains(&address) {
                    group.servers.push(address);
                }
            } else {
                groups.push(Group {
                    servers: vec![address],
                    socket: socket.clone(),
                });
            }
        }
    }
    Ok(groups)
}

fn permits(options: &Options, address: SocketAddr) -> bool {
    !address.ip().is_unspecified()
        && !address.ip().is_multicast()
        && options
            .ip_version
            .is_none_or(|version| address.is_ipv4() == (version == 4))
}

async fn race_punch(sockets: Vec<Candidate>, response: Challenge) -> io::Result<Rendezvous> {
    let keys = response.keys()?;
    let mut attempts = JoinSet::new();
    for Candidate {
        v4,
        socket,
        mapping,
    } in sockets
    {
        let peers = response
            .addresses
            .iter()
            .copied()
            .filter(|peer| {
                peer.is_ipv4() == v4
                    && peer.port() != 0
                    && !peer.ip().is_unspecified()
                    && !peer.ip().is_multicast()
            })
            .collect::<Vec<_>>();
        if !peers.is_empty() {
            attempts.spawn(async move {
                let peer = timeout(Duration::from_secs(5), punch(&socket, &peers, keys)).await??;
                let socket = TokioRuntime.wrap_udp_socket(socket.into_std()?)?;
                Ok::<_, io::Error>((socket, peer, mapping))
            });
        }
    }
    let mut last = invalid("Realm peer has no supported address");
    while let Some(result) = attempts.join_next().await {
        match result.map_err(io::Error::other)? {
            Ok(pair) => return Ok(pair),
            Err(error) => last = error,
        }
    }
    Err(last)
}

async fn punch(socket: &UdpSocket, peers: &[SocketAddr], keys: Keys) -> io::Result<SocketAddr> {
    let mut repeat = interval(Duration::from_millis(200));
    let mut data = [0; 1060];
    loop {
        tokio::select! {
            _ = repeat.tick() => send_hellos(socket, peers, keys).await?,
            incoming = socket.recv_from(&mut data) => {
                let (size, peer) = incoming?;
                if let Some(kind) = keys.decode(&data[..size]) {
                    if kind == HELLO {
                        socket.send_to(&keys.build(ACK)?, peer).await?;
                    }
                    return Ok(peer);
                }
            }
        }
    }
}

async fn send_hellos(socket: &UdpSocket, peers: &[SocketAddr], keys: Keys) -> io::Result<()> {
    let hello = keys.build(HELLO)?;
    for peer in peers {
        let _ = socket.send_to(&hello, peer).await;
    }
    Ok(())
}

async fn discover(
    socket: &UdpSocket,
    targets: &[SocketAddr],
    mut demux: Option<&mut tokio::sync::mpsc::Receiver<Vec<u8>>>,
) -> io::Result<Vec<SocketAddr>> {
    let requests = targets
        .iter()
        .map(|address| wire::stun_request().map(|(request, token)| (*address, request, token)))
        .collect::<io::Result<Vec<_>>>()?;
    let mut results = Vec::new();
    let mut repeat = interval(Duration::from_millis(250));
    let mut data = [0; 1500];
    let mut attempts = 0;
    loop {
        tokio::select! {
            _ = repeat.tick() => {
                if attempts == 5 || (!results.is_empty() && attempts >= 2) { break; }
                for (peer, query, _) in &requests { let _ = socket.send_to(query, peer).await; }
                attempts += 1;
            }
            response = async {
                match demux.as_deref_mut() {
                    Some(input) => input.recv().await.ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof)),
                    None => socket.recv_from(&mut data).await.map(|(size, _)| data[..size].to_vec()),
                }
            } => {
                let packet = response?;
                if let Some(result) = requests.iter().find_map(|(_, _, token)| wire::stun_address(&packet, token))
                    && !results.contains(&result)
                {
                    results.push(result);
                }
            }
        }
    }
    if results.is_empty() {
        Err(invalid("STUN servers did not return a mapped address"))
    } else {
        Ok(results)
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
