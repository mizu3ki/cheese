use std::{
    ffi::CString,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use cheese_cronet::{Engine, QuicOptions, UdpCarrier};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    runtime::Handle,
    sync::Mutex,
};
use url::Host;

use super::padding;
use crate::{
    auth::Credentials,
    http::basic,
    stream::{self, DialOptions, Open, StreamDialer},
    tcp::{self, Destination, Session},
    udp::{DatagramDialer, DatagramPath},
    uot,
};

/// Carrier used between the client and its NaiveProxy server.
#[derive(Clone)]
pub enum Carrier {
    /// HTTP/2 over the selected Cheese stream path.
    Http2(Arc<dyn StreamDialer>),
    /// HTTP/3 over the selected Cheese datagram path.
    Http3(Arc<dyn DatagramDialer>, QuicOptions),
}

/// A NaiveProxy outbound.
pub struct Client {
    lower: Carrier,
    server: Destination,
    host: String,
    url: CString,
    authorization: CString,
    roots: Option<Arc<[u8]>>,
    tls_timeout: Option<Duration>,
    udp_over_tcp: Option<uot::Version>,
    pool: Mutex<Option<Pool>>,
}

struct Pool {
    revision: Option<u64>,
    socket_timeout: Duration,
    engine: Arc<Engine>,
}

impl Client {
    /// Configures a Naive proxy reached through the supplied Cheese carrier.
    pub fn new(
        lower: Carrier,
        server: Destination,
        server_name: Option<&str>,
        credentials: &Credentials,
        roots: Option<Vec<u8>>,
        tls_timeout: Option<Duration>,
    ) -> io::Result<Self> {
        let peer = match &server {
            Destination::Ip(address) => match address.ip() {
                std::net::IpAddr::V4(ip) => ip.to_string(),
                std::net::IpAddr::V6(ip) => format!("[{ip}]"),
            },
            Destination::Domain(host, _) => host.to_owned(),
        };
        let name = server_name.unwrap_or(&peer);
        let host = match name.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => Host::Ipv6(ip),
            Err(_) => Host::parse(name).map_err(io::Error::other)?,
        };
        let url =
            CString::new(format!("https://{host}:{}/", port(&server))).map_err(io::Error::other)?;
        let authorization = CString::new(basic::authorization(credentials)?.as_bytes())
            .map_err(io::Error::other)?;
        Ok(Self {
            lower,
            server,
            host: host.to_string().trim_matches(['[', ']']).to_owned(),
            url,
            authorization,
            roots: roots.map(Arc::from),
            tls_timeout,
            udp_over_tcp: None,
            pool: Mutex::new(None),
        })
    }

    /// Enables forwarding application datagrams through Naive's UDP-over-TCP streams.
    pub fn with_udp_over_tcp(mut self, version: Option<uot::Version>) -> Self {
        self.udp_over_tcp = version;
        self
    }

    async fn engine(&self, opts: DialOptions) -> io::Result<Arc<Engine>> {
        let revision = stream::route_revision();
        let mut pool = self.pool.lock().await;
        if let Some(pool) = pool.as_ref()
            && pool.revision == revision
            && pool.socket_timeout == opts.socket_timeout
        {
            return Ok(pool.engine.clone());
        }
        let runtime = Handle::current();
        let lower = self.lower.clone();
        let server = self.server.clone();
        let host = self.host.clone();
        let roots = self.roots.clone();
        let engine = tokio::task::spawn_blocking(move || match lower {
            Carrier::Http2(lower) => {
                Engine::start(&host, port(&server), roots.as_deref(), move || {
                    let connected = connect_carrier(lower.as_ref(), &server, opts);
                    runtime.block_on(on_route(revision, connected))
                })
            }
            Carrier::Http3(lower, quic) => {
                Engine::start_quic(&host, port(&server), roots.as_deref(), quic, move || {
                    let connected = connect_datagram(lower.as_ref(), &server, opts);
                    runtime.block_on(on_route(revision, connected))
                })
            }
        })
        .await
        .map_err(io::Error::other)??;
        *pool = Some(Pool {
            revision,
            socket_timeout: opts.socket_timeout,
            engine: engine.clone(),
        });
        Ok(engine)
    }
}

impl StreamDialer for Client {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let engine = self.engine(opts).await?;
            let authority = match target {
                Destination::Ip(address) => address.to_string(),
                Destination::Domain(host, port) => format!("{host}:{port}"),
            };
            let uri = authority
                .parse::<hyper::http::uri::Authority>()
                .map_err(io::Error::other)?;
            if uri
                .port_u16()
                .is_none_or(|port| port == 0 && uot::Version::inbound(target).is_none())
                || matches!(target, Destination::Domain(host, _) if uri.host() != host)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid Naive CONNECT target",
                ));
            }
            let authority = CString::new(authority).map_err(io::Error::other)?;
            let padding = CString::new(padding::header(16, 32)).expect("ASCII padding");
            let mut headers = vec![
                (c"-connect-authority", authority.as_c_str()),
                (c"proxy-authorization", self.authorization.as_c_str()),
                (c"Padding", padding.as_c_str()),
            ];
            if matches!(self.lower, Carrier::Http3(..)) {
                headers.push((c"-force-quic", c"true"));
            }
            let mut tunnel = engine.connect(&self.url, &headers)?;
            let budget = opts
                .socket_timeout
                .saturating_add(self.tls_timeout.unwrap_or(opts.handshake_timeout));
            let reply = tokio::time::timeout(budget, tunnel.reply()).await??;
            if reply.status != 200 {
                let kind = match reply.status {
                    401 | 403 | 407 => io::ErrorKind::PermissionDenied,
                    504 => io::ErrorKind::TimedOut,
                    _ => io::ErrorKind::ConnectionRefused,
                };
                return Err(io::Error::new(
                    kind,
                    format!("Naive CONNECT returned status {}", reply.status),
                ));
            }
            Ok(Session::from_stream(
                padding::Padded::new(tunnel, reply.padding),
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            ))
        })
    }
}

impl DatagramDialer for Client {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, DatagramPath> {
        Box::pin(async move {
            let version = self.udp_over_tcp.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Naive outbound UDP-over-TCP is disabled",
                )
            })?;
            uot::open(self, target, opts, version).await
        })
    }
}

async fn on_route<T>(revision: Option<u64>, future: impl Future<Output = T>) -> T {
    match revision {
        Some(revision) => stream::with_route_revision(revision, future).await,
        None => future.await,
    }
}

async fn connect_carrier(
    lower: &dyn StreamDialer,
    server: &Destination,
    opts: DialOptions,
) -> io::Result<std::net::TcpStream> {
    let mut upstream = lower.open_stream(server, opts).await?;
    // Cronet accepts a native socket, while a Cheese detour can be any byte stream.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let native = TcpStream::connect(listener.local_addr()?).await?;
    let local = native.local_addr()?;
    let mut relay = loop {
        let (socket, peer) = listener.accept().await?;
        if peer == local {
            break socket;
        }
    };
    native.set_nodelay(true)?;
    relay.set_nodelay(true)?;
    let native = native.into_std()?;
    tokio::spawn(async move {
        if let Err(error) = tcp::relay(&mut relay, &mut upstream).await {
            tracing::debug!(%error, "Naive carrier ended");
        }
    });
    Ok(native)
}

async fn connect_datagram(
    lower: &dyn DatagramDialer,
    server: &Destination,
    opts: DialOptions,
) -> io::Result<UdpCarrier> {
    let path = lower.open_datagram(server, opts).await?.connect().await?;
    let native = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    native.connect(relay.local_addr()?).await?;
    relay.connect(native.local_addr()?).await?;
    let socket = native.into_std()?;
    let task = tokio::spawn(async move {
        let result = tokio::select! {
            result = send_datagrams(&relay, &path) => result,
            result = receive_datagrams(&relay, &path) => result,
        };
        if let Err(error) = result {
            tracing::debug!(%error, "Naive UDP carrier ended");
        }
    });
    Ok(UdpCarrier {
        socket,
        relay: task.abort_handle(),
    })
}

async fn send_datagrams(relay: &UdpSocket, path: &crate::udp::Session) -> io::Result<()> {
    let mut packet = vec![0; 65536];
    loop {
        let count = relay.recv(&mut packet).await?;
        path.send(&packet[..count]).await?;
    }
}

async fn receive_datagrams(relay: &UdpSocket, path: &crate::udp::Session) -> io::Result<()> {
    let mut packet = vec![0; 65536];
    loop {
        let count = path.recv(&mut packet).await?;
        relay.send(&packet[..count]).await?;
    }
}

fn port(destination: &Destination) -> u16 {
    match destination {
        Destination::Ip(address) => address.port(),
        Destination::Domain(_, port) => *port,
    }
}
