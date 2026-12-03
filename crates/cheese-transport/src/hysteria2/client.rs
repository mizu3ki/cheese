use std::{
    collections::HashMap,
    future::poll_fn,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use hyper::{Request, header::HeaderValue};
use quinn::{ClientFlight, Connection, Endpoint, EndpointConfig, crypto::rustls::QuicClientConfig};
use quinn_proto::{ConnectionIdGenerator, RandomConnectionIdGenerator};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex as AsyncMutex, mpsc},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use crate::{
    quic::ClientPath,
    stream::{DialOptions, Open, StreamDialer},
    tcp::{Destination, Session},
    udp,
    udp::DatagramDialer,
};

use super::{
    ALPN, AUTH, AUTH_OK, AUTH_URL, BANDWIDTH, Bandwidth, Obfuscation, PortHopping, QuicOptions,
    UDP, chrome_parrot, invalid, packet, wire,
};

/// Settings for authenticating and reaching a Hysteria 2 server over QUIC.
pub struct ClientOptions {
    /// TLS configuration for QUIC. The client sets its ALPN to HTTP/3.
    pub tls: cheese_tls::ClientConfig,
    /// TLS server name used for the QUIC handshake.
    pub server_name: String,
    /// Optional deadline for the QUIC handshake.
    pub handshake_timeout: Option<Duration>,
    /// Password sent in the HTTP/3 authentication request.
    pub password: String,
    /// Local bandwidth parameters for congestion negotiation.
    pub bandwidth: Bandwidth,
    /// QUIC connection and transport limits.
    pub quic: QuicOptions,
    /// Use the Chrome QUIC handshake for this client.
    pub chrome_parrot: bool,
    /// Optional packet obfuscation, which must match the server settings.
    pub obfs: Option<Obfuscation>,
    /// Optional rotation of the server's UDP destination port.
    pub hopping: Option<PortHopping>,
}

/// A Hysteria 2 dialer for TCP streams and, when supported by the server, UDP.
/// Logical streams and UDP associations share an authenticated QUIC connection.
/// The client opens a fresh link when the cached connection has closed.
pub struct Client {
    server: Destination,
    lower: Arc<dyn DatagramDialer>,
    config: quinn::ClientConfig,
    ipv6_config: Option<quinn::ClientConfig>,
    endpoint_config: EndpointConfig,
    server_name: String,
    handshake_timeout: Option<Duration>,
    password: HeaderValue,
    bandwidth: Bandwidth,
    obfs: Option<Obfuscation>,
    hopping: Option<PortHopping>,
    link: AsyncMutex<Option<Arc<Link>>>,
    realm: Option<super::realm::Client>,
}

type SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type UdpChannels = Arc<Mutex<HashMap<u32, mpsc::Sender<packet::Packet>>>>;

enum Carrier {
    Path(udp::DatagramPath),
    Connected(Connected),
}

struct Connected {
    endpoint: Endpoint,
    conn: Connection,
    flight: Option<ClientFlight>,
}

struct Link {
    revision: u64,
    endpoint: Endpoint,
    conn: Connection,
    _h3: SendRequest,
    driver: JoinHandle<()>,
    receiver: JoinHandle<()>,
    udp_supported: bool,
    sessions: UdpChannels,
    next_session: AtomicU32,
    _realm_mapping: Option<port_control_client::PortMapping>,
}

impl Client {
    /// Builds a dialer that reaches the proxy through `lower`. The first request
    /// establishes and authenticates QUIC. Construction checks the TLS settings,
    /// QUIC options, and whether the password can be encoded as an HTTP header.
    pub fn new(
        server: Destination,
        lower: Arc<dyn DatagramDialer>,
        options: ClientOptions,
    ) -> io::Result<Self> {
        let ClientOptions {
            mut tls,
            server_name,
            handshake_timeout,
            password,
            bandwidth,
            quic,
            chrome_parrot,
            obfs,
            hopping,
        } = options;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        if chrome_parrot {
            cheese_tls::configure_chrome_quic(&mut tls);
        }
        let mut config =
            quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).map_err(invalid)?));
        let mut endpoint_config = EndpointConfig::default();
        let ipv6_config = if chrome_parrot {
            endpoint_config.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(0)));
            endpoint_config
                .max_udp_payload_size(1472)
                .map_err(invalid)?;
            config.initial_dst_cid_provider(Arc::new(|| {
                RandomConnectionIdGenerator::new(8).generate_cid()
            }));
            let mut ipv6 = config.clone();
            config.transport_config(Arc::new(chrome_parrot::transport(&quic, false)?));
            ipv6.transport_config(Arc::new(chrome_parrot::transport(&quic, true)?));
            Some(ipv6)
        } else {
            config.transport_config(Arc::new(quic.transport()?));
            None
        };
        let mut password = HeaderValue::from_str(&password).map_err(invalid)?;
        password.set_sensitive(true);
        Ok(Self {
            server,
            lower,
            config,
            ipv6_config,
            endpoint_config,
            server_name,
            handshake_timeout,
            password,
            bandwidth,
            obfs,
            hopping,
            link: AsyncMutex::new(None),
            realm: None,
        })
    }
}

impl Client {
    /// Uses a Realm rendezvous service to obtain the server's QUIC address.
    pub fn with_realm(
        mut self,
        options: super::RealmOptions,
        control: Arc<dyn StreamDialer>,
    ) -> io::Result<Self> {
        self.realm = Some(super::realm::Client::new(options, control)?);
        Ok(self)
    }

    async fn realm_link(
        &self,
        realm: &super::realm::Client,
        opts: DialOptions,
    ) -> io::Result<Arc<Link>> {
        let mut slot = timeout(opts.handshake_timeout, self.link.lock()).await?;
        if let Some(link) = slot.as_ref().filter(|link| link.current()) {
            return Ok(link.clone());
        }
        let budget = opts
            .handshake_timeout
            .max(self.handshake_timeout.unwrap_or_default());
        let link = timeout(budget, async {
            let (socket, peer, mapping) = realm.connect(&*self.lower, opts).await?;
            let endpoint = super::socket::endpoint(
                socket,
                self.endpoint_config.clone(),
                None,
                self.obfs.clone(),
                None,
            )?;
            let pair = connect(
                endpoint,
                self.config_for(peer),
                peer,
                &self.server_name,
                self.handshake_timeout,
                self.ipv6_config.is_some(),
            )
            .await?;
            let mut link = self.authenticate(Carrier::Connected(pair)).await?;
            link._realm_mapping = mapping;
            Ok::<_, io::Error>(link)
        })
        .await??;
        let link = Arc::new(link);
        *slot = Some(link.clone());
        Ok(link)
    }
}

impl StreamDialer for Client {
    fn open_stream<'a>(&'a self, destination: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let link = self.link(opts).await?;
            let (send, recv) = open_tunnel(link.conn.open_bi(), destination, opts).await?;
            let local = link.endpoint.local_addr()?;
            Ok(Session::from_stream(
                Tunnel {
                    recv,
                    send,
                    _link: link,
                },
                local,
            ))
        })
    }
}

async fn open_tunnel<S: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    open: impl Future<Output = Result<(S, R), quinn::ConnectionError>>,
    destination: &Destination,
    opts: DialOptions,
) -> io::Result<(S, R)> {
    timeout(opts.handshake_timeout, async {
        let (mut send, mut recv) = open.await.map_err(io::Error::other)?;
        wire::write_request(&mut send, destination).await?;
        wire::read_response(&mut recv).await?;
        Ok((send, recv))
    })
    .await?
}

impl DatagramDialer for Client {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, udp::DatagramPath> {
        Box::pin(async move {
            let link = self.link(opts).await?;
            if !link.udp_supported || link.conn.max_datagram_size().is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Hysteria 2 server does not support UDP",
                ));
            }
            let (sender, receiver) = mpsc::channel(64);
            let id = link.register(sender);
            let session = UdpSession {
                link,
                receiver: AsyncMutex::new(receiver),
                id,
                sequence: AtomicU16::new(1),
            };
            Ok(udp::DatagramPath::Proxy(Box::new(session), target.clone()))
        })
    }
}

impl Client {
    async fn link(&self, opts: DialOptions) -> io::Result<Arc<Link>> {
        if let Some(realm) = &self.realm {
            return self.realm_link(realm, opts).await;
        }
        let budget = opts
            .handshake_timeout
            .max(self.handshake_timeout.unwrap_or_default());
        if let Some(link) = timeout(budget, self.link.lock())
            .await?
            .as_ref()
            .filter(|link| link.current())
        {
            return Ok(link.clone());
        }
        // Resolving the carrier may itself need another outbound or a DNS detour.
        let candidates = self.lower.targets(&self.server).await?;
        let carrier = match candidates.as_slice() {
            [target] => Carrier::Path(self.lower.open_datagram(target, opts).await?),
            _ => {
                let connected = crate::quic::race(candidates, |target| async move {
                    let path = self.lower.open_datagram(&target, opts).await?;
                    timeout(budget, self.connect(path)).await?
                })
                .await?;
                Carrier::Connected(connected)
            }
        };
        let deadline = tokio::time::Instant::now() + budget;
        let mut slot = tokio::time::timeout_at(deadline, self.link.lock()).await?;
        if let Some(link) = slot.as_ref().filter(|link| link.current()) {
            return Ok(link.clone());
        }
        let link = Arc::new(tokio::time::timeout_at(deadline, self.authenticate(carrier)).await??);
        *slot = Some(link.clone());
        Ok(link)
    }

    async fn authenticate(&self, carrier: Carrier) -> io::Result<Link> {
        let Connected {
            endpoint,
            conn,
            mut flight,
        } = match carrier {
            Carrier::Path(path) => self.connect(path).await?,
            Carrier::Connected(connection) => connection,
        };
        let authenticate = self.authenticate_connected(endpoint, conn);
        if flight.is_none() {
            return authenticate.await;
        }
        // In loopback captures both clients sent HTTP/3 data before HANDSHAKE_DONE.
        // h3 sent a 32-byte SETTINGS payload with GREASE and a max field section
        // size of 2^62 - 1. sing-box 1.14.6 sent 5 bytes with only a 10 MiB max
        // field section size. Our first STREAM packet bundled the control stream,
        // both QPACK streams, and the request. The reference sent the control
        // stream, the request, or both in its first STREAM packet.
        //
        // Let the endpoint dispatch the rest of the peer's flight before
        // releasing our own. In particular, a first spare CID can follow Finished.
        tokio::task::yield_now().await;
        let mut authenticate = std::pin::pin!(authenticate);
        poll_fn(|cx| {
            let result = authenticate.as_mut().poll(cx);
            // Give HTTP/3 one poll to queue its initial writes, then release
            // the flight so authentication can receive a response.
            drop(flight.take());
            result
        })
        .await
    }

    async fn authenticate_connected(
        &self,
        endpoint: Endpoint,
        conn: Connection,
    ) -> io::Result<Link> {
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(io::Error::other)?;
        let auth = async {
            let request = Request::post(AUTH_URL)
                .header(AUTH, self.password.clone())
                .header(BANDWIDTH, self.bandwidth.down.to_string())
                .header("hysteria-padding", wire::header_padding())
                .body(())
                .map_err(invalid)?;
            let mut stream = sender
                .send_request(request)
                .await
                .map_err(io::Error::other)?;
            stream.finish().await.map_err(io::Error::other)?;
            let response = stream.recv_response().await.map_err(io::Error::other)?;
            if response.status().as_u16() != AUTH_OK {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("Hysteria 2 authentication rejected ({})", response.status()),
                ));
            }
            let headers = response.headers();
            let rate = headers.get(BANDWIDTH).and_then(|value| value.to_str().ok());
            let rate = match rate {
                Some("auto") => 0,
                remote => {
                    let remote = remote
                        .and_then(|rate| rate.parse::<u64>().ok())
                        .unwrap_or_default();
                    if remote == 0 {
                        self.bandwidth.up
                    } else {
                        remote.min(self.bandwidth.up)
                    }
                }
            };
            Ok((headers.get(UDP).is_some_and(|value| value == "true"), rate))
        };
        let (udp_supported, rate) = tokio::select! {
            result = auth => result?,
            error = driver.wait_idle() => return Err(io::Error::other(error)),
        };
        super::congestion::set_rate(&conn, rate);
        tracing::debug!(peer = %conn.remote_address(), udp = udp_supported, "Hysteria 2 client authenticated");
        let driver = tokio::spawn(async move {
            driver.wait_idle().await;
        });
        let sessions = UdpChannels::default();
        let receiver = tokio::spawn(receive(conn.clone(), sessions.clone()));
        Ok(Link {
            revision: crate::stream::route_revision().unwrap_or_default(),
            endpoint,
            conn,
            _h3: sender,
            driver,
            receiver,
            udp_supported,
            sessions,
            next_session: AtomicU32::new(1),
            _realm_mapping: None,
        })
    }

    async fn connect(&self, path: udp::DatagramPath) -> io::Result<Connected> {
        match ClientPath::from_outbound(path, self.hopping.is_some())? {
            ClientPath::Direct(addresses, options) => self.connect_direct(addresses, options).await,
            ClientPath::Proxied { socket, remote } => {
                let hopping = self.hopping.clone().map(|ports| (remote, ports));
                let endpoint = super::socket::endpoint(
                    socket,
                    self.endpoint_config.clone(),
                    None,
                    self.obfs.clone(),
                    hopping,
                )?;
                connect(
                    endpoint,
                    self.config_for(remote),
                    remote,
                    &self.server_name,
                    self.handshake_timeout,
                    self.ipv6_config.is_some(),
                )
                .await
            }
        }
    }

    fn config_for(&self, remote: SocketAddr) -> quinn::ClientConfig {
        if remote.is_ipv6()
            && let Some(config) = &self.ipv6_config
        {
            config.clone()
        } else {
            self.config.clone()
        }
    }

    async fn connect_direct(
        &self,
        addresses: Vec<SocketAddr>,
        options: Arc<crate::socket::Options>,
    ) -> io::Result<Connected> {
        let mut attempts = JoinSet::new();
        for remote in addresses {
            let config = self.config_for(remote);
            let endpoint_config = self.endpoint_config.clone();
            let name = self.server_name.clone();
            let obfs = self.obfs.clone();
            let hopping = self.hopping.clone().map(|ports| (remote, ports));
            let options = options.clone();
            let handshake_timeout = self.handshake_timeout;
            let defer_client_flight = self.ipv6_config.is_some();
            attempts.spawn(async move {
                let socket = super::socket::direct(
                    options.bind_std_udp_to(options.source_address(remote), remote)?,
                )?;
                let endpoint =
                    super::socket::endpoint(socket, endpoint_config, None, obfs, hopping)?;
                connect(
                    endpoint,
                    config,
                    remote,
                    &name,
                    handshake_timeout,
                    defer_client_flight,
                )
                .await
            });
        }
        let mut error = io::Error::new(
            io::ErrorKind::NotFound,
            "Hysteria 2 server has no addresses",
        );
        while let Some(result) = attempts.join_next().await {
            match result.map_err(io::Error::other)? {
                Ok(connection) => return Ok(connection),
                Err(failed) => error = failed,
            }
        }
        Err(error)
    }
}

async fn connect(
    endpoint: Endpoint,
    config: quinn::ClientConfig,
    remote: SocketAddr,
    server_name: &str,
    handshake_timeout: Option<Duration>,
    defer_client_flight: bool,
) -> io::Result<Connected> {
    let connecting = endpoint
        .connect_with(config, remote, server_name)
        .map_err(io::Error::other)?;
    let flight = defer_client_flight.then(|| connecting.defer_client_flight());
    let conn = match handshake_timeout {
        Some(duration) => timeout(duration, connecting).await?,
        None => connecting.await,
    }
    .map_err(io::Error::other)?;
    Ok(Connected {
        endpoint,
        conn,
        flight,
    })
}

impl Link {
    fn current(&self) -> bool {
        self.revision == crate::stream::route_revision().unwrap_or_default()
            && self.conn.close_reason().is_none()
    }

    fn register(&self, sender: mpsc::Sender<packet::Packet>) -> u32 {
        let mut sessions = self.sessions.lock().unwrap();
        loop {
            let id = self.next_session.fetch_add(1, Ordering::Relaxed);
            if let std::collections::hash_map::Entry::Vacant(entry) = sessions.entry(id) {
                entry.insert(sender);
                return id;
            }
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.driver.abort();
        self.receiver.abort();
        self.conn.close(0u32.into(), b"");
    }
}

async fn receive(conn: Connection, sessions: UdpChannels) {
    let mut reassembly = packet::Reassembly::default();
    while let Ok(bytes) = conn.read_datagram().await {
        if let Some((id, packet)) = reassembly.accept(bytes)
            && let Some(sender) = sessions.lock().unwrap().get(&id)
        {
            let _ = sender.try_send(packet);
        }
    }
    sessions.lock().unwrap().clear();
}

struct UdpSession {
    link: Arc<Link>,
    receiver: AsyncMutex<mpsc::Receiver<packet::Packet>>,
    id: u32,
    sequence: AtomicU16,
}

impl udp::Association for UdpSession {
    fn supports_multiple_targets(&self) -> bool {
        true
    }
    fn send_to<'a>(
        &'a self,
        target: &'a Destination,
        data: &'a [u8],
    ) -> crate::stream::Open<'a, ()> {
        Box::pin(self.send_to(target, data))
    }
    fn recv_packet(&self) -> crate::stream::Open<'_, (Destination, Bytes)> {
        Box::pin(self.recv_from())
    }
}

impl UdpSession {
    pub(crate) async fn send_to(&self, target: &Destination, bytes: &[u8]) -> io::Result<()> {
        packet::send(&self.link.conn, self.id, &self.sequence, target, bytes).await
    }

    pub(crate) async fn recv_from(&self) -> io::Result<(Destination, Bytes)> {
        let mut receiver = self.receiver.lock().await;
        let packet = tokio::select! {
            packet = receiver.recv() => packet.ok_or_else(|| {
                io::Error::new(io::ErrorKind::ConnectionAborted, "Hysteria 2 UDP session closed")
            })?,
            reason = self.link.conn.closed() => return Err(io::Error::other(reason)),
        };
        Ok((packet.destination, packet.payload))
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.link.sessions.lock().unwrap().remove(&self.id);
    }
}

struct Tunnel {
    recv: quinn::RecvStream,
    send: quinn::SendStream,
    _link: Arc<Link>,
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod timeout_tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn tunnel_handshake_times_out_while_waiting_for_stream_credit_or_a_reply() {
        let target = Destination::Ip(([127, 0, 0, 1], 443).into());
        let opts = DialOptions {
            handshake_timeout: Duration::from_millis(10),
            ..DialOptions::FETCH
        };
        let no_credit = std::future::pending::<Result<(tokio::io::Sink, tokio::io::Empty), _>>();
        let error = open_tunnel(no_credit, &target, opts).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);

        let (recv, _silent_peer) = tokio::io::duplex(128);
        let opened = std::future::ready(Ok((tokio::io::sink(), recv)));
        let error = open_tunnel(opened, &target, opts).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
