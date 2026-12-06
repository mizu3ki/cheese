//! Hysteria 2 uses Cronet for HTTP/3 authentication and QUIC transport.

mod carrier;
mod native;

use std::{
    collections::{HashMap, hash_map::Entry},
    ffi::CString,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Buf, Bytes};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex as AsyncMutex, mpsc, oneshot},
    time::timeout,
};

use crate::{
    quic::ClientPath,
    stream::{DialOptions, Open, StreamDialer, route_revision},
    tcp::{Destination, Session},
    udp::{self, DatagramDialer},
};

use super::{Obfuscation, PortHopping, invalid, packet, realm, socket, wire};

/// Options for the Cronet-backed Hysteria 2 client.
///
/// **HTTP/3 Datagram support is deliberately omitted.** This client does not
/// send `SETTINGS_H3_DATAGRAM` (`0x33`). It negotiates QUIC DATAGRAM at the
/// transport layer and sends Hysteria 2 UDP messages directly in those frames.
/// Advertising the HTTP/3 setting enables HTTP/3 datagram handling on some
/// servers and can prevent them from delivering UDP replies to Hysteria 2.
/// This SETTINGS frame therefore differs from ordinary Chrome 154.
pub struct ClientOptions {
    /// Validated TLS peer name.
    pub server_name: String,
    /// Optional custom trust roots in PEM form.
    pub certificate: Option<Vec<u8>>,
    /// Optional TLS handshake deadline.
    pub handshake_timeout: Option<Duration>,
    /// Password for the Hysteria HTTP/3 authentication exchange.
    pub password: String,
    /// Receive rate advertised to the server, in bytes per second.
    pub bandwidth_down: u64,
    /// Packet obfuscation shared with the Quinn backend.
    pub obfs: Option<Obfuscation>,
    /// Optional rotation of the remote UDP destination port.
    pub hopping: Option<PortHopping>,
}

/// A Hysteria 2 dialer sharing one authenticated Cronet QUIC connection across
/// its TCP tunnels and UDP associations.
pub struct Client {
    server: Destination,
    lower: Arc<dyn DatagramDialer>,
    url: CString,
    certificate: Option<CString>,
    handshake_timeout: Option<Duration>,
    password: CString,
    bandwidth_down: u64,
    obfs: Option<Obfuscation>,
    hopping: Option<PortHopping>,
    realm: Option<realm::Client>,
    link: AsyncMutex<Option<Arc<Link>>>,
}

struct Link {
    native: native::Link,
    receive: Arc<Receive>,
    revision: u64,
    local: std::net::SocketAddr,
    udp_supported: bool,
}

#[derive(Default)]
struct Receive {
    closed: AtomicBool,
    next_id: AtomicU32,
    udp: Mutex<UdpReceive>,
}

#[derive(Default)]
struct UdpReceive {
    sessions: HashMap<u32, mpsc::Sender<packet::Packet>>,
    reassembly: packet::Reassembly,
}

impl Receive {
    fn accept(&self, bytes: Bytes) {
        let mut udp = self.udp.lock().unwrap();
        if let Some((id, packet)) = udp.reassembly.accept(bytes)
            && let Some(sender) = udp.sessions.get(&id)
        {
            let _ = sender.try_send(packet);
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.udp.lock().unwrap().sessions.clear();
    }

    fn register(&self, sender: mpsc::Sender<packet::Packet>) -> io::Result<u32> {
        let mut udp = self.udp.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err(closed());
        }
        loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if let Entry::Vacant(entry) = udp.sessions.entry(id) {
                entry.insert(sender);
                return Ok(id);
            }
        }
    }
}

impl Client {
    /// Validates the authentication inputs and defers dialing until first use.
    pub fn new(
        server: Destination,
        lower: Arc<dyn DatagramDialer>,
        options: ClientOptions,
    ) -> io::Result<Self> {
        let mut url = url::Url::parse(super::AUTH_URL).map_err(invalid)?;
        let server_name = &options.server_name;
        if let Ok(ip) = server_name.parse::<std::net::IpAddr>() {
            url.set_ip_host(ip)
                .map_err(|_| invalid("invalid Hysteria 2 IP address"))?;
        } else {
            url.set_host(Some(server_name)).map_err(invalid)?;
        }
        // Use a private origin port so Cronet's reachability probes on port
        // 443 cannot consume the connected carrier. The network path and the
        // Hysteria HTTP authority are supplied separately.
        url.set_port(Some(native::ORIGIN_PORT))
            .map_err(|_| invalid("invalid Hysteria 2 port"))?;
        hyper::header::HeaderValue::from_str(&options.password).map_err(invalid)?;
        Ok(Self {
            server,
            lower,
            url: CString::new(url.as_str()).map_err(invalid)?,
            certificate: options
                .certificate
                .map(CString::new)
                .transpose()
                .map_err(invalid)?,
            handshake_timeout: options.handshake_timeout,
            password: CString::new(options.password).map_err(invalid)?,
            bandwidth_down: options.bandwidth_down,
            obfs: options.obfs,
            hopping: options.hopping,
            realm: None,
            link: AsyncMutex::new(None),
        })
    }

    /// Discover the Hysteria 2 peer through a Realm service before dialing.
    pub fn with_realm(
        mut self,
        options: realm::Options,
        lower: Arc<dyn StreamDialer>,
    ) -> io::Result<Self> {
        self.realm = Some(realm::Client::new(options, lower)?);
        Ok(self)
    }

    async fn link(&self, opts: DialOptions) -> io::Result<Arc<Link>> {
        let revision = route_revision().unwrap_or_default();
        let budget = opts
            .handshake_timeout
            .max(self.handshake_timeout.unwrap_or_default());
        if let Some(link) = timeout(budget, self.link.lock())
            .await?
            .as_ref()
            .filter(|link| link.current(revision))
        {
            return Ok(link.clone());
        }
        // Resolving candidates may itself need to use an outbound.
        let candidates = if self.realm.is_some() {
            Vec::new()
        } else {
            self.lower.targets(&self.server).await?
        };
        timeout(budget, async {
            let mut slot = self.link.lock().await;
            if let Some(link) = slot.as_ref().filter(|link| link.current(revision)) {
                return Ok(link.clone());
            }
            let link = if let Some(realm) = &self.realm {
                let (socket, peer, mapping) = realm.connect(self.lower.as_ref(), opts).await?;
                self.authenticate(
                    Ok(socket),
                    peer,
                    carrier::direct_loopback(peer),
                    mapping,
                    revision,
                )
                .await?
            } else {
                crate::quic::race(candidates, |target| async move {
                    let path = self.lower.open_datagram(&target, opts).await?;
                    match ClientPath::from_outbound(path, self.hopping.is_some())? {
                        ClientPath::Direct(addresses, options) => {
                            crate::quic::race(
                                addresses.into_iter().map(Destination::Ip).collect(),
                                |target| {
                                    let options = options.clone();
                                    async move {
                                        let Destination::Ip(peer) = target else {
                                            unreachable!()
                                        };
                                        let socket = options
                                            .bind_std_udp_to(options.source_address(peer), peer)
                                            .and_then(socket::direct);
                                        self.authenticate(
                                            socket,
                                            peer,
                                            carrier::direct_loopback(peer),
                                            None,
                                            revision,
                                        )
                                        .await
                                    }
                                },
                            )
                            .await
                        }
                        ClientPath::Proxied { socket, remote } => {
                            self.authenticate(
                                Ok(socket),
                                remote,
                                Ipv4Addr::LOCALHOST.into(),
                                None,
                                revision,
                            )
                            .await
                        }
                    }
                })
                .await?
            };
            *slot = Some(link.clone());
            Ok(link)
        })
        .await?
    }

    async fn authenticate(
        &self,
        socket: io::Result<Arc<dyn quinn::AsyncUdpSocket>>,
        peer: SocketAddr,
        loopback: IpAddr,
        mapping: Option<port_control_client::PortMapping>,
        revision: u64,
    ) -> io::Result<Arc<Link>> {
        let socket = socket::wrap(
            socket?,
            self.obfs.clone(),
            self.hopping.clone().map(|hopping| (peer, hopping)),
        )?;
        let local = socket.local_addr()?;
        let carrier = carrier::connect(socket, peer, loopback, mapping).await?;
        let engine = native::Engine::new(carrier, self.certificate.as_deref())?;
        let receive = Arc::new(Receive::default());
        let native = native::Link::new(engine, receive.clone());
        let auth = native.authenticate(&self.url, &self.password, self.bandwidth_down);
        let udp_supported = match self.handshake_timeout {
            Some(duration) => timeout(duration, auth).await??,
            None => auth.await?,
        };
        tracing::debug!(%peer, udp = udp_supported, "Cronet Hysteria 2 client authenticated");
        Ok(Arc::new(Link {
            native,
            receive,
            revision,
            local,
            udp_supported,
        }))
    }
}

impl Link {
    fn current(&self, revision: u64) -> bool {
        self.revision == revision && !self.receive.closed.load(Ordering::Acquire)
    }
}

impl StreamDialer for Client {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let link = self.link(opts).await?;
            timeout(opts.handshake_timeout, async {
                let stream = link.native.open().await?;
                let mut tunnel = Tunnel {
                    stream,
                    read: None,
                    buffered: Bytes::new(),
                    eof: false,
                    write: None,
                    fin: false,
                };
                wire::write_request(&mut tunnel, target).await?;
                wire::read_response(&mut tunnel).await?;
                Ok(Session::from_stream(tunnel, link.local))
            })
            .await?
        })
    }
}

impl DatagramDialer for Client {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, udp::DatagramPath> {
        Box::pin(async move {
            let link = self.link(opts).await?;
            if !link.udp_supported || link.native.max_datagram().is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Hysteria 2 server does not support UDP",
                ));
            }
            let (sender, receiver) = mpsc::channel(64);
            let id = link.receive.register(sender)?;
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

    fn send_to<'a>(&'a self, target: &'a Destination, data: &'a [u8]) -> Open<'a, ()> {
        Box::pin(packet::send_with(
            self.link.native.max_datagram(),
            self.id,
            &self.sequence,
            target,
            data,
            |bytes| self.link.native.send(bytes),
        ))
    }

    fn recv_packet(&self) -> Open<'_, (Destination, Bytes)> {
        Box::pin(async move {
            let packet = self.receiver.lock().await.recv().await.ok_or_else(closed)?;
            Ok((packet.destination, packet.payload))
        })
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.link
            .receive
            .udp
            .lock()
            .unwrap()
            .sessions
            .remove(&self.id);
    }
}

type Operation = oneshot::Receiver<io::Result<Bytes>>;

struct Tunnel {
    stream: native::Stream,
    read: Option<Operation>,
    buffered: Bytes,
    eof: bool,
    write: Option<Operation>,
    fin: bool,
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.buffered.is_empty() {
            if self.read.is_none() {
                self.read = Some(self.stream.read(buf.remaining().min(64 * 1024)));
            }
            let result = ready!(Pin::new(self.read.as_mut().unwrap()).poll(cx));
            self.read = None;
            self.buffered = result.map_err(|_| closed())??;
            self.eof = self.buffered.is_empty();
        }
        let size = buf.remaining().min(self.buffered.len());
        buf.put_slice(&self.buffered[..size]);
        self.buffered.advance(size);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if self.fin {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let size = data.len().min(64 * 1024);
        if size > 0 {
            self.write = Some(self.stream.write(&data[..size], false));
        }
        Poll::Ready(Ok(size))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(write) = &mut self.write {
            let result = ready!(Pin::new(write).poll(cx));
            self.write = None;
            result.map_err(|_| closed())??;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if !self.fin {
            self.fin = true;
            self.write = Some(self.stream.write(&[], true));
        }
        self.poll_flush(cx)
    }
}

fn closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "Cronet Hysteria 2 connection closed",
    )
}
