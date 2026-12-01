use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use hyper::{Request, header::HeaderValue};
use quinn::{Connection, Endpoint, crypto::rustls::QuicClientConfig};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex as AsyncMutex, mpsc},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use crate::{
    tcp::{Destination, Session},
    udp,
};

use super::{
    ALPN, AUTH, AUTH_OK, AUTH_URL, BANDWIDTH, Bandwidth, HANDSHAKE_TIMEOUT, Obfuscation,
    PortHopping, QuicOptions, UDP, invalid, packet, wire,
};

pub struct Client {
    config: quinn::ClientConfig,
    server_name: String,
    password: HeaderValue,
    bandwidth: Bandwidth,
    obfs: Option<Obfuscation>,
    hopping: Option<PortHopping>,
    link: AsyncMutex<Option<Arc<Link>>>,
}

type SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type UdpChannels = Arc<Mutex<HashMap<u32, mpsc::Sender<packet::Packet>>>>;

struct Link {
    endpoint: Endpoint,
    conn: Connection,
    _h3: SendRequest,
    driver: JoinHandle<()>,
    receiver: JoinHandle<()>,
    udp_supported: bool,
    sessions: UdpChannels,
    next_session: AtomicU32,
}

impl Client {
    pub fn new(
        mut tls: cheeze_tls::ClientConfig,
        server_name: String,
        password: &str,
        bandwidth: Bandwidth,
        options: QuicOptions,
        obfs: Option<Obfuscation>,
        hopping: Option<PortHopping>,
    ) -> io::Result<Self> {
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let mut config =
            quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).map_err(invalid)?));
        config.transport_config(Arc::new(options.transport()?));
        let mut password = HeaderValue::from_str(password).map_err(invalid)?;
        password.set_sensitive(true);
        Ok(Self {
            config,
            server_name,
            password,
            bandwidth,
            obfs,
            hopping,
            link: AsyncMutex::new(None),
        })
    }

    pub async fn connect_tcp(
        &self,
        destination: &Destination,
        open: impl AsyncFnOnce() -> io::Result<udp::Outbound>,
    ) -> io::Result<Session> {
        let link = self.link(open).await?;
        let (mut send, mut recv) = link.conn.open_bi().await.map_err(io::Error::other)?;
        timeout(HANDSHAKE_TIMEOUT, async {
            wire::write_request(&mut send, destination).await?;
            wire::read_response(&mut recv).await
        })
        .await??;
        let local = link.endpoint.local_addr()?;
        Ok(Session::from_stream(
            Tunnel {
                recv,
                send,
                _link: link,
            },
            local,
        ))
    }

    pub async fn open_udp(
        &self,
        target: Destination,
        open: impl AsyncFnOnce() -> io::Result<udp::Outbound>,
    ) -> io::Result<UdpSession> {
        let link = self.link(open).await?;
        if !link.udp_supported || link.conn.max_datagram_size().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Hysteria 2 server does not support UDP",
            ));
        }
        let (sender, receiver) = mpsc::channel(64);
        let id = link.register(sender);
        Ok(UdpSession {
            link,
            receiver: AsyncMutex::new(receiver),
            target,
            id,
            sequence: AtomicU16::new(1),
        })
    }

    async fn link(
        &self,
        open: impl AsyncFnOnce() -> io::Result<udp::Outbound>,
    ) -> io::Result<Arc<Link>> {
        if let Some(link) = self
            .link
            .lock()
            .await
            .as_ref()
            .filter(|link| link.conn.close_reason().is_none())
        {
            return Ok(link.clone());
        }
        // Resolving the carrier may itself need another outbound or a DNS detour.
        let path = open().await?;
        let mut slot = self.link.lock().await;
        if let Some(link) = slot
            .as_ref()
            .filter(|link| link.conn.close_reason().is_none())
        {
            return Ok(link.clone());
        }
        let link = Arc::new(timeout(HANDSHAKE_TIMEOUT, self.authenticate(path)).await??);
        *slot = Some(link.clone());
        Ok(link)
    }

    async fn authenticate(&self, path: udp::Outbound) -> io::Result<Link> {
        let (endpoint, conn) = self.connect(path).await?;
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
            endpoint,
            conn,
            _h3: sender,
            driver,
            receiver,
            udp_supported,
            sessions,
            next_session: AtomicU32::new(1),
        })
    }

    async fn connect(&self, path: udp::Outbound) -> io::Result<(Endpoint, Connection)> {
        match path {
            udp::Outbound::Direct(addresses) => self.connect_direct(addresses).await,
            udp::Outbound::Socks5(association, target) => {
                let (socket, remote) =
                    crate::quic::socks::socket(association, target, self.hopping.is_some())?;
                let hopping = self.hopping.clone().map(|ports| (remote, ports));
                let endpoint = super::socket::endpoint(socket, None, self.obfs.clone(), hopping)?;
                connect(endpoint, self.config.clone(), remote, &self.server_name).await
            }
            path @ (udp::Outbound::Hysteria2(_) | udp::Outbound::Trojan(_)) => {
                let tunnel = crate::quic::tunnel::DatagramTunnel::from_outbound(path);
                let (socket, remote) = crate::quic::tunnel::socket(tunnel, self.hopping.is_some());
                let hopping = self.hopping.clone().map(|ports| (remote, ports));
                let endpoint = super::socket::endpoint(socket, None, self.obfs.clone(), hopping)?;
                connect(endpoint, self.config.clone(), remote, &self.server_name).await
            }
        }
    }

    async fn connect_direct(
        &self,
        addresses: Vec<SocketAddr>,
    ) -> io::Result<(Endpoint, Connection)> {
        let mut attempts = JoinSet::new();
        for remote in addresses {
            let config = self.config.clone();
            let name = self.server_name.clone();
            let obfs = self.obfs.clone();
            let hopping = self.hopping.clone().map(|ports| (remote, ports));
            attempts.spawn(async move {
                let bind = if remote.is_ipv4() {
                    ([0; 4], 0).into()
                } else {
                    ([0; 8], 0).into()
                };
                let socket = super::socket::direct(bind)?;
                let endpoint = super::socket::endpoint(socket, None, obfs, hopping)?;
                connect(endpoint, config, remote, &name).await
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
) -> io::Result<(Endpoint, Connection)> {
    let conn = endpoint
        .connect_with(config, remote, server_name)
        .map_err(io::Error::other)?
        .await
        .map_err(io::Error::other)?;
    Ok((endpoint, conn))
}

impl Link {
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

pub struct UdpSession {
    link: Arc<Link>,
    receiver: AsyncMutex<mpsc::Receiver<packet::Packet>>,
    target: Destination,
    id: u32,
    sequence: AtomicU16,
}

impl UdpSession {
    pub(crate) fn target(&self) -> &Destination {
        &self.target
    }

    pub async fn send(&self, bytes: &[u8]) -> io::Result<()> {
        self.send_to(&self.target, bytes).await
    }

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

    pub async fn recv(&self, bytes: &mut [u8]) -> io::Result<usize> {
        loop {
            let (source, payload) = self.recv_from().await?;
            if udp::matches_source(&self.target, &source) {
                let len = payload.len();
                bytes
                    .get_mut(..len)
                    .ok_or_else(|| invalid("Hysteria 2 receive buffer too small"))?
                    .copy_from_slice(&payload);
                return Ok(len);
            }
        }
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
