use std::{
    fmt,
    future::{Future, poll_fn},
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Mutex, OnceLock},
    task::{Context, Poll, ready},
};

use tokio::{
    io::{AsyncReadExt, ReadBuf},
    net::{UdpSocket, lookup_host},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use super::{invalid, reply, send_command};
use crate::{
    address::encode_address,
    auth::Credentials,
    inbound::{Datagram, DatagramSession},
    tcp::{ConnectRequest, Destination, Session, TcpStream},
};

const MAX_DATAGRAM: usize = u16::MAX as usize;
const RECEIVE_BUDGET: usize = 16;

pub(super) struct InboundAssociation {
    socket: UdpSocket,
    peer: SocketAddr,
    source_port: u16,
    client: OnceLock<SocketAddr>,
    auth_user: Option<String>,
    buffer: tokio::sync::Mutex<Vec<u8>>,
}

pub(super) async fn serve_association<F>(
    mut control: TcpStream,
    request: ConnectRequest,
    handler: impl FnOnce(InboundAssociation) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<()>>,
{
    let peer = canonical(control.peer_addr()?);
    let mut local = canonical(control.local_addr()?);
    local.set_port(0);
    let socket = UdpSocket::bind(local).await?;
    reply(&mut control, Ok(socket.local_addr()?)).await?;
    let source_port = match request.destination {
        Destination::Ip(address) => address.port(),
        Destination::Domain(_, port) => port,
    };
    let association = InboundAssociation {
        socket,
        peer,
        source_port,
        client: OnceLock::new(),
        auth_user: request.auth_user,
        buffer: tokio::sync::Mutex::new(vec![0; MAX_DATAGRAM]),
    };
    tokio::select! {
        biased;
        _ = control.read_u8() => Ok(()),
        result = handler(association) => result,
    }
}

fn canonical(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(address) = address
        && let Some(ip) = address.ip().to_ipv4_mapped()
    {
        return (ip, address.port()).into();
    }
    address
}

impl DatagramSession for InboundAssociation {
    fn auth_user(&self) -> Option<&str> {
        self.auth_user.as_deref()
    }

    async fn recv(&self) -> io::Result<Datagram> {
        let mut buffer = self.buffer.lock().await;
        loop {
            let (len, source) = self.socket.recv_from(&mut buffer).await?;
            if source.ip() != self.peer.ip()
                || (self.source_port != 0 && self.source_port != source.port())
                || self.client.get().is_some_and(|client| *client != source)
            {
                continue;
            }
            let Some((destination, payload)) = decode(&buffer[..len]) else {
                continue;
            };
            self.client.get_or_init(|| source);
            return Ok(Datagram {
                source,
                destination,
                payload: payload.to_vec(),
            });
        }
    }

    async fn send(
        &self,
        client: SocketAddr,
        source: &Destination,
        payload: &[u8],
    ) -> io::Result<()> {
        if self.client.get() != Some(&client) {
            return Err(invalid(
                "SOCKS5 UDP reply does not match the association client",
            ));
        }
        if payload.len() > MAX_DATAGRAM {
            return Ok(());
        }
        let mut reply = Vec::with_capacity(payload.len() + 22);
        reply.extend([0, 0, 0]);
        encode_address(&mut reply, source)?;
        if reply.len() + payload.len() > MAX_DATAGRAM {
            return Ok(());
        }
        reply.extend_from_slice(payload);
        self.socket.send_to(&reply, client).await?;
        Ok(())
    }
}

// Preserve the one-request/one-reply API for embedders that use it directly.
pub(super) async fn serve_exchanges<F>(
    association: InboundAssociation,
    exchange: impl Fn(SocketAddr, ConnectRequest, Vec<u8>) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<Option<Vec<u8>>>> + Send + 'static,
{
    let mut queries = JoinSet::new();
    loop {
        tokio::select! {
            packet = association.recv(), if queries.len() < RECEIVE_BUDGET => {
                let Datagram { source, destination, payload } = packet?;
                let query = exchange(
                    source,
                    ConnectRequest {
                        destination: destination.clone(),
                        auth_user: association.auth_user.clone(),
                    },
                    payload,
                );
                queries.spawn(async move { (source, destination, query.await) });
            }
            result = queries.join_next(), if !queries.is_empty() => {
                if let Some(Ok((source, destination, Ok(Some(reply))))) = result {
                    association.send(source, &destination, &reply).await?;
                }
            }
        }
    }
}

pub struct UdpAssociation {
    socket: UdpSocket,
    closed: CancellationToken,
    control: JoinHandle<()>,
    receive: Mutex<Receive>,
}

struct Receive {
    packet: Box<[u8]>,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl fmt::Debug for UdpAssociation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UdpAssociation")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

/// Establishes a SOCKS5 UDP relay on a direct TCP control connection.
pub async fn udp_associate(
    control: Session,
    credentials: Option<&Credentials>,
) -> io::Result<UdpAssociation> {
    udp_associate_with(control, credentials, async |host, port| {
        Ok(lookup_host((host, port)).await?.collect())
    })
    .await
}

/// Establishes an association using the caller's DNS policy for a named relay.
pub async fn udp_associate_with(
    mut control: Session,
    credentials: Option<&Credentials>,
    resolve: impl AsyncFnOnce(&str, u16) -> io::Result<Vec<SocketAddr>> + Send,
) -> io::Result<UdpAssociation> {
    let (local, peer) = control.socket_addresses()?;
    // We cannot know the public UDP address or port before talking to the relay.
    let unspecified = if local.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let bound = send_command(
        &mut control,
        3,
        "UDP ASSOCIATE",
        &Destination::Ip(unspecified),
        credentials,
    )
    .await?;
    let relay = relay_address(bound, peer, resolve).await?;
    let local = if local.is_ipv4() == relay.is_ipv4() {
        let mut local = local;
        local.set_port(0);
        local
    } else if relay.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(relay).await?;
    tracing::debug!(%peer, %relay, "SOCKS5 UDP association established");
    let closed = CancellationToken::new();
    let signal = closed.clone();
    let control = tokio::spawn(async move {
        // A closed control stream or unexpected control data ends the association.
        let _ = control.read_u8().await;
        signal.cancel();
    });
    let receive = Mutex::new(Receive {
        packet: vec![0; MAX_DATAGRAM].into_boxed_slice(),
        cancelled: Box::pin(closed.clone().cancelled_owned()),
    });
    Ok(UdpAssociation {
        socket,
        closed,
        control,
        receive,
    })
}

impl UdpAssociation {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn relay_addr(&self) -> io::Result<SocketAddr> {
        self.socket.peer_addr()
    }

    /// Sends one datagram. A domain destination is passed to the proxy unresolved.
    pub async fn send_to(&self, data: &[u8], target: &Destination) -> io::Result<()> {
        loop {
            self.writable().await?;
            match self.try_send_to(data, target) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }

    /// Receives one datagram and its SOCKS5 source address. Only one reader should wait at a time.
    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, Destination)> {
        poll_fn(|cx| self.poll_recv_from(cx, output)).await
    }

    pub(crate) async fn writable(&self) -> io::Result<()> {
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(closed()),
            ready = self.socket.writable() => ready,
        }
    }

    pub(crate) fn try_send_to(&self, data: &[u8], target: &Destination) -> io::Result<()> {
        if self.closed.is_cancelled() {
            return Err(closed());
        }
        let mut packet = Vec::with_capacity(22);
        packet.extend([0, 0, 0]);
        encode_address(&mut packet, target)?;
        if data.len() > MAX_DATAGRAM - packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 UDP datagram is too large",
            ));
        }
        packet.extend_from_slice(data);
        if self.socket.try_send(&packet)? != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "incomplete SOCKS5 UDP datagram",
            ));
        }
        Ok(())
    }

    pub(crate) fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        output: &mut [u8],
    ) -> Poll<io::Result<(usize, Destination)>> {
        let mut receive = self
            .receive
            .lock()
            .map_err(|_| io::Error::other("SOCKS5 UDP receive state poisoned"))?;
        if self.closed.is_cancelled() || receive.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(closed()));
        }
        for _ in 0..RECEIVE_BUDGET {
            let mut packet = ReadBuf::new(&mut receive.packet);
            ready!(self.socket.poll_recv(cx, &mut packet))?;
            let Some((source, payload)) = decode(packet.filled()) else {
                continue;
            };
            if payload.len() > output.len() {
                return Poll::Ready(Err(invalid("SOCKS5 UDP receive buffer is too small")));
            }
            output[..payload.len()].copy_from_slice(payload);
            return Poll::Ready(Ok((payload.len(), source)));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl Drop for UdpAssociation {
    fn drop(&mut self) {
        self.control.abort();
    }
}

async fn relay_address(
    bound: Destination,
    peer: SocketAddr,
    resolve: impl AsyncFnOnce(&str, u16) -> io::Result<Vec<SocketAddr>>,
) -> io::Result<SocketAddr> {
    let relay = match bound {
        Destination::Ip(bound) if bound.ip().is_unspecified() => {
            let mut relay = peer;
            relay.set_port(bound.port());
            relay
        }
        Destination::Ip(bound) => bound,
        Destination::Domain(host, port) => {
            let addresses = resolve(&host, port).await?;
            addresses
                .iter()
                .copied()
                .find(|addr| addr.is_ipv4() == peer.is_ipv4())
                .or_else(|| addresses.first().copied())
                .ok_or_else(|| invalid("SOCKS5 UDP relay resolved to no addresses"))?
        }
    };
    if relay.port() == 0 {
        return Err(invalid("SOCKS5 UDP relay returned port zero"));
    }
    Ok(relay)
}

fn decode(packet: &[u8]) -> Option<(Destination, &[u8])> {
    // RFC 1928 requires dropping fragmented datagrams when fragmentation is unsupported.
    let [0, 0, 0, kind, tail @ ..] = packet else {
        return None;
    };
    let (address, payload) = match kind {
        1 => {
            let (ip, tail) = tail.split_first_chunk::<4>()?;
            let (port, payload) = tail.split_first_chunk::<2>()?;
            (
                Destination::Ip((Ipv4Addr::from(*ip), u16::from_be_bytes(*port)).into()),
                payload,
            )
        }
        4 => {
            let (ip, tail) = tail.split_first_chunk::<16>()?;
            let (port, payload) = tail.split_first_chunk::<2>()?;
            (
                Destination::Ip((Ipv6Addr::from(*ip), u16::from_be_bytes(*port)).into()),
                payload,
            )
        }
        3 => {
            let (&size, tail) = tail.split_first()?;
            let (host, tail) = tail.split_at_checked(usize::from(size))?;
            let host = std::str::from_utf8(host).ok()?;
            if host.is_empty() || host.contains('\0') {
                return None;
            }
            let (port, payload) = tail.split_first_chunk::<2>()?;
            (
                Destination::Domain(host.to_owned(), u16::from_be_bytes(*port)),
                payload,
            )
        }
        _ => return None,
    };
    Some((address, payload))
}

fn closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "SOCKS5 UDP control connection closed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_complete_datagrams_and_rejects_fragments_and_short_headers() {
        for target in [
            Destination::Ip("127.0.0.1:53".parse().unwrap()),
            Destination::Ip("[::1]:443".parse().unwrap()),
            Destination::Domain("origin.example".into(), 443),
        ] {
            let mut packet = vec![0, 0, 0];
            encode_address(&mut packet, &target).unwrap();
            assert!(decode(&packet[..packet.len() - 1]).is_none());
            packet.extend_from_slice(b"datagram");
            let (decoded, payload) = decode(&packet).unwrap();
            match (&target, decoded) {
                (Destination::Ip(target), Destination::Ip(actual)) => assert_eq!(*target, actual),
                (Destination::Domain(host, port), Destination::Domain(actual, actual_port)) => {
                    assert_eq!(*host, actual);
                    assert_eq!(*port, actual_port);
                }
                _ => panic!("unexpected SOCKS5 address type"),
            }
            assert_eq!(payload, b"datagram");
            packet[2] = 1;
            assert!(decode(&packet).is_none());
        }
    }
}
