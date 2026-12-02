//! Direct and proxied datagram paths for ordinary UDP and QUIC clients.
use crate::{
    socks5::UdpAssociation,
    stream::{DialOptions, Open},
    tcp::Destination,
};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::net::UdpSocket;

pub trait DatagramDialer: Send + Sync {
    /// Candidate destinations for consumers that can verify remote reachability.
    fn targets<'a>(&'a self, target: &'a Destination) -> Open<'a, Vec<Destination>> {
        Box::pin(async move { Ok(vec![target.clone()]) })
    }

    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, DatagramPath>;
}

pub trait Association: Send + Sync + 'static {
    fn send_to<'a>(&'a self, target: &'a Destination, data: &'a [u8]) -> Open<'a, ()>;
    fn recv_packet(&self) -> Open<'_, (Destination, bytes::Bytes)>;
    fn quic_socket(
        self: Box<Self>,
        target: Destination,
        hopping: bool,
    ) -> io::Result<(Arc<dyn quinn::AsyncUdpSocket>, SocketAddr)> {
        Ok(crate::quic::tunnel::socket(self, target, hopping))
    }
}

pub enum DatagramPath {
    Direct(Vec<SocketAddr>),
    Proxy(Box<dyn Association>, Destination),
}
impl Association for UdpAssociation {
    fn send_to<'a>(&'a self, target: &'a Destination, data: &'a [u8]) -> Open<'a, ()> {
        Box::pin(self.send_to(data, target))
    }
    fn recv_packet(&self) -> Open<'_, (Destination, bytes::Bytes)> {
        Box::pin(std::future::poll_fn(|cx| {
            self.poll_packet(cx, |source, data| {
                Ok((source, bytes::Bytes::copy_from_slice(data)))
            })
        }))
    }
    fn quic_socket(
        self: Box<Self>,
        target: Destination,
        hopping: bool,
    ) -> io::Result<(Arc<dyn quinn::AsyncUdpSocket>, SocketAddr)> {
        crate::quic::socks::socket(*self, target, hopping)
    }
}

pub struct Session(Path);
enum Path {
    Direct(UdpSocket),
    Proxy(Box<dyn Association>, Destination),
}

impl DatagramPath {
    pub async fn connect(self) -> io::Result<Session> {
        match self {
            Self::Proxy(relay, target) => Ok(Session(Path::Proxy(relay, target))),
            Self::Direct(addresses) => {
                let mut error = io::Error::new(io::ErrorKind::NotFound, "no UDP destination");
                for address in addresses {
                    match connect_direct(address).await {
                        Ok(socket) => return Ok(Session(Path::Direct(socket))),
                        Err(failure) => error = failure,
                    }
                }
                Err(error)
            }
        }
    }
}
impl Session {
    pub async fn send(&self, packet: &[u8]) -> io::Result<()> {
        match &self.0 {
            Path::Direct(socket) => socket.send(packet).await.map(|_| ()),
            Path::Proxy(relay, target) => relay.send_to(target, packet).await,
        }
    }
    pub async fn recv(&self, packet: &mut [u8]) -> io::Result<usize> {
        match &self.0 {
            Path::Direct(socket) => socket.recv(packet).await,
            Path::Proxy(relay, target) => loop {
                let (source, data) = relay.recv_packet().await?;
                if matches_source(target, &source) {
                    return copy_packet(&data, packet);
                }
            },
        }
    }
}

pub(crate) fn copy_packet(data: &[u8], packet: &mut [u8]) -> io::Result<usize> {
    packet
        .get_mut(..data.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "UDP receive buffer too small"))?
        .copy_from_slice(data);
    Ok(data.len())
}

async fn connect_direct(address: SocketAddr) -> io::Result<UdpSocket> {
    let local: SocketAddr = if address.is_ipv4() {
        ([0; 4], 0).into()
    } else {
        ([0; 8], 0).into()
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(address).await?;
    Ok(socket)
}

/// A proxy can return a numeric address for a peer it resolved by name.
pub fn matches_source(target: &Destination, source: &Destination) -> bool {
    match (target, source) {
        (Destination::Domain(_, port), Destination::Ip(source)) => *port == source.port(),
        (Destination::Domain(host, port), Destination::Domain(source, source_port)) => {
            port == source_port && host.eq_ignore_ascii_case(source)
        }
        _ => target == source,
    }
}
