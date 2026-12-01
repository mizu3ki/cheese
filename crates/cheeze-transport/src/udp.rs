//! UDP outbound setup for consumers that preserve datagram boundaries.

use std::{future::Future, io, net::SocketAddr};

use tokio::net::UdpSocket;

use crate::{hysteria2::UdpSession, socks5::UdpAssociation, tcp::Destination, trojan};

/// The UDP path chosen by the outbound configuration.
pub enum Outbound {
    Direct(Vec<SocketAddr>),
    Socks5(UdpAssociation, Destination),
    Hysteria2(UdpSession),
    Trojan(trojan::UdpSession),
}

pub trait Dialer: Send + Sync {
    fn open_udp(&self, target: &Destination) -> impl Future<Output = io::Result<Outbound>> + Send;
}

/// A UDP path opened for a single remote destination.
pub struct Session {
    path: Path,
}

enum Path {
    Direct(UdpSocket),
    Socks5(UdpAssociation, Destination),
    Hysteria2(UdpSession),
    Trojan(trojan::UdpSession),
}

impl Outbound {
    pub async fn connect(self) -> io::Result<Session> {
        match self {
            Self::Trojan(session) => Ok(Session {
                path: Path::Trojan(session),
            }),
            Self::Hysteria2(session) => Ok(Session {
                path: Path::Hysteria2(session),
            }),
            Self::Socks5(relay, target) => Ok(Session {
                path: Path::Socks5(relay, target),
            }),
            Self::Direct(addresses) => {
                let mut error = io::Error::new(io::ErrorKind::NotFound, "no UDP destination");
                for address in addresses {
                    match connect_direct(address).await {
                        Ok(socket) => {
                            return Ok(Session {
                                path: Path::Direct(socket),
                            });
                        }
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
        match &self.path {
            Path::Hysteria2(session) => session.send(packet).await,
            Path::Trojan(session) => session.send(packet).await,
            Path::Direct(socket) => socket.send(packet).await.map(|_| ()),
            Path::Socks5(relay, target) => relay.send_to(packet, target).await,
        }
    }

    /// Receives one datagram from the selected peer.
    pub async fn recv(&self, packet: &mut [u8]) -> io::Result<usize> {
        match &self.path {
            Path::Hysteria2(session) => session.recv(packet).await,
            Path::Trojan(session) => session.recv(packet).await,
            Path::Direct(socket) => socket.recv(packet).await,
            Path::Socks5(relay, target) => loop {
                let (size, source) = relay.recv_from(packet).await?;
                if matches_source(target, &source) {
                    return Ok(size);
                }
            },
        }
    }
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
