use std::{
    future::Future,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};

use quinn::{
    AsyncUdpSocket, Endpoint, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};

use crate::{socks5::UdpAssociation, tcp::Destination};

pub(crate) fn endpoint(
    association: UdpAssociation,
    target: Destination,
) -> io::Result<(Endpoint, SocketAddr)> {
    let (socket, remote) = socket(association, target, false)?;
    let endpoint = Endpoint::new_with_abstract_socket(
        Default::default(),
        None,
        socket,
        Arc::new(TokioRuntime),
    )?;
    Ok((endpoint, remote))
}

pub(crate) fn socket(
    association: UdpAssociation,
    target: Destination,
    hopping: bool,
) -> io::Result<(Arc<dyn AsyncUdpSocket>, SocketAddr)> {
    let relay = association.relay_addr()?;
    let port = match &target {
        Destination::Ip(ip) => ip.port(),
        Destination::Domain(_, port) => *port,
    };
    // Quinn requires a socket address. Use a connection-local address for
    // domain targets so DNS stays at the SOCKS5 proxy.
    let remote = match target {
        Destination::Ip(address) if address.is_ipv4() == relay.is_ipv4() => address,
        _ => SocketAddr::new(relay.ip(), port),
    };
    Ok((
        Arc::new(Socket {
            association,
            target,
            remote,
            hopping,
        }),
        remote,
    ))
}

#[derive(Debug)]
struct Socket {
    association: UdpAssociation,
    target: Destination,
    remote: SocketAddr,
    hopping: bool,
}

impl Socket {
    fn accepts(&self, source: &Destination) -> bool {
        if !self.hopping {
            return crate::udp::matches_source(&self.target, source);
        }
        let port = match source {
            Destination::Ip(address) => address.port(),
            Destination::Domain(_, port) => *port,
        };
        crate::udp::matches_source(&self.target_at(port), source)
    }
    fn target_at(&self, port: u16) -> Destination {
        match &self.target {
            Destination::Ip(address) => Destination::Ip(SocketAddr::new(address.ip(), port)),
            Destination::Domain(host, _) => Destination::Domain(host.clone(), port),
        }
    }

    fn source(&self, source: &Destination) -> SocketAddr {
        if !self.hopping {
            return self.remote;
        }
        let port = match source {
            Destination::Ip(address) => address.port(),
            Destination::Domain(_, port) => *port,
        };
        SocketAddr::new(self.remote.ip(), port)
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable {
            socket: self,
            waiting: Mutex::new(None),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.remote
            && (!self.hopping || transmit.destination.ip() != self.remote.ip())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected QUIC peer for SOCKS5 UDP",
            ));
        }
        if self.hopping {
            self.association.try_send_to(
                transmit.contents,
                &self.target_at(transmit.destination.port()),
            )
        } else {
            self.association
                .try_send_to(transmit.contents, &self.target)
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(buf), Some(meta)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        for _ in 0..16 {
            match ready!(self.association.poll_recv_from(cx, buf)) {
                Ok((len, source)) if len != 0 && self.accepts(&source) => {
                    *meta = RecvMeta {
                        addr: self.source(&source),
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.association.local_addr()
    }
}

type Wait = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

struct Writable {
    socket: Arc<Socket>,
    waiting: Mutex<Option<Wait>>,
}

impl std::fmt::Debug for Writable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Writable")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let waiting = this
            .waiting
            .get_mut()
            .map_err(|_| io::Error::other("SOCKS5 UDP write state poisoned"))?;
        let future = waiting.get_or_insert_with(|| {
            let socket = Arc::clone(&this.socket);
            Box::pin(async move { socket.association.writable().await })
        });
        let result = ready!(future.as_mut().poll(cx));
        *waiting = None;
        Poll::Ready(result)
    }
}
