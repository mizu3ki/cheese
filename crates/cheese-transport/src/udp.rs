//! Direct and proxied datagram paths for ordinary UDP and QUIC clients.
//!
//! A QUIC client can ask for candidates before opening a path, so it can
//! try different addresses and choose one that completes the handshake. A
//! proxy dialer can keep a name intact when resolution belongs to the relay.
//! Stream-backed associations preserve frame boundaries even if a pending
//! receive is canceled, so a later read can continue from a partial frame.
use crate::{
    socks5::UdpAssociation,
    stream::{DialOptions, Open},
    tcp::Destination,
};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::net::UdpSocket;

/// Opens outbound paths that carry datagrams while preserving packet boundaries.
pub trait DatagramDialer: Send + Sync {
    /// Returns ordered candidates for consumers that verify reachability by
    /// exchanging traffic, such as QUIC clients. The default returns the
    /// original destination, which may still be an unresolved domain.
    fn targets<'a>(&'a self, target: &'a Destination) -> Open<'a, Vec<Destination>> {
        Box::pin(async move { Ok(vec![target.clone()]) })
    }

    /// Prepares the direct or proxied path for `target`. Success indicates that
    /// the path is available for use. A reply or a higher-level handshake is
    /// required to establish that the destination is reachable.
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, DatagramPath>;
}

/// An owned proxy association that exchanges complete datagrams with their
/// addresses. A single receive loop can run alongside sends.
pub trait Association: Send + Sync + 'static {
    /// Whether this association may send to multiple destinations.
    fn supports_multiple_targets(&self) -> bool {
        false
    }

    /// Sends a complete payload to `target`. Success indicates acceptance by the
    /// local transport or proxy association.
    fn send_to<'a>(&'a self, target: &'a Destination, data: &'a [u8]) -> Open<'a, ()>;
    /// Receives a complete payload and the source address reported by the proxy.
    /// A pending receive can be canceled. Stream-backed implementations retain
    /// partial frames so the next receive resumes at the correct position.
    fn recv_packet(&self) -> Open<'_, (Destination, bytes::Bytes)>;
    /// Consumes the association and returns a Quinn UDP socket plus the logical
    /// peer address Quinn should dial. The default adapter starts a forwarding
    /// task on the active Tokio runtime. Set `hopping` when the carrier can
    /// legitimately change the peer port.
    ///
    /// # Panics
    ///
    /// The default adapter requires an active Tokio runtime.
    fn quic_socket(
        self: Box<Self>,
        target: Destination,
        hopping: bool,
    ) -> io::Result<(Arc<dyn quinn::AsyncUdpSocket>, SocketAddr)> {
        Ok(crate::quic::tunnel::socket(self, target, hopping))
    }
}

/// An outbound datagram path before it is bound to a consumer.
pub enum DatagramPath {
    /// Ordered candidate socket addresses for a direct path.
    Direct(Vec<SocketAddr>),
    /// Direct candidates that must use the supplied local socket options.
    DirectWith(Vec<SocketAddr>, Arc<crate::socket::Options>),
    /// An established proxy association and the destination for this path.
    Proxy(Box<dyn Association>, Destination),
}
impl Association for UdpAssociation {
    fn supports_multiple_targets(&self) -> bool {
        true
    }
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

/// A datagram session bound to one destination for sending and receiving.
pub struct Session(Path);
enum Path {
    Direct(UdpSocket),
    Proxy(Box<dyn Association>, Destination),
}

impl DatagramPath {
    /// Binds the path to a single destination. A direct path tries candidates in
    /// order until local socket setup succeeds. A proxy path reuses its existing
    /// association. Neither path waits for a response from the destination.
    pub async fn connect(self) -> io::Result<Session> {
        match self {
            Self::Proxy(relay, target) => Ok(Session(Path::Proxy(relay, target))),
            Self::Direct(addresses) => connect_direct(addresses, &Default::default()).await,
            Self::DirectWith(addresses, options) => connect_direct(addresses, &options).await,
        }
    }
}
impl Session {
    /// Sends one packet to the session's destination.
    pub async fn send(&self, packet: &[u8]) -> io::Result<()> {
        match &self.0 {
            Path::Direct(socket) => socket.send(packet).await.map(|_| ()),
            Path::Proxy(relay, target) => relay.send_to(target, packet).await,
        }
    }
    /// Receives one packet into the supplied buffer and returns the number of
    /// bytes copied. Proxy paths skip packets from other sources and return an
    /// error if the buffer is too small. Direct paths use Tokio's UDP receive semantics.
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

async fn connect_direct(
    addresses: Vec<SocketAddr>,
    options: &crate::socket::Options,
) -> io::Result<Session> {
    let mut error = io::Error::new(io::ErrorKind::NotFound, "no UDP destination");
    for address in addresses {
        let result = async {
            let socket = options.bind_udp_to(options.source_address(address), address)?;
            socket.connect(address).await?;
            Ok(Session(Path::Direct(socket)))
        }
        .await;
        match result {
            Ok(socket) => return Ok(socket),
            Err(failure) => error = failure,
        }
    }
    Err(error)
}

/// Checks whether a packet source matches the expected destination.
///
/// IP destinations require the exact address and port. Domain comparisons
/// ignore ASCII case and require the same port. If a proxy returns an IP for
/// a domain destination, only the port can be checked.
pub fn matches_source(target: &Destination, source: &Destination) -> bool {
    match (target, source) {
        (Destination::Domain(_, port), Destination::Ip(source)) => *port == source.port(),
        (Destination::Domain(host, port), Destination::Domain(source, source_port)) => {
            port == source_port && host.eq_ignore_ascii_case(source)
        }
        _ => target == source,
    }
}
