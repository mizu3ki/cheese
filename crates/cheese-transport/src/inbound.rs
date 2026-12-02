//! The handoff from an inbound protocol to the application that routes its traffic.

use std::{future::Future, io, net::SocketAddr};

use crate::tcp::{ConnectError, ConnectRequest, Destination, Session};

/// Routing callbacks used by inbound protocols after parsing a client request.
/// The inbound implementation owns protocol framing and client authentication.
pub trait Handler: Send + Sync {
    /// Opens or handles a TCP tunnel after the inbound accepts its request.
    fn connect_tcp(
        &self,
        source: SocketAddr,
        request: ConnectRequest,
    ) -> impl Future<Output = Result<Session, ConnectError>> + Send;

    /// Handles a datagram association until the inbound closes it.
    fn relay_udp(
        &self,
        association: impl DatagramSession,
    ) -> impl Future<Output = io::Result<()>> + Send;
}

/// One packet received from an inbound client before routing.
pub struct Datagram {
    /// Address of the client that sent this packet.
    pub source: SocketAddr,
    /// Destination requested by the client.
    pub destination: Destination,
    /// Datagram payload with the inbound protocol's framing removed.
    pub payload: Vec<u8>,
}

/// An owned bidirectional association. The protocol owns framing and client validation.
/// One reader receives packets, and replies can be sent concurrently.
pub trait DatagramSession: Send + Sync + 'static {
    /// Returns the authenticated username associated with this session, if any.
    fn auth_user(&self) -> Option<&str>;

    /// Optional idle limit for each independent flow within this association.
    fn idle_timeout(&self) -> Option<std::time::Duration> {
        None
    }

    /// Receives one complete packet from the client, including its destination.
    fn recv(&self) -> impl Future<Output = io::Result<Datagram>> + Send;

    /// Sends one reply to `client`, reporting `source` as the remote sender.
    fn send(
        &self,
        client: SocketAddr,
        source: &Destination,
        payload: &[u8],
    ) -> impl Future<Output = io::Result<()>> + Send;
}
