//! The handoff from an inbound protocol to the application that routes its traffic.

use std::{future::Future, io, net::SocketAddr};

use crate::tcp::{ConnectError, ConnectRequest, Destination, Session};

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

pub struct Datagram {
    pub source: SocketAddr,
    pub destination: Destination,
    pub payload: Vec<u8>,
}

/// An owned bidirectional association. The protocol owns framing and client validation.
/// One reader receives packets, and replies can be sent concurrently.
pub trait DatagramSession: Send + Sync + 'static {
    fn auth_user(&self) -> Option<&str>;

    fn recv(&self) -> impl Future<Output = io::Result<Datagram>> + Send;

    fn send(
        &self,
        client: SocketAddr,
        source: &Destination,
        payload: &[u8],
    ) -> impl Future<Output = io::Result<()>> + Send;
}
