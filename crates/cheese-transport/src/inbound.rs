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

/// How a transparent UDP listener groups mappings or admits remote endpoints.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatBehavior {
    /// Ignore the remote address and port.
    #[default]
    EndpointIndependent,
    /// Compare the remote IP address only.
    AddressDependent,
    /// Compare both the remote IP address and port.
    AddressAndPortDependent,
}

/// Independent mapping and filtering policies for one transparent UDP listener.
#[derive(Clone, Copy, Debug, Default)]
pub struct UdpNat {
    /// Which destinations from the same client share an outbound association.
    pub mapping: NatBehavior,
    /// Which remote endpoints may send packets back to that association.
    pub filtering: NatBehavior,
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

    /// Optional association size limit. The router evicts the least recently used flow.
    fn flow_limit(&self) -> Option<std::num::NonZeroUsize> {
        None
    }

    /// Optional mapping and filtering policies for transparent inbound UDP.
    fn udp_nat(&self) -> Option<UdpNat> {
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
