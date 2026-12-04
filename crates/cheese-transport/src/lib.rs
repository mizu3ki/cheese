//! Transport building blocks for proxy clients and servers.
//!
//! Outbound components compose through [`stream::StreamDialer`] and
//! [`udp::DatagramDialer`]. Inbound protocols hand accepted traffic to
//! [`inbound::Handler`] for routing.
//!
//! # Transport composition
//!
//! A dialer opens the carrier needed by the layer above it. A proxy dialer
//! opens a carrier to its own server, then puts the caller's destination in
//! the proxy request. A TLS dialer wraps the byte stream returned by its lower
//! layer and authenticates its TLS peer. Giving each layer a lower dialer lets
//! the same handshake run over a direct connection or a detour selected by the
//! application.
//!
//! Byte streams and datagram paths have separate contracts. A stream supports
//! ordered byte I/O. A datagram path preserves packet boundaries and addresses,
//! which lets a QUIC endpoint run over direct UDP or a proxy association.
//! Creating a datagram path establishes the local socket or relay state.
//! Consumers establish remote reachability by exchanging traffic on that path.
//!
//! See [`stream::DialOptions`] for the socket and handshake budgets, and
//! [`stream::with_route_revision`] for identifying the route used by pooled
//! connections.

mod address;
/// Username/password credentials and validation for proxy protocols.
pub mod auth;
pub mod dns;
pub mod http;
pub mod hysteria2;
mod quic;

pub mod inbound;
pub mod multiplex;
#[cfg(feature = "naiveproxy")]
pub mod naiveproxy;
pub mod shadowsocks;
pub mod socket;
pub mod socks5;
pub mod stream;
/// Destinations, TCP dialing, and connected byte-stream sessions.
pub mod tcp;
pub mod trojan;

pub mod tuic;
pub mod udp;
pub mod uot;
pub mod v2ray;

/// Shared HTTP and SOCKS inbound negotiation.
pub mod mixed;
