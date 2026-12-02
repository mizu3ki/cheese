//! Transport building blocks for proxy clients and servers.
//!
//! Outbound components compose through [`stream::StreamDialer`] and
//! [`udp::DatagramDialer`]. Inbound protocols hand accepted traffic to
//! [`inbound::Handler`] for routing.

mod address;
/// Username/password credentials and validation for proxy protocols.
pub mod auth;
pub mod dns;
pub mod http;
pub mod hysteria2;
mod quic;

pub mod inbound;
pub mod multiplex;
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
