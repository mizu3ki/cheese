//! UDP outbound setup for consumers that preserve datagram boundaries.

use std::{future::Future, io, net::SocketAddr};

use crate::{socks5::UdpAssociation, tcp::Destination};

/// The UDP path chosen by the outbound configuration.
pub enum Outbound {
    Direct(Vec<SocketAddr>),
    Socks5(UdpAssociation, Destination),
}

pub trait Dialer: Send + Sync {
    fn open_udp(&self, target: &Destination) -> impl Future<Output = io::Result<Outbound>> + Send;
}
