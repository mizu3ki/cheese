//! UDP outbound setup for consumers that preserve datagram boundaries.

use std::{future::Future, io};

use crate::socks5::UdpAssociation;

/// The UDP path chosen by the outbound configuration.
pub enum Outbound {
    Direct,
    Socks5(UdpAssociation),
}

pub trait Dialer: Send + Sync {
    fn open_udp(&self) -> impl Future<Output = io::Result<Outbound>> + Send;
}
