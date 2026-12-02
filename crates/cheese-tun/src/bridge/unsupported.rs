use std::{future::Future, io, net::SocketAddr};

use tokio::sync::mpsc;

use super::Options;

/// Native bridge representation on platforms that lack the kernel backend.
pub struct Bridge;

impl Bridge {
    /// Reports that bridge is unavailable on this platform.
    pub fn bind(_: &Options, _: u32) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bridge requires Linux, macOS or Windows AMD64",
        ))
    }

    /// Returns without serving packets on platforms without a bridge.
    pub async fn serve(&self, _: impl Future<Output = ()>) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bridge requires Linux, macOS or Windows AMD64",
        ))
    }

    /// Reports that this platform cannot forward a native bridge packet.
    pub async fn forward(
        &self,
        _: &[u8],
        _: SocketAddr,
        _: mpsc::Sender<Vec<u8>>,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bridge requires Linux, macOS or Windows AMD64",
        ))
    }
}
