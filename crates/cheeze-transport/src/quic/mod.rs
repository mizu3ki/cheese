use std::{io, net::SocketAddr, sync::Arc};

use quinn::AsyncUdpSocket;

use crate::udp::Outbound;

mod socks;
mod tunnel;

/// Direct paths retain every address so the client can race connection attempts.
pub(crate) enum ClientPath {
    Direct(Vec<SocketAddr>),
    Proxied {
        socket: Arc<dyn AsyncUdpSocket>,
        remote: SocketAddr,
    },
}

impl ClientPath {
    pub(crate) fn from_outbound(path: Outbound, hopping: bool) -> io::Result<Self> {
        use tunnel::DatagramTunnel;

        let (socket, remote) = match path {
            Outbound::Direct(addresses) => return Ok(Self::Direct(addresses)),
            Outbound::Socks5(association, target) => socks::socket(association, target, hopping)?,
            Outbound::Hysteria2(session) => {
                tunnel::socket(DatagramTunnel::Hysteria2(session), hopping)
            }
            Outbound::Trojan(session) => tunnel::socket(DatagramTunnel::Trojan(session), hopping),
        };
        Ok(Self::Proxied { socket, remote })
    }
}
