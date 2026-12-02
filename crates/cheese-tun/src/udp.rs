use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use cheese_transport::{
    inbound::{Datagram, DatagramSession, UdpNat},
    tcp::Destination,
};
use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use tokio::sync::{Mutex, mpsc};

pub(super) struct Association {
    device: Arc<tun_rs::AsyncDevice>,
    incoming: Mutex<mpsc::Receiver<Datagram>>,
    idle: Option<Duration>,
    limit: std::num::NonZeroUsize,
    nat: UdpNat,
}

impl Association {
    pub(super) fn new(
        device: Arc<tun_rs::AsyncDevice>,
        incoming: mpsc::Receiver<Datagram>,
        idle: Option<Duration>,
        limit: std::num::NonZeroUsize,
        nat: UdpNat,
    ) -> Self {
        Self {
            device,
            incoming: Mutex::new(incoming),
            idle,
            limit,
            nat,
        }
    }
}

pub(super) fn read(frame: &[u8]) -> Option<Datagram> {
    let packet = SlicedPacket::from_ip(frame).ok()?;
    let (src, dst) = match packet.net? {
        NetSlice::Ipv4(ip) => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        NetSlice::Ipv6(ip) => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
    };
    if !unicast(src) || !unicast(dst) {
        return None;
    }
    let TransportSlice::Udp(udp) = packet.transport? else {
        return None;
    };
    if udp.destination_port() == 0 {
        return None;
    }
    Some(Datagram {
        source: SocketAddr::new(src, udp.source_port()),
        destination: Destination::Ip(SocketAddr::new(dst, udp.destination_port())),
        payload: udp.payload().to_vec(),
    })
}

fn unicast(address: std::net::IpAddr) -> bool {
    !address.is_multicast()
        && !address.is_unspecified()
        && !matches!(address, std::net::IpAddr::V4(address) if address.is_broadcast())
}

impl DatagramSession for Association {
    fn auth_user(&self) -> Option<&str> {
        None
    }

    fn idle_timeout(&self) -> Option<Duration> {
        self.idle
    }

    fn flow_limit(&self) -> Option<std::num::NonZeroUsize> {
        Some(self.limit)
    }

    fn udp_nat(&self) -> Option<UdpNat> {
        Some(self.nat)
    }

    async fn recv(&self) -> io::Result<Datagram> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "TUN UDP input shut down"))
    }

    async fn send(
        &self,
        client: SocketAddr,
        source: &Destination,
        payload: &[u8],
    ) -> io::Result<()> {
        let builder = match (source, client) {
            (Destination::Ip(SocketAddr::V4(source)), SocketAddr::V4(client)) => {
                PacketBuilder::ipv4(source.ip().octets(), client.ip().octets(), 64)
                    .udp(source.port(), client.port())
            }
            (Destination::Ip(SocketAddr::V6(source)), SocketAddr::V6(client)) => {
                PacketBuilder::ipv6(source.ip().octets(), client.ip().octets(), 64)
                    .udp(source.port(), client.port())
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUN UDP source family must match the client",
                ));
            }
        };
        let mut frame = Vec::with_capacity(builder.size(payload.len()));
        builder
            .write(&mut frame, payload)
            .map_err(io::Error::other)?;
        super::send_packet(&self.device, &frame).await
    }
}
