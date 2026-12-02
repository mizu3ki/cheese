use std::{io, net::SocketAddr, time::Duration};

use cheese_transport::{
    inbound::{Datagram, DatagramSession},
    tcp::Destination,
};
use tokio::net::UdpSocket;

#[derive(Clone)]
pub(super) struct Target {
    pub address: Option<String>,
    pub port: Option<u16>,
}

impl Target {
    pub fn destination(&self, local: SocketAddr) -> Destination {
        let port = self.port.unwrap_or(local.port());
        match &self.address {
            Some(host) => match host.parse() {
                Ok(ip) => Destination::Ip(SocketAddr::new(ip, port)),
                Err(_) => Destination::Domain(host.clone(), port),
            },
            None => Destination::Ip(SocketAddr::new(local.ip(), port)),
        }
    }
}

pub(in crate::service) struct Association {
    pub socket: UdpSocket,
    pub target: Destination,
    pub idle: Option<Duration>,
}

impl DatagramSession for Association {
    fn auth_user(&self) -> Option<&str> {
        None
    }

    fn idle_timeout(&self) -> Option<Duration> {
        self.idle
    }

    async fn recv(&self) -> io::Result<Datagram> {
        let mut packet = vec![0; usize::from(u16::MAX)];
        let (length, source) = self.socket.recv_from(&mut packet).await?;
        packet.truncate(length);
        Ok(Datagram {
            source,
            destination: self.target.clone(),
            payload: packet,
        })
    }

    async fn send(&self, client: SocketAddr, _: &Destination, data: &[u8]) -> io::Result<()> {
        self.socket.send_to(data, client).await.map(|_| ())
    }
}
