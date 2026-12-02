use std::{io, net::SocketAddr, time::Duration};

use tokio::net::UdpSocket;

use super::Options;
use crate::inbound::{Datagram, DatagramSession, UdpNat};
use crate::tcp::Destination;

pub(super) fn configure(socket: &socket2::Socket, ipv6: bool, udp: bool) -> io::Result<()> {
    use super::set_int;
    use nix::sys::socket::{setsockopt, sockopt};

    setsockopt(socket, sockopt::IpTransparent, &true)?;
    if ipv6 {
        set_int(socket, libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT, 1)?;
    }
    if udp {
        setsockopt(socket, sockopt::Ipv4OrigDstAddr, &true)?;
        if ipv6 {
            setsockopt(socket, sockopt::Ipv6OrigDstAddr, &true)?;
        }
    }
    Ok(())
}

pub(super) fn address_v4(addr: libc::sockaddr_in) -> SocketAddr {
    SocketAddr::new(
        std::net::Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()).into(),
        u16::from_be(addr.sin_port),
    )
}

pub(super) fn address_v6(addr: libc::sockaddr_in6) -> SocketAddr {
    std::net::SocketAddrV6::new(
        std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr),
        u16::from_be(addr.sin6_port),
        u32::from_be(addr.sin6_flowinfo),
        addr.sin6_scope_id,
    )
    .into()
}

/// A transparent UDP listener preserving each packet's original destination.
pub struct Association {
    socket: UdpSocket,
    replies: Options,
    idle: Option<Duration>,
    limit: std::num::NonZeroUsize,
    nat: UdpNat,
}

impl Association {
    /// Wraps an already bound transparent listener.
    pub fn new(
        socket: UdpSocket,
        options: &Options,
        idle: Option<Duration>,
        limit: std::num::NonZeroUsize,
        nat: UdpNat,
    ) -> Self {
        Self {
            socket,
            replies: Options {
                transparent: true,
                reuse_address: true,
                namespace: options.namespace.clone(),
                managed_namespace: options.managed_namespace.clone(),
                interface: options.interface.clone(),
                routing_mark: options.routing_mark,
                ..Default::default()
            },
            idle,
            limit,
            nat,
        }
    }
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
        use std::os::fd::AsRawFd;
        let mut packet = vec![0; 65_535];
        loop {
            let datagram = self
                .socket
                .async_io(tokio::io::Interest::READABLE, || {
                    receive(self.socket.as_raw_fd(), &mut packet)
                })
                .await?;
            if let Some((size, source, destination)) = datagram {
                packet.truncate(size);
                return Ok(Datagram {
                    source,
                    destination: Destination::Ip(destination),
                    payload: packet,
                });
            }
        }
    }

    async fn send(
        &self,
        client: SocketAddr,
        source: &Destination,
        payload: &[u8],
    ) -> io::Result<()> {
        let Destination::Ip(source) = source else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "transparent UDP requires an IP source",
            ));
        };
        let reply = self.replies.bind_udp_to(*source, client)?;
        reply.send_to(payload, client).await?;
        Ok(())
    }
}

fn receive(
    fd: std::os::fd::RawFd,
    packet: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr, SocketAddr)>> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg};
    let mut iov = [io::IoSliceMut::new(packet)];
    let mut ancillary = nix::cmsg_space!(libc::sockaddr_in, libc::sockaddr_in6);
    let message =
        recvmsg::<SockaddrStorage>(fd, &mut iov, Some(&mut ancillary), MsgFlags::MSG_DONTWAIT)?;
    if message
        .flags
        .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
    {
        return Ok(None);
    }
    let Some(source) = message.address.and_then(|address| {
        address
            .as_sockaddr_in()
            .map(|address| SocketAddr::V4((*address).into()))
            .or_else(|| {
                address
                    .as_sockaddr_in6()
                    .map(|address| SocketAddr::V6((*address).into()))
            })
    }) else {
        return Ok(None);
    };
    Ok(message
        .cmsgs()?
        .find_map(|cmsg| match cmsg {
            ControlMessageOwned::Ipv4OrigDstAddr(address) => Some(address_v4(address)),
            ControlMessageOwned::Ipv6OrigDstAddr(address) => Some(address_v6(address)),
            _ => None,
        })
        .map(|destination| (message.bytes, canonical(source), canonical(destination))))
}

fn canonical(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map(|ip| SocketAddr::new(ip.into(), v6.port()))
            .unwrap_or(address),
        _ => address,
    }
}
