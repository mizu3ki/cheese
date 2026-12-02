use std::{io, net::SocketAddr, path::Path};

use netstack_smoltcp::smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
use nfq::{Queue, Verdict};
use tokio::io::unix::AsyncFd;

use crate::{Packet, PacketHandler, PacketNetwork, PreMatch, RedirectOptions};

pub(super) fn bind(number: u16, namespace: Option<&Path>) -> io::Result<AsyncFd<Queue>> {
    let open = || {
        let mut queue = Queue::open()?;
        queue.bind(number)?;
        queue.set_recv_uid_gid(number, true)?;
        queue.set_nonblocking(true);
        Ok(queue)
    };
    let queue = match namespace {
        Some(namespace) => cheese_platform::namespace::enter(namespace, open)?,
        None => open()?,
    };
    // SAFETY: Queue owns its netlink descriptor until it is dropped.
    Ok(unsafe { AsyncFd::register_with_interest(queue, tokio::io::Interest::READABLE) }?)
}

pub(super) async fn run(
    queue: Option<AsyncFd<Queue>>,
    settings: &RedirectOptions,
    handler: impl PacketHandler,
) -> io::Result<()> {
    let Some(mut queue) = queue else {
        return std::future::pending().await;
    };
    loop {
        let mut ready = queue.readable_mut().await?;
        let message = ready.try_io(|queue| queue.get_mut().recv());
        let Ok(message) = message else { continue };
        let mut message = message?;
        let verdict = packet(
            message.get_payload(),
            message.get_uid(),
            message.get_hw_addr(),
        )
        .map_or(PreMatch::Intercept, |packet| handler.pre_match(packet));
        match verdict {
            PreMatch::Intercept => message.set_verdict(Verdict::Accept),
            PreMatch::Bypass => {
                message.set_nfmark(settings.reset_mark);
                message.set_verdict(Verdict::Accept);
            }
            PreMatch::Drop => message.set_verdict(Verdict::Drop),
        }
        drop(ready);
        queue.get_mut().verdict(message)?;
    }
}

fn packet<'a>(payload: &'a [u8], uid: Option<u32>, mac: Option<&'a [u8]>) -> Option<Packet<'a>> {
    let (src, dst, protocol, payload) = match payload.first()? >> 4 {
        4 => {
            let packet = Ipv4Packet::new_checked(payload).ok()?;
            (
                packet.src_addr().into(),
                packet.dst_addr().into(),
                packet.next_header(),
                packet.payload(),
            )
        }
        6 => {
            let packet = Ipv6Packet::new_checked(payload).ok()?;
            (
                packet.src_addr().into(),
                packet.dst_addr().into(),
                packet.next_header(),
                packet.payload(),
            )
        }
        _ => return None,
    };
    let (network, from, to, data) = match protocol {
        IpProtocol::Tcp => {
            let packet = TcpPacket::new_checked(payload).ok()?;
            if !packet.syn() || packet.ack() {
                return None;
            }
            (
                PacketNetwork::Tcp,
                packet.src_port(),
                packet.dst_port(),
                &[][..],
            )
        }
        IpProtocol::Udp => {
            let packet = UdpPacket::new_checked(payload).ok()?;
            (
                PacketNetwork::Udp,
                packet.src_port(),
                packet.dst_port(),
                packet.payload(),
            )
        }
        _ => return None,
    };
    Some(Packet {
        source: SocketAddr::new(src, from),
        destination: SocketAddr::new(dst, to),
        network,
        uid,
        mac: mac.and_then(|mac| mac.try_into().ok()),
        payload: data,
    })
}
