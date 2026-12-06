use std::{
    future::poll_fn,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use cheese_cronet::UdpCarrier;
use quinn::{
    AsyncUdpSocket,
    udp::{RecvMeta, Transmit},
};
use tokio::net::UdpSocket;

pub(super) fn direct_loopback(peer: SocketAddr) -> IpAddr {
    match peer {
        SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
        SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
    }
}

// Cronet requires a connected native descriptor. The relay keeps the
// configured UDP path, including Realm, detours, obfuscation and port hopping.
pub(super) async fn connect(
    upstream: Arc<dyn AsyncUdpSocket>,
    peer: SocketAddr,
    loopback: IpAddr,
    mapping: Option<port_control_client::PortMapping>,
) -> io::Result<UdpCarrier> {
    let native = UdpSocket::bind((loopback, 0)).await?;
    let relay = UdpSocket::bind((loopback, 0)).await?;
    native.connect(relay.local_addr()?).await?;
    relay.connect(native.local_addr()?).await?;
    let socket = native.into_std()?;
    let task = tokio::spawn(async move {
        let _mapping = mapping;
        let result = tokio::select! {
            result = send(&relay, &upstream, peer) => result,
            result = receive(&relay, &upstream, peer) => result,
        };
        if let Err(error) = result {
            tracing::debug!(%error, "Cronet Hysteria 2 UDP carrier ended");
        }
    });
    Ok(UdpCarrier {
        socket,
        relay: task.abort_handle(),
    })
}

async fn send(
    relay: &UdpSocket,
    upstream: &Arc<dyn AsyncUdpSocket>,
    peer: SocketAddr,
) -> io::Result<()> {
    let mut buffer = vec![0; 65536];
    let mut writable = upstream.clone().create_io_poller();
    loop {
        let size = relay.recv(&mut buffer).await?;
        let packet = Transmit {
            destination: peer,
            contents: &buffer[..size],
            src_ip: None,
            segment_size: None,
            ecn: None,
        };
        loop {
            match upstream.try_send(&packet) {
                Ok(()) => break,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    poll_fn(|cx| writable.as_mut().poll_writable(cx)).await?;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

async fn receive(
    relay: &UdpSocket,
    upstream: &Arc<dyn AsyncUdpSocket>,
    peer: SocketAddr,
) -> io::Result<()> {
    let mut buffer = vec![0; 65536];
    let mut metadata = [RecvMeta::default()];
    loop {
        let count = poll_fn(|cx| {
            upstream.poll_recv(cx, &mut [IoSliceMut::new(&mut buffer)], &mut metadata)
        })
        .await?;
        if count != 0 && metadata[0].addr == peer {
            let frame = metadata[0];
            for packet in buffer[..frame.len].chunks(frame.stride.max(1)) {
                relay.send(packet).await?;
            }
        }
    }
}
