use std::{
    ffi::CString,
    future::Future,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    ops::RangeInclusive,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use cheese_platform::network::Snapshot;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::mpsc;

use super::{Options, flow::Flows, frame, icmp::ErrorPacket, rewrite};

mod divert;
mod driver_files;
use divert::Handle;

/// Windows AMD64 bridge backed by a signed WinDivert driver.
pub struct Bridge {
    native: Arc<Handle>,
    flows: Arc<Mutex<Flows>>,
    ports: RangeInclusive<u16>,
    _reservations: Vec<Socket>,
    interface: Option<String>,
    snapshot: Mutex<Option<(Instant, Snapshot)>>,
}

struct StopReceive<'a>(&'a Handle);

impl Drop for StopReceive<'_> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

const PORTS_PER_BRIDGE: u16 = 128;
const START_PORT: u16 = 32768;

impl Bridge {
    /// Reserves source ports and opens the driver adapter for native bridge forwarding.
    pub fn bind(config: &Options, instance: u32) -> io::Result<Self> {
        let index = u16::try_from(instance)
            .ok()
            .filter(|index| *index < 64)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "at most 64 bridge instances are supported",
                )
            })?;
        let start = START_PORT + index * PORTS_PER_BRIDGE;
        let end = start + PORTS_PER_BRIDGE - 1;
        let ports = start..=end;
        let reservations = reserve_ports(ports.clone())?;
        let filter = CString::new(format!(
            "inbound and !loopback and ((tcp.DstPort >= {start} and tcp.DstPort <= {end}) or (udp.DstPort >= {start} and udp.DstPort <= {end}) or icmp.Type == 0 or icmp.Type == 3 or icmp.Type == 11 or icmp.Type == 12 or icmpv6.Type == 129 or (icmpv6.Type >= 1 and icmpv6.Type <= 4))"
        )).expect("numeric filter");
        let native = Arc::new(Handle::open(&filter, -(index as i16))?);
        Ok(Self {
            native,
            flows: Arc::default(),
            ports,
            _reservations: reservations,
            interface: config.interface.clone(),
            snapshot: Mutex::default(),
        })
    }

    /// Receives replies to translated traffic and reinjects unrelated packets unchanged.
    pub async fn serve(&self, stop: impl Future<Output = ()>) -> io::Result<()> {
        let _stop_receive = StopReceive(&self.native);
        let native = self.native.clone();
        let flows = self.flows.clone();
        let mut worker = tokio::task::spawn_blocking(move || receive(&native, &flows));
        tokio::pin!(stop);
        tokio::select! {
            () = &mut stop => {
                self.native.stop();
                worker.await.map_err(io::Error::other)?
            }
            result = &mut worker => result.map_err(io::Error::other)?,
        }
    }

    /// Sends a translated IP packet using the selected native network.
    pub async fn forward(
        &self,
        bytes: &[u8],
        target: SocketAddr,
        reply: mpsc::Sender<Vec<u8>>,
    ) -> io::Result<()> {
        if let Some(error) = ErrorPacket::parse(bytes) {
            if target.is_ipv4() != error.quote().endpoints.source.is_ipv4() {
                return Ok(());
            }
            let guest = self.source(target.ip())?;
            let transferred = self
                .flows
                .lock()
                .unwrap()
                .forward_error(&error, bytes, guest, target);
            if let Some(mut packet) = transferred {
                return self.native.inject(&mut packet);
            }
            return Ok(());
        }
        let Some(frame) = frame(bytes) else {
            return Ok(());
        };
        if frame.reply || target.is_ipv4() != frame.endpoints.destination.is_ipv4() {
            return Ok(());
        }
        let source = self.source(target.ip())?;
        let translated = self.flows.lock().unwrap().remember(
            &frame,
            source,
            target,
            reply,
            self.ports.clone(),
        )?;
        let mut bytes = bytes.to_vec();
        if target != frame.endpoints.destination {
            rewrite(&mut bytes, &frame, target, false)?;
        }
        rewrite(&mut bytes, &frame, translated, true)?;
        self.native.inject(&mut bytes)
    }

    fn source(&self, destination: IpAddr) -> io::Result<IpAddr> {
        let mut current = self.snapshot.lock().unwrap();
        if current
            .as_ref()
            .is_none_or(|(expires, _)| *expires <= Instant::now())
        {
            *current = Some((
                Instant::now() + Duration::from_secs(2),
                Snapshot::read(false)?,
            ));
        }
        let (_, snapshot) = current.as_ref().unwrap();
        let interface = match &self.interface {
            Some(configured) => cheese_platform::interface_index(configured).and_then(|index| {
                snapshot
                    .interfaces
                    .iter()
                    .find(|interface| interface.index == index)
            }),
            None => snapshot.default_interface(destination.is_ipv6()),
        }
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "no bridge egress interface",
            )
        })?;
        let address = interface
            .addresses
            .iter()
            .find(|address| address.contains(&destination))
            .or_else(|| {
                interface.addresses.iter().find(|address| {
                    address.addr().is_ipv6() == destination.is_ipv6()
                        && !matches!(address.addr(), IpAddr::V6(ip) if ip.is_unicast_link_local())
                })
            });
        address.map(|address| address.addr()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no bridge source on the egress network",
            )
        })
    }
}

fn reserve_ports(ports: RangeInclusive<u16>) -> io::Result<Vec<Socket>> {
    let mut sockets = Vec::with_capacity(ports.clone().count() * 2);
    for port in ports {
        for (kind, protocol) in [(Type::STREAM, Protocol::TCP), (Type::DGRAM, Protocol::UDP)] {
            let socket = Socket::new(Domain::IPV6, kind, Some(protocol))?;
            socket.set_only_v6(false)?;
            socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port).into())?;
            sockets.push(socket);
        }
    }
    Ok(sockets)
}

fn receive(native: &Handle, flows: &Mutex<Flows>) -> io::Result<()> {
    let mut packet = vec![0; 65_575];
    while let Some((len, mut address)) = native.receive(&mut packet)? {
        let bytes = &mut packet[..len];
        if let Some(sink) = flows.lock().unwrap().translate_reply(bytes)? {
            let _ = sink.try_send(bytes.to_vec());
        } else if let Err(error) = native.pass(bytes, &mut address) {
            tracing::debug!(%error, "reinject unrelated bridge packet");
        }
    }
    Ok(())
}
