use std::{
    collections::VecDeque,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use quinn::{
    AsyncUdpSocket, Endpoint, Runtime, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};

use super::obfs::{Codec, Fragments, Obfuscation};

#[derive(Clone, Debug)]
pub struct PortHopping {
    pub ports: Vec<(u16, u16)>,
    pub interval: Duration,
    pub interval_max: Duration,
}

impl PortHopping {
    fn pick(&self) -> u16 {
        // Ranges are configured in order and contain at most 65535 ports each.
        let count: u64 = self
            .ports
            .iter()
            .map(|&(start, end)| u64::from(end - start) + 1)
            .sum();
        let mut nth = fastrand::u64(..count);
        for &(start, end) in &self.ports {
            let count = u64::from(end - start) + 1;
            if nth < count {
                return start + nth as u16;
            }
            nth -= count;
        }
        unreachable!("port belongs to one of the configured ranges")
    }

    fn interval(&self) -> Duration {
        let min = self.interval.as_millis() as u64;
        let max = self.interval_max.max(self.interval).as_millis() as u64;
        Duration::from_millis(fastrand::u64(min..=max))
    }
}

struct Hopper {
    logical: SocketAddr,
    options: PortHopping,
    route: Mutex<(Instant, u16)>,
}

impl Hopper {
    fn new(logical: SocketAddr, options: PortHopping) -> Self {
        let route = Mutex::new((Instant::now() + options.interval(), options.pick()));
        Self {
            logical,
            options,
            route,
        }
    }

    fn destination(&self) -> SocketAddr {
        let mut route = self.route.lock().unwrap();
        let now = Instant::now();
        if now >= route.0 {
            *route = (now + self.options.interval(), self.options.pick());
            tracing::trace!(peer = %self.logical, port = route.1, "Hysteria 2 selected a hop port");
        }
        SocketAddr::new(self.logical.ip(), route.1)
    }

    fn accepts(&self, address: SocketAddr) -> bool {
        address.ip() == self.logical.ip()
            && (address.port() == self.logical.port()
                || self
                    .options
                    .ports
                    .iter()
                    .any(|&(start, end)| (start..=end).contains(&address.port())))
    }
}

pub(super) fn direct(address: SocketAddr) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let socket = std::net::UdpSocket::bind(address)?;
    socket.set_nonblocking(true)?;
    TokioRuntime.wrap_udp_socket(socket)
}

pub(super) fn endpoint(
    socket: Arc<dyn AsyncUdpSocket>,
    server: Option<quinn::ServerConfig>,
    obfs: Option<Obfuscation>,
    hopping: Option<(SocketAddr, PortHopping)>,
) -> io::Result<Endpoint> {
    if let Some((_, ports)) = &hopping
        && (ports.ports.is_empty()
            || ports
                .ports
                .iter()
                .any(|&(first, last)| first == 0 || last < first)
            || ports.interval < Duration::from_millis(1)
            || ports.interval_max < ports.interval)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Hysteria 2 port hopping options",
        ));
    }
    let socket = if obfs.is_none() && hopping.is_none() {
        socket
    } else {
        Arc::new(Carrier {
            inner: socket,
            codec: obfs.map(Codec::new),
            hopper: hopping.map(|(addr, options)| Hopper::new(addr, options)),
            reads: Mutex::new(Reads {
                buffer: vec![0; 65536],
                fragments: Fragments::default(),
                ready: VecDeque::new(),
            }),
        })
    };
    Endpoint::new_with_abstract_socket(Default::default(), server, socket, Arc::new(TokioRuntime))
}

struct Carrier {
    inner: Arc<dyn AsyncUdpSocket>,
    codec: Option<Codec>,
    hopper: Option<Hopper>,
    reads: Mutex<Reads>,
}

struct Reads {
    buffer: Vec<u8>,
    fragments: Fragments,
    ready: VecDeque<(Vec<u8>, RecvMeta)>,
}

impl std::fmt::Debug for Carrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2Carrier").finish_non_exhaustive()
    }
}

impl Carrier {
    fn decode_batch(&self, reads: &mut Reads, metadata: RecvMeta) {
        let peer = match &self.hopper {
            Some(hopper) if hopper.accepts(metadata.addr) => hopper.logical,
            Some(_) => return,
            None => metadata.addr,
        };
        // A native socket can return a GRO batch even when Quinn sees a
        // non-batching wrapper. Decode each wire datagram independently.
        for datagram in reads.buffer[..metadata.len].chunks_mut(metadata.stride.max(1)) {
            let packet = match &self.codec {
                Some(codec) => match codec.decode(datagram, metadata.addr, &mut reads.fragments) {
                    Some(packet) => packet,
                    None => continue,
                },
                None => datagram.to_vec(),
            };
            let len = packet.len();
            reads.ready.push_back((
                packet,
                RecvMeta {
                    addr: peer,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: metadata.dst_ip,
                },
            ));
        }
    }
}

impl AsyncUdpSocket for Carrier {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let destination = self
            .hopper
            .as_ref()
            .map_or(transmit.destination, Hopper::destination);
        let send = |contents: &[u8]| {
            self.inner.try_send(&Transmit {
                destination,
                contents,
                segment_size: None,
                ecn: None,
                src_ip: transmit.src_ip,
            })
        };
        if let Some(codec) = &self.codec {
            for packet in codec.encode(transmit.contents)? {
                send(&packet)?;
            }
            Ok(())
        } else {
            send(transmit.contents)
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(dest), Some(output)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        let reads = &mut *self.reads.lock().unwrap();
        for _ in 0..32 {
            while let Some((packet, metadata)) = reads.ready.pop_front() {
                if let Some(dest) = dest.get_mut(..packet.len()) {
                    dest.copy_from_slice(&packet);
                    *output = metadata;
                    return Poll::Ready(Ok(1));
                }
            }
            let mut metadata = [RecvMeta::default()];
            let count = ready!(self.inner.poll_recv(
                cx,
                &mut [IoSliceMut::new(&mut reads.buffer)],
                &mut metadata
            ))?;
            if count == 0 {
                return Poll::Ready(Ok(0));
            }
            self.decode_batch(reads, metadata[0]);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}
