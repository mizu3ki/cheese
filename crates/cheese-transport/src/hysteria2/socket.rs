use std::{
    collections::VecDeque,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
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

/// Settings for rotating the remote UDP destination port without changing the
/// logical QUIC peer.
#[derive(Clone, Debug)]
pub struct PortHopping {
    /// Inclusive port ranges. Supply at least one range with start no greater than end.
    pub ports: Vec<(u16, u16)>,
    /// Minimum time between port selections.
    pub interval: Duration,
    /// Maximum time between port selections, treated as at least the minimum.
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

pub(super) fn direct(socket: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    TokioRuntime.wrap_udp_socket(socket)
}

pub(super) fn endpoint(
    socket: Arc<dyn AsyncUdpSocket>,
    config: quinn::EndpointConfig,
    server: Option<quinn::ServerConfig>,
    obfs: Option<Obfuscation>,
    hopping: Option<(SocketAddr, PortHopping)>,
) -> io::Result<Endpoint> {
    let socket = wrap(socket, obfs, hopping)?;
    Endpoint::new_with_abstract_socket(config, server, socket, Arc::new(TokioRuntime))
}

pub(super) fn wrap(
    socket: Arc<dyn AsyncUdpSocket>,
    obfs: Option<Obfuscation>,
    hopping: Option<(SocketAddr, PortHopping)>,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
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
        let fragments = matches!(obfs, Some(Obfuscation::Gecko { .. }))
            .then(|| FragmentSender::new(socket.clone()));
        Arc::new(Carrier {
            fragments,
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
    Ok(socket)
}

struct FragmentBatch {
    destination: SocketAddr,
    src_ip: Option<IpAddr>,
    packets: Vec<Vec<u8>>,
}

struct FragmentSender {
    tx: tokio::sync::mpsc::Sender<FragmentBatch>,
    worker: tokio::task::JoinHandle<()>,
}

impl FragmentSender {
    fn new(socket: Arc<dyn AsyncUdpSocket>) -> Self {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<FragmentBatch>(16);
        let worker = tokio::spawn(async move {
            let mut poller = socket.clone().create_io_poller();
            'batches: while let Some(batch) = rx.recv().await {
                for packet in batch.packets {
                    let transmit = Transmit {
                        destination: batch.destination,
                        src_ip: batch.src_ip,
                        contents: &packet,
                        segment_size: None,
                        ecn: None,
                    };
                    loop {
                        match socket.try_send(&transmit) {
                            Ok(()) => break,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                if std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Err(error) => {
                                tracing::debug!(%error, "Gecko fragment send failed");
                                continue 'batches;
                            }
                        }
                    }
                }
            }
        });
        Self { tx, worker }
    }
}

impl Drop for FragmentSender {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

struct Carrier {
    fragments: Option<FragmentSender>,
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
        match &self.fragments {
            Some(sender) => crate::quic::tunnel::queue_poller(sender.tx.clone()),
            None => self.inner.clone().create_io_poller(),
        }
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let destination = self
            .hopper
            .as_ref()
            .map_or(transmit.destination, Hopper::destination);
        if let (Some(sender), Some(codec)) = (&self.fragments, &self.codec) {
            let permit = sender.tx.try_reserve().map_err(|err| match err {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    io::Error::from(io::ErrorKind::WouldBlock)
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    io::Error::from(io::ErrorKind::BrokenPipe)
                }
            })?;
            permit.send(FragmentBatch {
                destination,
                src_ip: transmit.src_ip,
                packets: codec.encode(transmit.contents)?,
            });
            return Ok(());
        }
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
            send(&codec.salamander(transmit.contents)?)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::mpsc;

    #[derive(Debug)]
    struct OneFragment {
        writable: AtomicBool,
        sent: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
    }
    #[derive(Debug)]
    struct NextWrite(Arc<OneFragment>);
    impl UdpPoller for NextWrite {
        fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.0.writable.store(true, Ordering::Relaxed);
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncUdpSocket for OneFragment {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(NextWrite(self))
        }
        fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
            if !self.writable.swap(false, Ordering::Relaxed) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.sent
                .send((transmit.destination, transmit.contents.to_vec()))
                .unwrap();
            Ok(())
        }
        fn poll_recv(
            &self,
            _: &mut Context<'_>,
            _: &mut [IoSliceMut<'_>],
            _: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(([127, 0, 0, 1], 0).into())
        }
    }

    #[tokio::test]
    async fn gecko_reassembles_when_only_one_fragment_fits_per_write_notification() {
        let (sent, mut wire) = mpsc::unbounded_channel();
        let inner = Arc::new(OneFragment {
            writable: AtomicBool::new(true),
            sent,
        });
        let obfs = Obfuscation::Gecko {
            password: "test".into(),
            min_packet_size: 512,
            max_packet_size: 1200,
        };
        let decoder = Codec::new(obfs.clone());
        let carrier = Carrier {
            fragments: Some(FragmentSender::new(inner.clone())),
            inner,
            codec: Some(Codec::new(obfs)),
            hopper: None,
            reads: Mutex::new(Reads {
                buffer: Vec::new(),
                fragments: Default::default(),
                ready: Default::default(),
            }),
        };
        let mut fragments = Fragments::default();
        for port in [443, 8443] {
            let addr = ([127, 0, 0, 1], port).into();
            carrier
                .try_send(&Transmit {
                    destination: addr,
                    contents: &vec![0xc0; 1200],
                    src_ip: None,
                    segment_size: None,
                    ecn: None,
                })
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            for port in [443, 8443] {
                loop {
                    let (peer, mut data) = wire.recv().await.unwrap();
                    assert_eq!(peer.port(), port);
                    if let Some(packet) = decoder.decode(&mut data, peer, &mut fragments) {
                        assert_eq!(packet, vec![0xc0; 1200]);
                        break;
                    }
                }
            }
        })
        .await
        .unwrap();
    }
}
