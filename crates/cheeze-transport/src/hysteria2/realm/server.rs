use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};

use hyper::Method;
use quinn::{
    AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::{
    net::{UdpSocket, lookup_host},
    sync::mpsc,
    task::JoinSet,
    time::{Instant, interval, sleep, sleep_until, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::{stream::StreamDialer, tcp::Destination};

use super::{
    Options,
    control::Control,
    discover, invalid, permits, send_hellos,
    wire::{self, ACK, Addresses, Challenge, HELLO, Keys, Lifetime, Registration},
};

pub(in crate::hysteria2) struct Server {
    options: Options,
    socket: Arc<UdpSocket>,
    stun: mpsc::Receiver<Vec<u8>>,
    pending: Pending,
    mapping: Option<port_control_client::PortMapping>,
    wait_for_mapping: Option<Duration>,
    pub resolver: Option<Arc<dyn crate::socks5::RelayResolver>>,
}

type Pending = Arc<Mutex<Vec<Attempt>>>;

struct Attempt {
    keys: Keys,
    report: mpsc::Sender<(SocketAddr, u8)>,
}

impl Server {
    pub fn bind(
        socket: std::net::UdpSocket,
        options: Options,
    ) -> io::Result<(Self, Arc<dyn AsyncUdpSocket>)> {
        let local = socket.local_addr()?;
        let mapping_options = options
            .port_mapping
            .filter(|_| local.is_ipv4() || local.ip().is_unspecified());
        let mapping = mapping_options.and_then(|options| options.start(local));
        let sender = Arc::new(UdpSocket::from_std(socket.try_clone()?)?);
        let (deliver, stun) = mpsc::channel(64);
        let pending: Pending = Arc::default();
        let wrapper = Demux {
            inner: TokioRuntime.wrap_udp_socket(socket)?,
            stun: deliver,
            pending: pending.clone(),
        };
        Ok((
            Self {
                options,
                socket: sender,
                stun,
                pending,
                mapping,
                wait_for_mapping: mapping_options.map(|options| options.timeout),
                resolver: None,
            },
            Arc::new(wrapper),
        ))
    }

    pub async fn run(mut self, dialer: Arc<dyn StreamDialer>, shutdown: CancellationToken) {
        let control = match Control::new(&self.options, dialer) {
            Ok(control) => control,
            Err(error) => {
                tracing::warn!(%error, "Hysteria 2 Realm control initialization failed");
                return;
            }
        };
        loop {
            let (registration, addresses) = match self.retry_registration(&control, &shutdown).await
            {
                Some(registered) => registered,
                None => return,
            };
            tokio::select! {
                _ = shutdown.cancelled() => {}
                result = self.maintain(&control, &registration, &addresses) => {
                    if let Err(error) = result {
                        tracing::debug!(%error, "Hysteria 2 Realm session ended");
                    }
                }
            }
            let _ = timeout(
                Duration::from_millis(500),
                control.send(Method::DELETE, "", &registration.session_id, ()),
            )
            .await;
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = sleep(Duration::from_secs(1)) => {}
            }
        }
    }

    async fn retry_registration(
        &mut self,
        control: &Control,
        shutdown: &CancellationToken,
    ) -> Option<(Registration, Vec<SocketAddr>)> {
        loop {
            let result = tokio::select! {
                _ = shutdown.cancelled() => return None,
                result = self.register(control) => result,
            };
            match result {
                Ok(registered) => return Some(registered),
                Err(error) => tracing::warn!(%error, "Hysteria 2 Realm registration failed"),
            }
            tokio::select! {
                _ = shutdown.cancelled() => return None,
                _ = sleep(Duration::from_secs(2)) => {}
            }
        }
    }

    async fn register(&mut self, control: &Control) -> io::Result<(Registration, Vec<SocketAddr>)> {
        let addresses = self.addresses().await?;
        let registration = control
            .json(
                Method::POST,
                "",
                &self.options.token,
                Addresses {
                    addresses: &addresses,
                },
            )
            .await?;
        Ok((registration, addresses))
    }

    async fn addresses(&mut self) -> io::Result<Vec<SocketAddr>> {
        let local = self.socket.local_addr()?;
        let mut targets = Vec::new();
        for server in &self.options.stun_servers {
            let addresses = match server {
                Destination::Ip(address) => vec![*address],
                Destination::Domain(host, port) => match &self.resolver {
                    Some(resolver) => resolver.resolve(host, *port).await?,
                    None => lookup_host((host.as_str(), *port)).await?.collect(),
                },
            };
            for mut address in addresses
                .into_iter()
                .filter(|address| permits(&self.options, *address))
            {
                if !local.is_ipv4() && local.ip().is_unspecified() {
                    if let std::net::IpAddr::V4(v4) = address.ip() {
                        address.set_ip(v4.to_ipv6_mapped().into());
                    }
                } else if local.is_ipv4() != address.is_ipv4() {
                    continue;
                }
                if !targets.contains(&address) {
                    targets.push(address);
                }
            }
        }
        if targets.is_empty() {
            return Err(invalid(
                "no STUN server matches the listener address family",
            ));
        }
        let mut addresses = discover(&self.socket, &targets, Some(&mut self.stun))
            .await
            .unwrap_or_default();
        super::add_mapping(
            &mut addresses,
            self.mapping.as_ref(),
            self.wait_for_mapping.take(),
        )
        .await;
        if addresses.is_empty() {
            return Err(invalid("STUN servers did not return a mapped address"));
        }
        if !local.ip().is_unspecified() && !addresses.contains(&local) {
            addresses.push(local);
        }
        Ok(addresses)
    }

    async fn maintain(
        &mut self,
        control: &Control,
        registration: &Registration,
        addresses: &[SocketAddr],
    ) -> io::Result<()> {
        let mut stream = control.events(&registration.session_id).await?;
        let mut due = Instant::now() + lease(registration.ttl);
        let mut addresses = addresses.to_vec();
        let mut attempts = JoinSet::new();
        loop {
            tokio::select! {
                event = stream.next::<Challenge>() => {
                    let event = event?;
                    if event.addresses.len() > 128 || attempts.len() >= 64 { continue; }
                    let socket = self.socket.clone();
                    let pending = self.pending.clone();
                    let control = control.clone();
                    let token = registration.session_id.clone();
                    let local_addresses = addresses.clone();
                    attempts.spawn(async move {
                        connect_response(socket, pending, control, token, local_addresses, event).await
                    });
                }
                completed = attempts.join_next(), if !attempts.is_empty() => {
                    if let Some(Ok(Err(error))) = completed {
                        tracing::debug!(%error, "Hysteria 2 Realm punch attempt ended");
                    }
                }
                _ = sleep_until(due) => {
                    if let Ok(next) = self.addresses().await { addresses = next; }
                    let lifetime: Lifetime = control.json(Method::POST, "/heartbeat", &registration.session_id, Addresses { addresses: &addresses }).await?;
                    due = Instant::now() + lease(lifetime.ttl);
                }
            }
        }
    }
}

fn lease(ttl: u64) -> Duration {
    Duration::from_secs((ttl / 2).clamp(1, 1800))
}

async fn connect_response(
    socket: Arc<UdpSocket>,
    pending: Pending,
    control: Control,
    token: String,
    addresses: Vec<SocketAddr>,
    event: Challenge,
) -> io::Result<()> {
    let keys = event.keys()?;
    let path = format!("/connects/{}", event.nonce);
    let mut peers: Vec<_> = event
        .addresses
        .into_iter()
        .filter(|peer| peer.port() != 0 && !peer.ip().is_unspecified() && !peer.ip().is_multicast())
        .collect();
    if let SocketAddr::V6(local) = socket.local_addr()?
        && local.ip().is_unspecified()
    {
        for peer in &mut peers {
            if let std::net::IpAddr::V4(v4) = peer.ip() {
                peer.set_ip(v4.to_ipv6_mapped().into());
            }
        }
    }
    let (report, mut events) = mpsc::channel(4);
    {
        let mut attempts = pending.lock().unwrap();
        attempts.retain(|attempt| !attempt.report.is_closed());
        attempts.push(Attempt { keys, report });
    }
    control
        .send(
            Method::POST,
            &path,
            &token,
            Addresses {
                addresses: &addresses,
            },
        )
        .await?;
    timeout(Duration::from_secs(5), async {
        let mut repeat = interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                _ = repeat.tick() => send_hellos(&socket, &peers, keys).await?,
                event = events.recv() => {
                    let Some((peer, kind)) = event else { return Err(io::ErrorKind::UnexpectedEof.into()); };
                    if kind == HELLO {
                        socket.send_to(&keys.build(ACK)?, peer).await?;
                    }
                    return Ok(())
                }
            }
        }
    }).await?
}

#[derive(Debug)]
struct Demux {
    inner: Arc<dyn AsyncUdpSocket>,
    stun: mpsc::Sender<Vec<u8>>,
    pending: Pending,
}

impl std::fmt::Debug for Attempt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Attempt")
    }
}

impl Demux {
    fn intercept(&self, packet: &[u8], source: SocketAddr) -> bool {
        if wire::is_stun(packet) {
            let _ = self.stun.try_send(packet.to_vec());
            return true;
        }
        self.pending.lock().unwrap().iter().any(|attempt| {
            if let Some(kind) = attempt.keys.decode(packet) {
                let _ = attempt.report.try_send((source, kind));
                true
            } else {
                false
            }
        })
    }
}

impl AsyncUdpSocket for Demux {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        for _ in 0..8 {
            let received = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            let mut kept = 0;
            for index in 0..received {
                let mut packet = meta[index];
                let mut output = 0;
                if packet.stride == 0 {
                    continue;
                }
                for start in (0..packet.len).step_by(packet.stride) {
                    let end = (start + packet.stride).min(packet.len);
                    if !self.intercept(&bufs[index][start..end], packet.addr) {
                        bufs[index].copy_within(start..end, output);
                        output += end - start;
                    }
                }
                if output == 0 {
                    continue;
                }
                if kept != index {
                    let (earlier, later) = bufs.split_at_mut(index);
                    earlier[kept][..output].copy_from_slice(&later[0][..output]);
                }
                packet.len = output;
                packet.stride = packet.stride.min(output);
                meta[kept] = packet;
                kept += 1;
            }
            if kept != 0 {
                return Poll::Ready(Ok(kept));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
