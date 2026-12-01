mod packet;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use cheeze_rules::{MatchContext, Network};
use cheeze_tls::{TimeProvider, UnixTime};
use cheeze_transport::{
    tcp::{Destination, Dialer},
    udp,
};
use tokio::{
    net::UdpSocket,
    time::{sleep, timeout},
};

use super::{invalid, outbound::Outbounds};
use crate::config::NtpConfig;

const SYNC_TIMEOUT: Duration = Duration::from_secs(5);
const PEER_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Default)]
struct Clock {
    offset_ns: AtomicI64,
}

impl TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        let offset = self.offset_ns.load(Ordering::Relaxed);
        let magnitude = Duration::from_nanos(offset.unsigned_abs());
        let now = SystemTime::now();
        let now = if offset < 0 {
            now.checked_sub(magnitude)?
        } else {
            now.checked_add(magnitude)?
        };
        now.duration_since(UNIX_EPOCH)
            .ok()
            .map(UnixTime::since_unix_epoch)
    }
}

pub(super) struct Service {
    options: NtpConfig,
    clock: Arc<Clock>,
}

impl Service {
    pub fn new(options: NtpConfig) -> Self {
        Self {
            options,
            clock: Arc::new(Clock::default()),
        }
    }

    pub fn time_provider(&self) -> Arc<dyn TimeProvider> {
        self.clock.clone()
    }

    pub fn validate(&self, outbounds: &Outbounds) -> io::Result<()> {
        self.detour(outbounds).map(|_| ())
    }

    fn detour(&self, outbounds: &Outbounds) -> io::Result<Option<usize>> {
        self.options
            .detour
            .as_deref()
            .map(|tag| {
                outbounds
                    .index(Some(tag))
                    .ok_or_else(|| invalid(format!("ntp.detour: outbound {tag:?} not found")))
            })
            .transpose()
    }

    pub async fn refresh(&self, outbounds: &Outbounds, dialer: &impl Dialer) {
        let result = timeout(SYNC_TIMEOUT, self.query(outbounds, dialer)).await;
        match result.map_err(io::Error::from).and_then(|result| result) {
            Ok(offset_ns) => {
                self.clock.offset_ns.store(offset_ns, Ordering::Relaxed);
                tracing::debug!(target: "ntp", offset_ns, "NTP clock synchronized");
            }
            Err(error) => tracing::warn!(target: "ntp", %error, "NTP synchronization failed"),
        }
    }

    pub async fn run(&self, outbounds: &Outbounds, dialer: &impl Dialer) {
        loop {
            sleep(self.options.interval).await;
            self.refresh(outbounds, dialer).await;
        }
    }

    async fn query(&self, outbounds: &Outbounds, dialer: &impl Dialer) -> io::Result<i64> {
        let detour = self.detour(outbounds)?;
        let path = match (&self.options.server, &self.options.resolver, detour) {
            (Destination::Domain(host, port), Some(resolver), _) => {
                let addresses = self
                    .resolve(outbounds, host, Some((&resolver.server, resolver.strategy)))
                    .await?;
                let addresses = addresses.into_iter().map(|ip| SocketAddr::new(ip, *port));
                if let Some(index) = detour {
                    let target = addresses
                        .into_iter()
                        .next()
                        .ok_or_else(|| invalid("no NTP server addresses"))?;
                    outbounds
                        .open_udp(dialer, index, &Destination::Ip(target))
                        .await?
                } else {
                    udp::Outbound::Direct(addresses.collect())
                }
            }
            (target, _, Some(index)) => outbounds.open_udp(dialer, index, target).await?,
            (Destination::Ip(address), _, None) => udp::Outbound::Direct(vec![*address]),
            (Destination::Domain(host, port), _, None) => udp::Outbound::Direct(
                self.resolve(outbounds, host, None)
                    .await?
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, *port))
                    .collect(),
            ),
        };
        match path {
            udp::Outbound::Direct(addresses) => query_direct(addresses).await,
            udp::Outbound::Socks5(association, target) => {
                let request = packet::request(SystemTime::now())?;
                let sent = Instant::now();
                association.send_to(&request, &target).await?;
                let mut reply = [0; 512];
                loop {
                    let (size, source) = association.recv_from(&mut reply).await?;
                    if matches_source(&target, &source) {
                        return packet::offset(&request, &reply[..size], sent.elapsed());
                    }
                }
            }
        }
    }

    async fn resolve(
        &self,
        outbounds: &Outbounds,
        host: &str,
        resolver: Option<(&str, Option<crate::config::DomainStrategy>)>,
    ) -> io::Result<Vec<IpAddr>> {
        let (tag, strategy) =
            resolver.map_or((None, None), |(tag, strategy)| (Some(tag), strategy));
        outbounds
            .resolve(
                host,
                tag,
                strategy,
                &MatchContext {
                    network: Some(Network::Udp),
                    destination_domain: Some(host),
                    destination_port: port(&self.options.server),
                    ..Default::default()
                },
            )
            .await
    }
}

async fn query_direct(addresses: Vec<SocketAddr>) -> io::Result<i64> {
    let mut error = io::Error::new(io::ErrorKind::NotFound, "no NTP server addresses");
    for address in addresses {
        match timeout(PEER_TIMEOUT, query_peer(address))
            .await
            .map_err(io::Error::from)
            .and_then(|result| result)
        {
            Ok(offset) => return Ok(offset),
            Err(failure) => error = failure,
        }
    }
    Err(error)
}

async fn query_peer(address: SocketAddr) -> io::Result<i64> {
    let socket = if address.is_ipv4() {
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?
    } else {
        UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await?
    };
    socket.connect(address).await?;
    let request = packet::request(SystemTime::now())?;
    let sent = Instant::now();
    socket.send(&request).await?;
    let mut reply = [0; 512];
    let size = socket.recv(&mut reply).await?;
    packet::offset(&request, &reply[..size], sent.elapsed())
}

fn matches_source(target: &Destination, source: &Destination) -> bool {
    match (target, source) {
        (Destination::Domain(_, target_port), Destination::Ip(source)) => {
            *target_port == source.port()
        }
        (Destination::Domain(target, port), Destination::Domain(source, source_port)) => {
            port == source_port && target.eq_ignore_ascii_case(source)
        }
        _ => target == source,
    }
}

fn port(target: &Destination) -> u16 {
    match target {
        Destination::Ip(address) => address.port(),
        Destination::Domain(_, port) => *port,
    }
}
