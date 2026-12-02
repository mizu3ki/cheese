//! NTP synchronization over application-provided datagram routes.

mod packet;

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use cheese_tls::{TimeProvider, UnixTime};
use cheese_transport::{tcp::Destination, udp};
use tokio::time::{sleep, timeout};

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

/// Resolution and datagram operations for an NTP server.
pub trait Network: Send + Sync {
    /// The configured proxy hop, when queries are sent through a detour.
    fn detour(&self) -> Option<&str>;

    /// Whether hostnames should be resolved locally before opening a detour.
    fn resolve_before_detour(&self) -> bool;

    /// Resolves a configured server to its ordered candidate addresses.
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a;

    /// Opens a datagram path through the configured detour.
    fn open<'a>(
        &'a self,
        target: &'a Destination,
    ) -> impl Future<Output = io::Result<udp::DatagramPath>> + Send + 'a;
}

/// Periodically synchronizes an application clock with one NTP server.
pub struct Service {
    server: Destination,
    interval: Duration,
    clock: Arc<Clock>,
}

impl Service {
    /// Creates a synchronizer whose clock initially follows the system clock.
    pub fn new(server: Destination, interval: Duration) -> Self {
        Self {
            server,
            interval,
            clock: Arc::new(Clock::default()),
        }
    }

    /// Returns a clock that reflects the most recent successful synchronization.
    pub fn time_provider(&self) -> Arc<dyn TimeProvider> {
        self.clock.clone()
    }

    /// Attempts one synchronization, preserving the previous offset on failure.
    pub async fn refresh(&self, network: &impl Network) {
        let server = &self.server;
        let detour = network.detour();
        let result = timeout(SYNC_TIMEOUT, self.query(network)).await;
        match result.map_err(io::Error::from).and_then(|result| result) {
            Ok(offset_ns) => {
                self.clock.offset_ns.store(offset_ns, Ordering::Relaxed);
                tracing::debug!(target: "ntp", ?server, detour, offset_ns, "NTP clock synchronized");
            }
            Err(error) => {
                tracing::warn!(target: "ntp", ?server, detour, %error, "NTP synchronization failed")
            }
        }
    }

    /// Keeps the offset up to date until the caller cancels this future.
    pub async fn run(&self, network: &impl Network) {
        loop {
            sleep(self.interval).await;
            self.refresh(network).await;
        }
    }

    async fn query(&self, network: &impl Network) -> io::Result<i64> {
        let deadline = tokio::time::Instant::now() + SYNC_TIMEOUT;
        let path = match (&self.server, network.detour().is_some()) {
            (Destination::Domain(host, port), detour)
                if !detour || network.resolve_before_detour() =>
            {
                let addresses = network
                    .resolve(host, *port)
                    .await?
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, *port))
                    .collect::<Vec<_>>();
                if detour {
                    return query_candidates(&addresses, deadline, SYNC_TIMEOUT, async |address| {
                        let path = network.open(&Destination::Ip(address)).await?;
                        query_path(path).await
                    })
                    .await;
                }
                udp::DatagramPath::Direct(addresses)
            }
            (target, true) => network.open(target).await?,
            (Destination::Ip(address), false) => udp::DatagramPath::Direct(vec![*address]),
            (Destination::Domain(..), false) => unreachable!("direct domain resolved above"),
        };
        match path {
            udp::DatagramPath::Direct(addresses) => {
                query_candidates(&addresses, deadline, PEER_TIMEOUT, async |address| {
                    query_path(udp::DatagramPath::Direct(vec![address])).await
                })
                .await
            }
            udp::DatagramPath::DirectWith(addresses, options) => {
                query_candidates(&addresses, deadline, PEER_TIMEOUT, async |address| {
                    query_path(udp::DatagramPath::DirectWith(
                        vec![address],
                        options.clone(),
                    ))
                    .await
                })
                .await
            }
            path => query_path(path).await,
        }
    }
}

async fn query_candidates(
    addresses: &[SocketAddr],
    deadline: tokio::time::Instant,
    limit: Duration,
    attempt: impl AsyncFn(SocketAddr) -> io::Result<i64>,
) -> io::Result<i64> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no NTP server addresses");
    for (index, &address) in addresses.iter().enumerate() {
        let remaining = u32::try_from(addresses.len() - index).unwrap_or(u32::MAX);
        let budget = deadline.saturating_duration_since(tokio::time::Instant::now()) / remaining;
        match timeout(limit.min(budget), attempt(address)).await {
            Ok(Ok(offset)) => return Ok(offset),
            Ok(Err(error)) => last = error,
            Err(elapsed) => last = elapsed.into(),
        }
    }
    Err(last)
}

async fn query_path(path: udp::DatagramPath) -> io::Result<i64> {
    let socket = path.connect().await?;
    let request = packet::request(SystemTime::now())?;
    let sent = Instant::now();
    socket.send(&request).await?;
    let mut reply = [0; 512];
    let size = socket.recv(&mut reply).await?;
    packet::offset(&request, &reply[..size], sent.elapsed())
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn silent_ntp_peer_leaves_time_for_a_later_reply() {
        use super::*;
        let peers = [([127, 0, 0, 1], 123).into(), ([127, 0, 0, 2], 123).into()];
        let result = query_candidates(
            &peers,
            tokio::time::Instant::now() + Duration::from_millis(100),
            PEER_TIMEOUT,
            async |peer| {
                if peer == peers[0] {
                    std::future::pending().await
                } else {
                    Ok(42)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(result, 42);
    }
}
