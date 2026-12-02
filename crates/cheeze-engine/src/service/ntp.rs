mod packet;

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use cheeze_rules::{MatchContext, Network};
use cheeze_tls::{TimeProvider, UnixTime};
use cheeze_transport::{tcp::Destination, udp};
use tokio::time::{sleep, timeout};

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
    outbound: Option<usize>,
    clock: Arc<Clock>,
}

impl Service {
    pub fn new(options: NtpConfig) -> Self {
        Self {
            options,
            outbound: None,
            clock: Arc::new(Clock::default()),
        }
    }

    pub fn time_provider(&self) -> Arc<dyn TimeProvider> {
        self.clock.clone()
    }

    pub fn bind(&mut self, outbounds: &Outbounds) -> io::Result<()> {
        if let Some(resolver) = &self.options.resolver {
            outbounds
                .validate_resolver(resolver)
                .map_err(|e| invalid(format!("ntp.domain_resolver: {e}")))?;
        }
        self.outbound = self
            .options
            .detour
            .as_deref()
            .map(|tag| {
                outbounds
                    .index(Some(tag))
                    .ok_or_else(|| invalid(format!("ntp.detour: outbound {tag:?} not found")))
            })
            .transpose()?;
        if let Some(index) = self.outbound {
            outbounds
                .require_network(index, Network::Udp)
                .map_err(|e| invalid(format!("ntp.detour: {e}")))?;
        }
        Ok(())
    }

    pub async fn refresh(&self, outbounds: &Outbounds) {
        let server = &self.options.server;
        let detour = self.options.detour.as_deref();
        let result = timeout(SYNC_TIMEOUT, self.query(outbounds)).await;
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

    pub async fn run(&self, outbounds: &Outbounds) {
        loop {
            sleep(self.options.interval).await;
            self.refresh(outbounds).await;
        }
    }

    async fn query(&self, outbounds: &Outbounds) -> io::Result<i64> {
        let deadline = tokio::time::Instant::now() + SYNC_TIMEOUT;
        let path = match (&self.options.server, &self.options.resolver, self.outbound) {
            (Destination::Domain(host, port), resolver, detour)
                if resolver.is_some() || detour.is_none() =>
            {
                let addresses = self
                    .resolve(outbounds, host, resolver.as_ref())
                    .await?
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, *port))
                    .collect::<Vec<_>>();
                if let Some(index) = detour {
                    return query_candidates(&addresses, deadline, SYNC_TIMEOUT, async |address| {
                        let path = outbounds.open_udp(index, &Destination::Ip(address)).await?;
                        query_path(path).await
                    })
                    .await;
                }
                udp::DatagramPath::Direct(addresses)
            }
            (target, _, Some(index)) => outbounds.open_udp(index, target).await?,
            (Destination::Ip(address), _, None) => udp::DatagramPath::Direct(vec![*address]),
            (Destination::Domain(..), _, None) => unreachable!("direct domain resolved above"),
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

    async fn resolve(
        &self,
        outbounds: &Outbounds,
        host: &str,
        resolver: Option<&crate::config::DomainResolverConfig>,
    ) -> io::Result<Vec<IpAddr>> {
        outbounds
            .lookup_dial(
                host,
                resolver,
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

fn port(target: &Destination) -> u16 {
    match target {
        Destination::Ip(address) => address.port(),
        Destination::Domain(_, port) => *port,
    }
}

#[cfg(test)]
mod tests {
    use crate::config::Config;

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

    #[tokio::test]
    async fn bind_rejects_unknown_ntp_resolver() {
        let config = Config::parse(
            r#"{
            "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":1080}],
            "ntp":{"enabled":true,"server":"time.test","domain_resolver":"missing"}
        }"#,
        )
        .unwrap();
        let error = super::super::Service::bind(&config)
            .await
            .err()
            .expect("bind should reject missing resolver");
        assert!(error.to_string().contains("ntp.domain_resolver"), "{error}");
        assert!(error.to_string().contains("missing"), "{error}");
    }
}
