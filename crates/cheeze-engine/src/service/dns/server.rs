use std::{io, net::SocketAddr, sync::Arc};

use cheeze_dns::{
    Datagram, Message, RData, Record, RecordType, Resolver, exchange_over_tcp, exchange_over_udp,
};
use cheeze_rules::{MatchContext, Network};
use cheeze_transport::{tcp::Destination, udp};
use tokio::net::{UdpSocket, lookup_host};

use super::{Outbounds, invalid, mapping::FakeIp};
use crate::config::{DnsServer, DomainResolverConfig};

#[derive(Clone)]
pub(super) enum Server {
    Local,
    FakeIp(Arc<FakeIp>),
    Remote(Remote),
    Unsupported(String),
}

#[derive(Clone)]
pub(super) struct Remote {
    pub(super) tcp: bool,
    target: Destination,
    pub detour: Option<String>,
    pub outbound: Option<usize>,
    pub bootstrap: Option<DomainResolverConfig>,
}

impl Server {
    pub fn from_config(config: &DnsServer) -> io::Result<Self> {
        Ok(match config {
            DnsServer::Local => Self::Local,
            DnsServer::FakeIp { v4, v6 } => Self::FakeIp(Arc::new(FakeIp::new(*v4, *v6)?)),
            DnsServer::Remote {
                tcp,
                target,
                detour,
                bootstrap,
            } => Self::Remote(Remote {
                tcp: *tcp,
                target: target.clone(),
                detour: detour.clone(),
                outbound: None,
                bootstrap: bootstrap.clone(),
            }),
            DnsServer::Unsupported(kind) => Self::Unsupported(kind.clone()),
        })
    }

    pub fn kind(&self) -> &str {
        match self {
            Self::Local => "local",
            Self::FakeIp(_) => "fakeip",
            Self::Remote(server) if server.tcp => "tcp",
            Self::Remote(_) => "udp",
            Self::Unsupported(kind) => kind,
        }
    }

    pub async fn exchange(&self, outbounds: &Outbounds, query: &Message) -> io::Result<Message> {
        match self {
            Self::Local => system_exchange(query).await,
            Self::FakeIp(server) => server.exchange(query),
            Self::Remote(server) => server.exchange(outbounds, query).await,
            Self::Unsupported(kind) => {
                Err(invalid(format!("unsupported DNS server type {kind:?}")))
            }
        }
    }
}

impl Remote {
    async fn exchange(&self, outbounds: &Outbounds, query: &Message) -> io::Result<Message> {
        let deadline = tokio::time::Instant::now() + cheeze_dns::QUERY_TIMEOUT;
        let destinations = self.destinations(outbounds).await?;
        try_candidates(&destinations,deadline,|target| async move {
            self.exchange_target(outbounds,target,query).await.inspect_err(|error|{
                tracing::debug!(?target,detour=self.detour.as_deref(),%error,"DNS upstream attempt failed");
            })
        }).await
    }

    async fn destinations(&self, outbounds: &Outbounds) -> io::Result<Vec<Destination>> {
        let (Destination::Domain(host, port), Some(bootstrap)) = (&self.target, &self.bootstrap)
        else {
            return Ok(vec![self.target.clone()]);
        };
        let addresses = outbounds
            .resolve(
                host,
                Some(&bootstrap.server),
                bootstrap.strategy,
                &MatchContext {
                    network: Some(if self.tcp { Network::Tcp } else { Network::Udp }),
                    ..Default::default()
                },
                bootstrap.exchange,
            )
            .await?;
        Ok(addresses
            .into_iter()
            .map(|ip| Destination::Ip(SocketAddr::new(ip, *port)))
            .collect())
    }

    async fn exchange_target(
        &self,
        outbounds: &Outbounds,
        target: &Destination,
        query: &Message,
    ) -> io::Result<Message> {
        if !self.tcp {
            let answer = if let Some(index) = self.outbound {
                exchange_udp_path(outbounds.open_udp(index, target).await?, query).await?
            } else if let Destination::Ip(address) = target {
                exchange_udp_addresses(&[*address], query).await?
            } else {
                return Err(invalid("DNS server hostname has not been resolved"));
            };
            if !answer.metadata.truncation {
                return Ok(answer);
            }
        }
        let stream = if let Some(index) = self.outbound {
            outbounds.connect_tcp(index, target).await?
        } else {
            outbounds.open_dns_socket(target).await?
        };
        exchange_over_tcp(stream, query).await
    }
}

async fn exchange_udp_path(path: udp::DatagramPath, query: &Message) -> io::Result<Message> {
    match path {
        udp::DatagramPath::Direct(addresses) => exchange_udp_addresses(&addresses, query).await,
        path => exchange_over_udp(&ProxyDatagram(path.connect().await?), query).await,
    }
}

async fn exchange_udp_addresses(addresses: &[SocketAddr], query: &Message) -> io::Result<Message> {
    try_candidates(
        addresses,
        tokio::time::Instant::now() + cheeze_dns::QUERY_TIMEOUT,
        |addr| async move {
            let local: SocketAddr = if addr.is_ipv4() {
                ([0; 4], 0).into()
            } else {
                ([0; 8], 0).into()
            };
            let socket = UdpSocket::bind(local).await?;
            socket.connect(addr).await?;
            exchange_over_udp(&socket, query).await
        },
    )
    .await
}

// Leave time for later candidates if an earlier server silently drops the query.
async fn try_candidates<'a, T, F>(
    candidates: &'a [T],
    deadline: tokio::time::Instant,
    exchange: impl Fn(&'a T) -> F,
) -> io::Result<Message>
where
    F: Future<Output = io::Result<Message>> + Send,
{
    let mut last = io::Error::new(
        io::ErrorKind::NotFound,
        "DNS server has no usable addresses",
    );
    for (index, candidate) in candidates.iter().enumerate() {
        let remaining = u32::try_from(candidates.len() - index).unwrap_or(u32::MAX);
        let budget = deadline.saturating_duration_since(tokio::time::Instant::now()) / remaining;
        match tokio::time::timeout(budget, exchange(candidate))
            .await
            .map_err(io::Error::from)
            .and_then(|r| r)
        {
            Ok(reply) => return Ok(reply),
            Err(error) => last = error,
        }
    }
    Err(last)
}

struct ProxyDatagram(udp::Session);

impl Datagram for ProxyDatagram {
    async fn send(&self, message: &[u8]) -> io::Result<()> {
        self.0.send(message).await
    }

    async fn recv(&self, message: &mut [u8]) -> io::Result<usize> {
        self.0.recv(message).await
    }
}

pub(crate) fn local_resolver() -> Resolver {
    Resolver::with_exchange(|query| Box::pin(async move { system_exchange(&query).await }))
}

async fn system_exchange(query: &Message) -> io::Result<Message> {
    let question = &query.queries[0];
    let hosts = question.name().to_ascii();
    let record_type = question.query_type();
    if !matches!(record_type, RecordType::A | RecordType::AAAA) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "local DNS supports A and AAAA queries",
        ));
    }
    let addresses = lookup_host((hosts.trim_end_matches('.'), 0)).await?;
    let mut answer = Message::response(query.metadata.id, query.metadata.op_code);
    answer.queries = query.queries.clone();
    answer.metadata.recursion_available = true;
    let ipv4 = record_type == RecordType::A;
    for ip in addresses
        .map(|addr| addr.ip())
        .filter(|ip| ip.is_ipv4() == ipv4)
    {
        answer.answers.push(Record::from_rdata(
            question.name().clone(),
            60,
            RData::from(ip),
        ));
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn silent_first_dns_server_leaves_time_for_the_next_address() {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
        let reply = try_candidates(&[1, 2], deadline, |&index| async move {
            if index == 1 {
                return std::future::pending().await;
            }
            Message::from_vec(&[0; 12]).map_err(io::Error::other)
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), reply)
            .await
            .unwrap()
            .unwrap();
    }
}
