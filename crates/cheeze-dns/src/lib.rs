//! DNS exchanges and hostname resolution through a configured upstream.

mod policy;
mod wire;

pub use policy::{Policy, parse_strategy};

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    time::Duration,
};

pub use hickory_proto::op::Message;
use hickory_proto::{
    op::{MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use tokio::time::timeout;

const QUERY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Default)]
pub enum Strategy {
    #[default]
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

/// A recursive UDP upstream with TCP fallback for truncated replies.
#[derive(Clone, Copy, Debug)]
pub struct Resolver {
    server: SocketAddr,
}

impl Resolver {
    pub fn new(server: SocketAddr) -> Self {
        Self { server }
    }

    /// Exchanges one DNS message with the upstream and returns its complete response.
    pub async fn exchange(&self, query: &Message) -> io::Result<Message> {
        if query.metadata.message_type != MessageType::Query
            || query.metadata.op_code != OpCode::Query
            || query.queries.len() != 1
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected one DNS question",
            ));
        }
        let mut upstream_query = query.clone();
        upstream_query.metadata.id = Message::query().metadata.id;
        let mut response =
            timeout(QUERY_TIMEOUT, wire::exchange(self.server, &upstream_query)).await??;
        response.metadata.id = query.metadata.id;
        Ok(response)
    }

    pub async fn lookup_host(&self, host: &str, strategy: Strategy) -> io::Result<Vec<IpAddr>> {
        lookup_host_with(host, strategy, |query| {
            Box::pin(async move { self.exchange(&query).await })
        })
        .await
    }
}

type ExchangeFuture<'a> = Pin<Box<dyn Future<Output = io::Result<Message>> + Send + 'a>>;

async fn lookup_host_with<'a>(
    host: &str,
    strategy: Strategy,
    exchange: impl Fn(Message) -> ExchangeFuture<'a> + Sync,
) -> io::Result<Vec<IpAddr>> {
    let mut host = Name::from_utf8(host)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    host.set_fqdn(true);
    let addresses = match strategy {
        Strategy::Ipv4Only => lookup(&host, RecordType::A, &exchange).await?,
        Strategy::Ipv6Only => lookup(&host, RecordType::AAAA, &exchange).await?,
        Strategy::PreferIpv4 | Strategy::PreferIpv6 => {
            let (ipv4, ipv6) = tokio::join!(
                lookup(&host, RecordType::A, &exchange),
                lookup(&host, RecordType::AAAA, &exchange)
            );
            let (ipv4, ipv6) = match (ipv4, ipv6) {
                (Ok(ipv4), Ok(ipv6)) => (ipv4, ipv6),
                (Ok(addrs), Err(_)) | (Err(_), Ok(addrs)) if !addrs.is_empty() => {
                    return Ok(addrs);
                }
                (Err(error), _) | (_, Err(error)) => return Err(error),
            };
            if matches!(strategy, Strategy::PreferIpv6) {
                ipv6.into_iter().chain(ipv4).collect()
            } else {
                ipv4.into_iter().chain(ipv6).collect()
            }
        }
    };
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("DNS returned no addresses for {host}"),
        ));
    }
    Ok(addresses)
}

async fn lookup<'a>(
    host: &Name,
    record_type: RecordType,
    exchange: &(impl Fn(Message) -> ExchangeFuture<'a> + Sync),
) -> io::Result<Vec<IpAddr>> {
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(host.clone(), record_type));
    let response = exchange(query).await?;
    match response.metadata.response_code {
        ResponseCode::NoError => Ok(answer_addresses(&response, host, record_type)),
        ResponseCode::NXDomain => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("DNS name does not exist: {host}"),
        )),
        code => Err(io::Error::other(format!(
            "DNS lookup for {host} failed: {code}"
        ))),
    }
}

fn answer_addresses<'a>(
    response: &'a Message,
    mut name: &'a Name,
    record_type: RecordType,
) -> Vec<IpAddr> {
    for _ in 0..=response.answers.len() {
        let mut next = None;
        let addresses: Vec<_> = response
            .answers
            .iter()
            .filter(|record| &record.name == name && record.dns_class == DNSClass::IN)
            .filter_map(|record| match (&record.data, record_type) {
                (RData::A(address), RecordType::A) => Some(IpAddr::V4(address.0)),
                (RData::AAAA(address), RecordType::AAAA) => Some(IpAddr::V6(address.0)),
                (RData::CNAME(alias), _) => {
                    next = Some(&alias.0);
                    None
                }
                _ => None,
            })
            .collect();
        if !addresses.is_empty() {
            return addresses;
        }
        let Some(alias) = next else {
            break;
        };
        name = alias;
    }
    Vec::new()
}
