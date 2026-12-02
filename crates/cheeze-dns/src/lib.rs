//! DNS exchanges and hostname resolution through a configured upstream.

mod cache;
mod policy;
mod wire;

pub use cache::ResponseCache;
pub use policy::{Policy, parse_strategy};

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

pub use hickory_proto::op::Message;
pub use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::{
    op::{MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name},
};
use tokio::time::timeout;
pub use wire::{Datagram, exchange_over_tcp, exchange_over_udp};

/// Maximum duration of one uncached upstream exchange, including TCP fallback.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Checks for a standard DNS query containing exactly one question.
pub fn is_query(message: &Message) -> bool {
    message.metadata.message_type == MessageType::Query
        && message.metadata.op_code == OpCode::Query
        && message.queries.len() == 1
}

/// Checks that all bytes belong to one syntactically valid DNS message.
pub fn is_complete_message(packet: &[u8]) -> bool {
    use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};

    let mut decoder = BinDecoder::new(packet);
    Message::read(&mut decoder).is_ok() && decoder.is_empty()
}

/// Controls which address families a hostname lookup queries and their result order.
#[derive(Clone, Copy, Debug, Default)]
pub enum Strategy {
    /// Query both A and AAAA records and return IPv4 addresses first.
    #[default]
    PreferIpv4,
    /// Query both A and AAAA records and return IPv6 addresses first.
    PreferIpv6,
    /// Query only A records.
    Ipv4Only,
    /// Query only AAAA records.
    Ipv6Only,
}

/// Cache and TTL options for an exchange.
#[derive(Clone, Copy, Debug, Default)]
pub struct ExchangeOptions {
    /// Bypasses cached responses and request coalescing.
    pub disable_cache: bool,
    /// Overrides record TTLs in the response, in seconds.
    pub rewrite_ttl: Option<u32>,
}

/// A DNS upstream. Its transport may use the system sockets or a caller's dialer.
#[derive(Clone)]
pub struct Resolver {
    exchange: Arc<dyn Fn(Message) -> ExchangeFuture<'static> + Send + Sync>,
    cache: Option<CachedUpstream>,
    options: ExchangeOptions,
}

#[derive(Clone)]
struct CachedUpstream {
    cache: ResponseCache,
    tag: Arc<str>,
    coalesce: bool,
}

impl Resolver {
    /// Creates an upstream on the given socket address. Queries use UDP first
    /// and retry over TCP when the server reports a truncated response.
    pub fn new(server: SocketAddr) -> Self {
        Self::with_exchange(move |query| {
            Box::pin(async move { wire::exchange(server, &query).await })
        })
    }

    /// Creates an upstream backed by a caller-supplied exchange function.
    /// The function receives the wire query with a generated transaction ID and
    /// must return a response with that ID. The resolver enforces [`QUERY_TIMEOUT`]
    /// and restores the caller's original transaction ID on success.
    pub fn with_exchange(
        exchange: impl Fn(Message) -> ExchangeFuture<'static> + Send + Sync + 'static,
    ) -> Self {
        Self {
            exchange: Arc::new(exchange),
            cache: None,
            options: ExchangeOptions::default(),
        }
    }

    /// Attaches a cache. `tag` distinguishes this upstream's entries from other
    /// users of the cache. Set `coalesce` to share equivalent in-flight requests.
    pub fn with_cache(mut self, cache: ResponseCache, tag: &str, coalesce: bool) -> Self {
        self.cache = Some(CachedUpstream {
            cache,
            tag: tag.into(),
            coalesce,
        });
        self
    }

    /// Sets this resolver's default exchange options.
    pub fn with_options(mut self, options: ExchangeOptions) -> Self {
        self.options = options;
        self
    }

    /// Exchanges one DNS message with the upstream and returns its complete response.
    pub async fn exchange(&self, query: &Message) -> io::Result<Message> {
        self.exchange_with_options(query, ExchangeOptions::default())
            .await
    }

    async fn exchange_with_options(
        &self,
        query: &Message,
        options: ExchangeOptions,
    ) -> io::Result<Message> {
        if !is_query(query) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected one DNS question",
            ));
        }
        let options = ExchangeOptions {
            disable_cache: options.disable_cache || self.options.disable_cache,
            rewrite_ttl: options.rewrite_ttl.or(self.options.rewrite_ttl),
        };
        if let Some(upstream) = &self.cache
            && !options.disable_cache
        {
            return upstream
                .cache
                .exchange(
                    &upstream.tag,
                    query,
                    options,
                    upstream.coalesce,
                    self.exchange_uncached(query),
                )
                .await;
        }
        tracing::trace!(
            upstream = self.cache.as_ref().map(|upstream| upstream.tag.as_ref()),
            reason = if options.disable_cache {
                "disabled"
            } else {
                "no_backend"
            },
            "DNS cache bypassed"
        );
        let mut response = self.exchange_uncached(query).await?;
        if let Some(ttl) = options.rewrite_ttl {
            cache::rewrite_ttl(&mut response, ttl);
        }
        Ok(response)
    }

    async fn exchange_uncached(&self, query: &Message) -> io::Result<Message> {
        let mut upstream_query = query.clone();
        upstream_query.metadata.id = Message::query().metadata.id;
        let id = upstream_query.metadata.id;
        let mut response = timeout(QUERY_TIMEOUT, (self.exchange)(upstream_query)).await??;
        if response.metadata.id != id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS response ID mismatch",
            ));
        }
        response.metadata.id = query.metadata.id;
        Ok(response)
    }

    /// Resolves a hostname using the requested address-family strategy.
    /// Returns [`io::ErrorKind::NotFound`] if no addresses are available.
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
