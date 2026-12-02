//! DNS exchanges and hostname resolution through a configured upstream.

mod cache;
mod options;
mod policy;
mod wire;

pub use cache::{CachePolicy, RejectedCache, ResponseCache};
pub use options::{ExchangeOptions, Subnet};
pub use policy::{Policy, action_options, parse_strategy};

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

pub use hickory_proto::op::{Message, MessageType, ResponseCode};
pub use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::{
    op::{OpCode, Query},
    rr::{DNSClass, Name},
};
pub use policy::QueryDropped;
use tokio::time::{Instant, timeout_at};
pub use wire::{Datagram, exchange_over_tcp, exchange_over_udp, udp_response, validate_response};

/// Maximum duration of one uncached upstream exchange, including TCP fallback.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Checks for a standard DNS query containing exactly one question.
pub fn is_query(message: &Message) -> bool {
    message.metadata.message_type == MessageType::Query
        && message.metadata.op_code == OpCode::Query
        && message.queries.len() == 1
}

/// Constructs a standard DNS query for the supplied name and record type.
pub fn named_query(name: &str, kind: RecordType) -> io::Result<Message> {
    let mut name = Name::from_utf8(name).map_err(io::Error::other)?;
    name.set_fqdn(true);
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(name, kind));
    Ok(query)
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

/// A DNS upstream. Its transport may use the system sockets or a caller's dialer.
#[derive(Clone)]
pub struct Resolver {
    exchange: Arc<dyn Fn(Message, Instant) -> ExchangeFuture<'static> + Send + Sync>,
    cache: Option<CachedUpstream>,
    options: ExchangeOptions,
    zero_id: bool,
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
        Self::with_exchange_deadline(move |message, _| exchange(message))
    }

    /// Creates an upstream whose exchange function also receives the effective
    /// deadline, permitting the transport to share it across multiple attempts.
    pub fn with_exchange_deadline(
        exchange: impl Fn(Message, Instant) -> ExchangeFuture<'static> + Send + Sync + 'static,
    ) -> Self {
        Self {
            exchange: Arc::new(exchange),
            cache: None,
            options: ExchangeOptions::default(),
            zero_id: false,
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

    /// Applies query options over the resolver's existing defaults.
    pub fn with_options(mut self, options: ExchangeOptions) -> Self {
        self.options = self.options.overlay(options);
        self
    }

    /// Uses a zero wire transaction ID for stream-correlated DNS transports.
    pub fn with_zero_id(mut self) -> Self {
        self.zero_id = true;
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
        let options = self.options.overlay(options);
        let kind = query.queries[0].query_type();
        if matches!(
            (kind, options.strategy),
            (RecordType::A, Some(Strategy::Ipv6Only))
                | (RecordType::AAAA, Some(Strategy::Ipv4Only))
        ) {
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            response.queries.clone_from(&query.queries);
            return Ok(response);
        }
        let packet = options.prepare(query);
        let effective = packet.clone();
        let resolver = self.clone();
        let timeout = options.timeout.unwrap_or(QUERY_TIMEOUT);
        let send = async move { resolver.exchange_uncached(&packet, timeout).await };
        if let Some(upstream) = &self.cache
            && !options.disable_cache
        {
            let mut response = upstream
                .cache
                .exchange(&upstream.tag, &effective, options, upstream.coalesce, send)
                .await?;
            filter_https_hints(&mut response, kind, options.strategy);
            return Ok(response);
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
        let mut response = send.await?;
        if let Some(ttl) = options.rewrite_ttl {
            cache::rewrite_ttl(&mut response, ttl);
        }
        filter_https_hints(&mut response, kind, options.strategy);
        Ok(response)
    }

    async fn exchange_uncached(&self, query: &Message, timeout: Duration) -> io::Result<Message> {
        let mut upstream_query = query.clone();
        upstream_query.metadata.id = if self.zero_id {
            0
        } else {
            Message::query().metadata.id
        };
        let id = upstream_query.metadata.id;
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "DNS timeout is too large")
        })?;
        let mut response =
            timeout_at(deadline, (self.exchange)(upstream_query, deadline)).await??;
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
            Box::pin(async move {
                self.exchange_with_options(
                    &query,
                    ExchangeOptions {
                        strategy: Some(strategy),
                        ..Default::default()
                    },
                )
                .await
            })
        })
        .await
    }
}

fn filter_https_hints(response: &mut Message, kind: RecordType, strategy: Option<Strategy>) {
    use hickory_proto::rr::rdata::svcb::SvcParamKey;
    let excluded = match (kind, strategy) {
        (RecordType::HTTPS, Some(Strategy::Ipv4Only)) => SvcParamKey::Ipv6Hint,
        (RecordType::HTTPS, Some(Strategy::Ipv6Only)) => SvcParamKey::Ipv4Hint,
        _ => return,
    };
    for record in &mut response.answers {
        if let RData::HTTPS(data) = &mut record.data {
            data.0.svc_params.retain(|(key, _)| *key != excluded);
        }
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

pub mod runtime;
