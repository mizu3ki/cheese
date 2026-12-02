mod disk;

use std::{
    collections::HashMap,
    future::Future,
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use hickory_proto::op::ResponseCode;
use moka::{future::Cache, policy::Expiry};
use tokio::sync::OnceCell;

use crate::{ExchangeOptions, Message, RData, RecordType};

/// Holds complete upstream responses, independently of routing and FakeIP state.
#[derive(Clone)]
pub struct ResponseCache {
    backend: Backend,
    flights: Arc<Mutex<HashMap<Key, Arc<Completed>>>>,
}

#[derive(Clone)]
enum Backend {
    Memory(Cache<Key, Arc<Answer>>),
    Disk(Arc<disk::Backend>),
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key(Arc<[u8]>);

impl Key {
    fn new(upstream: &str, query: &Message, options: ExchangeOptions) -> Option<Self> {
        let flags = &query.metadata;
        if flags.truncation
            || flags.authentic_data
            || flags.checking_disabled
            || flags.authoritative
            || flags.recursion_available
            || flags.response_code != ResponseCode::NoError
            || !query.answers.is_empty()
            || !query.authorities.is_empty()
            || !query.additionals.is_empty()
        {
            return None;
        }
        let edns_payload = match query.edns.as_ref() {
            Some(edns)
                if edns.version() == 0
                    && !edns.flags().dnssec_ok
                    && edns.flags().z == 0
                    && edns.options().options.is_empty() =>
            {
                u32::from(edns.max_payload())
            }
            Some(_) => return None,
            None => 0,
        };
        let [question] = query.queries.as_slice() else {
            return None;
        };
        let name = question.name().to_ascii().to_ascii_lowercase();
        let mut bytes = Vec::with_capacity(16 + upstream.len() + name.len());
        bytes.extend_from_slice(&u32::try_from(upstream.len()).ok()?.to_be_bytes());
        bytes.extend_from_slice(upstream.as_bytes());
        bytes.extend_from_slice(&u16::from(question.query_type()).to_be_bytes());
        bytes.extend_from_slice(&u16::from(question.query_class()).to_be_bytes());
        bytes.push(u8::from(flags.recursion_desired));
        bytes.extend_from_slice(&edns_payload.to_be_bytes());
        // Use a separate entry for each response TTL policy.
        let ttl = options.rewrite_ttl.map_or(u64::MAX, u64::from);
        bytes.extend_from_slice(&ttl.to_be_bytes());
        bytes.extend_from_slice(name.as_bytes());
        Some(Self(bytes.into()))
    }
}

struct Answer {
    response: Message,
    expiration: Option<Expiration>,
}

struct Expiration {
    deadline: Instant,
    unix_millis: u64,
}

impl Answer {
    fn from_upstream(mut response: Message, options: ExchangeOptions) -> Self {
        let can_store = !response.metadata.truncation
            && matches!(
                response.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            );
        let ttl = can_store
            .then(|| {
                options
                    .rewrite_ttl
                    .unwrap_or_else(|| response_ttl(&response))
            })
            .filter(|ttl| *ttl > 0);
        if let Some(ttl) = options.rewrite_ttl.or(ttl) {
            rewrite_ttl(&mut response, ttl);
        }
        let expiration = ttl.and_then(|ttl| {
            let duration = Duration::from_secs(u64::from(ttl));
            let deadline = Instant::now().checked_add(duration)?;
            let unix_millis = unix_millis().saturating_add(u64::from(ttl) * 1000);
            Some(Expiration {
                deadline,
                unix_millis,
            })
        });
        Self {
            response,
            expiration,
        }
    }

    fn for_query(&self, query: &Message) -> Message {
        let mut response = self.response.clone();
        response.metadata.id = query.metadata.id;
        response.queries.clone_from(&query.queries);
        if let Some(expiration) = &self.expiration {
            let remaining = expiration
                .deadline
                .saturating_duration_since(Instant::now());
            let ttl = remaining
                .as_secs()
                .saturating_add(u64::from(remaining.subsec_nanos() > 0));
            rewrite_ttl(&mut response, u32::try_from(ttl).unwrap_or(u32::MAX));
        }
        response
    }
}

fn response_ttl(response: &Message) -> u32 {
    if response.answers.is_empty()
        && let Some(ttl) = response
            .authorities
            .iter()
            .find_map(|record| match &record.data {
                RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
                _ => None,
            })
    {
        return ttl;
    }
    response
        .answers
        .iter()
        .chain(&response.authorities)
        .chain(&response.additionals)
        .filter(|record| record.record_type() != RecordType::OPT && record.ttl > 0)
        .map(|record| record.ttl)
        .min()
        .unwrap_or(0)
}

pub(super) fn rewrite_ttl(response: &mut Message, ttl: u32) {
    for record in response
        .answers
        .iter_mut()
        .chain(&mut response.authorities)
        .chain(&mut response.additionals)
    {
        if record.record_type() != RecordType::OPT {
            record.ttl = ttl;
        }
    }
}

fn unix_millis() -> u64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

struct AnswerExpiry;

impl Expiry<Key, Arc<Answer>> for AnswerExpiry {
    fn expire_after_create(&self, _: &Key, answer: &Arc<Answer>, now: Instant) -> Option<Duration> {
        Some(
            answer
                .expiration
                .as_ref()?
                .deadline
                .saturating_duration_since(now),
        )
    }

    fn expire_after_update(
        &self,
        key: &Key,
        answer: &Arc<Answer>,
        now: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        self.expire_after_create(key, answer, now)
    }
}

type Completed = OnceCell<Result<Arc<Answer>, Arc<io::Error>>>;

struct Flight<'a> {
    key: Key,
    flights: &'a Mutex<HashMap<Key, Arc<Completed>>>,
    completed: Arc<Completed>,
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        let mut flights = self.flights.lock().unwrap();
        // The table holds one reference. The last waiter removes the entry.
        if Arc::strong_count(&self.completed) == 2 {
            flights.remove(&self.key);
        }
    }
}

impl ResponseCache {
    /// Creates an in-memory cache with the given maximum entry count.
    /// Cacheable responses expire according to their DNS TTLs.
    pub fn memory(capacity: u64) -> Self {
        Self::new(Backend::Memory(
            Cache::builder()
                .max_capacity(capacity)
                .expire_after(AnswerExpiry)
                .build(),
        ))
    }

    /// Opens a cheeze-box cache on first use. The namespace identifies the upstream configuration.
    pub fn persistent(path: PathBuf, namespace: &[u8]) -> Self {
        Self::new(Backend::Disk(Arc::new(disk::Backend::new(path, namespace))))
    }

    fn new(backend: Backend) -> Self {
        Self {
            backend,
            flights: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(super) async fn exchange(
        &self,
        upstream: &str,
        query: &Message,
        options: ExchangeOptions,
        coalesce: bool,
        request: impl Future<Output = io::Result<Message>>,
    ) -> io::Result<Message> {
        let Some(key) = Key::new(upstream, query, options) else {
            tracing::trace!(upstream, reason = "uncacheable_query", "DNS cache bypassed");
            let mut response = request.await?;
            if let Some(ttl) = options.rewrite_ttl {
                rewrite_ttl(&mut response, ttl);
            }
            return Ok(response);
        };
        if let Backend::Memory(cache) = &self.backend
            && let Some(answer) = cache.get(&key).await
        {
            tracing::trace!(upstream, backend = "memory", "DNS cache hit");
            return Ok(answer.for_query(query));
        }
        // Bootstrap and detour lookups can depend on another upstream. They may
        // reuse stored responses but never wait for a different query's flight.
        if !coalesce {
            return self
                .load(upstream, &key, options, request)
                .await
                .map(|answer| answer.for_query(query));
        }
        let flight = self.flight(key);
        let result = flight
            .completed
            .get_or_init(async || {
                self.load(upstream, &flight.key, options, request)
                    .await
                    .map_err(Arc::new)
            })
            .await;
        match result {
            Ok(answer) => Ok(answer.for_query(query)),
            Err(error) => Err(io::Error::new(error.kind(), error.clone())),
        }
    }

    fn flight(&self, key: Key) -> Flight<'_> {
        let mut flights = self.flights.lock().unwrap();
        let completed = flights.entry(key.clone()).or_default().clone();
        Flight {
            key,
            flights: &self.flights,
            completed,
        }
    }

    async fn load(
        &self,
        upstream: &str,
        key: &Key,
        options: ExchangeOptions,
        request: impl Future<Output = io::Result<Message>>,
    ) -> io::Result<Arc<Answer>> {
        let backend = match &self.backend {
            Backend::Memory(_) => "memory",
            Backend::Disk(_) => "disk",
        };
        if let Some(answer) = self.backend.get(key).await {
            tracing::trace!(upstream, backend, "DNS cache hit");
            return Ok(answer);
        }
        tracing::trace!(upstream, backend, "DNS cache miss");
        let answer = Arc::new(Answer::from_upstream(request.await?, options));
        if answer.expiration.is_some() {
            self.backend.insert(key, answer.clone()).await;
        }
        Ok(answer)
    }
}

impl Backend {
    async fn get(&self, key: &Key) -> Option<Arc<Answer>> {
        match self {
            Self::Memory(cache) => cache.get(key).await,
            Self::Disk(cache) => cache.get(key).await,
        }
    }

    async fn insert(&self, key: &Key, answer: Arc<Answer>) {
        match self {
            Self::Memory(cache) => cache.insert(key.clone(), answer).await,
            Self::Disk(cache) => cache.insert(key, answer).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::Ipv4Addr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use hickory_proto::{
        op::Query,
        rr::{Name, Record, rdata::SOA},
    };

    use super::*;
    use crate::Resolver;

    fn query(name: &str, id: u16) -> Message {
        let mut query = Message::query();
        query.metadata.id = id;
        query
            .queries
            .push(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        query
    }

    fn answer(query: &Message, ttl: u32) -> Message {
        let mut answer = Message::response(query.metadata.id, query.metadata.op_code);
        answer.queries.clone_from(&query.queries);
        answer.answers.push(Record::from_rdata(
            query.queries[0].name().clone(),
            ttl,
            RData::from(Ipv4Addr::LOCALHOST),
        ));
        answer
    }

    #[tokio::test]
    async fn shares_one_flight_and_isolates_upstreams_and_cache_bypass() {
        let cache = ResponseCache::memory(1024);
        let count = Arc::new(AtomicUsize::new(0));
        let resolver = {
            let count = count.clone();
            Resolver::with_exchange(move |query| {
                let count = count.clone();
                Box::pin(async move {
                    count.fetch_add(1, Ordering::Relaxed);
                    tokio::task::yield_now().await;
                    Ok(answer(&query, 90))
                })
            })
        };
        let a = resolver.clone().with_cache(cache.clone(), "a", true);
        let b = resolver.with_cache(cache, "b", true);
        let one = query("test.example.", 1);
        let two = query("Test.example.", 2);
        let (first, second) = tokio::join!(a.exchange(&one), a.exchange(&two));
        let first = first.unwrap();
        let second = second.unwrap();
        assert_eq!(first.metadata.id, 1);
        assert_eq!(second.metadata.id, 2);
        assert_eq!(second.queries[0].name().to_ascii(), "Test.example.");
        assert_eq!(count.load(Ordering::Relaxed), 1);
        assert!(
            a.cache
                .as_ref()
                .unwrap()
                .cache
                .flights
                .lock()
                .unwrap()
                .is_empty()
        );

        b.exchange(&two).await.unwrap();
        let uncached = a.with_options(ExchangeOptions {
            disable_cache: true,
            rewrite_ttl: None,
        });
        uncached.exchange(&two).await.unwrap();
        assert_eq!(count.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn ages_positive_and_negative_answers_without_storing_errors_or_zero_ttl() {
        let request = query("test.example.", 5);
        let positive = answer(&request, 30);
        let mut negative = Message::response(request.metadata.id, request.metadata.op_code);
        negative.metadata.response_code = ResponseCode::NXDomain;
        negative.authorities.push(Record::from_rdata(
            Name::from_ascii("example.").unwrap(),
            30,
            RData::SOA(SOA::new(Name::root(), Name::root(), 1, 2, 3, 4, 15)),
        ));
        assert_eq!(response_ttl(&negative), 15);
        for original in [positive, negative] {
            let ttl = response_ttl(&original);
            let mut cached = Answer::from_upstream(original, ExchangeOptions::default());
            cached.expiration.as_mut().unwrap().deadline -= Duration::from_secs(5);
            let aged = cached.for_query(&request);
            assert_eq!(response_ttl(&aged), ttl - 5);
        }

        let zero = answer(&request, 0);
        assert!(
            Answer::from_upstream(zero, ExchangeOptions::default())
                .expiration
                .is_none()
        );
        let mut failure = answer(&request, 30);
        failure.metadata.response_code = ResponseCode::ServFail;
        assert!(
            Answer::from_upstream(failure, ExchangeOptions::default())
                .expiration
                .is_none()
        );
    }
}
