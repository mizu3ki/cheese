mod disk;

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use hickory_proto::op::ResponseCode;
use moka::{future::Cache, policy::Expiry};
use tokio::{sync::OnceCell, task::JoinSet};

use crate::{ExchangeOptions, Message, RData, RecordType};

/// Holds complete upstream responses, independently of routing and FakeIP state.
#[derive(Clone)]
pub struct ResponseCache {
    backend: Backend,
    flights: Arc<Mutex<Flights>>,
    policy: CachePolicy,
    refresh: Arc<Mutex<Refresh>>,
    epoch: Arc<tokio::sync::RwLock<u64>>,
}

/// Stores the outcome of legacy DNS address filters for a fixed duration.
#[derive(Clone)]
pub struct RejectedCache {
    disk: Arc<disk::Backend>,
    duration: Duration,
}

impl RejectedCache {
    /// Creates a persistent rejection cache, opened on first use.
    pub fn persistent(path: PathBuf, namespace: &[u8], duration: Duration) -> Self {
        Self {
            disk: Arc::new(disk::Backend::new(path, namespace, CachePolicy::default())),
            duration,
        }
    }

    pub(super) async fn contains(&self, server: &str, query: &Message) -> bool {
        self.disk.get(&Self::key(server, query)).await.is_some()
    }

    pub(super) async fn insert(&self, server: &str, query: &Message) {
        let Some(deadline) = Instant::now().checked_add(self.duration) else {
            return;
        };
        let duration_ms = u64::try_from(self.duration.as_millis()).unwrap_or(u64::MAX);
        let expiration = Expiration {
            deadline,
            unix_millis: unix_millis().saturating_add(duration_ms),
        };
        let marker = Message::error_msg(0, query.metadata.op_code, ResponseCode::Refused);
        self.disk
            .insert(
                &Self::key(server, query),
                Arc::new(Answer {
                    response: marker,
                    expiration: Some(expiration),
                }),
            )
            .await;
    }

    /// Removes the persistent legacy filter results in this namespace.
    pub async fn clear(&self) {
        self.disk.clear().await;
    }

    fn key(server: &str, query: &Message) -> Key {
        let question = &query.queries[0];
        let mut bytes = server.as_bytes().to_vec();
        bytes.push(0);
        bytes.extend_from_slice(&u16::from(question.query_type()).to_be_bytes());
        bytes.extend_from_slice(question.name().to_ascii().to_ascii_lowercase().as_bytes());
        Key(bytes.into())
    }
}

/// Freshness and retention policies for cached DNS answers.
#[derive(Clone, Copy, Debug, Default)]
pub struct CachePolicy {
    /// How long an expired answer can still be served while refreshing it.
    pub stale_for: Duration,
    /// Keep returning cached answers until eviction, without aging TTLs.
    pub disable_expire: bool,
}

#[derive(Default)]
struct Refresh {
    keys: HashSet<Key>,
    tasks: JoinSet<Key>,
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
        use hickory_proto::rr::rdata::opt::EdnsCode;
        let edns_payload = match query.edns.as_ref() {
            Some(edns)
                if edns.version() == 0
                    && edns.flags().z == 0
                    && edns
                        .options()
                        .options
                        .iter()
                        .all(|(key, _)| *key == EdnsCode::Subnet) =>
            {
                u32::from(edns.max_payload()) | (u32::from(edns.flags().dnssec_ok) << 16)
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
        if let Some(subnet) = crate::options::client_subnet(query) {
            let subnet = subnet.trunc().to_string();
            bytes.push(0);
            bytes.push(u8::try_from(subnet.len()).ok()?);
            bytes.extend_from_slice(subnet.as_bytes());
        }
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

    fn is_fresh(&self, policy: CachePolicy) -> bool {
        policy.disable_expire
            || self
                .expiration
                .as_ref()
                .is_none_or(|expiry| expiry.deadline > Instant::now())
    }

    fn stale_for_query(&self, query: &Message) -> Message {
        let mut response = self.adapt(query, false);
        rewrite_ttl(&mut response, 1);
        response
    }

    fn adapt(&self, query: &Message, preserve_ttl: bool) -> Message {
        let mut response = self.response.clone();
        response.metadata.id = query.metadata.id;
        response.queries.clone_from(&query.queries);
        if !preserve_ttl && let Some(expiration) = &self.expiration {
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

struct AnswerExpiry(CachePolicy);

impl Expiry<Key, Arc<Answer>> for AnswerExpiry {
    fn expire_after_create(&self, _: &Key, answer: &Arc<Answer>, now: Instant) -> Option<Duration> {
        if self.0.disable_expire {
            return None;
        }
        let deadline = answer.expiration.as_ref()?.deadline;
        Some(
            deadline
                .checked_add(self.0.stale_for)
                .unwrap_or(deadline)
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
type FlightKey = (Key, Duration, u64);
type Flights = HashMap<FlightKey, Arc<Completed>>;

struct Flight<'a> {
    key: FlightKey,
    flights: &'a Mutex<Flights>,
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
        Self::memory_with_policy(capacity, CachePolicy::default())
    }

    /// Creates a memory cache with explicit expiration and refresh policy.
    pub fn memory_with_policy(capacity: u64, policy: CachePolicy) -> Self {
        Self::new(
            Backend::Memory(
                Cache::builder()
                    .max_capacity(capacity)
                    .expire_after(AnswerExpiry(policy))
                    .build(),
            ),
            policy,
        )
    }

    /// Opens a cheese-box cache on first use. The namespace identifies the upstream configuration.
    pub fn persistent(path: PathBuf, namespace: &[u8]) -> Self {
        Self::persistent_with_policy(path, namespace, CachePolicy::default())
    }

    /// Creates a persistent response cache with explicit expiration and refresh policy.
    pub fn persistent_with_policy(path: PathBuf, namespace: &[u8], policy: CachePolicy) -> Self {
        Self::new(
            Backend::Disk(Arc::new(disk::Backend::new(path, namespace, policy))),
            policy,
        )
    }

    fn new(backend: Backend, policy: CachePolicy) -> Self {
        Self {
            backend,
            flights: Arc::new(Mutex::new(HashMap::new())),
            policy,
            epoch: Arc::default(),
            refresh: Arc::default(),
        }
    }

    pub(super) async fn exchange(
        &self,
        upstream: &str,
        query: &Message,
        options: ExchangeOptions,
        coalesce: bool,
        request: impl Future<Output = io::Result<Message>> + Send + 'static,
    ) -> io::Result<Message> {
        let Some(key) = Key::new(upstream, query, options) else {
            tracing::trace!(upstream, reason = "uncacheable_query", "DNS cache bypassed");
            let mut response = request.await?;
            if let Some(ttl) = options.rewrite_ttl {
                rewrite_ttl(&mut response, ttl);
            }
            return Ok(response);
        };
        let (epoch, cached) = {
            let epoch = self.epoch.read().await;
            (*epoch, self.backend.get(&key).await)
        };
        if let Some(answer) = cached {
            if answer.is_fresh(self.policy) {
                return Ok(answer.adapt(query, self.policy.disable_expire));
            }
            if !options.disable_optimistic_cache {
                if coalesce {
                    self.refresh(key, options, epoch, request);
                }
                return Ok(answer.stale_for_query(query));
            }
        }
        // Bootstrap and detour lookups can depend on another upstream. They may
        // reuse stored responses but never wait for a different query's flight.
        if !coalesce {
            return self
                .load(upstream, &key, options, epoch, request)
                .await
                .map(|answer| answer.adapt(query, self.policy.disable_expire));
        }
        let flight = self.flight(key, options, epoch);
        let result = flight
            .completed
            .get_or_init(async || {
                self.load(upstream, &flight.key.0, options, epoch, request)
                    .await
                    .map_err(Arc::new)
            })
            .await;
        match result {
            Ok(answer) => Ok(answer.adapt(query, self.policy.disable_expire)),
            Err(error) => Err(io::Error::new(error.kind(), error.clone())),
        }
    }

    /// Invalidates stored responses and cancels optimistic refreshes.
    pub async fn clear(&self) {
        let mut epoch = self.epoch.write().await;
        *epoch = epoch.wrapping_add(1);
        self.shutdown().await;
        match &self.backend {
            Backend::Memory(cache) => cache.invalidate_all(),
            Backend::Disk(cache) => cache.clear().await,
        }
    }

    /// Cancels and joins optimistic refreshes owned by this cache.
    pub async fn shutdown(&self) {
        let mut tasks = {
            let mut refresh = self.refresh.lock().unwrap();
            refresh.keys.clear();
            std::mem::take(&mut refresh.tasks)
        };
        tasks.shutdown().await;
    }

    fn refresh(
        &self,
        key: Key,
        options: ExchangeOptions,
        epoch: u64,
        request: impl Future<Output = io::Result<Message>> + Send + 'static,
    ) {
        let mut refresh = self.refresh.lock().unwrap();
        while let Some(Ok(key)) = refresh.tasks.try_join_next() {
            refresh.keys.remove(&key);
        }
        if refresh.keys.len() >= 256 || !refresh.keys.insert(key.clone()) {
            return;
        }
        let cache = Self {
            refresh: Arc::default(),
            ..self.clone()
        };
        refresh.tasks.spawn(async move {
            let flight = cache.flight(key.clone(), options, epoch);
            let _ = flight
                .completed
                .get_or_init(|| async {
                    cache
                        .load("optimistic", &key, options, epoch, request)
                        .await
                        .map_err(Arc::new)
                })
                .await;
            key
        });
    }

    fn flight(&self, key: Key, options: ExchangeOptions, epoch: u64) -> Flight<'_> {
        let key = (key, options.timeout.unwrap_or(crate::QUERY_TIMEOUT), epoch);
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
        epoch: u64,
        request: impl Future<Output = io::Result<Message>>,
    ) -> io::Result<Arc<Answer>> {
        let backend = match &self.backend {
            Backend::Memory(_) => "memory",
            Backend::Disk(_) => "disk",
        };
        {
            let current = self.epoch.read().await;
            if *current == epoch
                && let Some(answer) = self.backend.get(key).await
                && answer.is_fresh(self.policy)
            {
                tracing::trace!(upstream, backend, "DNS cache hit");
                return Ok(answer);
            }
        }
        tracing::trace!(upstream, backend, "DNS cache miss");
        let answer = Arc::new(Answer::from_upstream(request.await?, options));
        if answer.expiration.is_some() {
            let current = self.epoch.read().await;
            if *current == epoch {
                self.backend.insert(key, answer.clone()).await;
            }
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
            ..Default::default()
        });
        uncached.exchange(&two).await.unwrap();
        assert_eq!(count.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn serves_stale_once_and_coalesces_a_background_refresh() {
        let cache = ResponseCache::memory_with_policy(
            1024,
            CachePolicy {
                stale_for: Duration::from_secs(60),
                ..Default::default()
            },
        );
        let request = query("test.example.", 5);
        let options = ExchangeOptions::default();
        let key = Key::new("upstream", &request, options).unwrap();
        let mut cached = Answer::from_upstream(answer(&request, 60), options);
        cached.expiration.as_mut().unwrap().deadline -= Duration::from_secs(61);
        cache.backend.insert(&key, Arc::new(cached)).await;

        let count = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Notify::new());
        let resolver = {
            let count = count.clone();
            let release = release.clone();
            Resolver::with_exchange(move |request| {
                let count = count.clone();
                let release = release.clone();
                Box::pin(async move {
                    count.fetch_add(1, Ordering::Relaxed);
                    release.notified().await;
                    Ok(answer(&request, 90))
                })
            })
            .with_cache(cache.clone(), "upstream", true)
        };
        for _ in 0..2 {
            let response = resolver.exchange(&request).await.unwrap();
            assert_eq!(response.answers[0].ttl, 1);
            assert_eq!(response.metadata.id, request.metadata.id);
        }
        release.notify_one();
        let fresh = resolver
            .with_options(ExchangeOptions {
                disable_optimistic_cache: true,
                ..Default::default()
            })
            .exchange(&request)
            .await
            .unwrap();
        assert!(fresh.answers[0].ttl >= 89);
        assert_eq!(count.load(Ordering::Relaxed), 1);
        cache.shutdown().await;
    }

    #[tokio::test]
    async fn clearing_the_cache_invalidates_inflight_writes() {
        let cache = ResponseCache::memory(8);
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let request = query("flush.example.", 7);
        let options = ExchangeOptions::default();

        let old = cache.exchange("upstream", &request, options, true, {
            let started = started.clone();
            let release = release.clone();
            let request = request.clone();
            async move {
                started.notify_one();
                release.notified().await;
                Ok(answer(&request, 120))
            }
        });
        let flush = async {
            started.notified().await;
            cache.clear().await;
            let new_request = request.clone();
            let new = cache
                .exchange("upstream", &request, options, true, async move {
                    Ok(answer(&new_request, 60))
                })
                .await
                .unwrap();
            assert!(new.answers[0].ttl <= 60);
            release.notify_one();
        };
        let (old, ()) = tokio::join!(old, flush);
        assert!(old.unwrap().answers[0].ttl > 60);
        let new = cache
            .exchange("upstream", &request, options, true, async {
                panic!("the old flight overwrote the new cache entry");
            })
            .await
            .unwrap();
        assert!(new.answers[0].ttl <= 60);
    }

    #[test]
    fn distinguishes_effective_edns_subnet_and_dnssec() {
        let request = query("test.example.", 5);
        let plain = ExchangeOptions::default();
        let first = ExchangeOptions {
            client_subnet: Some(crate::Subnet::parse("192.0.2.45/24").unwrap()),
            ..plain
        };
        let second = ExchangeOptions {
            client_subnet: Some(crate::Subnet::parse("203.0.113.61/24").unwrap()),
            ..plain
        };
        let first_query = first.prepare(&request);
        let second_query = second.prepare(&request);
        assert!(
            Key::new("upstream", &first_query, plain) != Key::new("upstream", &second_query, plain)
        );
        let mut dnssec = first_query.clone();
        dnssec.edns.as_mut().unwrap().set_dnssec_ok(true);
        assert!(Key::new("upstream", &first_query, plain) != Key::new("upstream", &dnssec, plain));
        let removed = ExchangeOptions {
            client_subnet: Some(crate::Subnet::Remove),
            ..plain
        };
        assert!(crate::options::client_subnet(&removed.prepare(&first_query)).is_none());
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
            let aged = cached.adapt(&request, false);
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
