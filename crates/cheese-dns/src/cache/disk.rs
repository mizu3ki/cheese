use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use sha2::{Digest, Sha256};
use tokio::{sync::OnceCell, task::spawn_blocking};

use super::{Answer, CachePolicy, Expiration, Key, Message, unix_millis};

const RESPONSES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("cheese_dns_response_v1");
const CLEANUP_INTERVAL_MS: u64 = 60_000;

pub(super) struct Backend {
    path: PathBuf,
    namespace: [u8; 32],
    database: OnceCell<Option<Arc<Store>>>,
    policy: CachePolicy,
}

struct Store {
    database: Database,
    next_cleanup: AtomicU64,
    policy: CachePolicy,
}

impl Backend {
    pub fn new(path: PathBuf, namespace: &[u8], policy: CachePolicy) -> Self {
        Self {
            path,
            namespace: Sha256::digest(namespace).into(),
            database: OnceCell::new(),
            policy,
        }
    }

    async fn store(&self) -> Option<&Arc<Store>> {
        self.database
            .get_or_init(async || {
                let path = self.path.clone();
                let policy = self.policy;
                match spawn_blocking(move || Store::open(&path, policy)).await.map_err(io::Error::other).and_then(|result| result) {
                    Ok(store) => Some(Arc::new(store)),
                    Err(error) => {
                        tracing::warn!(path = %self.path.display(), %error, "DNS disk cache unavailable");
                        None
                    }
                }
            })
            .await
            .as_ref()
    }

    fn key(&self, key: &Key) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.namespace.len() + key.0.len());
        bytes.extend_from_slice(&self.namespace);
        bytes.extend_from_slice(&key.0);
        bytes
    }

    pub async fn get(&self, key: &Key) -> Option<Arc<Answer>> {
        let store = self.store().await?.clone();
        let key = self.key(key);
        match spawn_blocking(move || store.get(&key))
            .await
            .map_err(io::Error::other)
            .and_then(|result| result)
        {
            Ok(answer) => answer.map(Arc::new),
            Err(error) => {
                tracing::warn!(path = %self.path.display(), %error, "DNS disk cache read failed");
                None
            }
        }
    }

    pub async fn clear(&self) {
        let Some(store) = self.store().await.cloned() else {
            return;
        };
        let namespace = self.namespace;
        let result = spawn_blocking(move || store.clear(&namespace))
            .await
            .map_err(io::Error::other)
            .flatten();
        if let Err(error) = result {
            tracing::warn!(path = %self.path.display(), %error, "DNS disk cache flush failed");
        }
    }

    pub async fn insert(&self, key: &Key, answer: Arc<Answer>) {
        let Some(store) = self.store().await.cloned() else {
            return;
        };
        let key = self.key(key);
        let namespace = self.namespace;
        let result = spawn_blocking(move || store.insert(&key, &answer, &namespace))
            .await
            .map_err(io::Error::other)
            .and_then(|result| result);
        if let Err(error) = result {
            tracing::warn!(path = %self.path.display(), %error, "DNS disk cache write failed");
        }
    }
}

impl Store {
    fn open(path: &Path, policy: CachePolicy) -> io::Result<Self> {
        let database = Database::create(path).map_err(io::Error::other)?;
        let transaction = database.begin_write().map_err(io::Error::other)?;
        transaction
            .open_table(RESPONSES)
            .map_err(io::Error::other)?;
        transaction.commit().map_err(io::Error::other)?;
        Ok(Self {
            database,
            next_cleanup: AtomicU64::new(0),
            policy,
        })
    }

    fn get(&self, key: &[u8]) -> io::Result<Option<Answer>> {
        let transaction = self.database.begin_read().map_err(io::Error::other)?;
        let table = transaction
            .open_table(RESPONSES)
            .map_err(io::Error::other)?;
        let Some(value) = table.get(key).map_err(io::Error::other)? else {
            return Ok(None);
        };
        let bytes = value.value();
        let Some((expiration, message)) = bytes.split_first_chunk::<8>() else {
            return Ok(None);
        };
        let expires_at = u64::from_be_bytes(*expiration);
        let now = unix_millis();
        if !retained(self.policy, expires_at, now) {
            return Ok(None);
        }
        let clock = Instant::now();
        let deadline = if expires_at > now {
            clock
                .checked_add(Duration::from_millis(expires_at - now))
                .unwrap_or(clock)
        } else {
            clock
                .checked_sub(Duration::from_millis(now - expires_at))
                .unwrap_or(clock)
        };
        let response = Message::from_vec(message).map_err(io::Error::other)?;
        Ok(Some(Answer {
            response,
            expiration: Some(Expiration {
                deadline,
                unix_millis: expires_at,
            }),
        }))
    }

    fn clear(&self, namespace: &[u8]) -> io::Result<()> {
        let transaction = self.database.begin_write().map_err(io::Error::other)?;
        transaction
            .open_table(RESPONSES)
            .map_err(io::Error::other)?
            .retain(|key, _| !key.starts_with(namespace))
            .map_err(io::Error::other)?;
        transaction.commit().map_err(io::Error::other)
    }

    fn insert(&self, key: &[u8], answer: &Answer, namespace: &[u8]) -> io::Result<()> {
        let Some(expiration) = &answer.expiration else {
            return Ok(());
        };
        let now = unix_millis();
        if expiration.unix_millis <= now {
            return Ok(());
        }
        let mut value = expiration.unix_millis.to_be_bytes().to_vec();
        value.extend(answer.response.to_vec().map_err(io::Error::other)?);
        let transaction = self.database.begin_write().map_err(io::Error::other)?;
        let cleanup = self.next_cleanup.load(Ordering::Relaxed) <= now;
        {
            let mut table = transaction
                .open_table(RESPONSES)
                .map_err(io::Error::other)?;
            if cleanup {
                table
                    .retain(|stored_key, entry| {
                        !stored_key.starts_with(namespace)
                            || entry.first_chunk::<8>().is_some_and(|time| {
                                retained(self.policy, u64::from_be_bytes(*time), now)
                            })
                    })
                    .map_err(io::Error::other)?;
            }
            table
                .insert(key, value.as_slice())
                .map_err(io::Error::other)?;
        }
        transaction.commit().map_err(io::Error::other)?;
        if cleanup {
            self.next_cleanup
                .store(now.saturating_add(CLEANUP_INTERVAL_MS), Ordering::Relaxed);
        }
        Ok(())
    }
}

fn retained(policy: CachePolicy, expires: u64, now: u64) -> bool {
    policy.disable_expire
        || expires.saturating_add(u64::try_from(policy.stale_for.as_millis()).unwrap_or(u64::MAX))
            > now
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::SystemTime};

    use hickory_proto::{
        op::{OpCode, Query},
        rr::{Name, RData, Record, RecordType},
    };

    use super::*;
    use crate::ExchangeOptions;

    #[test]
    fn reopens_persisted_responses_and_ignores_expired_entries() {
        let name = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("cheese-dns-{}-{name}.redb", std::process::id()));
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let cleanup = Cleanup(path);
        let question = Name::from_ascii("persist.example.").unwrap();
        let mut reply = Message::response(44, OpCode::Query);
        reply
            .queries
            .push(Query::query(question.clone(), RecordType::A));
        reply.answers.push(Record::from_rdata(
            question,
            40,
            RData::from(Ipv4Addr::LOCALHOST),
        ));
        let answer = Answer::from_upstream(reply, ExchangeOptions::default());
        let store = Store::open(&cleanup.0, CachePolicy::default()).unwrap();
        store.insert(b"live", &answer, b"").unwrap();
        let write = store.database.begin_write().unwrap();
        {
            let mut table = write.open_table(RESPONSES).unwrap();
            let mut expired = unix_millis().saturating_sub(1).to_be_bytes().to_vec();
            expired.extend(answer.response.to_vec().unwrap());
            table
                .insert(b"expired".as_slice(), expired.as_slice())
                .unwrap();
        }
        write.commit().unwrap();
        drop(store);

        let reopened = Store::open(&cleanup.0, CachePolicy::default()).unwrap();
        assert_eq!(
            reopened.get(b"live").unwrap().unwrap().response.answers,
            answer.response.answers
        );
        assert!(reopened.get(b"expired").unwrap().is_none());
    }
}
