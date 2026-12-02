use std::{io, path::PathBuf};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

use crate::config::Config;

const RULE_SETS: TableDefinition<&str, &[u8]> = TableDefinition::new("cheese_rule_set_v1");

#[derive(Clone)]
pub(super) struct Cache {
    path: PathBuf,
    id: String,
}

impl Cache {
    pub fn new(config: &Config) -> io::Result<Option<Self>> {
        let Some(config) = config.cache_file() else {
            return Ok(None);
        };
        let path = config
            .path
            .clone()
            .unwrap_or_else(|| "cheese-cache.db".into());
        let mut path = std::path::absolute(path)?.into_os_string();
        path.push(".rules");
        Ok(Some(Self {
            path: path.into(),
            id: config.id.clone(),
        }))
    }

    pub async fn get(&self, tag: &str, url: &str, binary: bool) -> Option<Vec<u8>> {
        let path = self.path.clone();
        let key = self.key(tag, url, binary);
        let result = tokio::task::spawn_blocking(move || -> io::Result<Option<Vec<u8>>> {
            if !path.exists() {
                return Ok(None);
            }
            let database = Database::open(path).map_err(io::Error::other)?;
            let transaction = database.begin_read().map_err(io::Error::other)?;
            let table = transaction
                .open_table(RULE_SETS)
                .map_err(io::Error::other)?;
            Ok(table
                .get(key.as_str())
                .map_err(io::Error::other)?
                .map(|entry| entry.value().to_vec()))
        })
        .await
        .map_err(io::Error::other)
        .flatten();
        result.unwrap_or_else(|error| {
            tracing::warn!(%error, tag, "rule-set cache read failed");
            None
        })
    }

    pub async fn insert(&self, tag: &str, url: &str, binary: bool, bytes: Vec<u8>) {
        let path = self.path.clone();
        let key = self.key(tag, url, binary);
        let result = tokio::task::spawn_blocking(move || -> io::Result<()> {
            let database = Database::create(path).map_err(io::Error::other)?;
            let transaction = database.begin_write().map_err(io::Error::other)?;
            transaction
                .open_table(RULE_SETS)
                .map_err(io::Error::other)?
                .insert(key.as_str(), bytes.as_slice())
                .map_err(io::Error::other)?;
            transaction.commit().map_err(io::Error::other)
        })
        .await
        .map_err(io::Error::other)
        .flatten();
        if let Err(error) = result {
            tracing::warn!(%error, tag, "rule-set cache write failed");
        }
    }

    fn key(&self, tag: &str, url: &str, binary: bool) -> String {
        format!("{:?}/{tag:?}/{url:?}/{binary}", self.id)
    }
}
