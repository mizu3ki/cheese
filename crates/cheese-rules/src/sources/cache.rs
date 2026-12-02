use std::{
    io,
    path::{Path, PathBuf},
};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

const RULE_SETS: TableDefinition<&str, &[u8]> = TableDefinition::new("cheese_rule_set_v1");

#[derive(Clone)]
/// Persistent storage for downloaded rule sets.
pub struct Cache {
    path: PathBuf,
    id: String,
}

impl Cache {
    /// Builds a rule-set cache from the configured base cache file path and ID.
    pub fn new(base: &Path, id: String) -> io::Result<Self> {
        let mut path = std::path::absolute(base)?.into_os_string();
        path.push(".rules");
        Ok(Self {
            path: path.into(),
            id,
        })
    }

    pub(super) async fn get(&self, tag: &str, url: &str, binary: bool) -> Option<Vec<u8>> {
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

    pub(super) async fn insert(&self, tag: &str, url: &str, binary: bool, bytes: Vec<u8>) {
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
