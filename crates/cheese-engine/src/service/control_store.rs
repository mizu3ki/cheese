use std::{io, path::PathBuf, sync::Mutex};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

use crate::config::Config;

const SETTINGS: TableDefinition<&str, &str> = TableDefinition::new("control_settings_v1");

pub(super) struct Store {
    path: PathBuf,
    id: String,
    database: Mutex<Option<Database>>,
}

impl Store {
    pub(super) fn from_config(config: &Config) -> Option<Self> {
        let file = config.cache_file()?;
        let mut path = file
            .path
            .clone()
            .unwrap_or_else(|| PathBuf::from("cheese-cache.db"))
            .into_os_string();
        path.push(".control");
        Some(Self {
            path: path.into(),
            id: file.id.clone(),
            database: Mutex::default(),
        })
    }

    fn key(&self, kind: &str, tag: &str) -> String {
        format!("{}:{}:{kind}:{tag}", self.id.len(), self.id)
    }

    fn database<'a>(&self, slot: &'a mut Option<Database>) -> io::Result<&'a Database> {
        if slot.is_none() {
            let db = Database::create(&self.path).map_err(io::Error::other)?;
            let tx = db.begin_write().map_err(io::Error::other)?;
            tx.open_table(SETTINGS).map_err(io::Error::other)?;
            tx.commit().map_err(io::Error::other)?;
            *slot = Some(db);
        }
        Ok(slot.as_ref().expect("initialized control state database"))
    }

    pub(super) fn load(&self, kind: &str, tag: &str) -> io::Result<Option<String>> {
        let mut slot = self.database.lock().unwrap();
        let db = self.database(&mut slot)?;
        let tx = db.begin_read().map_err(io::Error::other)?;
        let table = tx.open_table(SETTINGS).map_err(io::Error::other)?;
        let key = self.key(kind, tag);
        Ok(table
            .get(key.as_str())
            .map_err(io::Error::other)?
            .map(|value| value.value().to_owned()))
    }

    pub(super) fn save(&self, kind: &str, tag: &str, value: &str) -> io::Result<()> {
        let mut slot = self.database.lock().unwrap();
        let db = self.database(&mut slot)?;
        let tx = db.begin_write().map_err(io::Error::other)?;
        {
            let mut table = tx.open_table(SETTINGS).map_err(io::Error::other)?;
            let key = self.key(kind, tag);
            table
                .insert(key.as_str(), value)
                .map_err(io::Error::other)?;
        }
        tx.commit().map_err(io::Error::other)
    }
}
