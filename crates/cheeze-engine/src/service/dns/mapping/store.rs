use std::{
    io,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

const MAPPINGS: TableDefinition<&str, &str> = TableDefinition::new("fakeip_mapping_v1");

#[derive(Clone)]
pub(super) struct Store {
    path: PathBuf,
    id: Arc<str>,
    database: Arc<Mutex<Option<Arc<Database>>>>,
}

impl Store {
    pub(super) fn new(path: PathBuf, id: String) -> Self {
        Self {
            path,
            id: id.into(),
            database: Arc::default(),
        }
    }

    fn database(&self) -> io::Result<Arc<Database>> {
        let mut guard = self.database.lock().unwrap();
        if let Some(database) = guard.as_ref() {
            return Ok(database.clone());
        }
        let database = Arc::new(Database::create(&self.path).map_err(io::Error::other)?);
        let transaction = database.begin_write().map_err(io::Error::other)?;
        transaction.open_table(MAPPINGS).map_err(io::Error::other)?;
        transaction.commit().map_err(io::Error::other)?;
        *guard = Some(database.clone());
        Ok(database)
    }

    fn namespace(&self, prefix: ipnet::IpNet) -> String {
        format!("{}:{}:{prefix}:", self.id.len(), self.id)
    }

    pub(super) fn load(&self, pool: &mut super::Pool) -> io::Result<()> {
        let namespace = self.namespace(pool.range);
        let transaction = self.database()?.begin_read().map_err(io::Error::other)?;
        let table = transaction.open_table(MAPPINGS).map_err(io::Error::other)?;
        for entry in table
            .range(namespace.as_str()..)
            .map_err(io::Error::other)?
        {
            let (key, value) = entry.map_err(io::Error::other)?;
            let Some(key) = key.value().strip_prefix(&namespace) else {
                break;
            };
            if key == "next" {
                if let Ok(next) = value.value().parse::<IpAddr>()
                    && pool.range.contains(&next)
                {
                    pool.next = next;
                }
            } else if let Ok(address) = key.parse::<IpAddr>()
                && pool.range.contains(&address)
            {
                let host = value.value().to_owned();
                pool.by_address.insert(address, host.clone());
                pool.by_name.insert(host, address);
            }
        }
        Ok(())
    }

    pub(super) fn save(
        &self,
        range: ipnet::IpNet,
        address: IpAddr,
        host: &str,
        next: IpAddr,
    ) -> io::Result<()> {
        let namespace = self.namespace(range);
        let key = format!("{namespace}{address}");
        let cursor = format!("{namespace}next");
        let next = next.to_string();
        let transaction = self.database()?.begin_write().map_err(io::Error::other)?;
        {
            let mut table = transaction.open_table(MAPPINGS).map_err(io::Error::other)?;
            table.insert(key.as_str(), host).map_err(io::Error::other)?;
            table
                .insert(cursor.as_str(), next.as_str())
                .map_err(io::Error::other)?;
        }
        transaction.commit().map_err(io::Error::other)
    }
}
