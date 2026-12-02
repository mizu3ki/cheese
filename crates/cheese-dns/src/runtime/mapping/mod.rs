use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crate::{Message, RData, Record, RecordType};
use ipnet::IpNet;

use super::invalid;
mod store;

pub(super) struct FakeIp {
    v4: Option<Arc<Mutex<Pool>>>,
    v6: Option<Arc<Mutex<Pool>>>,
}

struct Pool {
    range: IpNet,
    first: IpAddr,
    next: IpAddr,
    by_address: HashMap<IpAddr, String>,
    by_name: HashMap<String, IpAddr>,
    disk: Option<store::Store>,
    loaded: bool,
}

impl Pool {
    fn load(&mut self) -> io::Result<()> {
        if !self.loaded {
            if let Some(disk) = self.disk.clone() {
                disk.load(self)?;
            }
            self.loaded = true;
        }
        Ok(())
    }

    fn allocate(&mut self, host: &str) -> io::Result<IpAddr> {
        self.load()?;
        if let Some(ip) = self.by_name.get(host) {
            return Ok(*ip);
        }
        let ip = self.next;
        let next = advance(ip)
            .filter(|next| *next != self.range.broadcast() && self.range.contains(next))
            .unwrap_or(self.first);
        if let Some(disk) = &self.disk {
            disk.save(self.range, ip, host, next)?;
        }
        self.next = next;
        if let Some(previous) = self.by_address.insert(ip, host.to_owned()) {
            self.by_name.remove(&previous);
        }
        self.by_name.insert(host.to_owned(), ip);
        Ok(ip)
    }
}

fn advance(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(ip) => u32::from(ip).checked_add(1).map(|ip| IpAddr::V4(ip.into())),
        IpAddr::V6(ip) => u128::from(ip)
            .checked_add(1)
            .map(|ip| IpAddr::V6(ip.into())),
    }
}

impl FakeIp {
    pub fn new(
        v4: Option<IpNet>,
        v6: Option<IpNet>,
        cache: Option<&crate::runtime::CacheFile>,
    ) -> io::Result<Self> {
        let disk = cache.and_then(|cache| {
            cache.fakeip_namespace.as_ref().map(|id| {
                let path = cache
                    .path
                    .clone()
                    .unwrap_or_else(|| super::cache_config::DEFAULT_CACHE_FILE.into());
                let mut path = path.into_os_string();
                path.push(".fakeip");
                store::Store::new(path.into(), id.clone())
            })
        });
        let v4 = v4
            .map(|range| pool(range, "inet4_range", disk.clone()))
            .transpose()?;
        let v6 = v6
            .map(|range| pool(range, "inet6_range", disk))
            .transpose()?;
        if v4.is_none() && v6.is_none() {
            return Err(invalid("FakeIP requires inet4_range or inet6_range"));
        }
        Ok(Self { v4, v6 })
    }

    pub async fn exchange(&self, query: &Message) -> io::Result<Message> {
        let question = &query.queries[0];
        let pool = match question.query_type() {
            RecordType::A => &self.v4,
            RecordType::AAAA => &self.v6,
            _ => return Err(invalid("FakeIP supports only A and AAAA queries")),
        };
        let mut answer = Message::response(query.metadata.id, query.metadata.op_code);
        answer.queries = query.queries.clone();
        answer.metadata.recursion_available = true;
        if let Some(pool) = pool {
            let host = question
                .name()
                .to_ascii()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let disk = pool.lock().unwrap().disk.is_some();
            let ip = if disk {
                let pool = pool.clone();
                let host = host.clone();
                tokio::task::spawn_blocking(move || pool.lock().unwrap().allocate(&host))
                    .await
                    .map_err(io::Error::other)??
            } else {
                pool.lock().unwrap().allocate(&host)?
            };
            tracing::debug!(domain = host, %ip, "FakeIP answer mapped");
            answer.answers.push(Record::from_rdata(
                question.name().clone(),
                600,
                RData::from(ip),
            ));
        }
        Ok(answer)
    }

    pub fn clear(&self) -> io::Result<()> {
        let mut pools: Vec<_> = [&self.v4, &self.v6]
            .into_iter()
            .flatten()
            .map(|pool| pool.lock().unwrap())
            .collect();
        if let Some(store) = pools.first().and_then(|pool| pool.disk.as_ref()) {
            let ranges = pools.iter().map(|pool| pool.range).collect::<Vec<_>>();
            store.clear(&ranges)?;
        }
        for pool in &mut pools {
            pool.next = pool.first;
            pool.by_address.clear();
            pool.by_name.clear();
            pool.loaded = true;
        }
        Ok(())
    }

    pub fn domain(&self, address: IpAddr) -> io::Result<Option<String>> {
        let pool = if address.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        };
        let Some(pool) = pool else { return Ok(None) };
        let mut pool = pool.lock().unwrap();
        if !pool.range.contains(&address) {
            return Ok(None);
        }
        pool.load()?;
        pool.by_address
            .get(&address)
            .cloned()
            .map(Some)
            .ok_or_else(|| invalid(format!("no FakeIP domain for {address}")))
    }
}

fn pool(range: IpNet, name: &str, disk: Option<store::Store>) -> io::Result<Arc<Mutex<Pool>>> {
    let first = advance(range.network())
        .and_then(advance)
        .filter(|ip| *ip != range.broadcast() && range.contains(ip))
        .ok_or_else(|| invalid(format!("FakeIP {name}: prefix has no usable addresses")))?;
    Ok(Arc::new(Mutex::new(Pool {
        range,
        first,
        next: first,
        by_address: HashMap::new(),
        by_name: HashMap::new(),
        disk,
        loaded: false,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_reuses_a_mapping_and_updates_both_directions_when_the_pool_wraps() {
        let store = FakeIp::new(Some("198.18.0.0/29".parse().unwrap()), None, None).unwrap();
        let mut pool = store.v4.as_ref().unwrap().lock().unwrap();
        let first = pool.allocate("first.test").unwrap();
        assert_eq!(first, "198.18.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(pool.allocate("first.test").unwrap(), first);
        for n in 0..4 {
            pool.allocate(&format!("{n}.test")).unwrap();
        }
        assert_eq!(pool.allocate("second.test").unwrap(), first);
        assert!(!pool.by_name.contains_key("first.test"));
        drop(pool);
        assert_eq!(store.domain(first).unwrap().as_deref(), Some("second.test"));
        assert!(store.domain("198.18.0.7".parse().unwrap()).is_err());
    }
}

#[derive(Default)]
pub(super) struct Reverse(Mutex<HashMap<IpAddr, (String, Instant)>>);

impl Reverse {
    pub fn remember(&self, response: &Message) {
        const CAPACITY: usize = 1024;
        let now = Instant::now();
        let mut entries = self.0.lock().unwrap();
        for record in &response.answers {
            let Some(ip) = record.data.ip_addr() else {
                continue;
            };
            if record.ttl == 0 {
                continue;
            }
            if entries.len() >= CAPACITY
                && !entries.contains_key(&ip)
                && let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, (_, expiry))| *expiry)
                    .map(|(ip, _)| *ip)
            {
                entries.remove(&oldest);
            }
            let domain = record.name.to_ascii().trim_end_matches('.').to_owned();
            entries.insert(
                ip,
                (domain, now + Duration::from_secs(u64::from(record.ttl))),
            );
        }
    }

    pub fn domain(&self, ip: IpAddr) -> Option<String> {
        self.0
            .lock()
            .unwrap()
            .get(&ip)
            .filter(|(_, expiry)| *expiry > Instant::now())
            .map(|(domain, _)| domain.clone())
    }
}
