use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use cheeze_dns::{Message, RData, Record, RecordType};
use ipnet::IpNet;

use super::invalid;

pub(super) struct FakeIp {
    v4: Option<Mutex<Pool>>,
    v6: Option<Mutex<Pool>>,
}

struct Pool {
    range: IpNet,
    first: IpAddr,
    next: IpAddr,
    by_address: HashMap<IpAddr, String>,
    by_name: HashMap<String, IpAddr>,
}

impl Pool {
    fn allocate(&mut self, host: &str) -> IpAddr {
        if let Some(ip) = self.by_name.get(host) {
            return *ip;
        }
        let ip = self.next;
        self.next = advance(ip)
            .filter(|next| *next != self.range.broadcast() && self.range.contains(next))
            .unwrap_or(self.first);
        if let Some(previous) = self.by_address.insert(ip, host.to_owned()) {
            self.by_name.remove(&previous);
        }
        self.by_name.insert(host.to_owned(), ip);
        ip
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
    pub fn new(v4: Option<IpNet>, v6: Option<IpNet>) -> io::Result<Self> {
        let v4 = v4.map(|range| pool(range, "inet4_range")).transpose()?;
        let v6 = v6.map(|range| pool(range, "inet6_range")).transpose()?;
        if v4.is_none() && v6.is_none() {
            return Err(invalid("FakeIP requires inet4_range or inet6_range"));
        }
        Ok(Self { v4, v6 })
    }

    pub fn exchange(&self, query: &Message) -> io::Result<Message> {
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
            let ip = pool.lock().unwrap().allocate(&host);
            tracing::debug!(domain = host, %ip, "FakeIP answer mapped");
            answer.answers.push(Record::from_rdata(
                question.name().clone(),
                600,
                RData::from(ip),
            ));
        }
        Ok(answer)
    }

    pub fn domain(&self, address: IpAddr) -> io::Result<Option<String>> {
        let pool = if address.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        };
        let Some(pool) = pool else { return Ok(None) };
        let pool = pool.lock().unwrap();
        if !pool.range.contains(&address) {
            return Ok(None);
        }
        pool.by_address
            .get(&address)
            .cloned()
            .map(Some)
            .ok_or_else(|| invalid(format!("no FakeIP domain for {address}")))
    }
}

fn pool(range: IpNet, name: &str) -> io::Result<Mutex<Pool>> {
    let first = advance(range.network())
        .and_then(advance)
        .filter(|ip| *ip != range.broadcast() && range.contains(ip))
        .ok_or_else(|| invalid(format!("FakeIP {name}: prefix has no usable addresses")))?;
    Ok(Mutex::new(Pool {
        range,
        first,
        next: first,
        by_address: HashMap::new(),
        by_name: HashMap::new(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_reuses_a_mapping_and_updates_both_directions_when_the_pool_wraps() {
        let store = FakeIp::new(Some("198.18.0.0/29".parse().unwrap()), None).unwrap();
        let mut pool = store.v4.as_ref().unwrap().lock().unwrap();
        let first = pool.allocate("first.test");
        assert_eq!(first, "198.18.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(pool.allocate("first.test"), first);
        for n in 0..4 {
            pool.allocate(&format!("{n}.test"));
        }
        assert_eq!(pool.allocate("second.test"), first);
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
