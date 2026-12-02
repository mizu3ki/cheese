use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use cheese_control::clash::Error;
use cheese_rules::Network;
use cheese_transport::{
    stream::{DialOptions, Open, StreamDialer},
    tcp::Destination,
    udp::{DatagramDialer, DatagramPath},
};
use futures_util::{StreamExt, stream};
use serde::Serialize;
use tokio::{
    sync::{Notify, watch},
    task::JoinSet,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

use super::{
    Graph, Outbounds,
    graph::{Access, Outbound},
    invalid, unsupported_network,
};
use crate::config::{GroupConfig, OutboundKind, UrlTestConfig};

const DEFAULT_URL: &str = "https://www.gstatic.com/generate_204";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
static GENERATIONS: AtomicU64 = AtomicU64::new(1);

pub(super) fn next_revision() -> u64 {
    GENERATIONS.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone)]
pub(super) struct Choice {
    pub(super) index: usize,
    pub(super) interrupt: CancellationToken,
    pub(super) revision: u64,
}

impl Choice {
    fn new(index: usize) -> Self {
        Self {
            index,
            interrupt: CancellationToken::new(),
            revision: 0,
        }
    }

    fn select(&mut self, index: usize, interrupt: bool, revision: u64) {
        if self.index == index {
            return;
        }
        if interrupt {
            self.interrupt.cancel();
        }
        *self = Self {
            revision,
            ..Self::new(index)
        };
    }
}

struct State {
    stream: Option<Choice>,
    datagram: Option<Choice>,
    last_active: Instant,
}

pub(super) struct Group {
    pub(super) members: Vec<usize>,
    pub(super) test: Option<UrlTestConfig>,
    interrupt: bool,
    graph: Arc<OnceLock<Weak<Graph>>>,
    state: Mutex<State>,
    activity: Notify,
    selection_write: tokio::sync::Mutex<()>,
}

impl Group {
    pub(super) fn build(
        kind: &OutboundKind,
        members: Vec<(usize, &Outbound)>,
        graph: Arc<OnceLock<Weak<Graph>>>,
        saved: Option<&str>,
    ) -> (Arc<Self>, Access) {
        let (config, default, test) = match kind {
            OutboundKind::Selector { group, default } => (
                group,
                saved
                    .filter(|tag| group.members.iter().any(|member| member == tag))
                    .or(default.as_deref()),
                None,
            ),
            OutboundKind::UrlTest { group, test } => (group, None, Some(test.clone())),
            _ => unreachable!("outbound group"),
        };
        let default = default
            .and_then(|tag| {
                members
                    .iter()
                    .find(|(_, member)| member.policy.tag() == tag)
            })
            .or_else(|| members.first())
            .expect("nonempty members")
            .0;
        let first_tcp = members
            .iter()
            .find_map(|(index, member)| member.stream().ok().map(|_| *index));
        let first_udp = members
            .iter()
            .find_map(|(index, member)| member.datagram().ok().map(|_| *index));
        let state = State {
            stream: first_tcp
                .map(|index| Choice::new(if test.is_some() { index } else { default })),
            datagram: first_udp
                .map(|index| Choice::new(if test.is_some() { index } else { default })),
            last_active: Instant::now(),
        };
        let group = Arc::new(Self {
            members: members.into_iter().map(|(index, _)| index).collect(),
            test,
            interrupt: config.interrupt_exist_connections,
            graph,
            state: Mutex::new(state),
            activity: Notify::new(),
            selection_write: Default::default(),
        });
        let access = match (first_tcp, first_udp) {
            (Some(_), Some(_)) => Access::Both(group.clone(), group.clone()),
            (Some(_), None) => Access::Stream(group.clone()),
            (None, Some(_)) => Access::Datagram(group.clone()),
            (None, None) => unreachable!("all outbound nodes support a network"),
        };
        (group, access)
    }

    pub(super) fn choice(&self, network: Network) -> Option<Choice> {
        let state = self.state.lock().unwrap();
        match network {
            Network::Tcp => state.stream.clone().or_else(|| {
                self.test
                    .is_none()
                    .then(|| state.datagram.clone())
                    .flatten()
            }),
            Network::Udp => state.datagram.clone(),
            _ => None,
        }
    }

    pub(super) fn identity(&self) -> usize {
        std::ptr::from_ref(self) as usize
    }

    fn active_choice(&self, network: Network) -> Option<Choice> {
        self.state.lock().unwrap().last_active = Instant::now();
        self.activity.notify_one();
        super::trace::scoped(self, &network).or_else(|| self.choice(network))
    }

    pub(super) fn select(&self, index: usize) -> Result<bool, Error> {
        if self.test.is_some() {
            return Err(Error::invalid("Must be a Selector"));
        }
        if !self.members.contains(&index) {
            return Err(Error::invalid("Selector update error: not found"));
        }
        let mut state = self.state.lock().unwrap();
        if state
            .stream
            .as_ref()
            .or(state.datagram.as_ref())
            .is_some_and(|choice| choice.index == index)
        {
            return Ok(false);
        }
        let revision = next_revision();
        if let Some(stream) = &mut state.stream {
            stream.select(index, self.interrupt, revision);
        }
        if let Some(datagram) = &mut state.datagram {
            datagram.select(index, self.interrupt, revision);
        }
        Ok(true)
    }

    fn outbounds(&self) -> io::Result<Outbounds> {
        self.graph
            .get()
            .and_then(Weak::upgrade)
            .map(Outbounds)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "outbound graph closed"))
    }
}

impl StreamDialer for Group {
    fn open_stream<'a>(&'a self, target: &'a Destination, options: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let outbounds = self.outbounds()?;
            let choice = self
                .active_choice(Network::Tcp)
                .ok_or_else(|| unsupported_network("group", "TCP"))?;
            outbounds.open_stream(choice.index, target, options).await
        })
    }
}

impl DatagramDialer for Group {
    fn targets<'a>(&'a self, target: &'a Destination) -> Open<'a, Vec<Destination>> {
        Box::pin(async move {
            let outbounds = self.outbounds()?;
            let choice = self
                .active_choice(Network::Udp)
                .ok_or_else(|| unsupported_network("group", "UDP"))?;
            outbounds.0.entries[choice.index]
                .datagram()?
                .targets(target)
                .await
        })
    }

    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        options: DialOptions,
    ) -> Open<'a, DatagramPath> {
        Box::pin(async move {
            let outbounds = self.outbounds()?;
            let choice = self
                .active_choice(Network::Udp)
                .ok_or_else(|| unsupported_network("group", "UDP"))?;
            outbounds.open_datagram(choice.index, target, options).await
        })
    }
}

#[derive(Clone, Serialize)]
pub(super) struct Sample {
    pub(super) delay: u16,
    #[serde(with = "time::serde::rfc3339")]
    time: time::OffsetDateTime,
}

impl Outbounds {
    pub(in crate::service) fn start_groups(
        &self,
        tasks: &mut JoinSet<io::Result<()>>,
        shutdown: watch::Receiver<()>,
    ) {
        for (index, entry) in self.0.entries.iter().enumerate() {
            if let Some(group) = &entry.group
                && group.test.is_some()
            {
                let outbounds = self.clone();
                let group = group.clone();
                let mut shutdown = shutdown.clone();
                tasks.spawn(async move {
                    tokio::select! {
                        _ = shutdown.changed() => Ok(()),
                        () = group.run(outbounds, index) => Ok(()),
                    }
                });
            }
        }
    }

    pub(in crate::service) async fn delay(
        &self,
        tag: &str,
        group: bool,
        url: Option<&str>,
        deadline: Duration,
    ) -> Result<BTreeMap<String, u16>, Error> {
        let index = self.index(Some(tag)).ok_or_else(Error::not_found)?;
        let entry = &self.0.entries[index];
        if group {
            let group = entry.group.as_ref().ok_or_else(Error::not_found)?;
            let url = group
                .test
                .as_ref()
                .map(|test| test.url.as_str())
                .or(url)
                .unwrap_or(DEFAULT_URL);
            let tested = timeout(deadline, self.test_members(&group.members, url, deadline))
                .await
                .map_err(|_| Error::timeout())?;
            self.update_url_groups();
            return Ok(tested);
        }
        let delay = self
            .test_member(index, url.unwrap_or(DEFAULT_URL), deadline)
            .await;
        self.update_url_groups();
        delay.map(|delay| BTreeMap::from([(tag.to_owned(), delay)]))
    }

    async fn test_members(
        &self,
        members: &[usize],
        url: &str,
        deadline: Duration,
    ) -> BTreeMap<String, u16> {
        stream::iter(members.iter().copied())
            .map(|index| async move {
                let delay = self.test_member(index, url, deadline).await.ok()?;
                Some((self.tag(index).to_owned(), delay))
            })
            .buffer_unordered(8)
            .filter_map(std::future::ready)
            .collect()
            .await
    }

    async fn test_member(&self, index: usize, url: &str, deadline: Duration) -> Result<u16, Error> {
        let leaf = self.leaf(index, Network::Tcp);
        let start = Instant::now();
        let outcome = timeout(
            deadline,
            super::super::fetch::probe(self.clone(), leaf, url),
        )
        .await;
        let mut history = self.0.history.lock().unwrap();
        match outcome {
            Ok(Ok(())) => {
                let delay = u16::try_from(start.elapsed().as_millis().max(1)).unwrap_or(u16::MAX);
                history.insert(
                    leaf,
                    Sample {
                        delay,
                        time: time::OffsetDateTime::now_utc(),
                    },
                );
                Ok(delay)
            }
            Err(_) => {
                history.remove(&leaf);
                Err(Error::timeout())
            }
            Ok(Err(error)) => {
                history.remove(&leaf);
                tracing::debug!(tag = self.tag(index), %error, "outbound delay test failed");
                Err(Error::unavailable("An error occurred in the delay test"))
            }
        }
    }

    pub(super) fn leaf(&self, mut index: usize, network: Network) -> usize {
        while let Some(choice) = self.0.entries[index]
            .group
            .as_ref()
            .and_then(|group| group.choice(network.clone()))
        {
            index = choice.index;
        }
        index
    }

    fn update_url_groups(&self) {
        for &index in &self.0.order {
            if let Some(group) = &self.0.entries[index].group
                && let Some(test) = &group.test
            {
                group.update_candidate(self, Network::Tcp, test.tolerance);
                group.update_candidate(self, Network::Udp, test.tolerance);
            }
        }
    }
}

impl Group {
    async fn run(&self, outbounds: Outbounds, index: usize) {
        let test = self.test.as_ref().expect("URL test group");
        loop {
            let _ = outbounds
                .test_members(&self.members, &test.url, DEFAULT_TIMEOUT)
                .await;
            outbounds.update_url_groups();
            tokio::time::sleep(test.interval).await;
            while self.state.lock().unwrap().last_active.elapsed() >= test.idle_timeout {
                self.activity.notified().await;
            }
            tracing::trace!(tag = outbounds.tag(index), "running scheduled URL test");
        }
    }

    fn update_candidate(&self, outbounds: &Outbounds, network: Network, tolerance: u16) {
        let delay = |index: usize| {
            let leaf = outbounds.leaf(index, Network::Tcp);
            outbounds
                .0
                .history
                .lock()
                .unwrap()
                .get(&leaf)
                .map(|sample| sample.delay)
        };
        let mut available = self
            .members
            .iter()
            .copied()
            .filter(|&index| outbounds.supports(index, network.clone()));
        let fallback = available.next();
        let best = fallback
            .into_iter()
            .chain(available)
            .filter_map(|index| delay(index).map(|delay| (delay, index)))
            .min_by_key(|&(delay, _)| delay);
        let current = self.choice(network.clone());
        let chosen = match (best, current) {
            (Some((best, _)), Some(current))
                if delay(current.index)
                    .is_some_and(|current| current <= best.saturating_add(tolerance)) =>
            {
                Some(current.index)
            }
            (Some((_, index)), _) => Some(index),
            (None, _) => fallback,
        };
        let mut state = self.state.lock().unwrap();
        let selected = match network {
            Network::Tcp => &mut state.stream,
            _ => &mut state.datagram,
        };
        if let (Some(selected), Some(chosen)) = (selected, chosen)
            && selected.index != chosen
        {
            selected.select(chosen, self.interrupt, next_revision());
        }
    }
}

pub(super) fn resolve_members(
    config: &GroupConfig,
    tags: &std::collections::HashMap<&str, usize>,
    tag: &str,
) -> io::Result<Vec<usize>> {
    config
        .members
        .iter()
        .map(|member| {
            tags.get(member.as_str())
                .copied()
                .ok_or_else(|| invalid(format!("outbound {tag:?}: member {member:?} not found")))
        })
        .collect()
}

impl Outbounds {
    pub(in crate::service) fn proxy(&self, tag: &str) -> Option<serde_json::Value> {
        self.index(Some(tag)).map(|index| self.proxy_info(index))
    }

    fn proxy_info(&self, index: usize) -> serde_json::Value {
        let entry = &self.0.entries[index];
        let leaf = self.leaf(index, Network::Tcp);
        let history = self
            .0
            .history
            .lock()
            .unwrap()
            .get(&leaf)
            .cloned()
            .into_iter()
            .collect::<Vec<_>>();
        let mut info = serde_json::json!({
            "type": entry.display, "name": self.tag(index),
            "udp": self.supports(index, Network::Udp), "history": history,
        });
        if let Some(group) = &entry.group {
            info["all"] = serde_json::json!(
                group
                    .members
                    .iter()
                    .map(|&member| self.tag(member))
                    .collect::<Vec<_>>()
            );
            info["now"] = serde_json::json!(
                group
                    .choice(Network::Tcp)
                    .map_or("", |choice| self.tag(choice.index))
            );
        }
        info
    }

    pub(in crate::service) fn proxies(&self) -> serde_json::Map<String, serde_json::Value> {
        let default = self.default_index();
        let mut all = self
            .0
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| !entry.direct)
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        all.sort_by_key(|&index| index != default);
        let all = all
            .into_iter()
            .map(|index| self.tag(index))
            .collect::<Vec<_>>();
        let mut proxies = serde_json::Map::new();
        proxies.insert(
            "GLOBAL".to_owned(),
            serde_json::json!({
                "type":"Fallback", "name":"GLOBAL", "udp":true,
                "history":[], "all": all, "now": self.tag(default),
            }),
        );
        for index in 0..self.0.entries.len() {
            proxies.insert(self.tag(index).to_owned(), self.proxy_info(index));
        }
        proxies
    }

    pub(in crate::service) fn groups(&self) -> Vec<serde_json::Value> {
        self.0
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.group.is_some())
            .map(|(index, _)| self.proxy_info(index))
            .collect()
    }

    pub(in crate::service) async fn select_member(
        &self,
        group: &str,
        member: &str,
    ) -> Result<(), Error> {
        let index = self.index(Some(group)).ok_or_else(Error::not_found)?;
        let selector = self.0.entries[index]
            .group
            .as_ref()
            .filter(|group| group.test.is_none())
            .ok_or_else(|| Error::invalid("Must be a Selector"))?;
        let index = self
            .index(Some(member))
            .ok_or_else(|| Error::invalid("Selector update error: not found"))?;
        let _update = selector.selection_write.lock().await;
        if selector.select(index)? {
            self.save_control("selected", group, member).await;
        }
        self.update_url_groups();
        Ok(())
    }

    fn supports(&self, index: usize, network: Network) -> bool {
        let mut index = index;
        while let Some(group) = &self.0.entries[index].group {
            let Some(choice) = group.choice(network.clone()) else {
                return false;
            };
            index = choice.index;
        }
        self.require_network(index, network).is_ok()
    }
}
