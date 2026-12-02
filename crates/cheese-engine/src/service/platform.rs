use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use cheese_platform::{
    network::{InterfaceType, Snapshot},
    process::Owner,
};
use cheese_router::{RouteDecision, RouteError, Sniffer};
use cheese_rules::{
    Interface, InterfaceKind, MatchContext, Network, NetworkMetadata, ProcessMetadata,
};
use cheese_transport::tcp::Destination;

use super::State;

pub(super) struct Platform {
    force_process: bool,
    force_neighbor: bool,
    owned_names: HashSet<String>,
    current: Mutex<Option<(Instant, bool, Arc<Snapshot>)>>,
}

impl Platform {
    pub(super) fn new(
        (force_process, force_neighbor): (bool, bool),
        owned_names: HashSet<String>,
    ) -> Self {
        Self {
            force_process,
            force_neighbor,
            owned_names,
            current: Mutex::default(),
        }
    }

    fn interfaces<'a>(&self, snapshot: &'a Snapshot) -> Vec<Interface<'a>> {
        snapshot
            .interfaces
            .iter()
            .map(|interface| Interface {
                name: &interface.name,
                kind: match interface.kind {
                    InterfaceType::Wifi => InterfaceKind::Wifi,
                    InterfaceType::Cellular => InterfaceKind::Cellular,
                    InterfaceType::Ethernet => InterfaceKind::Ethernet,
                    InterfaceType::Other => InterfaceKind::Other,
                },
                addresses: &interface.addresses,
                expensive: interface.kind == InterfaceType::Cellular,
                constrained: false,
                owned_by_engine: self.owned_names.contains(&interface.name),
            })
            .collect()
    }

    pub(super) fn snapshot(&self, wifi: bool) -> Arc<Snapshot> {
        let mut current = self.current.lock().unwrap();
        if let Some((expires, includes_wifi, snapshot)) = &*current
            && *expires > Instant::now()
            && (!wifi || *includes_wifi)
        {
            return snapshot.clone();
        }
        let snapshot = Arc::new(Snapshot::read(wifi).unwrap_or_default());
        *current = Some((
            Instant::now() + Duration::from_secs(2),
            wifi,
            snapshot.clone(),
        ));
        snapshot
    }
}

impl State {
    pub(super) async fn select(
        &self,
        inbound: &str,
        source: SocketAddr,
        destination: &Destination,
        mut context: MatchContext<'_>,
        sniffer: &mut impl Sniffer,
    ) -> Result<RouteDecision, RouteError> {
        let needs = self.router.platform_needs();
        let probe_process = self.platform.force_process || needs.process;
        let probe_neighbor = self.platform.force_neighbor || needs.neighbor;
        let snapshot = (probe_process || needs.interfaces || needs.wifi)
            .then(|| self.platform.snapshot(needs.wifi));
        let owner = if probe_process
            && (source.ip().is_loopback()
                || snapshot
                    .as_ref()
                    .is_some_and(|snapshot| snapshot.contains(source.ip())))
        {
            let remote = match (self.inbound_kind(inbound), destination) {
                ("tun" | "tproxy" | "redirect", Destination::Ip(address)) => Some(*address),
                _ => None,
            };
            let tcp = context.network == Some(Network::Tcp);
            tokio::task::spawn_blocking(move || cheese_platform::process::find(tcp, source, remote))
                .await
                .ok()
                .flatten()
                .unwrap_or_default()
        } else {
            Owner::default()
        };
        let (hostname, mac) = if probe_neighbor {
            self.outbounds.neighbor(source.ip()).await
        } else {
            (None, None)
        };
        let interfaces = snapshot
            .as_ref()
            .map(|snapshot| self.platform.interfaces(snapshot))
            .unwrap_or_default();
        let ipv6 = matches!(destination, Destination::Ip(address) if address.is_ipv6());
        let default = snapshot.as_ref().and_then(|snapshot| {
            let interface = snapshot
                .default_interface(ipv6)
                .or_else(|| snapshot.default_interface(!ipv6))?;
            interfaces
                .iter()
                .find(|metadata| metadata.name == interface.name)
        });
        context.process = ProcessMetadata {
            path: owner.path.as_ref().and_then(|path| path.to_str()),
            name: owner
                .path
                .as_ref()
                .and_then(|path| path.file_name()?.to_str()),
            user: owner.user.as_deref(),
            user_id: owner.uid.and_then(|uid| i32::try_from(uid).ok()),
            ..Default::default()
        };
        context.interfaces = NetworkMetadata {
            default,
            available: &interfaces,
            wifi_ssid: snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.wifi.ssid.as_deref()),
            wifi_bssid: snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.wifi.bssid.as_deref()),
        };
        context.source_hostname = hostname.as_deref();
        context.source_mac_address = mac.as_deref();
        self.router
            .select_with_context(
                self.outbounds.as_ref(),
                Some((inbound, source)),
                destination,
                context,
                sniffer,
            )
            .await
    }
}
