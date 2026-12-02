use std::{collections::HashSet, future::Future, sync::atomic::Ordering};

use cheese_rules::Network;
use cheese_transport::stream;
use tokio_util::sync::CancellationToken;

use super::{
    Outbounds,
    group::{Choice, Group},
};

type ChoiceKey = (usize, Network);

tokio::task_local! {
    static OUTBOUND_CHOICES: Vec<(ChoiceKey, Choice)>;
}

pub(in crate::service) struct RouteTrace {
    pub(in crate::service) chains: Vec<String>,
    pub(in crate::service) tokens: Vec<CancellationToken>,
    choices: Vec<(ChoiceKey, Choice)>,
    pub(in crate::service) revision: u64,
}

impl RouteTrace {
    pub(in crate::service) async fn dial<T>(&self, open: impl Future<Output = T>) -> T {
        let dial = stream::with_route_revision(self.revision, open);
        if self.choices.is_empty() {
            dial.await
        } else {
            OUTBOUND_CHOICES.scope(self.choices.clone(), dial).await
        }
    }
}

impl Outbounds {
    pub(in crate::service) fn trace(&self, index: usize, network: Network) -> RouteTrace {
        let mut trace = RouteTrace {
            chains: Vec::new(),
            tokens: Vec::new(),
            choices: Vec::new(),
            revision: self.0.network_revision.load(Ordering::Relaxed),
        };
        let mut next = vec![(index, network, true)];
        let mut seen = HashSet::new();
        while let Some((index, network, primary)) = next.pop() {
            if !seen.insert((index, network == Network::Udp)) {
                continue;
            }
            let entry = &self.0.entries[index];
            if primary {
                trace.chains.push(self.tag(index).to_owned());
            }
            if let Some(group) = &entry.group {
                if let Some(choice) = group.choice(network.clone()) {
                    next.push((choice.index, network.clone(), primary));
                    trace.revision = trace.revision.max(choice.revision);
                    trace.tokens.push(choice.interrupt.clone());
                    trace.choices.push(((group.identity(), network), choice));
                }
            } else if let Some(detour) = self.0.detours[index] {
                // SOCKS5 native UDP can involve a TCP control socket as well as a datagram path.
                let (carrier, control) = entry.carrier.networks(network);
                if let Some(control) = control {
                    next.push((detour, control, false));
                }
                next.push((detour, carrier, primary));
            }
        }
        trace.chains.reverse();
        trace
    }

    pub(super) async fn scope_dial<T>(
        &self,
        index: usize,
        network: Network,
        open: impl Future<Output = T>,
    ) -> T {
        if stream::route_revision().is_some() {
            open.await
        } else {
            self.trace(index, network).dial(open).await
        }
    }
}

pub(super) fn scoped(group: &Group, network: &Network) -> Option<Choice> {
    OUTBOUND_CHOICES
        .try_with(|choices| {
            choices
                .iter()
                .find(|((id, choice_network), _)| {
                    *id == group.identity() && choice_network == network
                })
                .map(|(_, choice)| choice.clone())
        })
        .ok()
        .flatten()
}
