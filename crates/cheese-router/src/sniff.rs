use std::{future::Future, time::Duration};

use cheese_rules::{Action, Network};
use cheese_sniff::{Protocol, Sniffed};

const DEFAULT_TIMEOUT: Duration = Duration::from_millis(300);

fn protocols_on(network: &Network) -> &'static [Protocol] {
    match network {
        Network::Tcp => &Protocol::TCP,
        Network::Udp => &Protocol::UDP,
        _ => &[],
    }
}

/// Protocol order and time budget for a routing sniff action.
pub struct Plan {
    /// Protocols to try in order.
    pub protocols: Vec<Protocol>,
    /// Maximum duration of the inspection.
    pub timeout: Duration,
}

impl Plan {
    pub(super) fn from_action(action: &Action, network: &Network) -> Option<Self> {
        let parameters = action.parameters();
        let mut protocols = parameters
            .sniffers()
            .iter()
            .map(|name| Protocol::parse(name))
            .collect::<Option<Vec<_>>>()?;
        if protocols.is_empty() {
            protocols.extend_from_slice(protocols_on(network));
        } else {
            protocols.retain(|protocol| protocols_on(network).contains(protocol));
        }
        let timeout = match parameters.timeout.as_deref() {
            None => DEFAULT_TIMEOUT,
            Some(value) => {
                let parsed = cheese_rules::config_json::parse_duration(value)?;
                if parsed.is_zero() {
                    DEFAULT_TIMEOUT
                } else {
                    parsed
                }
            }
        };
        Some(Self { protocols, timeout })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.protocols.is_empty()
    }
}

/// Inspects a connection when a routing rule requests it.
pub trait Sniffer {
    /// Attempts to recognize one of the planned protocols.
    fn sniff(&mut self, plan: Plan) -> impl Future<Output = Option<Sniffed>> + Send;
}

impl Sniffer for Option<Protocol> {
    async fn sniff(&mut self, plan: Plan) -> Option<Sniffed> {
        self.filter(|protocol| plan.protocols.contains(protocol))
            .map(Into::into)
    }
}
