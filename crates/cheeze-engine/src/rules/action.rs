use serde_json::{Map, Value};

use super::{RuleKind, string};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActionKind {
    Route,
    RouteOptions,
    Reject,
    Sniff,
    Resolve,
    HijackDns,
    Predefined,
}

#[derive(Debug)]
pub struct Action {
    kind: ActionKind,
    parameters: Map<String, Value>,
}

impl Action {
    pub fn kind(&self) -> ActionKind {
        self.kind
    }

    /// Returns the action fields as supplied, for the executor to interpret.
    pub fn parameters(&self) -> &Map<String, Value> {
        &self.parameters
    }

    pub(super) fn compile(fields: &Map<String, Value>, section: RuleKind) -> Result<Self, String> {
        let name = string(fields, "action")?.unwrap_or_default();
        let kind = match (section, name) {
            (_, "" | "route") => ActionKind::Route,
            (_, "route-options") => ActionKind::RouteOptions,
            (_, "reject") => ActionKind::Reject,
            (RuleKind::Route, "sniff") => ActionKind::Sniff,
            (RuleKind::Route, "resolve") => ActionKind::Resolve,
            (RuleKind::Route, "hijack-dns") => ActionKind::HijackDns,
            (RuleKind::Dns, "predefined") => ActionKind::Predefined,
            _ => return Err(format!("unsupported action {name:?}")),
        };
        if kind == ActionKind::Route {
            let target = match section {
                RuleKind::Route => "outbound",
                RuleKind::Dns => "server",
            };
            if string(fields, target)?.is_none_or(str::is_empty) {
                return Err(format!("missing {target} for route action"));
            }
        }
        let parameters = fields
            .iter()
            .filter(|(key, _)| kind.accepts_parameter(section, key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        Ok(Self { kind, parameters })
    }
}

impl ActionKind {
    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::RouteOptions | Self::Sniff | Self::Resolve)
    }

    pub(super) fn accepts_parameter(self, section: RuleKind, key: &str) -> bool {
        match (section, self) {
            (RuleKind::Route, Self::Route | Self::RouteOptions) => {
                ROUTE_OPTIONS.contains(&key) || self == Self::Route && key == "outbound"
            }
            (RuleKind::Dns, Self::Route | Self::RouteOptions) => {
                DNS_OPTIONS.contains(&key) || self == Self::Route && key == "server"
            }
            (_, Self::Reject) => matches!(key, "method" | "no_drop"),
            (_, Self::Sniff) => matches!(key, "sniffer" | "timeout"),
            (_, Self::Resolve) => {
                key == "server" || key != "remove_client_subnet" && DNS_OPTIONS.contains(&key)
            }
            (_, Self::Predefined) => matches!(key, "rcode" | "answer" | "ns" | "extra"),
            (_, Self::HijackDns) => false,
        }
    }
}

const ROUTE_OPTIONS: &[&str] = &[
    "override_address",
    "override_port",
    "network_strategy",
    "fallback_delay",
    "udp_disable_domain_unmapping",
    "udp_connect",
    "udp_timeout",
    "tls_fragment",
    "tls_fragment_fallback_delay",
    "tls_record_fragment",
    "tls_spoof",
    "tls_spoof_method",
];

const DNS_OPTIONS: &[&str] = &[
    "strategy",
    "disable_cache",
    "disable_optimistic_cache",
    "rewrite_ttl",
    "timeout",
    "client_subnet",
    "remove_client_subnet",
];
