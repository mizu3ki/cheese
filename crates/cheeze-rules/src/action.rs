use serde_json::{Map, Value};

use super::{MatchContext, RuleKind, string};

/// Operation that the host performs when a rule matches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActionKind {
    /// Select an outbound for traffic or an upstream for a DNS query.
    Route,
    /// Update options for later matching or execution and continue evaluating rules.
    RouteOptions,
    /// Reject the connection or DNS query according to the action's parameters.
    Reject,
    /// Inspect initial traffic for protocol and host metadata before continuing.
    Sniff,
    /// Resolve the destination before continuing to evaluate route rules.
    Resolve,
    /// Pass the request to the DNS handler.
    HijackDns,
    /// Produce a DNS response from records configured on the action.
    Predefined,
    /// Query a DNS upstream for a response that later rules can match or return.
    Evaluate,
    /// Return the response from a preceding DNS evaluation.
    Respond,
    /// Bypass the interception path during auto-redirect pre-match, or use the
    /// configured outbound when applying the rule to normal traffic.
    Bypass,
}

/// A compiled operation with the configuration parameters needed by its executor.
#[derive(Debug)]
pub struct Action {
    kind: ActionKind,
    parameters: Map<String, Value>,
    response_tag: Option<String>,
}

impl Action {
    /// Returns the operation to perform.
    pub fn kind(&self) -> ActionKind {
        self.kind
    }

    /// Returns the action fields as supplied, for the executor to interpret.
    pub fn parameters(&self) -> &Map<String, Value> {
        &self.parameters
    }

    /// Named response to return for a DNS respond action, when explicitly bound.
    pub fn response_tag(&self) -> Option<&str> {
        self.response_tag.as_deref()
    }

    /// Applies the destination overrides used by subsequent route predicates.
    pub fn apply_route_options<'a>(&'a self, context: &mut MatchContext<'a>) {
        if let Some(host) = self
            .parameters
            .get("override_address")
            .and_then(Value::as_str)
            .filter(|host| !host.is_empty())
        {
            let ip = host
                .strip_prefix('[')
                .and_then(|host| host.strip_suffix(']'))
                .unwrap_or(host)
                .parse()
                .ok();
            context.destination_ip = ip;
            context.destination_domain = ip.is_none().then_some(host);
            context.resolved_ips = &[];
        }
        if let Some(port) = self
            .parameters
            .get("override_port")
            .and_then(Value::as_u64)
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port > 0)
        {
            context.destination_port = port;
        }
    }

    pub(super) fn is_race(&self) -> bool {
        self.parameters
            .get("race")
            .is_some_and(|value| *value == true)
    }

    pub(super) fn is_speculative(&self) -> bool {
        self.parameters
            .get("speculative")
            .is_some_and(|value| *value == true)
    }

    pub(super) fn set_response_tag(&mut self, tag: Option<&str>) {
        if self.kind == ActionKind::Respond {
            self.response_tag = tag.map(str::to_owned);
        }
    }

    pub(super) fn is_applicable(&self, auto_redirect: bool) -> bool {
        self.kind != ActionKind::Bypass
            || auto_redirect
            || self
                .parameters
                .get("outbound")
                .and_then(Value::as_str)
                .is_some_and(|tag| !tag.is_empty())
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
            (RuleKind::Route, "bypass") => ActionKind::Bypass,
            (RuleKind::Dns, "predefined") => ActionKind::Predefined,
            (RuleKind::Dns, "evaluate") => ActionKind::Evaluate,
            (RuleKind::Dns, "respond") => ActionKind::Respond,
            _ => return Err(format!("unsupported action {name:?}")),
        };
        if matches!(kind, ActionKind::Route | ActionKind::Evaluate) {
            let target = match section {
                RuleKind::Route => "outbound",
                RuleKind::Dns => "server",
            };
            if string(fields, target)?.is_none_or(str::is_empty) {
                return Err(format!("missing {target} for {name:?} action"));
            }
        }
        if section == RuleKind::Dns {
            for key in ["race", "speculative"] {
                if let Some(value) = fields.get(key) {
                    super::metadata::boolean(value)?;
                }
            }
        }
        let parameters = fields
            .iter()
            .filter(|(key, _)| kind.accepts_parameter(section, key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<Map<_, _>>();
        if kind == ActionKind::RouteOptions
            && !parameters.iter().any(|(key, value)| {
                key != "race"
                    && match value {
                        Value::Null | Value::Bool(false) => false,
                        Value::Number(number) => key == "rewrite_ttl" || number.as_i64() != Some(0),
                        Value::String(value) => !value.is_empty(),
                        _ => true,
                    }
            })
        {
            return Err("route-options requires at least one option".into());
        }
        Ok(Self {
            kind,
            parameters,
            response_tag: None,
        })
    }
}

impl ActionKind {
    /// Returns whether a matching action ends the sequential rule walk.
    pub fn is_terminal(self) -> bool {
        !matches!(
            self,
            Self::RouteOptions | Self::Sniff | Self::Resolve | Self::Evaluate
        )
    }

    pub(super) fn accepts_parameter(self, section: RuleKind, key: &str) -> bool {
        if section == RuleKind::Dns && key == "race" {
            return true;
        }
        match (section, self) {
            (RuleKind::Route, Self::Route | Self::RouteOptions | Self::Bypass) => {
                ROUTE_OPTIONS.contains(&key) || self != Self::RouteOptions && key == "outbound"
            }
            (RuleKind::Dns, Self::Route | Self::RouteOptions) => {
                DNS_OPTIONS.contains(&key)
                    || self == Self::Route && matches!(key, "server" | "speculative")
            }
            (_, Self::Evaluate) => {
                DNS_OPTIONS.contains(&key) || matches!(key, "server" | "tag" | "speculative")
            }
            (_, Self::Respond) => false,
            (_, Self::Reject) => matches!(key, "method" | "no_drop"),
            (_, Self::Sniff) => matches!(key, "sniffer" | "timeout"),
            (_, Self::Resolve) => {
                key == "server" || key != "remove_client_subnet" && DNS_OPTIONS.contains(&key)
            }
            (_, Self::Predefined) => matches!(key, "rcode" | "answer" | "ns" | "extra"),
            (_, Self::HijackDns | Self::Bypass) => false,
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
