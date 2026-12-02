use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{Duration, Instant},
};

use serde::Deserialize;

use super::{
    MatchContext, RuleKind,
    options::{Code, List, RuleInput},
};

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

macro_rules! action_parameters {
    ($($(#[$attribute:meta])* $visibility:vis $field:ident: $type:ty),* $(,)?) => {
        /// Typed parameters carried by a compiled rule action.
        #[derive(Clone, Debug, Default, Deserialize)]
        pub struct ActionParameters {
            $($(#[$attribute])* $visibility $field: Option<$type>,)*
        }

        impl ActionParameters {
            /// Names of the parameters present in the configuration, excluding nulls.
            pub fn keys(&self) -> impl Iterator<Item = &'static str> {
                [$(self.$field.as_ref().map(|_| stringify!($field)),)*].into_iter().flatten()
            }
        }
    };
}

action_parameters! {
    outbound: List<String>,
    /// DNS upstream selected by the action.
    pub server: String,
    /// Identifier assigned to a DNS evaluation response.
    pub tag: String,
    /// Method for rejecting the traffic.
    pub method: String,
    no_drop: bool,
    sniffer: List<String>,
    /// Configured timeout, in the duration syntax accepted by the host.
    pub timeout: String,
    /// Address strategy for a DNS lookup.
    pub strategy: String,
    /// Bypasses the DNS response cache.
    pub disable_cache: bool,
    /// Bypasses optimistic DNS cache behavior.
    pub disable_optimistic_cache: bool,
    /// Overrides the DNS response TTL in seconds.
    pub rewrite_ttl: u32,
    /// Client address or prefix to send using EDNS Client Subnet.
    pub client_subnet: String,
    /// Removes an incoming or globally configured EDNS Client Subnet.
    pub remove_client_subnet: bool,
    race: bool,
    speculative: bool,
    /// Hostname or IP to substitute as the routed destination.
    pub override_address: String,
    /// Port to substitute as the routed destination.
    pub override_port: u16,
    network_strategy: String,
    fallback_delay: String,
    udp_disable_domain_unmapping: bool,
    udp_connect: bool,
    udp_timeout: String,
    tls_fragment: bool,
    tls_fragment_fallback_delay: String,
    tls_record_fragment: bool,
    tls_spoof: String,
    tls_spoof_method: String,
    pub(super) rcode: Code<i64>,
    pub(super) answer: List<String>,
    pub(super) ns: List<String>,
    pub(super) extra: List<String>,
}

impl ActionParameters {
    /// Returns the outbound selected by a route or bypass action.
    pub fn outbound(&self) -> Option<&str> {
        match self.outbound.as_ref() {
            Some(List::One(tag)) => Some(tag.as_str()),
            _ => None,
        }
    }

    /// Returns the sniffer names supplied in the configuration.
    pub fn sniffers(&self) -> &[String] {
        List::slice(self.sniffer.as_ref())
    }

    pub(super) fn outbound_match(&self) -> &[String] {
        List::slice(self.outbound.as_ref())
    }

    fn has_route_options(&self, section: RuleKind) -> bool {
        fn valid_text(value: &Option<String>) -> bool {
            value.as_ref().is_some_and(|value| !value.is_empty())
        }
        if section == RuleKind::Dns {
            return self.rewrite_ttl.is_some()
                || [
                    self.disable_cache,
                    self.disable_optimistic_cache,
                    self.remove_client_subnet,
                ]
                .contains(&Some(true))
                || [&self.strategy, &self.timeout, &self.client_subnet]
                    .into_iter()
                    .any(valid_text);
        }
        self.override_port.is_some_and(|port| port != 0)
            || [
                self.udp_disable_domain_unmapping,
                self.udp_connect,
                self.tls_fragment,
                self.tls_record_fragment,
            ]
            .contains(&Some(true))
            || [
                &self.override_address,
                &self.network_strategy,
                &self.fallback_delay,
                &self.udp_timeout,
                &self.tls_fragment_fallback_delay,
                &self.tls_spoof,
                &self.tls_spoof_method,
            ]
            .into_iter()
            .any(valid_text)
    }
}

fn named_action(name: &str, values: impl Iterator<Item = impl AsRef<str>>) -> String {
    let values = values
        .map(|value| value.as_ref().to_owned())
        .collect::<Vec<_>>();
    if values.is_empty() {
        name.into()
    } else {
        format!("{name}({})", values.join(","))
    }
}

/// A compiled operation with the configuration parameters needed by its executor.
#[derive(Debug)]
pub struct Action {
    kind: ActionKind,
    parameters: ActionParameters,
    response_tag: Option<String>,
    predefined: Option<Box<super::PredefinedResponse>>,
    reject_window: Option<Box<Mutex<VecDeque<Instant>>>>,
}

impl Action {
    /// Returns the operation to perform.
    pub fn kind(&self) -> ActionKind {
        self.kind
    }

    pub(super) fn describe(&self) -> String {
        let parameters = &self.parameters;
        match self.kind {
            ActionKind::Route | ActionKind::Bypass | ActionKind::RouteOptions => {
                let mut values = Vec::new();
                let kind = match self.kind {
                    ActionKind::Route => "route",
                    ActionKind::Bypass => "bypass",
                    _ => "route-options",
                };
                if self.kind != ActionKind::RouteOptions {
                    values.push(
                        parameters
                            .outbound()
                            .or(parameters.server.as_deref())
                            .unwrap_or("")
                            .to_owned(),
                    );
                }
                if let Some(host) = &parameters.override_address {
                    values.push(format!("override-address={host}"));
                }
                if let Some(port) = parameters.override_port {
                    values.push(format!("override-port={port}"));
                }
                format!("{kind}({})", values.join(","))
            }
            ActionKind::Reject => parameters
                .method
                .as_ref()
                .filter(|value| *value != "default")
                .map_or_else(|| "reject".into(), |method| format!("reject({method})")),
            ActionKind::Sniff => named_action(
                "sniff",
                parameters
                    .sniffers()
                    .iter()
                    .map(String::as_str)
                    .chain(parameters.timeout.as_deref()),
            ),
            ActionKind::Resolve => named_action(
                "resolve",
                parameters
                    .server
                    .as_deref()
                    .into_iter()
                    .chain(parameters.strategy.as_deref()),
            ),
            ActionKind::HijackDns => "hijack-dns".into(),
            ActionKind::Predefined => "predefined".into(),
            ActionKind::Evaluate => "evaluate".into(),
            ActionKind::Respond => "respond".into(),
        }
    }

    /// Returns the typed configuration parameters for the executor.
    pub fn parameters(&self) -> &ActionParameters {
        &self.parameters
    }

    /// Returns whether a DNS reject action should drop this query.
    ///
    /// A default reject drops queries after 50 matches in a rolling 30-second
    /// window unless its configuration disables automatic dropping.
    pub fn drops_dns_request(&self) -> bool {
        if self.kind != ActionKind::Reject {
            return false;
        }
        if self.parameters.method.as_deref() == Some("drop") {
            return true;
        }
        let Some(window) = &self.reject_window else {
            return false;
        };
        let mut window = window.lock().unwrap();
        let now = Instant::now();
        while window
            .front()
            .is_some_and(|time| now.duration_since(*time) > Duration::from_secs(30))
        {
            window.pop_front();
        }
        let drop = window.len() == 50;
        if drop {
            window.pop_front();
        }
        window.push_back(now);
        drop
    }

    /// Returns the response records compiled for a predefined DNS action.
    pub fn predefined_response(&self) -> Option<&super::PredefinedResponse> {
        self.predefined.as_deref()
    }

    /// Named response to return for a DNS respond action, when explicitly bound.
    pub fn response_tag(&self) -> Option<&str> {
        self.response_tag.as_deref()
    }

    /// Applies the destination overrides used by subsequent route predicates.
    pub fn apply_route_options<'a>(&'a self, context: &mut MatchContext<'a>) {
        if let Some(host) = self
            .parameters
            .override_address
            .as_deref()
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
        if let Some(port) = self.parameters.override_port.filter(|port| *port > 0) {
            context.destination_port = port;
        }
    }

    pub(super) fn is_race(&self) -> bool {
        self.parameters.race.unwrap_or_default()
    }

    pub(super) fn is_speculative(&self) -> bool {
        self.parameters.speculative.unwrap_or_default()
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
                .outbound()
                .is_some_and(|tag| !tag.is_empty())
    }

    pub(super) fn compile(rule: &RuleInput, section: RuleKind) -> Result<Self, String> {
        let name = rule.action.as_deref().unwrap_or_default();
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
        let mut parameters = rule.options.clone();
        if section == RuleKind::Dns {
            parameters.outbound = None;
        }
        if matches!(kind, ActionKind::Route | ActionKind::Evaluate) {
            let (field, target) = match section {
                RuleKind::Route => ("outbound", parameters.outbound()),
                RuleKind::Dns => ("server", parameters.server.as_deref()),
            };
            if target.is_none_or(str::is_empty) {
                return Err(format!("missing {field} for {name:?} action"));
            }
        }
        if kind == ActionKind::RouteOptions && !parameters.has_route_options(section) {
            return Err("route-options requires at least one option".into());
        }
        let mut reject_window = None;
        if section == RuleKind::Dns && kind == ActionKind::Reject {
            match parameters.method.as_deref() {
                None | Some("" | "default") => {
                    if parameters.no_drop != Some(true) {
                        reject_window = Some(Box::new(Mutex::new(VecDeque::new())));
                    }
                }
                Some("drop") if parameters.no_drop == Some(true) => {
                    return Err("no_drop conflicts with reject method drop".into());
                }
                Some("drop") => {}
                Some(_) => return Err("DNS reject method must be default or drop".into()),
            }
        }
        let predefined = (kind == ActionKind::Predefined)
            .then(|| super::PredefinedResponse::compile(&parameters).map(Box::new))
            .transpose()?;
        Ok(Self {
            kind,
            parameters,
            response_tag: None,
            predefined,
            reject_window,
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
