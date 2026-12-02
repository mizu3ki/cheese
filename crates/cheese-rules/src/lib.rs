//! Compiled policy for Route connections and DNS queries.
//!
//! The caller supplies metadata and executes matched actions. An action that
//! continues the walk may change the metadata passed to the next call.

mod action;
pub mod config_json;
mod dns_response;
mod dns_scheduler;
mod dns_types;
mod fields;
mod matcher;
mod metadata;
mod options;
mod rule_set;
pub mod sources;
mod srs;

use std::{borrow::Borrow, error::Error, fmt, net::IpAddr};

use serde::Deserialize;
use serde_json::{Map, Value};

pub use action::{Action, ActionKind, ActionParameters};
pub use dns_response::{DnsRecord, DnsResponse, PredefinedResponse};
pub use dns_scheduler::{DnsCursor, DnsDecision, DnsQueryId, DnsStep};
pub use fields::{DnsQueryType, Network};
use matcher::Matcher;
pub use metadata::{Interface, InterfaceKind, NetworkMetadata, PlatformNeeds, ProcessMetadata};
use options::RuleInput;
pub use options::{RuleSection, RuleSetOptions};
use rule_set::RuleSets;
pub use rule_set::{ExternalRuleSet, RuleSetLocation, RuleSetSource};

/// Selects the configuration section and rule semantics to compile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleKind {
    /// Connection and packet routing rules from `route`.
    Route,
    /// DNS query and response rules from `dns`.
    Dns,
}

impl RuleKind {
    fn section(self) -> &'static str {
        match self {
            Self::Route => "route",
            Self::Dns => "dns",
        }
    }
}

/// Request metadata available to rule predicates.
///
/// The caller fills in what it knows and may update the context after
/// an action such as sniffing or resolution.
#[derive(Clone, Debug, Default)]
pub struct MatchContext<'a> {
    /// Tag of the inbound that accepted the traffic.
    pub inbound: Option<&'a str>,
    /// Transport network of the connection or DNS request.
    pub network: Option<Network>,
    /// Detected application protocol used by protocol predicates.
    pub protocol: Option<&'a str>,
    /// Username authenticated by the inbound.
    pub auth_user: Option<&'a str>,
    /// Sniffed domain, taking precedence over the destination host.
    pub domain: Option<&'a str>,
    /// Domain from the original or overridden destination.
    pub destination_domain: Option<&'a str>,
    /// Source IP address, when available.
    pub source_ip: Option<IpAddr>,
    /// Numeric destination IP address, when available.
    pub destination_ip: Option<IpAddr>,
    /// Candidate IP addresses obtained by resolving the destination name.
    pub resolved_ips: &'a [IpAddr],
    /// Source port. Use zero when it is unavailable.
    pub source_port: u16,
    /// Destination port. Use zero when it is unavailable.
    pub destination_port: u16,
    /// Record type in the DNS question.
    pub dns_query_type: Option<DnsQueryType>,
    /// Explicit IP version, expressed as 4 or 6.
    pub ip_version: Option<u8>,
    /// Detected client implementation name used by client predicates.
    pub client: Option<&'a str>,
    /// Platform metadata about the originating process and user.
    pub process: ProcessMetadata<'a>,
    /// Interface and Wi-Fi metadata supplied by the host.
    pub interfaces: NetworkMetadata<'a>,
    /// Hostname associated with the source.
    pub source_hostname: Option<&'a str>,
    /// Canonical colon-separated, lowercase hardware address from the caller.
    pub source_mac_address: Option<&'a str>,
    /// Active Clash compatibility mode, if the host supplies one.
    pub clash_mode: Option<&'a str>,
    /// Outbound or DNS transport tags that prefer the current destination.
    pub preferred_by: &'a [&'a str],
    /// Outbound tag associated with the request, when available.
    pub outbound: Option<&'a str>,
    /// Client subnet carried by the DNS query.
    pub query_client_subnet: Option<ipnet::IpNet>,
    /// Whether the query requests DNSSEC records.
    pub query_dnssec: bool,
    /// Most recent anonymous DNS response available to response predicates.
    pub dns_response: Option<&'a DnsResponse<'a>>,
    /// DNS responses associated with their named evaluate tags.
    pub named_dns_responses: &'a [(&'a str, DnsResponse<'a>)],
    /// Enables the policy decision for bypass during Linux auto-redirect pre-match.
    pub auto_redirect: bool,
}

/// Compiled, ordered rules and the optional final tag for one policy section.
#[derive(Debug)]
pub struct RuleProgram {
    rules: Vec<Rule>,
    final_tag: Option<String>,
    legacy_dns: bool,
    kind: RuleKind,
    has_race: bool,
    platform_needs: PlatformNeeds,
}

/// Display information for one rule in a compiled program.
#[derive(Clone, Debug, serde::Serialize)]
pub struct RuleDescription {
    /// Configuration rule shape.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Readable conditions evaluated by the rule.
    pub payload: String,
    /// Action description in the Clash API response.
    #[serde(rename = "proxy")]
    pub action: String,
}

impl RuleProgram {
    /// Lists display information for the active rules in order.
    pub fn descriptions(&self) -> impl Iterator<Item = &RuleDescription> {
        self.rules.iter().map(|rule| &rule.description)
    }

    /// Returns the number of top-level rules in the program.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Checks whether any rule in the program has the requested action kind.
    pub fn has_action(&self, kind: ActionKind) -> bool {
        self.rules.iter().any(|rule| rule.action.kind() == kind)
    }

    /// Reports which platform metadata is referenced by this rule program.
    pub fn platform_needs(&self) -> PlatformNeeds {
        self.platform_needs
    }

    /// Compiles one rule list. Unsupported rule features produce a compile error
    /// with the rule location so they cannot be silently skipped.
    pub fn from_config(
        config: &impl Borrow<Map<String, Value>>,
        kind: RuleKind,
    ) -> Result<Self, CompileError> {
        Self::with_rule_sets(config, kind, &[])
    }

    /// Compiles rules using caller-supplied content for local and remote rule-sets.
    /// Content is keyed by rule-set tag, after any tag-template expansion.
    pub fn with_rule_sets(
        config: &impl Borrow<Map<String, Value>>,
        kind: RuleKind,
        sources: &[(&str, RuleSetSource<'_>)],
    ) -> Result<Self, CompileError> {
        let document = canonicalize_rule_document(config.borrow().clone());
        let (options, definitions) = match kind {
            RuleKind::Route => {
                let input: RouteDocument = deserialize_rule_document(document)?;
                let route = input.route.unwrap_or_default();
                (route.options, route.definitions)
            }
            RuleKind::Dns => {
                let input: DnsDocument = deserialize_rule_document(document)?;
                (
                    input.dns.unwrap_or_default(),
                    input.route.unwrap_or_default(),
                )
            }
        };
        Self::from_rules(&options, &definitions, kind, sources)
    }

    /// Compiles one typed rule section with the supplied rule-set declarations.
    pub fn from_rules(
        options: &RuleSection,
        definitions: &RuleSetOptions,
        kind: RuleKind,
        sources: &[(&str, RuleSetSource<'_>)],
    ) -> Result<Self, CompileError> {
        let section = kind.section();
        let mut rule_sets = RuleSets::from_options(definitions, sources)?;
        let rules = options
            .rules()
            .iter()
            .enumerate()
            .map(|(index, value)| {
                Rule::compile(
                    value,
                    kind,
                    &format!("{section}.rules[{index}]"),
                    &mut rule_sets,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        if kind == RuleKind::Dns {
            dns_response::validate_evaluate_order(&rules)?;
        }
        let legacy_dns = kind == RuleKind::Dns && dns_response::legacy_mode(&rules)?;
        let has_race = kind == RuleKind::Dns && rules.iter().any(|rule| rule.action.is_race());
        let mut platform_needs = PlatformNeeds::default();
        for rule in &rules {
            rule.matcher.platform_needs(&mut platform_needs);
        }
        tracing::debug!(section, rules = rules.len(), "compiled rule program");
        Ok(Self {
            rules,
            final_tag: options.final_tag().map(str::to_owned),
            legacy_dns,
            kind,
            has_race,
            platform_needs,
        })
    }

    /// Creates an event-driven modern DNS cursor. The caller submits completed
    /// queries and carries out the requested actions.
    pub fn dns_cursor<'p, 'response>(&'p self) -> Option<DnsCursor<'p, 'response>> {
        (self.kind == RuleKind::Dns && !self.legacy_dns).then(|| DnsCursor::new(self))
    }

    /// Starts a sequential walk over the rule program.
    /// Modern programs with racing DNS rules require [`Self::dns_cursor`].
    pub fn cursor(&self) -> RuleCursor<'_> {
        RuleCursor {
            program: self,
            next: 0,
            done: false,
            pending_legacy: None,
        }
    }
}

/// Per-request state for a sequential walk through a compiled program.
#[derive(Debug)]
pub struct RuleCursor<'a> {
    program: &'a RuleProgram,
    next: usize,
    done: bool,
    pending_legacy: Option<usize>,
}

/// Work or a final outcome returned by the sequential rule cursor.
#[derive(Debug)]
pub enum Step<'a> {
    /// Execute a matched rule. Continue walking after a nonterminal action.
    Match {
        /// Zero-based index of the matched rule.
        index: usize,
        /// Operation to execute.
        action: &'a Action,
    },
    /// Run this DNS query and submit its response before scanning further rules.
    LegacyQuery {
        /// Zero-based index of the legacy rule that requested the query.
        index: usize,
        /// Upstream selection and options for the legacy query.
        action: &'a Action,
    },
    /// A racing DNS program needs the event-driven DNS cursor.
    UseDnsCursor,
    /// An explicit final tag, or the engine's implicit default when absent.
    Final(Option<&'a str>),
}

impl<'a> RuleCursor<'a> {
    /// Returns the next action in rule order, or the final destination once.
    pub fn advance(&mut self, context: &MatchContext<'_>) -> Option<Step<'a>> {
        self.advance_filtered(context, |_| true)
    }

    /// Advances in rule order, skipping actions rejected by `eligible`.
    /// A pending legacy query is returned again until its response is submitted.
    pub fn advance_filtered(
        &mut self,
        context: &MatchContext<'_>,
        eligible: impl Fn(&Action) -> bool,
    ) -> Option<Step<'a>> {
        if self.done {
            return None;
        }
        if self.program.has_race {
            self.done = true;
            return Some(Step::UseDnsCursor);
        }
        if let Some(index) = self.pending_legacy {
            return Some(Step::LegacyQuery {
                index,
                action: &self.program.rules[index].action,
            });
        }
        let domain = normalized_domain(context);
        for (index, rule) in self.program.rules.iter().enumerate().skip(self.next) {
            if !eligible(&rule.action) {
                continue;
            }
            let address_limit = self.program.legacy_dns && rule.matcher.has_address_limit();
            let matched = if self.program.legacy_dns {
                (!address_limit
                    || context
                        .dns_query_type
                        .is_none_or(|query| matches!(query.code(), 1 | 28 | 65)))
                    && rule.matcher.legacy_probe(context, domain.as_deref())
            } else {
                rule.matcher.matches(context, domain.as_deref())
            };
            if rule.action.is_applicable(context.auto_redirect) && matched {
                self.next = index + 1;
                if address_limit && rule.action.kind() == ActionKind::Route {
                    self.pending_legacy = Some(index);
                    return Some(Step::LegacyQuery {
                        index,
                        action: &rule.action,
                    });
                }
                tracing::trace!(
                    section = self.program.kind.section(),
                    index,
                    action = ?rule.action.kind(),
                    "matched rule"
                );
                self.done = rule.action.kind().is_terminal();
                return Some(Step::Match {
                    index,
                    action: &rule.action,
                });
            }
        }
        self.done = true;
        Some(Step::Final(self.program.final_tag.as_deref()))
    }

    /// Skips the current legacy address filter after a cached rejection.
    pub fn skip_legacy_response(&mut self) {
        self.pending_legacy = None;
    }

    /// Finishes a legacy address-filter query. A rejected response lets the
    /// next call to advance resume after the filter's rule.
    pub fn finish_legacy_response(
        &mut self,
        context: &MatchContext<'_>,
        response: &DnsResponse<'_>,
    ) -> Option<bool> {
        let index = self.pending_legacy.take()?;
        let domain = normalized_domain(context);
        let accepted = self.program.rules[index].matcher.legacy_response_matches(
            context,
            domain.as_deref(),
            response,
        );
        self.done = accepted;
        Some(accepted)
    }
}

#[derive(Deserialize)]
struct RouteDocument {
    route: Option<RouteDocumentSection>,
}

#[derive(Default, Deserialize)]
struct RouteDocumentSection {
    #[serde(flatten)]
    options: RuleSection,
    #[serde(flatten)]
    definitions: RuleSetOptions,
}

#[derive(Deserialize)]
struct DnsDocument {
    route: Option<RuleSetOptions>,
    dns: Option<RuleSection>,
}

fn canonicalize_rule_document(document: Map<String, Value>) -> Value {
    Value::Object(
        document
            .into_iter()
            .map(|(key, value)| {
                let key = key.to_ascii_lowercase();
                let value = match value {
                    Value::Object(fields) if matches!(key.as_str(), "route" | "dns") => {
                        config_json::canonicalize_section(fields)
                    }
                    value => value,
                };
                (key, value)
            })
            .collect(),
    )
}

fn deserialize_rule_document<T: serde::de::DeserializeOwned>(
    document: Value,
) -> Result<T, CompileError> {
    serde_path_to_error::deserialize(document)
        .map_err(|error| CompileError::new(error.path().to_string(), error.inner().to_string()))
}

fn normalized_domain(context: &MatchContext<'_>) -> Option<String> {
    context
        .domain
        .filter(|domain| !domain.is_empty())
        .or(context
            .destination_domain
            .filter(|domain| !domain.is_empty()))
        .map(|domain| {
            domain
                .chars()
                .filter_map(|character| character.to_lowercase().next())
                .collect()
        })
}

#[derive(Debug)]
struct Rule {
    matcher: Matcher,
    action: Action,
    description: RuleDescription,
}

impl Rule {
    fn compile(
        rule: &RuleInput,
        kind: RuleKind,
        path: &str,
        rule_sets: &mut RuleSets<'_>,
    ) -> Result<Self, CompileError> {
        let mut action =
            Action::compile(rule, kind).map_err(|error| CompileError::new(path, error))?;
        let matcher =
            Matcher::compile(rule, Some(kind), Some(action.kind()), path, rule_sets, &[])?;
        action.set_response_tag(matcher.response_tag());
        let description = RuleDescription {
            kind: if rule.shape.as_deref() == Some("logical") {
                "logical"
            } else {
                "default"
            },
            payload: rule.description(),
            action: action.describe(),
        };
        Ok(Self {
            matcher,
            action,
            description,
        })
    }
}

/// Rule compilation error with a configuration location and diagnostic message.
#[derive(Debug)]
pub struct CompileError {
    path: String,
    message: String,
}

impl CompileError {
    fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for CompileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.path, self.message)
    }
}

impl Error for CompileError {}

#[cfg(test)]
mod compat_tests;
#[cfg(test)]
mod tests;
