//! Compiled policy for Route connections and DNS queries.
//!
//! The caller supplies metadata and executes matched actions. An action that
//! continues the walk may change the metadata passed to the next call.

mod action;
mod dns_response;
mod dns_scheduler;
mod dns_types;
mod fields;
mod matcher;
mod metadata;
mod rule_set;
mod srs;

use std::{error::Error, fmt, net::IpAddr};

use serde_json::{Map, Value};

use crate::config::Config;

pub use action::{Action, ActionKind};
pub use dns_response::{DnsRecord, DnsResponse};
pub use dns_scheduler::{DnsCursor, DnsDecision, DnsQueryId, DnsStep};
pub use fields::{DnsQueryType, Network};
use matcher::Matcher;
pub use metadata::{Interface, InterfaceKind, NetworkMetadata, ProcessMetadata};
pub use rule_set::RuleSetSource;
use rule_set::RuleSets;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleKind {
    Route,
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

#[derive(Clone, Debug, Default)]
pub struct MatchContext<'a> {
    pub inbound: Option<&'a str>,
    pub network: Option<Network>,
    pub protocol: Option<&'a str>,
    pub auth_user: Option<&'a str>,
    /// Sniffed domain, taking precedence over the destination host.
    pub domain: Option<&'a str>,
    pub destination_domain: Option<&'a str>,
    pub source_ip: Option<IpAddr>,
    pub destination_ip: Option<IpAddr>,
    pub resolved_ips: &'a [IpAddr],
    pub source_port: u16,
    pub destination_port: u16,
    pub dns_query_type: Option<DnsQueryType>,
    pub ip_version: Option<u8>,
    pub client: Option<&'a str>,
    pub process: ProcessMetadata<'a>,
    pub interfaces: NetworkMetadata<'a>,
    pub source_hostname: Option<&'a str>,
    /// Canonical colon-separated, lowercase hardware address from the caller.
    pub source_mac_address: Option<&'a str>,
    pub clash_mode: Option<&'a str>,
    /// Outbound or DNS transport tags that prefer the current destination.
    pub preferred_by: &'a [&'a str],
    pub outbound: Option<&'a str>,
    pub query_client_subnet: Option<ipnet::IpNet>,
    pub query_dnssec: bool,
    pub dns_response: Option<&'a DnsResponse<'a>>,
    pub named_dns_responses: &'a [(&'a str, DnsResponse<'a>)],
    /// Enables the policy decision for bypass during Linux auto-redirect pre-match.
    pub auto_redirect: bool,
}

#[derive(Debug)]
pub struct RuleProgram {
    rules: Vec<Rule>,
    final_tag: Option<String>,
    legacy_dns: bool,
    kind: RuleKind,
    has_race: bool,
}

impl RuleProgram {
    /// Compiles one rule list. Unsupported rule features produce a compile error
    /// with the rule location so they cannot be silently skipped.
    pub fn from_config(config: &Config, kind: RuleKind) -> Result<Self, CompileError> {
        Self::with_rule_sets(config, kind, &[])
    }

    /// Compiles rules using caller-supplied content for local and remote rule-sets.
    /// Content is keyed by rule-set tag, after any tag-template expansion.
    pub fn with_rule_sets(
        config: &Config,
        kind: RuleKind,
        sources: &[(&str, RuleSetSource<'_>)],
    ) -> Result<Self, CompileError> {
        let section = kind.section();
        let fields = section_field(config.document(), section)
            .filter(|value| !value.is_null())
            .map(|value| object(value).map_err(|error| CompileError::new(section, error)))
            .transpose()?;
        let final_tag = fields
            .map(|fields| optional_string(section_field(fields, "final"), "final"))
            .transpose()
            .map_err(|error| CompileError::new(format!("{section}.final"), error))?
            .flatten()
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned);
        let values = optional_rules(fields.and_then(|fields| section_field(fields, "rules")))
            .map_err(|error| CompileError::new(format!("{section}.rules"), error))?;
        let mut rule_sets = RuleSets::from_config(config, sources)?;
        let rules = values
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
        Ok(Self {
            rules,
            final_tag,
            legacy_dns,
            kind,
            has_race,
        })
    }

    /// Creates an event-driven modern DNS cursor. The caller submits completed
    /// queries and carries out the requested actions.
    pub fn dns_cursor<'p, 'response>(&'p self) -> Option<DnsCursor<'p, 'response>> {
        (self.kind == RuleKind::Dns && !self.legacy_dns).then(|| DnsCursor::new(self))
    }

    pub fn cursor(&self) -> RuleCursor<'_> {
        RuleCursor {
            program: self,
            next: 0,
            done: false,
            pending_legacy: None,
        }
    }
}

#[derive(Debug)]
pub struct RuleCursor<'a> {
    program: &'a RuleProgram,
    next: usize,
    done: bool,
    pending_legacy: Option<usize>,
}

#[derive(Debug)]
pub enum Step<'a> {
    Match {
        index: usize,
        action: &'a Action,
    },
    /// Run this DNS query and submit its response before scanning further rules.
    LegacyQuery {
        index: usize,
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
}

impl Rule {
    fn compile(
        value: &Value,
        kind: RuleKind,
        path: &str,
        rule_sets: &mut RuleSets<'_>,
    ) -> Result<Self, CompileError> {
        let fields = object(value).map_err(|error| CompileError::new(path, error))?;
        let mut action =
            Action::compile(fields, kind).map_err(|error| CompileError::new(path, error))?;
        let matcher = Matcher::compile(
            fields,
            Some(kind),
            Some(action.kind()),
            path,
            rule_sets,
            &[],
        )?;
        action.set_response_tag(matcher.response_tag());
        Ok(Self { matcher, action })
    }
}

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

fn object(value: &Value) -> Result<&Map<String, Value>, String> {
    value.as_object().ok_or_else(|| "expected an object".into())
}

fn string<'a>(fields: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>, String> {
    optional_string(fields.get(name), name)
}

fn optional_string<'a>(value: Option<&'a Value>, name: &str) -> Result<Option<&'a str>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        _ => Err(format!("{name}: expected a string")),
    }
}

// Top-level and section structs are decoded by Go's case-insensitive field lookup.
fn section_field<'a>(fields: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    fields
        .iter()
        .rev()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn optional_rules(value: Option<&Value>) -> Result<&[Value], String> {
    match value {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(rules)) => Ok(rules),
        _ => Err("expected an array".into()),
    }
}

#[cfg(test)]
mod compat_tests;
#[cfg(test)]
mod tests;
