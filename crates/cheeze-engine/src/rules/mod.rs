//! Compiled policy for Route connections and DNS queries.
//!
//! The caller supplies metadata and executes matched actions. An action that
//! continues the walk may change the metadata passed to the next call.

mod action;
mod fields;
mod matcher;

use std::{error::Error, fmt, net::IpAddr};

use serde_json::{Map, Value};

use crate::config::Config;

pub use action::{Action, ActionKind};
pub use fields::{DnsQueryType, Network};
use matcher::Matcher;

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
    pub domain: Option<&'a str>,
    pub source_ip: Option<IpAddr>,
    pub destination_ip: Option<IpAddr>,
    pub resolved_ips: &'a [IpAddr],
    pub source_port: u16,
    pub destination_port: u16,
    pub dns_query_type: Option<DnsQueryType>,
}

#[derive(Debug)]
pub struct RuleProgram {
    rules: Vec<Rule>,
    final_tag: Option<String>,
}

impl RuleProgram {
    /// Compiles one rule list. Unsupported rule features produce a compile error
    /// with the rule location so they cannot be silently skipped.
    pub fn from_config(config: &Config, kind: RuleKind) -> Result<Self, CompileError> {
        let section = kind.section();
        let fields = config
            .document()
            .get(section)
            .filter(|value| !value.is_null())
            .map(|value| object(value).map_err(|error| CompileError::new(section, error)))
            .transpose()?;
        let final_tag = fields
            .map(|fields| string(fields, "final"))
            .transpose()
            .map_err(|error| CompileError::new(format!("{section}.final"), error))?
            .flatten()
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned);
        let values = optional_rules(fields.and_then(|fields| fields.get("rules")))
            .map_err(|error| CompileError::new(format!("{section}.rules"), error))?;
        let rules = values
            .iter()
            .enumerate()
            .map(|(index, value)| Rule::compile(value, kind, &format!("{section}.rules[{index}]")))
            .collect::<Result<_, _>>()?;
        Ok(Self { rules, final_tag })
    }

    pub fn cursor(&self) -> RuleCursor<'_> {
        RuleCursor {
            program: self,
            next: 0,
            done: false,
        }
    }
}

#[derive(Debug)]
pub struct RuleCursor<'a> {
    program: &'a RuleProgram,
    next: usize,
    done: bool,
}

#[derive(Debug)]
pub enum Step<'a> {
    Match {
        index: usize,
        action: &'a Action,
    },
    /// An explicit final tag, or the engine's implicit default when absent.
    Final(Option<&'a str>),
}

impl<'a> RuleCursor<'a> {
    /// Returns the next action in rule order, or the final destination once.
    pub fn advance(&mut self, context: &MatchContext<'_>) -> Option<Step<'a>> {
        if self.done {
            return None;
        }
        let domain = context
            .domain
            .filter(|domain| !domain.is_empty())
            .map(str::to_lowercase);
        for (index, rule) in self.program.rules.iter().enumerate().skip(self.next) {
            if rule.matcher.matches(context, domain.as_deref()) {
                self.next = index + 1;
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
}

#[derive(Debug)]
struct Rule {
    matcher: Matcher,
    action: Action,
}

impl Rule {
    fn compile(value: &Value, kind: RuleKind, path: &str) -> Result<Self, CompileError> {
        let fields = object(value).map_err(|error| CompileError::new(path, error))?;
        let action =
            Action::compile(fields, kind).map_err(|error| CompileError::new(path, error))?;
        let matcher = Matcher::compile(fields, kind, Some(action.kind()), path)?;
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
    match fields.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        _ => Err(format!("{name}: expected a string")),
    }
}

fn optional_rules(value: Option<&Value>) -> Result<&[Value], String> {
    match value {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(rules)) => Ok(rules),
        _ => Err("expected an array".into()),
    }
}

#[cfg(test)]
mod tests;
