use std::{net::IpAddr, ops::RangeInclusive};

use ipnet::IpNet;
use serde_json::{Map, Value};

use super::{
    ActionKind, CompileError, DnsQueryType, MatchContext, Network, RuleKind, object,
    optional_rules, string,
};

#[derive(Debug)]
pub(super) struct Matcher {
    condition: Condition,
    invert: bool,
}

#[derive(Debug)]
enum Condition {
    Default(Box<Groups>),
    And(Vec<Matcher>),
    Or(Vec<Matcher>),
}

impl Matcher {
    pub(super) fn compile(
        fields: &Map<String, Value>,
        kind: RuleKind,
        action: Option<ActionKind>,
        path: &str,
    ) -> Result<Self, CompileError> {
        let local_error = |error: String| CompileError::new(path, error);
        let type_name = string(fields, "type")
            .map_err(local_error)?
            .unwrap_or_default();
        let invert = match fields.get("invert") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(invert)) => *invert,
            _ => return Err(CompileError::new(path, "invert: expected a boolean")),
        };
        let condition = match type_name {
            "" | "default" => {
                let groups = Groups::compile(fields, kind, action).map_err(local_error)?;
                if action.is_none() && groups.is_empty() {
                    return Err(CompileError::new(path, "missing nested rule conditions"));
                }
                // Upstream treats a default rule with no match items as unconditional.
                return Ok(Self {
                    invert: invert && !groups.is_empty(),
                    condition: Condition::Default(Box::new(groups)),
                });
            }
            "logical" => compile_logical(fields, kind, action, path)?,
            _ => {
                return Err(CompileError::new(
                    path,
                    format!("unsupported rule type {type_name:?}"),
                ));
            }
        };
        Ok(Self { condition, invert })
    }

    pub(super) fn matches(&self, context: &MatchContext<'_>, domain: Option<&str>) -> bool {
        let matched = match &self.condition {
            Condition::Default(groups) => groups.matches(context, domain),
            Condition::And(rules) => rules.iter().all(|rule| rule.matches(context, domain)),
            Condition::Or(rules) => rules.iter().any(|rule| rule.matches(context, domain)),
        };
        matched != self.invert
    }
}

fn compile_logical(
    fields: &Map<String, Value>,
    kind: RuleKind,
    action: Option<ActionKind>,
    path: &str,
) -> Result<Condition, CompileError> {
    for key in fields.keys() {
        if !structural_field(key, kind, action) && !matches!(key.as_str(), "mode" | "rules") {
            return Err(CompileError::new(
                path,
                format!("unsupported logical rule field {key:?}"),
            ));
        }
    }
    let children =
        optional_rules(fields.get("rules")).map_err(|error| CompileError::new(path, error))?;
    if children.is_empty() {
        return Err(CompileError::new(path, "missing logical sub-rules"));
    }
    let children = children
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let child_path = format!("{path}.rules[{index}]");
            let fields = object(value).map_err(|error| CompileError::new(&child_path, error))?;
            Matcher::compile(fields, kind, None, &child_path)
        })
        .collect::<Result<Vec<_>, _>>()?;
    match string(fields, "mode").map_err(|error| CompileError::new(path, error))? {
        Some("and") => Ok(Condition::And(children)),
        Some("or") => Ok(Condition::Or(children)),
        _ => Err(CompileError::new(
            path,
            "logical mode must be 'and' or 'or'",
        )),
    }
}

fn structural_field(key: &str, kind: RuleKind, action: Option<ActionKind>) -> bool {
    matches!(key, "type" | "invert")
        || action.is_some_and(|action| key == "action" || action.accepts_parameter(kind, key))
}

#[derive(Debug, Default)]
struct Groups {
    destination_address: Vec<Predicate>,
    source_address: Vec<Predicate>,
    destination_port: Vec<Predicate>,
    source_port: Vec<Predicate>,
    other: Vec<Predicate>,
}

impl Groups {
    fn compile(
        fields: &Map<String, Value>,
        kind: RuleKind,
        action: Option<ActionKind>,
    ) -> Result<Self, String> {
        let mut groups = Self::default();
        for (key, value) in fields {
            if structural_field(key, kind, action) {
                continue;
            }
            let predicate =
                Predicate::compile(key, value, kind).map_err(|error| format!("{key}: {error}"))?;
            if predicate.is_empty() {
                continue;
            }
            let group = match key.as_str() {
                "domain" | "domain_suffix" | "domain_keyword" | "ip_cidr" => {
                    &mut groups.destination_address
                }
                "source_ip_cidr" => &mut groups.source_address,
                "port" | "port_range" => &mut groups.destination_port,
                "source_port" | "source_port_range" => &mut groups.source_port,
                _ => &mut groups.other,
            };
            group.push(predicate);
        }
        Ok(groups)
    }

    fn alternatives(&self) -> [&[Predicate]; 4] {
        [
            &self.destination_address,
            &self.source_address,
            &self.destination_port,
            &self.source_port,
        ]
    }

    fn is_empty(&self) -> bool {
        self.other.is_empty() && self.alternatives().iter().all(|group| group.is_empty())
    }

    fn matches(&self, context: &MatchContext<'_>, domain: Option<&str>) -> bool {
        let matches = |predicate: &Predicate| predicate.matches(context, domain);
        self.other.iter().all(matches)
            && self
                .alternatives()
                .iter()
                .all(|group| group.is_empty() || group.iter().any(matches))
    }
}

#[derive(Debug)]
enum Predicate {
    Text(TextField, Vec<String>),
    Network(Vec<Network>),
    Ip {
        source: bool,
        prefixes: Vec<IpNet>,
    },
    Port {
        source: bool,
        ranges: Vec<RangeInclusive<u16>>,
    },
    QueryType(Vec<DnsQueryType>),
}

impl Predicate {
    fn compile(key: &str, value: &Value, kind: RuleKind) -> Result<Self, String> {
        if let Some(field) = TextField::from_key(key) {
            let values = list(value, |value| text(value).map(str::to_owned))?;
            if matches!(field, TextField::Domain | TextField::DomainSuffix)
                && values.iter().any(String::is_empty)
            {
                return Err("empty domain is not supported".into());
            }
            return Ok(Self::Text(field, values));
        }
        match key {
            "network" => Ok(Self::Network(list(value, |value| {
                text(value).map(Network::from)
            })?)),
            "source_ip_cidr" => Ok(Self::Ip {
                source: true,
                prefixes: list(value, prefix)?,
            }),
            "ip_cidr" if kind == RuleKind::Route => Ok(Self::Ip {
                source: false,
                prefixes: list(value, prefix)?,
            }),
            "source_port" | "port" => Ok(Self::Port {
                source: key == "source_port",
                ranges: list(value, |value| integer(value).map(|port| port..=port))?,
            }),
            "source_port_range" | "port_range" => Ok(Self::Port {
                source: key == "source_port_range",
                ranges: list(value, port_range)?,
            }),
            "query_type" if kind == RuleKind::Dns => Ok(Self::QueryType(list(value, query_type)?)),
            _ => Err("unsupported match field".into()),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Text(_, values) => values.is_empty(),
            Self::Network(values) => values.is_empty(),
            Self::Ip { prefixes, .. } => prefixes.is_empty(),
            Self::Port { ranges, .. } => ranges.is_empty(),
            Self::QueryType(values) => values.is_empty(),
        }
    }

    fn matches(&self, context: &MatchContext<'_>, domain: Option<&str>) -> bool {
        match self {
            Self::Text(field, values) => field.matches(values, context, domain),
            Self::Network(values) => context.network.as_ref().is_some_and(|network| {
                values
                    .iter()
                    .any(|value| value.as_str() == network.as_str())
            }),
            Self::Ip { source, prefixes } => {
                let contains = |address: IpAddr| prefixes.iter().any(|net| net.contains(&address));
                if *source {
                    context.source_ip.is_some_and(contains)
                } else if let Some(address) = context.destination_ip {
                    contains(address)
                } else {
                    context.resolved_ips.iter().copied().any(contains)
                }
            }
            Self::Port { source, ranges } => {
                let port = if *source {
                    context.source_port
                } else {
                    context.destination_port
                };
                ranges.iter().any(|range| range.contains(&port))
            }
            Self::QueryType(values) => context.dns_query_type.is_some_and(|kind| {
                let code = kind.code();
                code != 0 && values.iter().any(|value| value.code() == code)
            }),
        }
    }
}

#[derive(Debug)]
enum TextField {
    Inbound,
    Protocol,
    AuthUser,
    Domain,
    DomainSuffix,
    DomainKeyword,
}

impl TextField {
    fn from_key(key: &str) -> Option<Self> {
        Some(match key {
            "inbound" => Self::Inbound,
            "protocol" => Self::Protocol,
            "auth_user" => Self::AuthUser,
            "domain" => Self::Domain,
            "domain_suffix" => Self::DomainSuffix,
            "domain_keyword" => Self::DomainKeyword,
            _ => return None,
        })
    }

    fn matches(&self, values: &[String], context: &MatchContext<'_>, domain: Option<&str>) -> bool {
        let candidate = match self {
            Self::Inbound => context.inbound,
            Self::Protocol => context.protocol,
            Self::AuthUser => context.auth_user,
            Self::Domain | Self::DomainSuffix | Self::DomainKeyword => domain,
        };
        let Some(candidate) = candidate else {
            return false;
        };
        values.iter().any(|value| match self {
            Self::DomainSuffix => domain_suffix(candidate, value),
            Self::DomainKeyword => candidate.contains(value.as_str()),
            _ => candidate == value,
        })
    }
}

fn domain_suffix(domain: &str, suffix: &str) -> bool {
    if suffix.starts_with('.') {
        domain.ends_with(suffix)
    } else {
        domain == suffix
            || domain
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }
}

fn list<T>(value: &Value, parse: impl Fn(&Value) -> Result<T, String>) -> Result<Vec<T>, String> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::Array(values) => values.iter().map(parse).collect(),
        value => parse(value).map(|single| vec![single]),
    }
}

fn text(value: &Value) -> Result<&str, String> {
    value.as_str().ok_or_else(|| "expected a string".into())
}

fn integer(value: &Value) -> Result<u16, String> {
    value
        .as_u64()
        .and_then(|number| u16::try_from(number).ok())
        .ok_or_else(|| "expected an unsigned 16-bit integer".into())
}

fn prefix(value: &Value) -> Result<IpNet, String> {
    let value = text(value)?;
    value
        .parse::<IpNet>()
        .or_else(|_| value.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| format!("invalid IP or CIDR {value:?}"))
}

fn port_range(value: &Value) -> Result<RangeInclusive<u16>, String> {
    let value = text(value)?;
    let invalid = || format!("invalid port range {value:?}");
    let (start, end) = value.split_once(':').ok_or_else(invalid)?;
    let start = if start.is_empty() {
        0
    } else {
        start.parse().map_err(|_| invalid())?
    };
    let end = if end.is_empty() {
        u16::MAX
    } else {
        end.parse().map_err(|_| invalid())?
    };
    Ok(start..=end)
}

fn query_type(value: &Value) -> Result<DnsQueryType, String> {
    let Some(name) = value.as_str() else {
        return integer(value).map(DnsQueryType::from);
    };
    DnsQueryType::from_name(name)
        .ok_or_else(|| format!("unsupported DNS query type name {name:?}; use its numeric code"))
}
