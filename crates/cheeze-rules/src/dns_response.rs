use std::{collections::HashSet, net::IpAddr};

use base64::{Engine as _, engine::general_purpose::STANDARD};
pub use hickory_proto::rr::Record as DnsRecord;
use hickory_proto::{
    rr::{Name, RData, rdata::svcb::SvcParamValue},
    serialize::{
        binary::{BinDecodable, BinDecoder},
        txt::Parser,
    },
};

use super::{
    ActionKind, CompileError, MatchContext, Rule,
    metadata::is_private,
    options::{Binding, Code, Conditions, List},
};

pub(super) fn legacy_mode(rules: &[Rule]) -> Result<bool, CompileError> {
    let uses_strategy = |rule: &Rule| {
        rule.action
            .parameters()
            .strategy
            .as_deref()
            .is_some_and(|name| !name.is_empty())
    };
    let modern = rules.iter().any(|rule| {
        rule.matcher.requires_modern()
            || rule.action.is_race()
            || rule.action.is_speculative()
            || matches!(
                rule.action.kind(),
                ActionKind::Evaluate | ActionKind::Respond
            )
            || rule
                .action
                .parameters()
                .disable_optimistic_cache
                .unwrap_or_default()
    });
    for (index, rule) in rules.iter().enumerate() {
        if modern && (uses_strategy(rule) || rule.matcher.rejects_modern()) {
            return Err(CompileError::new(
                format!("dns.rules[{index}]"),
                "legacy address filtering or strategy conflicts with response/query matching",
            ));
        }
    }
    Ok(!modern
        && rules
            .iter()
            .any(|rule| uses_strategy(rule) || rule.matcher.requires_legacy()))
}

pub(super) fn validate_evaluate_order(rules: &[Rule]) -> Result<(), CompileError> {
    let mut named = HashSet::new();
    let mut anonymous = false;
    for (index, rule) in rules.iter().enumerate() {
        let error = |message: String| CompileError::new(format!("dns.rules[{index}]"), message);
        let mut references = Vec::new();
        rule.matcher.response_references(&mut references);
        if rule.action.is_race()
            && (references.is_empty()
                || !rule.action.kind().is_terminal()
                || rule.action.is_speculative())
        {
            return Err(error(
                "race requires match_response and a terminal, non-speculative action".into(),
            ));
        }
        if rule.action.kind() == ActionKind::Respond && rule.action.response_tag().is_none() {
            if references.iter().any(Option::is_some) {
                return Err(error(
                    "logical respond cannot bind a named sub-rule response".into(),
                ));
            }
            references.push(None);
        }
        for reference in references {
            match reference {
                Some(tag) if !named.contains(tag) => {
                    return Err(error(format!("undefined evaluate tag {tag:?}")));
                }
                None if !anonymous => {
                    return Err(error(
                        "response matching requires a preceding anonymous evaluate action".into(),
                    ));
                }
                _ => {}
            }
        }
        if rule.action.kind() == ActionKind::Evaluate {
            let tag = rule.action.parameters().tag.as_deref();
            if let Some(tag) = tag.filter(|tag| !tag.is_empty()) {
                if !named.insert(tag) {
                    return Err(error(format!("duplicate evaluate tag {tag:?}")));
                }
            } else {
                anonymous = true;
            }
        }
    }
    Ok(())
}

/// Borrowed DNS response metadata and records for response predicates.
#[derive(Clone, Copy, Debug, Default)]
pub struct DnsResponse<'a> {
    /// Numeric DNS response code.
    pub rcode: i64,
    /// Resource records in the answer section.
    pub answer: &'a [DnsRecord],
    /// Resource records in the authority section.
    pub authority: &'a [DnsRecord],
    /// Resource records in the additional section.
    pub additional: &'a [DnsRecord],
}

/// Owned DNS response contents decoded from a predefined action.
#[derive(Clone, Debug)]
pub struct PredefinedResponse {
    /// DNS response code, including extended codes through 4095.
    pub rcode: u16,
    /// Configured resource records for the answer section.
    pub answer: Vec<DnsRecord>,
    /// Configured resource records for the authority section.
    pub authority: Vec<DnsRecord>,
    /// Configured resource records for the additional section.
    pub additional: Vec<DnsRecord>,
}

impl PredefinedResponse {
    /// Clones the response compiled for a predefined DNS action.
    ///
    /// Returns an error if the action does not supply a predefined response.
    pub fn from_action(action: &super::Action) -> Result<Self, String> {
        action
            .predefined_response()
            .cloned()
            .ok_or_else(|| "expected a predefined DNS action".into())
    }

    pub(super) fn compile(fields: &super::ActionParameters) -> Result<Self, String> {
        let rcode = fields
            .rcode
            .as_ref()
            .map(parse_rcode)
            .transpose()?
            .unwrap_or(0);
        Ok(Self {
            rcode: u16::try_from(rcode)
                .ok()
                .filter(|code| *code <= 4095)
                .ok_or_else(|| "invalid predefined response code".to_string())?,
            answer: records(&fields.answer)?,
            authority: records(&fields.ns)?,
            additional: records(&fields.extra)?,
        })
    }
}

impl DnsResponse<'_> {
    pub(super) fn any_address(&self, mut matches: impl FnMut(IpAddr) -> bool) -> bool {
        self.rcode == 0
            && self.answer.iter().any(|record| match &record.data {
                RData::A(ip) => matches(ip.0.into()),
                RData::AAAA(ip) => matches(ip.0.into()),
                RData::HTTPS(https) => {
                    https
                        .0
                        .svc_params
                        .iter()
                        .any(|(_, parameter)| match parameter {
                            SvcParamValue::Ipv4Hint(hints) => {
                                hints.0.iter().any(|ip| matches(ip.0.into()))
                            }
                            SvcParamValue::Ipv6Hint(hints) => {
                                hints.0.iter().any(|ip| matches(ip.0.into()))
                            }
                            _ => false,
                        })
                }
                _ => false,
            })
    }
}

#[derive(Debug)]
pub(super) enum ResponseBinding {
    Anonymous,
    Named(String),
}

impl ResponseBinding {
    pub(super) fn compile(value: Option<&Binding>) -> Result<Option<Self>, String> {
        match value {
            None | Some(Binding::Enabled(false)) => Ok(None),
            Some(Binding::Enabled(true)) => Ok(Some(Self::Anonymous)),
            Some(Binding::Named(tag)) if !tag.is_empty() => Ok(Some(Self::Named(tag.clone()))),
            _ => Err("match_response: expected a boolean or nonempty tag".into()),
        }
    }

    pub(super) fn get<'a>(&self, context: &'a MatchContext<'a>) -> Option<&'a DnsResponse<'a>> {
        match self {
            Self::Anonymous => context.dns_response,
            Self::Named(tag) => context
                .named_dns_responses
                .iter()
                .rev()
                .find(|(name, _)| *name == tag)
                .map(|(_, response)| response),
        }
    }

    pub(super) fn tag(&self) -> Option<&str> {
        match self {
            Self::Anonymous => None,
            Self::Named(tag) => Some(tag),
        }
    }
}

#[derive(Debug)]
pub(super) enum ResponsePredicate {
    Rcode(Option<i64>),
    Answer(Vec<DnsRecord>),
    Authority(Vec<DnsRecord>),
    Additional(Vec<DnsRecord>),
    AnyAddress(bool),
    PrivateAddress(bool),
}

impl ResponsePredicate {
    pub(super) fn compile(key: &str, fields: &Conditions) -> Result<Option<Self>, String> {
        Ok(Some(match key {
            "response_rcode" => Self::Rcode(
                fields
                    .response_rcode
                    .as_ref()
                    .map(parse_rcode)
                    .transpose()?,
            ),
            "response_answer" => Self::Answer(records(&fields.response_answer)?),
            "response_ns" => Self::Authority(records(&fields.response_ns)?),
            "response_extra" => Self::Additional(records(&fields.response_extra)?),
            "ip_accept_any" => Self::AnyAddress(fields.ip_accept_any.unwrap_or_default()),
            "ip_is_private" => Self::PrivateAddress(fields.ip_is_private.unwrap_or_default()),
            _ => return Ok(None),
        }))
    }

    pub(super) fn is_empty(&self) -> bool {
        match self {
            Self::Rcode(code) => code.is_none(),
            Self::Answer(records) | Self::Authority(records) | Self::Additional(records) => {
                records.is_empty()
            }
            Self::AnyAddress(enabled) | Self::PrivateAddress(enabled) => !enabled,
        }
    }

    pub(super) fn matches(&self, response: Option<&DnsResponse<'_>>) -> bool {
        let Some(response) = response else {
            return false;
        };
        match self {
            Self::Rcode(code) => *code == Some(response.rcode),
            Self::Answer(records) => contains_record(records, response.answer),
            Self::Authority(records) => contains_record(records, response.authority),
            Self::Additional(records) => contains_record(records, response.additional),
            Self::AnyAddress(_) => response.any_address(|_| true),
            Self::PrivateAddress(_) => response.any_address(is_private),
        }
    }
}

fn contains_record(expected: &[DnsRecord], actual: &[DnsRecord]) -> bool {
    expected.iter().any(|expected| {
        actual.iter().any(|actual| {
            expected.name == actual.name
                && expected.dns_class == actual.dns_class
                && expected.data == actual.data
        })
    })
}

fn records(input: &Option<List<String>>) -> Result<Vec<DnsRecord>, String> {
    List::slice(input.as_ref())
        .iter()
        .map(|value| parse_record(value))
        .collect()
}

fn parse_rcode(value: &Code<i64>) -> Result<i64, String> {
    let name = match value {
        Code::Number(code) => return Ok(*code),
        Code::Name(name) => name.as_str(),
    };
    Ok(match name {
        "NOERROR" => 0,
        "FORMERR" => 1,
        "SERVFAIL" => 2,
        "NXDOMAIN" => 3,
        "NOTIMP" | "NOTIMPL" => 4,
        "REFUSED" => 5,
        "YXDOMAIN" => 6,
        "YXRRSET" => 7,
        "NXRRSET" => 8,
        "NOTAUTH" => 9,
        "NOTZONE" => 10,
        "DSOTYPENI" => 11,
        "BADSIG" => 16,
        "BADKEY" => 17,
        "BADTIME" => 18,
        "BADMODE" => 19,
        "BADNAME" => 20,
        "BADALG" => 21,
        "BADTRUNC" => 22,
        "BADCOOKIE" => 23,
        _ => return Err(format!("unknown DNS rcode {name:?}")),
    })
}

fn parse_record(value: &str) -> Result<DnsRecord, String> {
    if let Ok(binary) = STANDARD.decode(value.replace(['\r', '\n'], "")) {
        return DnsRecord::read(&mut BinDecoder::new(&binary)).map_err(|error| error.to_string());
    }
    // The zone parser allows absolute $INCLUDE paths. Never let a rule load files.
    if value
        .as_bytes()
        .windows(8)
        .any(|word| word.eq_ignore_ascii_case(b"$INCLUDE"))
    {
        return Err("$INCLUDE is not allowed in a DNS rule record".into());
    }
    let (_, sets) = Parser::new(format!("$TTL 3600\n{value}\n"), None, Some(Name::root()))
        .parse()
        .map_err(|error| error.to_string())?;
    let mut records = sets.values().flat_map(|set| set.records_without_rrsigs());
    let record = records.next().ok_or("expected a DNS resource record")?;
    if records.next().is_some() {
        return Err("expected one DNS resource record".into());
    }
    Ok(record.clone())
}
