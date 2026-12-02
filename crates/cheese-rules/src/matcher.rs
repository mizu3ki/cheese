use std::{net::IpAddr, ops::RangeInclusive, sync::Arc};

use ipnet::IpNet;

use super::dns_response::{ResponseBinding, ResponsePredicate};
use super::metadata::MetadataPredicate;
use super::options::{Code, List, RuleInput};
use super::srs::AdGuard;
use super::{ActionKind, CompileError, DnsQueryType, MatchContext, Network, RuleKind, RuleSets};

#[derive(Debug)]
enum TextField {
    Inbound,
    Protocol,
    AuthUser,
    Domain,
    DomainSuffix,
    DomainKeyword,
}

#[derive(Debug)]
pub(super) struct Matcher {
    condition: Condition,
    invert: bool,
    binding: Option<ResponseBinding>,
    accept_empty: bool,
}

#[derive(Clone, Copy)]
struct MatchInput<'a> {
    context: &'a MatchContext<'a>,
    domain: Option<&'a str>,
    response: Option<&'a super::DnsResponse<'a>>,
    match_source: bool,
    probe: bool,
    accept_empty: bool,
}

#[derive(Debug)]
enum Condition {
    Default(Box<Groups>),
    And(Vec<Matcher>),
    Or(Vec<Matcher>),
}

impl Matcher {
    pub(super) fn compile(
        rule: &RuleInput,
        kind: Option<RuleKind>,
        action: Option<ActionKind>,
        path: &str,
        rule_sets: &mut RuleSets<'_>,
        adguard: &[Arc<AdGuard>],
    ) -> Result<Self, CompileError> {
        let local_error = |error: String| CompileError::new(path, error);
        let logical = rule.is_logical().map_err(local_error)?;
        let mut binding = None;
        let mut accept_empty = false;
        let condition = if logical {
            compile_logical(rule, kind, action, path, rule_sets, adguard)?
        } else {
            if kind == Some(RuleKind::Dns) {
                binding = ResponseBinding::compile(rule.conditions.match_response.as_ref())
                    .map_err(local_error)?;
                accept_empty = rule
                    .conditions
                    .rule_set_ip_cidr_accept_empty
                    .unwrap_or_default();
            }
            let mut groups = Groups::compile(rule, kind, action, adguard).map_err(local_error)?;
            if kind == Some(RuleKind::Dns) && binding.is_none() && groups.requires_response_record()
            {
                return Err(CompileError::new(
                    path,
                    "DNS response record fields require match_response",
                ));
            }
            if kind.is_some() {
                groups.rule_sets = RuleSetMatch::compile(rule, path, rule_sets, accept_empty)?;
            }
            if action.is_none() && groups.is_empty() && binding.is_none() {
                return Err(CompileError::new(path, "missing nested rule conditions"));
            }
            Condition::Default(Box::new(groups))
        };
        Ok(Self {
            condition,
            invert: rule.invert.unwrap_or_default(),
            binding,
            accept_empty,
        })
    }

    pub(super) fn matches(&self, context: &MatchContext<'_>, domain: Option<&str>) -> bool {
        self.matches_with_input(MatchInput {
            context,
            domain,
            response: None,
            match_source: false,
            probe: false,
            accept_empty: false,
        })
        .matched()
    }

    pub(super) fn legacy_probe(&self, context: &MatchContext<'_>, domain: Option<&str>) -> bool {
        self.matches_with_input(MatchInput {
            context,
            domain,
            response: None,
            match_source: false,
            probe: true,
            accept_empty: false,
        })
        .matched()
    }

    pub(super) fn legacy_response_matches(
        &self,
        context: &MatchContext<'_>,
        domain: Option<&str>,
        response: &super::DnsResponse<'_>,
    ) -> bool {
        self.matches_with_input(MatchInput {
            context,
            domain,
            response: Some(response),
            match_source: false,
            probe: false,
            accept_empty: false,
        })
        .matched()
    }

    pub(super) fn has_address_limit(&self) -> bool {
        match &self.condition {
            Condition::Default(groups) => {
                !groups.destination_cidr.is_empty()
                    || groups
                        .rule_sets
                        .as_ref()
                        .is_some_and(RuleSetMatch::has_address_limit)
            }
            Condition::And(rules) | Condition::Or(rules) => {
                rules.iter().any(Self::has_address_limit)
            }
        }
    }

    pub(super) fn requires_legacy(&self) -> bool {
        match &self.condition {
            Condition::Default(_) => {
                self.accept_empty || self.binding.is_none() && self.has_address_limit()
            }
            Condition::And(rules) | Condition::Or(rules) => rules.iter().any(Self::requires_legacy),
        }
    }

    pub(super) fn requires_modern(&self) -> bool {
        if self.binding.is_some() {
            return true;
        }
        match &self.condition {
            Condition::Default(groups) => {
                groups.other.iter().any(|predicate| {
                    matches!(
                        predicate,
                        Predicate::QueryType(_)
                            | Predicate::Metadata(MetadataPredicate::IpVersion { .. })
                    )
                }) || groups
                    .rule_sets
                    .as_ref()
                    .is_some_and(|sets| sets.rules().any(Self::requires_modern))
            }
            Condition::And(rules) | Condition::Or(rules) => rules.iter().any(Self::requires_modern),
        }
    }

    pub(super) fn rejects_modern(&self) -> bool {
        match &self.condition {
            Condition::Default(groups) => {
                self.accept_empty
                    || self.binding.is_none()
                        && (!groups.destination_cidr.is_empty()
                            || groups
                                .rule_sets
                                .as_ref()
                                .is_some_and(RuleSetMatch::has_pure_ip_set))
            }
            Condition::And(rules) | Condition::Or(rules) => rules.iter().any(Self::rejects_modern),
        }
    }

    fn has_non_cidr(&self) -> bool {
        match &self.condition {
            Condition::Default(groups) => {
                !groups.other.is_empty()
                    || groups.alternatives().iter().any(|group| !group.is_empty())
            }
            Condition::And(rules) | Condition::Or(rules) => rules.iter().any(Self::has_non_cidr),
        }
    }

    pub(super) fn response_tag(&self) -> Option<&str> {
        self.binding.as_ref().and_then(ResponseBinding::tag)
    }

    pub(super) fn response_references<'a>(&'a self, references: &mut Vec<Option<&'a str>>) {
        if let Some(binding) = &self.binding {
            references.push(binding.tag());
        }
        if let Condition::And(rules) | Condition::Or(rules) = &self.condition {
            for rule in rules {
                rule.response_references(references);
            }
        }
    }

    fn matches_with_input(&self, mut input: MatchInput<'_>) -> MatchResult {
        if let Some(binding) = &self.binding {
            input.response = binding.get(input.context);
            if input.response.is_none() {
                return MatchResult::known(self.invert);
            }
        }
        let child_matches = |rule: &Matcher| rule.matches_with_input(input);
        let matched = match &self.condition {
            Condition::Default(groups) if groups.is_empty() => return MatchResult::Yes,
            Condition::Default(groups) => groups.matches(input),
            Condition::And(rules) => MatchResult::all(rules.iter().map(child_matches)),
            Condition::Or(rules) => MatchResult::any(rules.iter().map(child_matches)),
        };
        if self.invert {
            matched.invert()
        } else {
            matched
        }
    }

    pub(super) fn platform_needs(&self, needs: &mut crate::PlatformNeeds) {
        match &self.condition {
            Condition::And(children) | Condition::Or(children) => {
                for child in children {
                    child.platform_needs(needs);
                }
            }
            Condition::Default(groups) => {
                for predicate in groups
                    .other
                    .iter()
                    .chain(&groups.source_address)
                    .chain(&groups.destination_address)
                {
                    if let Predicate::Metadata(predicate) = predicate {
                        predicate.needs(needs);
                    }
                }
                if let Some(sets) = &groups.rule_sets {
                    for child in sets.rules() {
                        child.platform_needs(needs);
                    }
                }
            }
        }
    }

    pub(super) fn collect_cidrs(&self, prefixes: &mut Vec<IpNet>) {
        match &self.condition {
            Condition::Default(groups) => {
                for predicate in &groups.destination_cidr {
                    if let Predicate::Ip {
                        source: false,
                        prefixes: cidrs,
                    } = predicate
                    {
                        prefixes.extend(cidrs.iter().copied());
                    }
                }
            }
            Condition::And(rules) | Condition::Or(rules) => {
                for rule in rules {
                    rule.collect_cidrs(prefixes);
                }
            }
        }
    }

    fn has_destination_cidr(&self) -> bool {
        match &self.condition {
            Condition::Default(groups) => !groups.destination_cidr.is_empty(),
            Condition::And(rules) | Condition::Or(rules) => {
                rules.iter().any(Self::has_destination_cidr)
            }
        }
    }
}

fn compile_logical(
    rule: &RuleInput,
    kind: Option<RuleKind>,
    action: Option<ActionKind>,
    path: &str,
    rule_sets: &mut RuleSets<'_>,
    adguard: &[Arc<AdGuard>],
) -> Result<Condition, CompileError> {
    if let Some(key) = rule.body_keys(kind, action).first() {
        return Err(CompileError::new(
            path,
            format!("unsupported logical rule field {key:?}"),
        ));
    }
    let children = rule.rules.as_deref().unwrap_or_default();
    if children.is_empty() {
        return Err(CompileError::new(path, "missing logical sub-rules"));
    }
    let children = children
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            let child_path = format!("{path}.rules[{index}]");
            Matcher::compile(rule, kind, None, &child_path, rule_sets, adguard)
        })
        .collect::<Result<Vec<_>, _>>()?;
    match rule.mode.as_deref() {
        Some("and") => Ok(Condition::And(children)),
        Some("or") => Ok(Condition::Or(children)),
        _ => Err(CompileError::new(
            path,
            "logical mode must be 'and' or 'or'",
        )),
    }
}

#[derive(Debug, Default)]
struct Groups {
    destination_address: Vec<Predicate>,
    destination_cidr: Vec<Predicate>,
    source_address: Vec<Predicate>,
    destination_port: Vec<Predicate>,
    source_port: Vec<Predicate>,
    other: Vec<Predicate>,
    rule_sets: Option<RuleSetMatch>,
}

impl Groups {
    fn compile(
        rule: &RuleInput,
        kind: Option<RuleKind>,
        action: Option<ActionKind>,
        adguard: &[Arc<AdGuard>],
    ) -> Result<Self, String> {
        let mut groups = Self::default();
        if rule.mode.is_some() || rule.rules.is_some() {
            return Err("default rules do not support mode or sub-rules".into());
        }
        if let Some(index) = rule.adguard {
            let matcher = adguard.get(index).ok_or("invalid binary domain matcher")?;
            groups
                .destination_address
                .push(Predicate::AdGuard(Arc::clone(matcher)));
        }
        for key in rule.body_keys(kind, action) {
            if kind.is_some() && matches!(key, "rule_set" | "rule_set_ip_cidr_match_source")
                || kind == Some(RuleKind::Dns)
                    && matches!(key, "match_response" | "rule_set_ip_cidr_accept_empty")
            {
                continue;
            }
            let predicate =
                Predicate::compile(key, rule, kind).map_err(|error| format!("{key}: {error}"))?;
            if predicate.is_empty() {
                continue;
            }
            let group = match key {
                "domain" | "domain_suffix" | "domain_keyword" | "domain_regex" => {
                    &mut groups.destination_address
                }
                "ip_cidr" | "ip_is_private" | "ip_accept_any" => &mut groups.destination_cidr,
                "source_ip_cidr" | "source_ip_is_private" => &mut groups.source_address,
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
        self.rule_sets.is_none()
            && self.destination_cidr.is_empty()
            && self.other.is_empty()
            && self.alternatives().iter().all(|group| group.is_empty())
    }

    fn requires_response_record(&self) -> bool {
        self.other
            .iter()
            .any(|predicate| matches!(predicate, Predicate::Response(_)))
    }

    fn evaluated(&self, input: MatchInput<'_>) -> Option<GroupMatch> {
        let matches = |predicate: &Predicate| predicate.matches(input);
        if !self.other.iter().all(matches) {
            return None;
        }
        let mut groups = GroupMatch {
            groups: self
                .alternatives()
                .map(|group| (!group.is_empty()).then(|| group.iter().any(matches))),
            deferred: false,
        };
        if !self.destination_cidr.is_empty() {
            if input.probe && !input.match_source {
                groups.deferred = self.destination_address.is_empty();
            } else {
                let matched = self.destination_cidr.iter().any(matches);
                let slot = if input.match_source { 1 } else { 0 };
                groups.groups[slot] = GroupMatch::combine(groups.groups[slot], Some(matched));
            }
        }
        Some(groups)
    }

    fn matches(&self, input: MatchInput<'_>) -> MatchResult {
        let Some(outer) = self.evaluated(input) else {
            return MatchResult::No;
        };
        match &self.rule_sets {
            Some(sets) => sets.matches(outer, input),
            None => outer.result(),
        }
    }
}

#[derive(Clone, Copy)]
struct GroupMatch {
    groups: [Option<bool>; 4],
    deferred: bool,
}

#[derive(Clone, Copy)]
enum MatchResult {
    No,
    Yes,
    Deferred,
}

impl MatchResult {
    fn known(matched: bool) -> Self {
        if matched { Self::Yes } else { Self::No }
    }
    fn matched(self) -> bool {
        !matches!(self, Self::No)
    }
    fn invert(self) -> Self {
        match self {
            Self::No => Self::Yes,
            Self::Yes => Self::No,
            Self::Deferred => Self::Deferred,
        }
    }
    fn all(results: impl Iterator<Item = Self>) -> Self {
        let mut result = Self::Yes;
        for value in results {
            match value {
                Self::No => return Self::No,
                Self::Deferred => result = Self::Deferred,
                Self::Yes => {}
            }
        }
        result
    }
    fn any(results: impl Iterator<Item = Self>) -> Self {
        let mut result = Self::No;
        for value in results {
            match value {
                Self::Yes => return Self::Yes,
                Self::Deferred => result = Self::Deferred,
                Self::No => {}
            }
        }
        result
    }
}

impl GroupMatch {
    fn combine(left: Option<bool>, right: Option<bool>) -> Option<bool> {
        match (left, right) {
            (Some(left), Some(right)) => Some(left || right),
            (left, right) => left.or(right),
        }
    }

    fn merge(self, other: Self) -> Self {
        let groups =
            std::array::from_fn(|index| Self::combine(self.groups[index], other.groups[index]));
        Self {
            groups,
            deferred: (self.deferred || other.deferred) && groups[0] != Some(true),
        }
    }

    fn result(self) -> MatchResult {
        if self.groups.contains(&Some(false)) {
            MatchResult::No
        } else if self.deferred {
            MatchResult::Deferred
        } else {
            MatchResult::Yes
        }
    }
}

#[derive(Debug)]
struct RuleSetMatch {
    sets: Vec<Arc<[Matcher]>>,
    match_source: bool,
    accept_empty: bool,
}

impl RuleSetMatch {
    fn compile(
        rule: &RuleInput,
        path: &str,
        rule_sets: &mut RuleSets<'_>,
        accept_empty: bool,
    ) -> Result<Option<Self>, CompileError> {
        let tags = List::slice(rule.conditions.rule_set.as_ref());
        let match_source = rule
            .conditions
            .rule_set_ip_cidr_match_source
            .unwrap_or_default();
        if tags.is_empty() {
            return Ok(None);
        }
        let sets = tags
            .iter()
            .map(|tag| rule_sets.resolve(tag, path))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(Self {
            sets,
            match_source,
            accept_empty,
        }))
    }

    fn rules(&self) -> impl Iterator<Item = &Matcher> {
        self.sets.iter().flat_map(|set| set.iter())
    }

    fn has_address_limit(&self) -> bool {
        !self.match_source && self.rules().any(Matcher::has_destination_cidr)
    }

    fn has_pure_ip_set(&self) -> bool {
        self.sets.iter().any(|set| {
            set.iter().any(Matcher::has_destination_cidr) && !set.iter().any(Matcher::has_non_cidr)
        })
    }

    fn matches(&self, outer: GroupMatch, mut input: MatchInput<'_>) -> MatchResult {
        input.match_source = self.match_source;
        input.accept_empty = self.accept_empty;
        MatchResult::any(self.sets.iter().map(|set| {
            if let [
                Matcher {
                    condition: Condition::Default(groups),
                    invert: false,
                    ..
                },
            ] = set.as_ref()
            {
                return groups
                    .evaluated(input)
                    .map_or(MatchResult::No, |inner| outer.merge(inner).result());
            }
            let outer = outer.result();
            if !outer.matched() {
                return MatchResult::No;
            }
            let inner = MatchResult::any(set.iter().map(|rule| rule.matches_with_input(input)));
            MatchResult::all([outer, inner].into_iter())
        }))
    }
}

#[derive(Debug)]
enum Predicate {
    Text(TextField, Vec<String>),
    AdGuard(Arc<AdGuard>),
    Metadata(MetadataPredicate),
    Response(ResponsePredicate),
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
    fn compile(key: &str, rule: &RuleInput, kind: Option<RuleKind>) -> Result<Self, String> {
        let fields = &rule.conditions;
        if kind == Some(RuleKind::Dns)
            && let Some(predicate) = ResponsePredicate::compile(key, fields)?
        {
            return Ok(Self::Response(predicate));
        }
        if let Some(predicate) = MetadataPredicate::compile(key, rule, kind)? {
            return Ok(Self::Metadata(predicate));
        }
        if let Some((field, values)) = text_condition(key, fields, kind)? {
            return Ok(Self::Text(field, values));
        }
        match key {
            "inbound" | "protocol" | "auth_user" => Err("unsupported headless match field".into()),
            "network" => Ok(Self::Network(
                List::slice(fields.network.as_ref())
                    .iter()
                    .map(|name| Network::from(name.as_str()))
                    .collect(),
            )),
            "source_ip_cidr" | "ip_cidr" => {
                let source = key == "source_ip_cidr";
                let values = if source {
                    &fields.source_ip_cidr
                } else {
                    &fields.ip_cidr
                };
                let prefixes = List::slice(values.as_ref())
                    .iter()
                    .map(|value| prefix(value))
                    .collect::<Result<_, _>>()?;
                Ok(Self::Ip { source, prefixes })
            }
            "source_port" | "port" => {
                let source = key == "source_port";
                let values = if source {
                    &fields.source_port
                } else {
                    &fields.port
                };
                let ranges = List::slice(values.as_ref())
                    .iter()
                    .map(|&port| port..=port)
                    .collect();
                Ok(Self::Port { source, ranges })
            }
            "source_port_range" | "port_range" => {
                let source = key == "source_port_range";
                let values = if source {
                    &fields.source_port_range
                } else {
                    &fields.port_range
                };
                let ranges = List::slice(values.as_ref())
                    .iter()
                    .map(|value| port_range(value))
                    .collect::<Result<_, _>>()?;
                Ok(Self::Port { source, ranges })
            }
            "query_type" if kind != Some(RuleKind::Route) => Ok(Self::QueryType(
                List::slice(fields.query_type.as_ref())
                    .iter()
                    .map(query_type)
                    .collect::<Result<_, _>>()?,
            )),
            _ => Err("unsupported match field".into()),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Text(_, values) => values.is_empty(),
            Self::AdGuard(_) => false,
            Self::Metadata(predicate) => predicate.is_empty(),
            Self::Response(predicate) => predicate.is_empty(),
            Self::Network(values) => values.is_empty(),
            Self::Ip { prefixes, .. } => prefixes.is_empty(),
            Self::Port { ranges, .. } => ranges.is_empty(),
            Self::QueryType(values) => values.is_empty(),
        }
    }

    fn matches(&self, input: MatchInput<'_>) -> bool {
        let MatchInput {
            context,
            domain,
            response,
            match_source,
            accept_empty,
            ..
        } = input;
        match self {
            Self::Text(field, values) => field.matches(values, context, domain),
            Self::AdGuard(matcher) => domain.is_some_and(|domain| matcher.matches(domain)),
            Self::Metadata(predicate) => predicate.matches(context, domain),
            Self::Response(predicate) => predicate.matches(response),
            Self::Network(values) => context.network.as_ref().is_some_and(|network| {
                values
                    .iter()
                    .any(|value| value.as_str() == network.as_str())
            }),
            Self::Ip { source, prefixes } => {
                let contains = |address: IpAddr| prefixes.iter().any(|net| net.contains(&address));
                if *source || match_source {
                    context.source_ip.is_some_and(contains)
                } else if let Some(response) = response {
                    response.any_address(contains)
                        || accept_empty && !response.any_address(|_| true)
                } else if let Some(address) = context.destination_ip {
                    contains(address)
                } else {
                    context.resolved_ips.iter().copied().any(contains)
                        || accept_empty && context.resolved_ips.is_empty()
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

impl TextField {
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

fn text_condition(
    key: &str,
    fields: &super::options::Conditions,
    kind: Option<RuleKind>,
) -> Result<Option<(TextField, Vec<String>)>, String> {
    let text = match key {
        "inbound" if kind.is_some() => Some((TextField::Inbound, &fields.inbound)),
        "protocol" if kind.is_some() => Some((TextField::Protocol, &fields.protocol)),
        "auth_user" if kind.is_some() => Some((TextField::AuthUser, &fields.auth_user)),
        "domain" => Some((TextField::Domain, &fields.domain)),
        "domain_suffix" => Some((TextField::DomainSuffix, &fields.domain_suffix)),
        "domain_keyword" => Some((TextField::DomainKeyword, &fields.domain_keyword)),
        _ => None,
    };
    if let Some((field, input)) = text {
        let values = List::slice(input.as_ref());
        if matches!(field, TextField::Domain | TextField::DomainSuffix)
            && values.iter().any(String::is_empty)
        {
            return Err("empty domain is not supported".into());
        }
        return Ok(Some((field, values.to_vec())));
    }
    Ok(None)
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

pub(super) fn prefix(value: &str) -> Result<IpNet, String> {
    value
        .parse::<IpNet>()
        .or_else(|_| value.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| format!("invalid IP or CIDR {value:?}"))
}

fn port_range(value: &str) -> Result<RangeInclusive<u16>, String> {
    let invalid = || format!("invalid port range {value:?}");
    let (start, end) = value.split_once(':').ok_or_else(invalid)?;
    let parse_bound = |value: &str, default| {
        if value.is_empty() {
            return Ok(default);
        }
        if !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
        value.parse().map_err(|_| invalid())
    };
    let start = parse_bound(start, 0)?;
    let end = parse_bound(end, u16::MAX)?;
    Ok(start..=end)
}

fn query_type(value: &Code<u16>) -> Result<DnsQueryType, String> {
    match value {
        Code::Number(code) => Ok((*code).into()),
        Code::Name(name) => DnsQueryType::from_name(name).ok_or_else(|| {
            format!("unsupported DNS query type name {name:?}; use its numeric code")
        }),
    }
}
