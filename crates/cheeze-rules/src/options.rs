use std::collections::BTreeMap;

use serde::{Deserialize, de::IgnoredAny};

pub(super) use super::config_json::OneOrMany as List;
use super::{ActionParameters, RuleKind};

/// Rules and fallback tag for one policy section.
#[derive(Clone, Default, Deserialize)]
pub struct RuleSection {
    #[serde(rename = "final")]
    final_tag: Option<String>,
    rules: Option<Vec<RuleInput>>,
}

impl RuleSection {
    /// Returns the configured fallback tag, when nonempty.
    pub fn final_tag(&self) -> Option<&str> {
        self.final_tag.as_deref().filter(|tag| !tag.is_empty())
    }

    pub(super) fn rules(&self) -> &[RuleInput] {
        self.rules.as_deref().unwrap_or_default()
    }
}

/// Rule-set declarations shared by routing and DNS.
#[derive(Clone, Default, Deserialize)]
pub struct RuleSetOptions {
    rule_set: Option<Vec<super::rule_set::RuleSetConfig>>,
}

impl RuleSetOptions {
    pub(super) fn definitions(&self) -> &[super::rule_set::RuleSetConfig] {
        self.rule_set.as_deref().unwrap_or_default()
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum Code<N> {
    Number(N),
    Name(String),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum Binding {
    Enabled(bool),
    Named(String),
}

pub(super) type Interfaces = BTreeMap<String, Option<List<String>>>;

macro_rules! rule_conditions {
    ($($field:ident: $ty:ty),* $(,)?) => {
        #[derive(Clone, Default, Deserialize)]
        pub(super) struct Conditions {
            $(pub(super) $field: Option<$ty>,)*
        }

        impl Conditions {
            pub(super) fn keys(&self) -> impl Iterator<Item = &'static str> {
                [$(self.$field.as_ref().map(|_| stringify!($field)),)*].into_iter().flatten()
            }
        }
    };
}

rule_conditions! {
    inbound: List<String>,
    protocol: List<String>,
    auth_user: List<String>,
    domain: List<String>,
    domain_suffix: List<String>,
    domain_keyword: List<String>,
    domain_regex: List<String>,
    network: List<String>,
    ip_cidr: List<String>,
    source_ip_cidr: List<String>,
    port: List<u16>,
    source_port: List<u16>,
    port_range: List<String>,
    source_port_range: List<String>,
    query_type: List<Code<u16>>,
    client: List<String>,
    process_name: List<String>,
    process_path: List<String>,
    process_path_regex: List<String>,
    package_name: List<String>,
    package_name_regex: List<String>,
    user: List<String>,
    user_id: List<i32>,
    wifi_ssid: List<String>,
    wifi_bssid: List<String>,
    source_hostname: List<String>,
    source_mac_address: List<String>,
    clash_mode: List<String>,
    preferred_by: List<String>,
    network_type: List<String>,
    ip_version: i64,
    interface_address: Interfaces,
    network_interface_address: Interfaces,
    default_interface_address: List<String>,
    query_client_subnet: List<String>,
    source_ip_is_private: bool,
    ip_is_private: bool,
    ip_accept_any: bool,
    network_is_expensive: bool,
    network_is_constrained: bool,
    query_dnssec: bool,
    match_response: Binding,
    response_rcode: Code<i64>,
    response_answer: List<String>,
    response_ns: List<String>,
    response_extra: List<String>,
    rule_set: List<String>,
    rule_set_ip_cidr_match_source: bool,
    rule_set_ip_cidr_accept_empty: bool,
}

#[derive(Clone, Default, Deserialize)]
pub(super) struct RuleInput {
    #[serde(rename = "type")]
    pub(super) shape: Option<String>,
    pub(super) invert: Option<bool>,
    pub(super) mode: Option<String>,
    pub(super) rules: Option<Vec<Self>>,
    pub(super) action: Option<String>,
    #[serde(flatten)]
    pub(super) conditions: Conditions,
    #[serde(flatten)]
    pub(super) options: ActionParameters,
    #[serde(flatten)]
    pub(super) unknown: BTreeMap<String, IgnoredAny>,
    #[serde(skip)]
    pub(super) adguard: Option<usize>,
}

impl RuleInput {
    pub(super) fn is_logical(&self) -> Result<bool, String> {
        match self.shape.as_deref().unwrap_or_default() {
            "" | "default" => Ok(false),
            "logical" => Ok(true),
            name => Err(format!("unsupported rule type {name:?}")),
        }
    }

    pub(super) fn body_keys<'a>(
        &'a self,
        kind: Option<RuleKind>,
        action: Option<super::ActionKind>,
    ) -> Vec<&'a str> {
        let mut keys: Vec<&'a str> = self
            .conditions
            .keys()
            .map(|key| -> &'a str { key })
            .collect();
        keys.extend(self.unknown.keys().map(String::as_str));
        keys.extend(
            self.options
                .keys()
                .map(|key| -> &'a str { key })
                .filter(|key| {
                    !kind
                        .zip(action)
                        .is_some_and(|(kind, action)| action.accepts_parameter(kind, key))
                }),
        );
        if self.action.is_some() && action.is_none() {
            keys.push("action");
        }
        keys
    }
}
