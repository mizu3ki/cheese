use std::net::IpAddr;

use ipnet::IpNet;
use regex::{Regex, RegexBuilder};

use super::{
    MatchContext, RuleKind,
    matcher::prefix,
    options::{Interfaces, List, RuleInput},
};

/// Platform-supplied process and user metadata for rule predicates.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessMetadata<'a> {
    /// Path to the process executable.
    pub path: Option<&'a str>,
    /// Basename as interpreted by the platform supplying the process metadata.
    pub name: Option<&'a str>,
    /// Application package names associated with the process.
    pub package_names: &'a [&'a str],
    /// Name of the operating-system user running the process.
    pub user: Option<&'a str>,
    /// Numeric operating-system user identifier.
    pub user_id: Option<i32>,
    /// Whether the process metadata comes from Android.
    pub android: bool,
}

/// Interface category used by network-type predicates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterfaceKind {
    /// Wi-Fi interface.
    Wifi,
    /// Cellular network interface.
    Cellular,
    /// Ethernet interface.
    Ethernet,
    /// An interface outside the recognized categories.
    Other,
}

impl InterfaceKind {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "wifi" => Ok(Self::Wifi),
            "cellular" => Ok(Self::Cellular),
            "ethernet" => Ok(Self::Ethernet),
            "other" => Ok(Self::Other),
            _ => Err(format!("unknown interface type {value:?}")),
        }
    }
}

/// Metadata for one network interface on the host.
#[derive(Clone, Copy, Debug)]
pub struct Interface<'a> {
    /// Platform interface name.
    pub name: &'a str,
    /// Network category of the interface.
    pub kind: InterfaceKind,
    /// Addresses and their prefix lengths on the interface.
    pub addresses: &'a [IpNet],
    /// Whether the platform marks the interface as expensive.
    pub expensive: bool,
    /// Whether the platform marks the interface as constrained.
    pub constrained: bool,
    /// Whether the interface belongs to the engine and should be excluded
    /// from interface-type address matching.
    pub owned_by_engine: bool,
}

/// Interface and Wi-Fi metadata supplied by the caller.
#[derive(Clone, Copy, Debug, Default)]
pub struct NetworkMetadata<'a> {
    /// Interface used by default, when known.
    pub default: Option<&'a Interface<'a>>,
    /// Available interfaces to inspect for address predicates.
    pub available: &'a [Interface<'a>],
    /// Service set identifier of the connected Wi-Fi network, if available.
    pub wifi_ssid: Option<&'a str>,
    /// Basic service set identifier of the connected Wi-Fi network, if available.
    pub wifi_bssid: Option<&'a str>,
}

#[derive(Debug)]
pub(super) enum MetadataPredicate {
    Text(TextMatch, Vec<String>),
    Regex(RegexField, Vec<Regex>),
    UserId(Vec<i32>),
    InterfaceType(Vec<InterfaceKind>),
    NamedInterfaces(Vec<(String, Vec<IpNet>)>),
    InterfaceTypes(Vec<(InterfaceKind, Vec<IpNet>)>),
    DefaultAddresses(Vec<IpNet>),
    Subnet(Vec<IpNet>),
    IpVersion { version: u8, dns: bool },
    Flag(Flag, bool),
}

/// Host metadata consulted by a compiled rule program.
#[derive(Clone, Copy, Debug, Default)]
pub struct PlatformNeeds {
    /// Inspect the source socket's process and account.
    pub process: bool,
    /// Inspect the neighbor table and DHCP leases.
    pub neighbor: bool,
    /// Inspect host interfaces and their networks.
    pub interfaces: bool,
    /// Read the current wireless network.
    pub wifi: bool,
}

impl MetadataPredicate {
    pub(super) fn needs(&self, needs: &mut PlatformNeeds) {
        match self {
            Self::Text(
                TextMatch::ProcessName
                | TextMatch::ProcessPath
                | TextMatch::PackageName
                | TextMatch::User,
                _,
            )
            | Self::Regex(RegexField::ProcessPath | RegexField::PackageName, _)
            | Self::UserId(_) => needs.process = true,
            Self::Text(TextMatch::SourceHostname | TextMatch::SourceMac, _) => {
                needs.neighbor = true
            }
            Self::Text(TextMatch::WifiSsid | TextMatch::WifiBssid, _) => needs.wifi = true,
            Self::InterfaceType(_)
            | Self::NamedInterfaces(_)
            | Self::InterfaceTypes(_)
            | Self::DefaultAddresses(_)
            | Self::Flag(Flag::Expensive | Flag::Constrained, _) => needs.interfaces = true,
            _ => {}
        }
    }
}

impl MetadataPredicate {
    pub(super) fn compile(
        key: &str,
        rule: &RuleInput,
        kind: Option<RuleKind>,
    ) -> Result<Option<Self>, String> {
        let fields = &rule.conditions;
        if let Some(field) = TextMatch::for_key(key, kind) {
            let values = field.values(rule);
            let values = if matches!(field, TextMatch::SourceMac) {
                values
                    .iter()
                    .map(|value| hardware_address(value))
                    .collect::<Result<_, _>>()?
            } else {
                values.to_vec()
            };
            return Ok(Some(Self::Text(field, values)));
        }
        if let Some(field) = RegexField::for_key(key) {
            let input = match field {
                RegexField::Domain => &fields.domain_regex,
                RegexField::ProcessPath => &fields.process_path_regex,
                RegexField::PackageName => &fields.package_name_regex,
            };
            let patterns = List::slice(input.as_ref())
                .iter()
                .map(|value| compile_regex(value))
                .collect::<Result<_, _>>()?;
            return Ok(Some(Self::Regex(field, patterns)));
        }
        if let Some(flag) = Flag::for_key(key, kind) {
            let enabled = match flag {
                Flag::SourcePrivate => fields.source_ip_is_private,
                Flag::DestinationPrivate => fields.ip_is_private,
                Flag::Expensive => fields.network_is_expensive,
                Flag::Constrained => fields.network_is_constrained,
                Flag::Dnssec => fields.query_dnssec,
            };
            return Ok(Some(Self::Flag(flag, enabled.unwrap_or_default())));
        }
        let prefixes = |input: &Option<List<String>>| {
            List::slice(input.as_ref())
                .iter()
                .map(|value| prefix(value))
                .collect::<Result<_, _>>()
        };
        Ok(Some(match key {
            "ip_version" if kind.is_some() => Self::IpVersion {
                version: ip_version(fields.ip_version.unwrap_or_default())?,
                dns: kind == Some(RuleKind::Dns),
            },
            "user_id" if kind.is_some() => {
                Self::UserId(List::slice(fields.user_id.as_ref()).to_vec())
            }
            "network_type" => Self::InterfaceType(
                List::slice(fields.network_type.as_ref())
                    .iter()
                    .map(|value| InterfaceKind::parse(value))
                    .collect::<Result<_, _>>()?,
            ),
            "interface_address" if kind.is_some() => {
                Self::NamedInterfaces(address_map(fields.interface_address.as_ref(), |key| {
                    Ok(key.to_owned())
                })?)
            }
            "network_interface_address" => Self::InterfaceTypes(address_map(
                fields.network_interface_address.as_ref(),
                InterfaceKind::parse,
            )?),
            "default_interface_address" => {
                Self::DefaultAddresses(prefixes(&fields.default_interface_address)?)
            }
            "query_client_subnet" if kind == Some(RuleKind::Dns) => {
                Self::Subnet(prefixes(&fields.query_client_subnet)?)
            }
            _ => return Ok(None),
        }))
    }

    pub(super) fn is_empty(&self) -> bool {
        match self {
            Self::Text(_, values) => values.is_empty(),
            Self::Regex(_, values) => values.is_empty(),
            Self::UserId(values) => values.is_empty(),
            Self::InterfaceType(values) => values.is_empty(),
            Self::NamedInterfaces(values) => values.is_empty(),
            Self::InterfaceTypes(values) => values.is_empty(),
            Self::DefaultAddresses(values) | Self::Subnet(values) => values.is_empty(),
            Self::Flag(_, enabled) => !enabled,
            Self::IpVersion { version, .. } => *version == 0,
        }
    }

    pub(super) fn matches(&self, context: &MatchContext<'_>, domain: Option<&str>) -> bool {
        let interfaces = &context.interfaces;
        match self {
            Self::Text(field, values) => field.matches(values, context),
            Self::Regex(field, patterns) => field.matches(patterns, context, domain),
            Self::UserId(values) => context
                .process
                .user_id
                .is_some_and(|id| id != -1 && values.contains(&id)),
            Self::InterfaceType(kinds) => interfaces
                .default
                .is_some_and(|interface| kinds.contains(&interface.kind)),
            Self::NamedInterfaces(items) => items.iter().all(|(name, expected)| {
                interfaces
                    .available
                    .iter()
                    .find(|interface| interface.name == name)
                    .is_some_and(|interface| overlaps_any(expected, interface.addresses))
            }),
            Self::InterfaceTypes(items) => items.iter().all(|(kind, expected)| {
                interfaces.available.iter().any(|interface| {
                    !interface.owned_by_engine
                        && interface.kind == *kind
                        && overlaps_any(expected, interface.addresses)
                })
            }),
            Self::DefaultAddresses(expected) => interfaces.default.is_some_and(|interface| {
                expected
                    .iter()
                    .all(|address| overlaps_any(std::slice::from_ref(address), interface.addresses))
            }),
            Self::Subnet(prefixes) => context.query_client_subnet.is_some_and(|subnet| {
                prefixes.iter().any(|prefix| {
                    prefix.prefix_len() <= subnet.prefix_len() && prefix.contains(&subnet.addr())
                })
            }),
            Self::IpVersion { version, dns } => {
                let query = if *dns {
                    context.dns_query_type.map(super::DnsQueryType::code)
                } else {
                    None
                };
                let metadata = match query {
                    Some(1) => Some(4),
                    Some(28) => Some(6),
                    _ => context.ip_version,
                };
                metadata == Some(*version)
                    || context
                        .destination_ip
                        .is_some_and(|ip| ip.is_ipv6() == (*version == 6))
            }
            Self::Flag(flag, _) => flag.matches(context),
        }
    }
}

#[derive(Debug)]
pub(super) enum TextMatch {
    Client,
    ProcessName,
    ProcessPath,
    PackageName,
    User,
    WifiSsid,
    WifiBssid,
    SourceHostname,
    SourceMac,
    ClashMode,
    PreferredBy,
    Outbound,
}

impl TextMatch {
    fn for_key(key: &str, kind: Option<RuleKind>) -> Option<Self> {
        Some(match key {
            "client" if kind == Some(RuleKind::Route) => Self::Client,
            "process_name" => Self::ProcessName,
            "process_path" => Self::ProcessPath,
            "package_name" => Self::PackageName,
            "wifi_ssid" => Self::WifiSsid,
            "wifi_bssid" => Self::WifiBssid,
            "user" if kind.is_some() => Self::User,
            "source_hostname" if kind.is_some() => Self::SourceHostname,
            "source_mac_address" if kind.is_some() => Self::SourceMac,
            "clash_mode" if kind.is_some() => Self::ClashMode,
            "preferred_by" if kind.is_some() => Self::PreferredBy,
            "outbound" if kind == Some(RuleKind::Dns) => Self::Outbound,
            _ => return None,
        })
    }

    fn values<'a>(&self, rule: &'a RuleInput) -> &'a [String] {
        let fields = &rule.conditions;
        let values = match self {
            Self::Client => &fields.client,
            Self::ProcessName => &fields.process_name,
            Self::ProcessPath => &fields.process_path,
            Self::PackageName => &fields.package_name,
            Self::User => &fields.user,
            Self::WifiSsid => &fields.wifi_ssid,
            Self::WifiBssid => &fields.wifi_bssid,
            Self::SourceHostname => &fields.source_hostname,
            Self::SourceMac => &fields.source_mac_address,
            Self::ClashMode => &fields.clash_mode,
            Self::PreferredBy => &fields.preferred_by,
            Self::Outbound => return rule.options.outbound_match(),
        };
        List::slice(values.as_ref())
    }

    fn matches(&self, values: &[String], context: &MatchContext<'_>) -> bool {
        let process = &context.process;
        let contains = |candidate: &str| values.iter().any(|value| value == candidate);
        let candidate = match self {
            Self::Client => context.client,
            Self::ProcessName => process.name.or_else(|| {
                process.path.filter(|path| !path.is_empty()).map(|path| {
                    path.trim_end_matches('/')
                        .rsplit('/')
                        .next()
                        .filter(|name| !name.is_empty())
                        .unwrap_or("/")
                })
            }),
            Self::ProcessPath => {
                return process
                    .path
                    .filter(|path| !path.is_empty())
                    .is_some_and(contains)
                    || process.android && process.package_names.iter().copied().any(contains);
            }
            Self::PackageName => return process.package_names.iter().copied().any(contains),
            Self::User => process.user.filter(|user| !user.is_empty()),
            Self::WifiSsid => Some(context.interfaces.wifi_ssid.unwrap_or_default()),
            Self::WifiBssid => Some(context.interfaces.wifi_bssid.unwrap_or_default()),
            Self::SourceHostname => context
                .source_hostname
                .filter(|hostname| !hostname.is_empty()),
            Self::SourceMac => context.source_mac_address,
            Self::ClashMode => {
                return context
                    .clash_mode
                    .is_some_and(|mode| values.iter().any(|name| mode.eq_ignore_ascii_case(name)));
            }
            Self::PreferredBy => return context.preferred_by.iter().copied().any(contains),
            Self::Outbound if contains("any") => {
                return context
                    .outbound
                    .is_some_and(|outbound| !outbound.is_empty());
            }
            Self::Outbound => Some(context.outbound.unwrap_or_default()),
        };
        candidate.is_some_and(contains)
    }
}

#[derive(Debug)]
pub(super) enum RegexField {
    Domain,
    ProcessPath,
    PackageName,
}

impl RegexField {
    fn for_key(key: &str) -> Option<Self> {
        Some(match key {
            "domain_regex" => Self::Domain,
            "process_path_regex" => Self::ProcessPath,
            "package_name_regex" => Self::PackageName,
            _ => return None,
        })
    }

    fn matches(&self, regexes: &[Regex], context: &MatchContext<'_>, domain: Option<&str>) -> bool {
        let matches = |candidate: &str| regexes.iter().any(|regex| regex.is_match(candidate));
        match self {
            Self::Domain => domain.is_some_and(matches),
            Self::ProcessPath => context
                .process
                .path
                .filter(|path| !path.is_empty())
                .is_some_and(matches),
            Self::PackageName => context.process.package_names.iter().copied().any(matches),
        }
    }
}

#[derive(Debug)]
pub(super) enum Flag {
    SourcePrivate,
    DestinationPrivate,
    Expensive,
    Constrained,
    Dnssec,
}

impl Flag {
    fn for_key(key: &str, kind: Option<RuleKind>) -> Option<Self> {
        Some(match key {
            "source_ip_is_private" if kind.is_some() => Self::SourcePrivate,
            "ip_is_private" if kind == Some(RuleKind::Route) => Self::DestinationPrivate,
            "network_is_expensive" => Self::Expensive,
            "network_is_constrained" => Self::Constrained,
            "query_dnssec" if kind == Some(RuleKind::Dns) => Self::Dnssec,
            _ => return None,
        })
    }

    fn matches(&self, context: &MatchContext<'_>) -> bool {
        match self {
            Self::SourcePrivate => context.source_ip.is_some_and(is_private),
            Self::DestinationPrivate => context.destination_ip.map_or_else(
                || context.resolved_ips.iter().copied().any(is_private),
                is_private,
            ),
            Self::Expensive => context
                .interfaces
                .default
                .is_some_and(|interface| interface.expensive),
            Self::Constrained => context
                .interfaces
                .default
                .is_some_and(|interface| interface.constrained),
            Self::Dnssec => context.query_dnssec,
        }
    }
}

pub(super) fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_link_local()
                || ip.is_unspecified()
        }
        IpAddr::V6(ip) => {
            ip.is_unique_local()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
                || ip.is_unspecified()
        }
    }
}

fn ip_version(value: i64) -> Result<u8, String> {
    match value {
        4 => Ok(4),
        6 => Ok(6),
        value if value <= 0 => Ok(0),
        _ => Err("expected IP version 4 or 6".into()),
    }
}

fn address_map<K>(
    fields: Option<&Interfaces>,
    key: impl Fn(&str) -> Result<K, String>,
) -> Result<Vec<(K, Vec<IpNet>)>, String> {
    fields
        .into_iter()
        .flatten()
        .map(|(name, value)| {
            let prefixes = List::slice(value.as_ref())
                .iter()
                .map(|value| prefix(value))
                .collect::<Result<_, _>>()?;
            Ok((key(name)?, prefixes))
        })
        .collect()
}

fn overlaps_any(expected: &[IpNet], actual: &[IpNet]) -> bool {
    expected.iter().any(|expected| {
        actual.iter().any(|actual| {
            expected.contains(&actual.network()) || actual.contains(&expected.network())
        })
    })
}

fn hardware_address(value: &str) -> Result<String, String> {
    let separator = if value.contains(':') {
        ':'
    } else if value.contains('-') {
        '-'
    } else {
        '.'
    };
    let width = if separator == '.' { 4 } else { 2 };
    let groups: Vec<_> = value.split(separator).collect();
    if groups
        .iter()
        .any(|group| group.len() != width || !group.bytes().all(|byte| byte.is_ascii_hexdigit()))
        || !matches!(groups.len() * width / 2, 6 | 8 | 20)
    {
        return Err(format!("invalid hardware address {value:?}"));
    }
    let hex = groups.concat().to_ascii_lowercase();
    Ok((0..hex.len())
        .step_by(2)
        .map(|i| &hex[i..i + 2])
        .collect::<Vec<_>>()
        .join(":"))
}

fn compile_regex(expression: &str) -> Result<Regex, String> {
    let mut translated = String::new();
    let mut chars = expression.chars();
    let mut quoted = false;
    while let Some(character) = chars.next() {
        if character != '\\' || quoted {
            if quoted && character == '\\' && chars.as_str().starts_with('E') {
                chars.next();
                quoted = false;
            } else if quoted {
                translated.push_str(&regex::escape(&character.to_string()));
            } else {
                translated.push(character);
            }
            continue;
        }
        match chars.next() {
            Some('Q') => quoted = true,
            Some('w') => translated.push_str("[A-Za-z0-9_]"),
            Some('W') => translated.push_str("[^A-Za-z0-9_]"),
            Some('d') => translated.push_str("[0-9]"),
            Some('D') => translated.push_str("[^0-9]"),
            Some('s') => translated.push_str(r"[ \t\n\r\f]"),
            Some('S') => translated.push_str(r"[^ \t\n\r\f]"),
            Some('b') => translated.push_str(r"(?-u:\b)"),
            Some('B') => translated.push_str(r"(?-u:\B)"),
            Some(other) => {
                translated.push('\\');
                translated.push(other);
            }
            None => translated.push('\\'),
        }
    }
    RegexBuilder::new(&translated)
        .octal(true)
        .build()
        .map_err(|error| format!("{expression:?}: {error}"))
}
