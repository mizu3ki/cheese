use std::{collections::HashSet, time::Duration};

use serde::Deserialize;

use super::{DecodeResult, OutboundKind, invalid};

/// Configured outbound members and connection handling shared by proxy groups.
#[derive(Clone, Debug)]
pub struct GroupConfig {
    /// Tags of candidate outbound members in preferred order.
    pub members: Vec<String>,
    /// Whether a changed selection also closes existing inbound flows using this group.
    pub interrupt_exist_connections: bool,
}

/// Periodic probing parameters for an automatic outbound group.
#[derive(Clone, Debug)]
pub struct UrlTestConfig {
    /// HTTP or HTTPS URL whose response headers are used to measure the delay.
    pub url: String,
    /// Delay between automatic probes.
    pub interval: Duration,
    /// How much slower the current member may be before switching.
    pub tolerance: u16,
    /// Time without traffic before automatic probes pause.
    pub idle_timeout: Duration,
}

#[derive(Deserialize)]
pub(super) struct SelectorInput {
    outbounds: Vec<String>,
    default: Option<String>,
    interrupt_exist_connections: Option<bool>,
}

impl SelectorInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<OutboundKind> {
        let group = build_group(self.outbounds, self.interrupt_exist_connections, path)?;
        let default = self.default.filter(|value| !value.is_empty());
        if let Some(tag) = &default
            && !group.members.contains(tag)
        {
            return Err(invalid(format!("{path}.default: member {tag:?} not found")));
        }
        Ok(OutboundKind::Selector { group, default })
    }
}

#[derive(Deserialize)]
pub(super) struct UrlTestInput {
    outbounds: Vec<String>,
    url: Option<String>,
    interval: Option<String>,
    tolerance: Option<u16>,
    idle_timeout: Option<String>,
    interrupt_exist_connections: Option<bool>,
}

impl UrlTestInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<OutboundKind> {
        let group = build_group(self.outbounds, self.interrupt_exist_connections, path)?;
        let interval = duration(
            self.interval.as_deref(),
            path,
            "interval",
            Duration::from_secs(180),
        )?;
        let idle_timeout = duration(
            self.idle_timeout.as_deref(),
            path,
            "idle_timeout",
            Duration::from_secs(1800),
        )?;
        if idle_timeout < interval {
            return Err(invalid(format!(
                "{path}.idle_timeout must be at least interval"
            )));
        }
        let url = self
            .url
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_owned());
        if !url::Url::parse(&url)
            .is_ok_and(|url| matches!(url.scheme(), "http" | "https") && url.host().is_some())
        {
            return Err(invalid(format!(
                "{path}.url: expected an HTTP or HTTPS URL"
            )));
        }
        Ok(OutboundKind::UrlTest {
            group,
            test: UrlTestConfig {
                url,
                interval,
                tolerance: self.tolerance.filter(|n| *n != 0).unwrap_or(50),
                idle_timeout,
            },
        })
    }
}

fn build_group(
    members: Vec<String>,
    interrupt: Option<bool>,
    path: &str,
) -> DecodeResult<GroupConfig> {
    let mut seen = HashSet::new();
    if members.is_empty()
        || members
            .iter()
            .any(|tag| tag.is_empty() || !seen.insert(tag))
    {
        return Err(invalid(format!(
            "{path}.outbounds: expected unique nonempty members"
        )));
    }
    Ok(GroupConfig {
        members,
        interrupt_exist_connections: interrupt.unwrap_or_default(),
    })
}

fn duration(
    value: Option<&str>,
    path: &str,
    field: &str,
    default: Duration,
) -> DecodeResult<Duration> {
    Ok(crate::config::dns::duration(value, &format!("{path}.{field}"))?.unwrap_or(default))
}
