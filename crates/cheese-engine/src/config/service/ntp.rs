use std::time::Duration;

use crate::config::input::{Unsupported, present, reject_extra};
use cheese_transport::tcp::Destination;
use serde::Deserialize;

use super::{DecodeResult, DomainResolverConfig, ResolverInput, ServerInput, invalid, resolver};

const DEFAULT_INTERVAL: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, Debug)]
pub(crate) struct NtpConfig {
    pub server: Destination,
    pub interval: Duration,
    pub detour: Option<String>,
    pub resolver: Option<DomainResolverConfig>,
}

#[derive(Deserialize)]
pub(in crate::config) struct NtpInput {
    enabled: Option<bool>,
    #[serde(flatten)]
    server: ServerInput,
    interval: Option<String>,
    detour: Option<String>,
    domain_resolver: Option<ResolverInput>,
    write_to_system: Option<bool>,
    #[serde(flatten)]
    extra: Unsupported,
}

impl NtpInput {
    pub(in crate::config) fn build(self) -> DecodeResult<Option<NtpConfig>> {
        if !self.enabled.unwrap_or_default() {
            return Ok(None);
        }
        reject_extra(self.extra, "ntp")?;
        if self.write_to_system.unwrap_or_default() {
            return Err(invalid("ntp.write_to_system: unsupported option"));
        }
        let interval = parse_interval(self.interval.as_deref().unwrap_or_default())
            .ok_or_else(|| invalid("ntp.interval: expected a nonnegative duration such as 30m"))?;
        Ok(Some(NtpConfig {
            server: self.server.destination("ntp", Some(123))?,
            interval,
            detour: present(self.detour),
            resolver: resolver(self.domain_resolver, "ntp.domain_resolver")?,
        }))
    }
}

fn parse_interval(value: &str) -> Option<Duration> {
    let duration = if matches!(value, "" | "+") {
        Duration::ZERO
    } else {
        crate::config::parse_duration(value)?
    };
    Some(if duration.is_zero() {
        DEFAULT_INTERVAL
    } else {
        duration
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_compound_intervals_and_ntp_defaults() {
        let config = crate::config::Config::parse(
            r#"{"ntp":{"enabled":true,"server":"127.0.0.1","interval":"1m2.5s"}}"#,
        )
        .unwrap();
        let ntp = config.ntp().unwrap();
        assert_eq!(
            ntp.server,
            Destination::Ip("127.0.0.1:123".parse().unwrap())
        );
        assert_eq!(ntp.interval, Duration::from_millis(62_500));
        assert_eq!(parse_interval("0s"), Some(DEFAULT_INTERVAL));
        assert_eq!(parse_interval("-1m"), None);
        assert_eq!(parse_interval("1m2"), None);
    }
}
