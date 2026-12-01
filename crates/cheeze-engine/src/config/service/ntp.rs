use std::time::Duration;

use cheeze_transport::tcp::Destination;
use serde_json::{Map, Value};

use super::{
    DecodeResult, DomainResolverConfig, decode_domain_resolver, invalid, object, section_field,
    server_with_port, string, validate_fields,
};

const DEFAULT_INTERVAL: Duration = Duration::from_secs(30 * 60);

#[derive(Debug)]
pub(crate) struct NtpConfig {
    pub server: Destination,
    pub interval: Duration,
    pub detour: Option<String>,
    pub resolver: Option<DomainResolverConfig>,
}

impl NtpConfig {
    pub fn decode(document: &Map<String, Value>) -> DecodeResult<Option<Self>> {
        let Some(value) = section_field(document, "ntp").filter(|value| !value.is_null()) else {
            return Ok(None);
        };
        let fields = object(value, "ntp")?;
        if !flag(fields, "enabled")? {
            return Ok(None);
        }
        validate_fields(
            fields,
            "ntp",
            &[
                "enabled",
                "server",
                "server_port",
                "interval",
                "detour",
                "domain_resolver",
                "write_to_system",
            ],
        )?;
        if flag(fields, "write_to_system")? {
            return Err(invalid("ntp.write_to_system: unsupported option"));
        }
        let port = match section_field(fields, "server_port") {
            None | Some(Value::Null) => 123,
            Some(value) => value
                .as_u64()
                .and_then(|number| u16::try_from(number).ok())
                .ok_or_else(|| invalid("ntp.server_port: expected a port"))?,
        };
        let server = server_with_port(fields, "ntp", Some(if port == 0 { 123 } else { port }))?;
        let interval = match text(fields, "interval")? {
            None | Some("") => DEFAULT_INTERVAL,
            Some(value) => parse_interval(value).ok_or_else(|| {
                invalid("ntp.interval: expected a nonnegative duration such as 30m")
            })?,
        };
        Ok(Some(Self {
            server,
            interval,
            detour: text(fields, "detour")?
                .filter(|tag| !tag.is_empty())
                .map(str::to_owned),
            resolver: decode_domain_resolver(fields, "ntp")?,
        }))
    }
}

fn flag(fields: &Map<String, Value>, key: &str) -> DecodeResult<bool> {
    match section_field(fields, key) {
        None | Some(Value::Null) => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| invalid(format!("ntp.{key}: expected a boolean"))),
    }
}

fn text<'a>(fields: &'a Map<String, Value>, key: &str) -> DecodeResult<Option<&'a str>> {
    string(fields, key).map_err(|error| invalid(format!("ntp.{error}")))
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
        let ntp = NtpConfig::decode(config.document()).unwrap().unwrap();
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
