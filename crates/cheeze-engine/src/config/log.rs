use std::{error::Error, fmt, path::PathBuf};

use serde_json::Value;

use super::section_field;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LogConfig {
    pub disabled: bool,
    pub level: LogLevel,
    pub output: LogOutput,
    pub timestamp: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LogLevel {
    #[default]
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
    Panic,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum LogOutput {
    #[default]
    Stderr,
    Stdout,
    File(PathBuf),
}

impl LogConfig {
    pub(super) fn decode(value: Option<&Value>) -> Result<Self, LogConfigError> {
        let fields = match value {
            None | Some(Value::Null) => return Ok(Self::default()),
            Some(Value::Object(fields)) => fields,
            _ => return Err(LogConfigError::expected("log", "an object")),
        };
        let get = |name| section_field(fields, name).filter(|value| !value.is_null());
        let boolean = |name, path| match get(name) {
            None => Ok(false),
            Some(value) => value
                .as_bool()
                .ok_or_else(|| LogConfigError::expected(path, "a boolean")),
        };
        let string = |name, path| match get(name) {
            None => Ok(""),
            Some(value) => value
                .as_str()
                .ok_or_else(|| LogConfigError::expected(path, "a string")),
        };
        let level = match string("level", "log.level")? {
            "" | "trace" => LogLevel::Trace,
            "debug" => LogLevel::Debug,
            "info" => LogLevel::Info,
            "warn" | "warning" => LogLevel::Warn,
            "error" => LogLevel::Error,
            "fatal" => LogLevel::Fatal,
            "panic" => LogLevel::Panic,
            name => return Err(LogConfigError::UnknownLevel(name.to_owned())),
        };
        let output = match string("output", "log.output")? {
            "" | "stderr" => LogOutput::Stderr,
            "stdout" => LogOutput::Stdout,
            path => LogOutput::File(path.into()),
        };
        Ok(Self {
            disabled: boolean("disabled", "log.disabled")?,
            level,
            output,
            timestamp: boolean("timestamp", "log.timestamp")?,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum LogConfigError {
    ExpectedType {
        path: &'static str,
        expected: &'static str,
    },
    UnknownLevel(String),
}

impl LogConfigError {
    fn expected(path: &'static str, expected: &'static str) -> Self {
        Self::ExpectedType { path, expected }
    }
}

impl fmt::Display for LogConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExpectedType { path, expected } => {
                write!(formatter, "{path}: expected {expected}")
            }
            Self::UnknownLevel(name) => write!(formatter, "log.level: unknown level {name:?}"),
        }
    }
}

impl Error for LogConfigError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn reads_log_settings_from_the_merged_config() {
        let base = Config::parse(r#"{"log":{"LEVEL":"warning","output":"cheeze.log"}}"#).unwrap();
        let extra = Config::parse(r#"{"log":{"timestamp":true}}"#).unwrap();
        let config = Config::merge([("a.json", &base), ("b.json", &extra)]).unwrap();
        assert_eq!(
            config.log_config().unwrap(),
            LogConfig {
                level: LogLevel::Warn,
                output: LogOutput::File("cheeze.log".into()),
                timestamp: true,
                ..LogConfig::default()
            }
        );
    }

    #[test]
    fn decodes_defaults_and_reports_invalid_fields_only_when_requested() {
        for source in [
            "{}",
            r#"{"LOG":null}"#,
            r#"{"log":{"level":"","output":null}}"#,
        ] {
            assert_eq!(
                Config::parse(source).unwrap().log_config().unwrap(),
                LogConfig::default()
            );
        }
        let config = Config::parse(r#"{"log":{"disabled":"true"}}"#).unwrap();
        assert_eq!(
            config.log_config().unwrap_err().to_string(),
            "log.disabled: expected a boolean"
        );
    }
}
