use std::{error::Error, fmt, path::PathBuf};

use serde_json::Value;

use super::section_field;

/// Settings for the engine's optional text logging dispatcher.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LogConfig {
    /// Disables logging regardless of level and output.
    pub disabled: bool,
    /// Minimum severity to emit.
    pub level: LogLevel,
    /// Destination for formatted log events.
    pub output: LogOutput,
    /// Includes a timestamp on each emitted event.
    pub timestamp: bool,
}

/// Severity threshold for formatted tracing events.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LogLevel {
    /// Emit trace events and above. This is the default.
    #[default]
    Trace,
    /// Emit debug events and above.
    Debug,
    /// Emit informational events and above.
    Info,
    /// Emit warnings and errors.
    Warn,
    /// Emit errors only.
    Error,
    /// Accepts the configured fatal threshold. The tracing dispatcher has no
    /// matching level and emits no events.
    Fatal,
    /// Accepts the configured panic threshold. The tracing dispatcher has no
    /// matching level and emits no events.
    Panic,
}

/// Destination for plain-text log output.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum LogOutput {
    /// Write to the process's standard error stream. This is the default.
    #[default]
    Stderr,
    /// Write to the process's standard output stream.
    Stdout,
    /// Append to a file at the specified path, creating it if needed.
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

/// Error decoding a field of the log configuration.
#[derive(Debug, Eq, PartialEq)]
pub enum LogConfigError {
    /// A log field or section has the wrong JSON type.
    ExpectedType {
        /// Configuration path of the invalid value.
        path: &'static str,
        /// Description of the expected type.
        expected: &'static str,
    },
    /// The supplied threshold name is unsupported.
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
