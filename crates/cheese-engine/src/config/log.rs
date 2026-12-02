use std::{error::Error, fmt, path::PathBuf};

use serde::Deserialize;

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
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Emit trace events and above. This is the default.
    #[default]
    #[serde(alias = "")]
    Trace,
    /// Emit debug events and above.
    Debug,
    /// Emit informational events and above.
    Info,
    /// Emit warnings and errors.
    #[serde(alias = "warning")]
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

#[derive(Default, Deserialize)]
pub(super) struct LogInput {
    disabled: Option<bool>,
    level: Option<LogLevel>,
    output: Option<String>,
    timestamp: Option<bool>,
}

impl From<LogInput> for LogConfig {
    fn from(input: LogInput) -> Self {
        Self {
            disabled: input.disabled.unwrap_or_default(),
            level: input.level.unwrap_or_default(),
            output: match input.output.as_deref() {
                None | Some("" | "stderr") => LogOutput::Stderr,
                Some("stdout") => LogOutput::Stdout,
                Some(path) => LogOutput::File(path.into()),
            },
            timestamp: input.timestamp.unwrap_or_default(),
        }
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
        let base = Config::parse(r#"{"log":{"LEVEL":"warning","output":"cheese.log"}}"#).unwrap();
        let extra = Config::parse(r#"{"log":{"timestamp":true}}"#).unwrap();
        let config = Config::merge([("a.json", &base), ("b.json", &extra)]).unwrap();
        assert_eq!(
            config.log_config().unwrap(),
            LogConfig {
                level: LogLevel::Warn,
                output: LogOutput::File("cheese.log".into()),
                timestamp: true,
                ..LogConfig::default()
            }
        );
    }

    #[test]
    fn decodes_defaults_and_reports_invalid_fields_during_load() {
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
        let error = Config::parse(r#"{"log":{"disabled":"true"}}"#).unwrap_err();
        assert!(error.to_string().contains("log.disabled"));
        assert!(error.to_string().contains("expected a boolean"));
    }
}
