//! JSON syntax shared by sing-box configuration and source rule sets.

mod syntax;

use std::{error::Error, fmt};

use serde::Deserialize;
use serde_json::{Map, Value};

/// Parses JSON with comments and trailing commas. Top-level null is empty.
pub fn parse(source: impl AsRef<str>) -> Result<Map<String, Value>, ParseError> {
    let json = syntax::normalize(source.as_ref())?;
    Ok(serde_json::from_slice::<Option<_>>(&json)
        .map_err(ParseError::Json)?
        .unwrap_or_default())
}

/// Looks up a field by its ASCII case-insensitive name, as sing-box does for
/// top-level and section settings. The last matching key takes precedence.
pub fn section_field<'a>(fields: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    fields
        .iter()
        .rev()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

/// A JSON field that accepts one value or an array of values.
#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    /// A single value.
    One(T),
    /// Values in input order.
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    /// Borrows the values. An absent field contains no values.
    pub fn slice(input: Option<&Self>) -> &[T] {
        match input {
            None => &[],
            Some(Self::One(value)) => std::slice::from_ref(value),
            Some(Self::Many(values)) => values,
        }
    }

    /// Consumes the values. An absent field produces an empty vector.
    pub fn into_vec(input: Option<Self>) -> Vec<T> {
        match input {
            None => Vec::new(),
            Some(Self::One(value)) => vec![value],
            Some(Self::Many(values)) => values,
        }
    }
}

/// Applies ASCII-insensitive field names to a single configuration section.
pub(crate) fn canonicalize_section(fields: Map<String, Value>) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_ascii_lowercase(), value))
            .collect(),
    )
}

/// Error parsing a sing-box JSON configuration or source rule set.
#[derive(Debug)]
pub enum ParseError {
    /// The JSON object does not match the typed configuration schema.
    Config(String),
    /// Invalid JSON or a top-level value other than an object or null.
    Json(serde_json::Error),
    /// An opening block comment delimiter had no matching closing delimiter.
    UnterminatedBlockComment {
        /// One-based line of the opening delimiter.
        line: usize,
        /// One-based byte column of the opening delimiter.
        column: usize,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => error.fmt(formatter),
            Self::Config(message) => formatter.write_str(message),
            Self::UnterminatedBlockComment { line, column } => {
                write!(
                    formatter,
                    "unterminated block comment at line {line} column {column}"
                )
            }
        }
    }
}

impl Error for ParseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            Self::Config(_) | Self::UnterminatedBlockComment { .. } => None,
        }
    }
}

/// Parses a nonnegative configuration duration such as `1m2s`.
pub fn parse_duration(value: &str) -> Option<std::time::Duration> {
    let mut rest = value.strip_prefix('+').unwrap_or(value);
    if rest == "0" {
        return Some(std::time::Duration::ZERO);
    }
    if rest.is_empty() {
        return None;
    }
    let mut seconds = 0.0;
    while !rest.is_empty() {
        let (amount, unit_and_rest) = rest.split_at(
            rest.find(|c: char| !c.is_ascii_digit() && c != '.')
                .unwrap_or(rest.len()),
        );
        let (unit, tail) = unit_and_rest.split_at(
            unit_and_rest
                .find(|c: char| c.is_ascii_digit() || c == '.')
                .unwrap_or(unit_and_rest.len()),
        );
        let multiplier = match unit {
            "d" => 86_400.0,
            "h" => 3600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" => 1e-3,
            "us" | "µs" | "μs" => 1e-6,
            "ns" => 1e-9,
            _ => return None,
        };
        seconds += amount.parse::<f64>().ok()? * multiplier;
        rest = tail;
    }
    let duration = std::time::Duration::try_from_secs_f64(seconds).ok()?;
    if duration.as_nanos() > i64::MAX as u128 {
        return None;
    }
    Some(duration)
}
