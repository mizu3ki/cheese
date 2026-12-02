//! JSON syntax shared by sing-box configuration and source rule sets.

mod syntax;

use std::{error::Error, fmt};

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

/// Error parsing a sing-box JSON configuration or source rule set.
#[derive(Debug)]
pub enum ParseError {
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
            Self::UnterminatedBlockComment { .. } => None,
        }
    }
}
