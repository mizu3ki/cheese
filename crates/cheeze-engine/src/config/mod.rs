//! Reading sing-box configuration documents.
//!
//! This entry point parses the document syntax. Field decoding and engine
//! validation are separate steps that can build on this representation.

mod log;
mod merge;
mod service;
mod syntax;

use std::{error::Error, fmt, path::Path};

pub use log::{LogConfig, LogConfigError, LogLevel, LogOutput};
pub use merge::MergeError;
use serde_json::{Map, Value};
pub use service::{
    InboundConfig, InboundKind, InboundTlsConfig, OutboundConfig, OutboundKind, OutboundTlsConfig,
    ServiceConfig, ServiceConfigError, Socks5Network,
};
pub(crate) use service::{decode_outbounds, route_final};

/// A configuration object and its original text, including comments.
#[derive(Debug)]
pub struct Config {
    source: String,
    document: Map<String, Value>,
}

impl Config {
    /// Parses a JSON object with sing-box comments and trailing commas.
    /// A top-level JSON null is treated as an empty configuration.
    pub fn parse(source: impl Into<String>) -> Result<Self, ParseError> {
        let source = source.into();
        let json = syntax::normalize(&source)?;
        let document = serde_json::from_slice::<Option<_>>(&json)
            .map_err(ParseError::Json)?
            .unwrap_or_default();
        Ok(Self { source, document })
    }

    /// Merges parsed configurations in lexical order of their supplied paths.
    ///
    /// Earlier scalar values win, objects merge recursively, and arrays append
    /// later values. The result has a newly generated, pretty-printed JSON source.
    pub fn merge<'a, P: AsRef<Path>>(
        configs: impl IntoIterator<Item = (P, &'a Self)>,
    ) -> Result<Self, MergeError> {
        merge::merge(configs)
    }

    /// Returns the input text verbatim for parsed configurations, or the
    /// generated JSON for merged configurations.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Returns the parsed object, including any fields unknown to this crate.
    pub fn document(&self) -> &Map<String, Value> {
        &self.document
    }

    /// Decodes the log section when a host is ready to configure logging.
    pub fn log_config(&self) -> Result<LogConfig, LogConfigError> {
        LogConfig::decode(section_field(&self.document, "log"))
    }

    /// Decodes the settings used to construct the TCP service.
    /// Outbound detour tags are resolved separately when the service is built.
    pub fn service_config(&self) -> Result<ServiceConfig, ServiceConfigError> {
        ServiceConfig::decode(&self.document)
    }
}

// Top-level and section structs are decoded by Go's case-insensitive field lookup.
pub(crate) fn section_field<'a>(fields: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    fields
        .iter()
        .rev()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

#[derive(Debug)]
pub enum ParseError {
    Json(serde_json::Error),
    UnterminatedBlockComment { line: usize, column: usize },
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_sing_box_extensions_and_preserves_source() {
        let source = r###"# sing-box configuration
{
    "route": {
        "rules": [
            {"domain": "example.com",}, /* default match */
            {"domain": ["example.org",],}, // keep the array
        ],
    },
    "unknown": "https://example.org/#fragment /* text */ \"[,]\",",
}
"###;
        let config = Config::parse(source).unwrap();

        assert_eq!(config.source(), source);
        assert_eq!(
            config.document()["route"]["rules"],
            json!([{"domain": "example.com"}, {"domain": ["example.org"]}]),
        );
        assert_eq!(
            config.document()["unknown"],
            json!(r#"https://example.org/#fragment /* text */ "[,]","#),
        );
    }

    #[test]
    fn rejects_malformed_json_and_other_root_values() {
        for source in [
            "{,}",
            r#"{"x":[,]}"#,
            r#"{"x":[1,,]}"#,
            r#"{"x":,}"#,
            r#"{"x":tr/**/ue}"#,
            r#"{"x":"\uD80X"}"#,
            "[]",
            "true",
            "42",
            r#""text""#,
            "null {}",
        ] {
            assert!(Config::parse(source).is_err(), "accepted {source}");
        }
    }

    #[test]
    fn reads_top_level_null_as_an_empty_configuration() {
        let source = "# empty\nnull";
        let config = Config::parse(source).unwrap();

        assert!(config.document().is_empty());
        assert_eq!(config.source(), source);
    }

    #[test]
    fn replaces_only_unpaired_surrogates() {
        let source = r#"{"\uD800":"\uDC00", "pair":"\uD83D\uDe00", "mixed":"\uD800\uD83D\uDE00", "literal":"\\uD800"}"#;
        let config = Config::parse(source).unwrap();

        assert_eq!(config.source(), source);
        assert_eq!(config.document()["�"], json!("�"));
        assert_eq!(config.document()["pair"], json!("😀"));
        assert_eq!(config.document()["mixed"], json!("�😀"));
        assert_eq!(config.document()["literal"], json!(r"\uD800"));
    }

    #[test]
    fn accepts_well_formed_documents_with_unvalidated_fields() {
        for source in [
            r#"{"unknown":true}"#,
            r#"{"outbounds":[{"type":"unknown"}]}"#,
            r#"{"outbounds":[{"type":"direct","tag":"dup"},{"type":"direct","tag":"dup"}]}"#,
            r#"{"dns":{"servers":[{"tag":"local","address":"local"}]}}"#,
            r#"{"route":{"rules":[{"type":"logical","mode":"and","rules":[{"outbound":"direct"}]}]}}"#,
            r#"{"log":{"disabled":"true"}}"#,
        ] {
            assert!(Config::parse(source).is_ok(), "rejected {source}");
        }
    }

    #[test]
    fn reports_errors_at_original_positions() {
        let ParseError::Json(error) = Config::parse("{\n/* 中文 */ \"x\": @\n}").unwrap_err()
        else {
            panic!("expected a JSON error");
        };
        assert_eq!((error.line(), error.column()), (2, 19));

        assert!(matches!(
            Config::parse("{\n  /*"),
            Err(ParseError::UnterminatedBlockComment { line: 2, column: 3 }),
        ));
    }
}
