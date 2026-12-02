use std::collections::BTreeMap;

pub(super) use cheese_rules::config_json::OneOrMany;
use serde::de::IgnoredAny;
use serde_json::{Map, Value};

use super::service::{DecodeResult, invalid};

pub(super) type Unsupported = BTreeMap<String, IgnoredAny>;

pub(super) fn reject_extra(fields: Unsupported, path: &str) -> DecodeResult<()> {
    if let Some((field, _)) = fields.into_iter().next() {
        return Err(invalid(format!("{path}.{field}: unsupported option")));
    }
    Ok(())
}

pub(super) fn present(text: Option<String>) -> Option<String> {
    text.filter(|text| !text.is_empty())
}

// Only configuration objects use Go's case-insensitive field lookup. The
// keys of rule conditions, rule-set declarations, HTTP headers, and ALPN
// selectors retain their original spelling.
pub(super) fn canonicalize_fields(document: Map<String, Value>) -> Value {
    canonicalize(Value::Object(document), "")
}

fn canonicalize(value: Value, field: &str) -> Value {
    match value {
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| canonicalize(item, field))
                .collect(),
        ),
        Value::Object(object) if field == "fallback_for_alpn" => Value::Object(
            object
                .into_iter()
                .map(|(key, value)| (key, canonicalize(value, "")))
                .collect(),
        ),
        Value::Object(object) if !matches!(field, "rules" | "rule_set" | "headers") => {
            Value::Object(
                object
                    .into_iter()
                    .map(|(key, value)| {
                        let key = key.to_ascii_lowercase();
                        let value = canonicalize(value, &key);
                        (key, value)
                    })
                    .collect(),
            )
        }
        value => value,
    }
}
