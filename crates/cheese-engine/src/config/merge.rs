use std::{
    error::Error,
    fmt,
    path::{Path, PathBuf},
};

use serde_json::{Map, Value};

use super::Config;
use super::service::ServiceConfigError;

/// Failure to combine configuration documents in path order.
#[derive(Debug)]
pub enum MergeError {
    /// The caller supplied no configuration documents.
    NoInputs,
    /// An incoming value cannot merge into an existing object.
    ExpectedObject {
        /// Path used to identify the incoming document.
        source_path: PathBuf,
        /// JSON Pointer to the field that must be an object.
        pointer: String,
    },
    /// Serialization of the merged document failed.
    Serialize(serde_json::Error),
    /// The merged document does not match the configuration schema.
    InvalidConfig(ServiceConfigError),
}

impl fmt::Display for MergeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(error) => error.fmt(formatter),
            Self::NoInputs => formatter.write_str("no configuration documents to merge"),
            Self::ExpectedObject {
                source_path,
                pointer,
            } => write!(
                formatter,
                "expected an object at {pointer} in {} to merge into an existing object",
                source_path.display(),
            ),
            Self::Serialize(error) => write!(
                formatter,
                "could not serialize merged configuration: {error}"
            ),
        }
    }
}

impl Error for MergeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Serialize(error) => Some(error),
            Self::InvalidConfig(error) => Some(error),
            _ => None,
        }
    }
}

pub(super) fn merge<'a, P: AsRef<Path>>(
    configs: impl IntoIterator<Item = (P, &'a Map<String, Value>)>,
) -> Result<Config, MergeError> {
    let mut configs: Vec<_> = configs.into_iter().collect();
    // Compare the original path spellings, as the CLI does before merging.
    configs
        .sort_by(|(left, _), (right, _)| left.as_ref().as_os_str().cmp(right.as_ref().as_os_str()));
    let mut configs = configs.into_iter();
    let (_, first) = configs.next().ok_or(MergeError::NoInputs)?;
    let mut document = first.clone();
    for (path, config) in configs {
        merge_object(&mut document, config).map_err(|keys| {
            let mut pointer = String::new();
            for key in keys.into_iter().rev() {
                pointer.push('/');
                pointer.push_str(&key.replace('~', "~0").replace('/', "~1"));
            }
            MergeError::ExpectedObject {
                source_path: path.as_ref().to_path_buf(),
                pointer,
            }
        })?;
        // Upstream serializes and decodes the accumulated object between inputs.
        omit_empty_fields(&mut document);
    }

    let mut source = serde_json::to_string_pretty(&document).map_err(MergeError::Serialize)?;
    source.push('\n');
    Config::from_document(source, document).map_err(MergeError::InvalidConfig)
}

fn merge_object<'a>(
    destination: &mut Map<String, Value>,
    source: &'a Map<String, Value>,
) -> Result<(), Vec<&'a str>> {
    for (key, value) in source {
        match destination.get_mut(key) {
            None => {
                destination.insert(key.clone(), value.clone());
            }
            Some(Value::Array(existing)) => match value {
                Value::Array(incoming) => existing.extend(incoming.iter().cloned()),
                other => existing.push(other.clone()),
            },
            Some(Value::Object(existing)) => {
                let Value::Object(incoming) = value else {
                    return Err(vec![key]);
                };
                merge_object(existing, incoming).map_err(|mut keys| {
                    keys.push(key);
                    keys
                })?;
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn omit_empty_fields(object: &mut Map<String, Value>) {
    object.retain(|_, value| !is_empty_container(value));
    for value in object.values_mut() {
        normalize_container(value);
    }
}

fn is_empty_container(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.values().all(is_empty_container),
        Value::Array(array) => array.iter().all(is_empty_container),
        _ => false,
    }
}

fn normalize_container(value: &mut Value) {
    match value {
        Value::Object(object) => omit_empty_fields(object),
        // Upstream decodes empty arrays as nil slices. Array slots are retained.
        Value::Array(array) if array.is_empty() => *value = Value::Null,
        Value::Array(array) => array.iter_mut().for_each(normalize_container),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn merges_in_path_order_and_generates_parseable_json() {
        let base = Config::parse(
            r#"{"log":{"level":"info"},"outbounds":[{"type":"direct","tag":"base"}]}"#,
        )
        .unwrap();
        let extra = Config::parse(
            r#"{"log":{"level":"debug","timestamp":true},"outbounds":[{"type":"direct","tag":"extra"}]}"#,
        )
        .unwrap();
        let empty = Config::parse("null").unwrap();

        let merged = Config::merge([
            ("20-extra.json", &extra),
            ("10-base.json", &base),
            ("15-empty.json", &empty),
        ])
        .unwrap();

        assert_eq!(
            merged.document()["log"],
            json!({"level":"info","timestamp":true})
        );
        assert_eq!(
            merged.document()["outbounds"],
            json!([{"type":"direct","tag":"base"},{"type":"direct","tag":"extra"}])
        );
        assert_eq!(
            Config::parse(merged.source()).unwrap().document(),
            merged.document()
        );
        assert_eq!(
            base.document()["outbounds"],
            json!([{"type":"direct","tag":"base"}])
        );
    }

    #[test]
    fn appends_non_arrays_and_keeps_earlier_scalar_and_null_values() {
        let first = Config::parse(r#"{"items":[1],"scalar":false,"empty":null}"#).unwrap();
        let second =
            Config::parse(r#"{"items":{"tag":"one"},"scalar":{"tag":"two"},"empty":true}"#)
                .unwrap();
        let third = Config::parse(r#"{"items":null}"#).unwrap();

        let merged = Config::merge([("1", &first), ("2", &second), ("3", &third)]).unwrap();

        assert_eq!(merged.document()["items"], json!([1, {"tag":"one"}, null]));
        assert_eq!(merged.document()["scalar"], json!(false));
        assert_eq!(merged.document()["empty"], Value::Null);
    }

    #[test]
    fn reports_the_file_and_field_when_an_object_conflicts() {
        let first = Config::parse(r#"{"outer":{"~/key":{}}}"#).unwrap();
        let second = Config::parse(r#"{"outer":{"~/key":null}}"#).unwrap();

        assert!(matches!(
            Config::merge([("first.json", &first), ("second.json", &second)]),
            Err(MergeError::ExpectedObject { source_path, pointer })
                if source_path == Path::new("second.json") && pointer == "/outer/~0~1key"
        ));
    }

    #[test]
    fn rejects_an_empty_input_list() {
        assert!(matches!(
            Config::merge(std::iter::empty::<(&str, &Config)>()),
            Err(MergeError::NoInputs)
        ));
    }

    #[test]
    fn omits_empty_fields_between_inputs_and_preserves_object_order() {
        let first = Config::parse(r#"{"z":{},"b":[[],{"empty":[]},"kept"],"a":true}"#).unwrap();
        let second = Config::parse(r#"{"c":[{}]}"#).unwrap();
        let third = Config::parse(r#"{"z":"now scalar","c":"also scalar"}"#).unwrap();

        let merged = Config::merge([("1", &first), ("2", &second), ("3", &third)]).unwrap();

        assert_eq!(merged.document()["b"], json!([null, {}, "kept"]));
        assert_eq!(merged.document()["z"], "now scalar");
        assert_eq!(merged.document()["c"], "also scalar");
        assert_eq!(
            merged
                .document()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["b", "a", "z", "c"],
        );
    }
}
