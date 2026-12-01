use std::{borrow::Cow, collections::HashMap, sync::Arc};

use serde_json::{Map, Value};

use super::srs::AdGuard;
use super::{CompileError, Config, Matcher, object, optional_rules, section_field, string};

#[derive(Clone, Copy, Debug)]
pub enum RuleSetSource<'a> {
    Json(&'a str),
    Srs(&'a [u8]),
}

#[derive(Default)]
struct LoadedSet<'a> {
    values: Cow<'a, [Value]>,
    adguard: Vec<Arc<AdGuard>>,
}

#[derive(Default)]
pub(super) struct RuleSets<'a> {
    definitions: HashMap<&'a str, (usize, &'a Map<String, Value>)>,
    compiled: HashMap<&'a str, Arc<[Matcher]>>,
    sources: &'a [(&'a str, RuleSetSource<'a>)],
}

impl<'a> RuleSets<'a> {
    pub(super) fn from_config(
        config: &'a Config,
        sources: &'a [(&'a str, RuleSetSource<'a>)],
    ) -> Result<Self, CompileError> {
        let definitions = section_field(config.document(), "route")
            .and_then(Value::as_object)
            .and_then(|route| section_field(route, "rule_set"));
        let definitions = optional_rules(definitions)
            .map_err(|error| CompileError::new("route.rule_set", error))?;
        let mut result = Self {
            sources,
            ..Self::default()
        };
        for (index, value) in definitions.iter().enumerate() {
            let path = format!("route.rule_set[{index}]");
            let fields = object(value).map_err(|error| CompileError::new(&path, error))?;
            let tags = tags(fields.get("tag")).map_err(|error| CompileError::new(&path, error))?;
            let kind = string(fields, "type").map_err(|error| CompileError::new(&path, error))?;
            if tags.is_empty() || tags.iter().any(|tag| tag.is_empty()) {
                return Err(CompileError::new(path, "missing rule-set tag"));
            }
            if tags.len() > 1 && matches!(kind, None | Some("" | "inline")) {
                return Err(CompileError::new(
                    path,
                    "inline rule-set does not support multiple tags",
                ));
            }
            for tag in tags {
                if result.definitions.insert(tag, (index, fields)).is_some() {
                    return Err(CompileError::new(
                        &path,
                        format!("duplicate rule-set tag {tag:?}"),
                    ));
                }
            }
        }
        Ok(result)
    }

    pub(super) fn resolve(
        &mut self,
        tag: &str,
        reference: &str,
    ) -> Result<Arc<[Matcher]>, CompileError> {
        if let Some(compiled) = self.compiled.get(tag) {
            return Ok(Arc::clone(compiled));
        }
        let Some((&tag, &(index, fields))) = self.definitions.get_key_value(tag) else {
            return Err(CompileError::new(
                reference,
                format!("rule-set {tag:?} not found"),
            ));
        };
        let path = format!("route.rule_set[{index}]");
        let loaded = self
            .values(tag, fields)
            .map_err(|error| CompileError::new(&path, error))?;
        let compiled: Arc<[Matcher]> = loaded
            .values
            .iter()
            .enumerate()
            .map(|(index, value)| {
                let path = format!("{path}.rules[{index}]");
                let fields = object(value).map_err(|error| CompileError::new(&path, error))?;
                Matcher::compile(fields, None, None, &path, self, &loaded.adguard)
            })
            .collect::<Result<Vec<_>, _>>()?
            .into();
        self.compiled.insert(tag, Arc::clone(&compiled));
        Ok(compiled)
    }

    fn values(&self, tag: &str, fields: &'a Map<String, Value>) -> Result<LoadedSet<'a>, String> {
        let kind = string(fields, "type")?.unwrap_or_default();
        let locator = match kind {
            "" | "inline" => {
                let values = optional_rules(fields.get("rules"))?;
                return if values.is_empty() {
                    Err("empty inline rule-set".into())
                } else {
                    Ok(LoadedSet {
                        values: Cow::Borrowed(values),
                        ..Default::default()
                    })
                };
            }
            "local" => "path",
            "remote" => "url",
            _ => return Err(format!("unsupported rule-set type {kind:?}")),
        };
        let path = string(fields, locator)?.ok_or_else(|| format!("missing rule-set {locator}"))?;
        let format = string(fields, "format")?
            .filter(|format| !format.is_empty())
            .or_else(|| guess_format(path))
            .ok_or("missing rule-set format")?;
        let source = self
            .sources
            .iter()
            .find(|(name, _)| *name == tag)
            .map(|(_, source)| *source)
            .ok_or_else(|| format!("no content supplied for rule-set {tag:?}"))?;
        let values = match (format, source) {
            ("source", RuleSetSource::Json(source)) => {
                let config = Config::parse(source).map_err(|error| error.to_string())?;
                let version = section_field(config.document(), "version").and_then(Value::as_u64);
                if !matches!(version, Some(1..=5)) {
                    return Err("expected rule-set JSON version 1 through 5".into());
                }
                optional_rules(section_field(config.document(), "rules"))?.to_vec()
            }
            ("binary", RuleSetSource::Srs(data)) => {
                let decoded = super::srs::decode(data)?;
                return Ok(LoadedSet {
                    values: Cow::Owned(decoded.rules),
                    adguard: decoded.adguard,
                });
            }
            _ => {
                return Err(format!(
                    "supplied rule-set content does not match format {format:?}"
                ));
            }
        };
        Ok(LoadedSet {
            values: Cow::Owned(values),
            ..Default::default()
        })
    }
}

fn guess_format(locator: &str) -> Option<&'static str> {
    let locator = locator.split(['?', '#']).next()?;
    if locator.ends_with(".json") {
        Some("source")
    } else if locator.ends_with(".srs") {
        Some("binary")
    } else {
        None
    }
}

pub(super) fn tags(value: Option<&Value>) -> Result<Vec<&str>, String> {
    fn text(value: &Value) -> Result<&str, String> {
        value.as_str().ok_or_else(|| "expected a string tag".into())
    }
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) => values.iter().map(text).collect(),
        Some(value) => text(value).map(|value| vec![value]),
    }
}
