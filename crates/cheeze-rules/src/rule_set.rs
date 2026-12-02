use std::{borrow::Cow, collections::HashMap, sync::Arc};

use serde_json::{Map, Value};

use crate::config_json::{self, section_field};

use super::options::{list, optional_rules};
use super::srs::AdGuard;
use super::{CompileError, Matcher, object, string};

/// Caller-provided contents of a local or remote rule set.
#[derive(Clone, Copy, Debug)]
pub enum RuleSetSource<'a> {
    /// Text in the sing-box source rule-set format.
    Json(&'a str),
    /// Bytes in the sing-box binary SRS rule-set format.
    Srs(&'a [u8]),
}

#[derive(Default)]
struct LoadedSet<'a> {
    values: Cow<'a, [Value]>,
    adguard: Vec<Arc<AdGuard>>,
}

#[derive(Clone, Copy)]
struct RuleSetConfig<'a> {
    kind: RuleSetKind<'a>,
    fields: &'a Map<String, Value>,
}

#[derive(Clone, Copy)]
enum RuleSetKind<'a> {
    Inline,
    Local,
    Remote,
    Unsupported(&'a str),
}

enum RuleSetContent<'a> {
    Inline(&'a [Value]),
    External(RuleSetFormat<'a>),
}

#[derive(Clone, Copy)]
enum RuleSetFormat<'a> {
    Source,
    Binary,
    Unsupported(&'a str),
}

impl<'a> RuleSetFormat<'a> {
    fn name(self) -> &'a str {
        match self {
            Self::Source => "source",
            Self::Binary => "binary",
            Self::Unsupported(name) => name,
        }
    }
}

impl<'a> RuleSetConfig<'a> {
    fn decode(value: &'a Value) -> Result<(Self, Vec<&'a str>), String> {
        let fields = object(value)?;
        let tags = tags(fields.get("tag"))?;
        let kind = match string(fields, "type")?.unwrap_or_default() {
            "" | "inline" => RuleSetKind::Inline,
            "local" => RuleSetKind::Local,
            "remote" => RuleSetKind::Remote,
            name => RuleSetKind::Unsupported(name),
        };
        if tags.is_empty() || tags.iter().any(|tag| tag.is_empty()) {
            return Err("missing rule-set tag".into());
        }
        if tags.len() > 1 && matches!(kind, RuleSetKind::Inline) {
            return Err("inline rule-set does not support multiple tags".into());
        }
        Ok((Self { kind, fields }, tags))
    }

    // A declaration's content is decoded when a rule references its tag.
    fn content(self) -> Result<RuleSetContent<'a>, String> {
        let locator = match self.kind {
            RuleSetKind::Inline => {
                let rules = optional_rules(self.fields.get("rules"))?;
                if rules.is_empty() {
                    return Err("empty inline rule-set".into());
                }
                return Ok(RuleSetContent::Inline(rules));
            }
            RuleSetKind::Local => "path",
            RuleSetKind::Remote => "url",
            RuleSetKind::Unsupported(name) => {
                return Err(format!("unsupported rule-set type {name:?}"));
            }
        };
        let path =
            string(self.fields, locator)?.ok_or_else(|| format!("missing rule-set {locator}"))?;
        let format = string(self.fields, "format")?
            .filter(|format| !format.is_empty())
            .map(|format| match format {
                "source" => RuleSetFormat::Source,
                "binary" => RuleSetFormat::Binary,
                name => RuleSetFormat::Unsupported(name),
            })
            .or_else(|| guess_format(path))
            .ok_or("missing rule-set format")?;
        Ok(RuleSetContent::External(format))
    }
}

#[derive(Default)]
pub(super) struct RuleSets<'a> {
    definitions: HashMap<&'a str, (usize, RuleSetConfig<'a>)>,
    compiled: HashMap<&'a str, Arc<[Matcher]>>,
    sources: &'a [(&'a str, RuleSetSource<'a>)],
}

impl<'a> RuleSets<'a> {
    pub(super) fn from_document(
        document: &'a Map<String, Value>,
        sources: &'a [(&'a str, RuleSetSource<'a>)],
    ) -> Result<Self, CompileError> {
        let definitions = section_field(document, "route")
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
            let (definition, tags) =
                RuleSetConfig::decode(value).map_err(|error| CompileError::new(&path, error))?;
            for tag in tags {
                if result
                    .definitions
                    .insert(tag, (index, definition))
                    .is_some()
                {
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
        let Some((&tag, &(index, definition))) = self.definitions.get_key_value(tag) else {
            return Err(CompileError::new(
                reference,
                format!("rule-set {tag:?} not found"),
            ));
        };
        let path = format!("route.rule_set[{index}]");
        let content = definition
            .content()
            .map_err(|error| CompileError::new(&path, error))?;
        let loaded = match content {
            RuleSetContent::Inline(rules) => LoadedSet {
                values: Cow::Borrowed(rules),
                ..Default::default()
            },
            RuleSetContent::External(format) => self
                .load_external(tag, format)
                .map_err(|error| CompileError::new(&path, error))?,
        };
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

    fn load_external(&self, tag: &str, format: RuleSetFormat<'_>) -> Result<LoadedSet<'a>, String> {
        let source = self
            .sources
            .iter()
            .find(|(name, _)| *name == tag)
            .map(|(_, source)| *source)
            .ok_or_else(|| format!("no content supplied for rule-set {tag:?}"))?;
        let values = match (format, source) {
            (RuleSetFormat::Source, RuleSetSource::Json(source)) => {
                let document = config_json::parse(source).map_err(|error| error.to_string())?;
                let version = section_field(&document, "version").and_then(Value::as_u64);
                if !matches!(version, Some(1..=5)) {
                    return Err("expected rule-set JSON version 1 through 5".into());
                }
                optional_rules(section_field(&document, "rules"))?.to_vec()
            }
            (RuleSetFormat::Binary, RuleSetSource::Srs(data)) => {
                let decoded = super::srs::decode(data)?;
                return Ok(LoadedSet {
                    values: Cow::Owned(decoded.rules),
                    adguard: decoded.adguard,
                });
            }
            _ => {
                return Err(format!(
                    "supplied rule-set content does not match format {:?}",
                    format.name()
                ));
            }
        };
        Ok(LoadedSet {
            values: Cow::Owned(values),
            ..Default::default()
        })
    }
}

fn guess_format(locator: &str) -> Option<RuleSetFormat<'static>> {
    let locator = locator.split(['?', '#']).next()?;
    if locator.ends_with(".json") {
        Some(RuleSetFormat::Source)
    } else if locator.ends_with(".srs") {
        Some(RuleSetFormat::Binary)
    } else {
        None
    }
}

pub(super) fn tags(value: Option<&Value>) -> Result<Vec<&str>, String> {
    value.map_or_else(
        || Ok(Vec::new()),
        |value| {
            list(value, |tag| {
                tag.as_str().ok_or_else(|| "expected a string tag".into())
            })
        },
    )
}
