use std::{borrow::Cow, collections::HashMap, sync::Arc};

use serde::Deserialize;

use crate::config_json;

use super::options::{List, RuleInput, RuleSetOptions};
use super::srs::AdGuard;
use super::{CompileError, Matcher};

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
    values: Cow<'a, [RuleInput]>,
    adguard: Vec<Arc<AdGuard>>,
}

#[derive(Deserialize)]
pub(super) struct RuleSetConfig {
    #[serde(rename = "type")]
    kind: Option<String>,
    tag: Option<List<String>>,
    rules: Option<Vec<RuleInput>>,
    path: Option<String>,
    url: Option<String>,
    format: Option<String>,
}

#[derive(Deserialize)]
struct SourceDocument {
    version: u64,
    rules: Option<Vec<RuleInput>>,
}

enum RuleSetContent<'a> {
    Inline(&'a [RuleInput]),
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

impl RuleSetConfig {
    fn tags(&self) -> Result<&[String], String> {
        let tags = List::slice(self.tag.as_ref());
        if tags.is_empty() || tags.iter().any(String::is_empty) {
            return Err("missing rule-set tag".into());
        }
        if tags.len() > 1 && matches!(self.kind.as_deref(), None | Some("" | "inline")) {
            return Err("inline rule-set does not support multiple tags".into());
        }
        Ok(tags)
    }

    fn content(&self) -> Result<RuleSetContent<'_>, String> {
        let (locator, path) = match self.kind.as_deref().unwrap_or_default() {
            "" | "inline" => {
                let rules = self.rules.as_deref().unwrap_or_default();
                if rules.is_empty() {
                    return Err("empty inline rule-set".into());
                }
                return Ok(RuleSetContent::Inline(rules));
            }
            "local" => ("path", self.path.as_deref()),
            "remote" => ("url", self.url.as_deref()),
            name => return Err(format!("unsupported rule-set type {name:?}")),
        };
        let path = path.ok_or_else(|| format!("missing rule-set {locator}"))?;
        let format = self
            .format
            .as_deref()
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
    definitions: HashMap<&'a str, (usize, &'a RuleSetConfig)>,
    compiled: HashMap<&'a str, Arc<[Matcher]>>,
    sources: &'a [(&'a str, RuleSetSource<'a>)],
}

impl<'a> RuleSets<'a> {
    pub(super) fn from_options(
        options: &'a RuleSetOptions,
        sources: &'a [(&'a str, RuleSetSource<'a>)],
    ) -> Result<Self, CompileError> {
        let definitions = options.definitions();
        let mut result = Self {
            sources,
            ..Self::default()
        };
        for (index, definition) in definitions.iter().enumerate() {
            let path = format!("route.rule_set[{index}]");
            let tags = definition
                .tags()
                .map_err(|error| CompileError::new(&path, error))?;
            for tag in tags {
                if result
                    .definitions
                    .insert(tag.as_str(), (index, definition))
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
                Matcher::compile(value, None, None, &path, self, &loaded.adguard)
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
                let document: SourceDocument =
                    serde_path_to_error::deserialize(config_json::canonicalize_section(document))
                        .map_err(|error| error.to_string())?;
                if !(1..=5).contains(&document.version) {
                    return Err("expected rule-set JSON version 1 through 5".into());
                }
                document.rules.unwrap_or_default()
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
