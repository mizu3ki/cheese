//! Loading, caching and refreshing local and remote rule-set sources.

mod cache;
pub use cache::Cache;

use std::{io, path::PathBuf, time::Duration};

use tokio::time::Instant;

use crate::{ExternalRuleSet, RuleKind, RuleProgram, RuleSetLocation};

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

/// Loads and validates the initial sources using an application-provided downloader.
pub async fn load(
    resources: Vec<ExternalRuleSet<'_>>,
    definitions: &RuleDefinitions,
    cache: Option<&Cache>,
    fetch: impl AsyncFn(Option<String>, String) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<LoadedRuleSet>> {
    let resources = sources(resources)?;
    if resources.is_empty() {
        return Ok(Vec::new());
    }
    let mut sources = Vec::new();
    for resource in &resources {
        let bytes = resource.initial(&fetch, cache).await.map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("rule-set {:?}: {error}", resource.tag),
            )
        })?;
        sources.push(resource.decode(bytes)?);
    }
    compile(definitions, &sources)?;
    if let Some(cache) = cache {
        for (resource, source) in resources.iter().zip(&sources) {
            resource.persist(cache, source).await;
        }
    }
    Ok(sources)
}

enum Input {
    Local(PathBuf),
    Remote {
        url: String,
        detour: Option<String>,
        initial: Option<PathBuf>,
    },
}

struct Source {
    tag: String,
    binary: bool,
    input: Input,
    interval: Duration,
}

fn sources(resources: Vec<ExternalRuleSet<'_>>) -> io::Result<Vec<Source>> {
    resources.into_iter().map(Source::new).collect()
}

impl Source {
    fn new(resource: ExternalRuleSet<'_>) -> io::Result<Self> {
        let expand = |value: &str| value.replace("{tag}", resource.tag);
        let (input, interval) = match resource.location {
            RuleSetLocation::Local(path) => {
                (Input::Local(expand(path).into()), Duration::from_secs(1))
            }
            RuleSetLocation::Remote {
                url,
                detour,
                initial_path,
                update_interval,
            } => {
                let interval = update_interval
                    .filter(|value| !value.is_empty())
                    .map(|value| {
                        crate::config_json::parse_duration(value)
                            .ok_or_else(|| invalid("rule-set update_interval: invalid duration"))
                    })
                    .transpose()?
                    .filter(|duration| !duration.is_zero())
                    .unwrap_or(Duration::from_secs(86_400));
                (
                    Input::Remote {
                        url: expand(url),
                        detour: detour.map(str::to_owned),
                        initial: initial_path.map(|path| expand(path).into()),
                    },
                    interval,
                )
            }
        };
        Ok(Self {
            tag: resource.tag.into(),
            binary: resource.binary,
            input,
            interval,
        })
    }

    async fn initial(
        &self,
        fetch: &impl AsyncFn(Option<String>, String) -> io::Result<Vec<u8>>,
        cache: Option<&Cache>,
    ) -> io::Result<Vec<u8>> {
        let Input::Remote { url, initial, .. } = &self.input else {
            return self.read(fetch).await;
        };
        if let Some(cache) = cache
            && let Some(bytes) = cache.get(&self.tag, url, self.binary).await
        {
            return Ok(bytes);
        }
        if let Some(path) = initial {
            match tokio::fs::read(path).await {
                Ok(bytes) => return Ok(bytes),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        self.read(fetch).await
    }

    async fn read(
        &self,
        fetch: &impl AsyncFn(Option<String>, String) -> io::Result<Vec<u8>>,
    ) -> io::Result<Vec<u8>> {
        match &self.input {
            Input::Local(path) => tokio::fs::read(path).await,
            Input::Remote { url, detour, .. } => fetch(detour.clone(), url.clone()).await,
        }
    }

    fn decode(&self, bytes: Vec<u8>) -> io::Result<LoadedRuleSet> {
        Ok(if self.binary {
            LoadedRuleSet::Binary(self.tag.clone(), bytes)
        } else {
            LoadedRuleSet::Source(self.tag.clone(), String::from_utf8(bytes).map_err(invalid)?)
        })
    }

    async fn persist(&self, cache: &cache::Cache, source: &LoadedRuleSet) {
        if let Input::Remote { url, .. } = &self.input {
            let bytes = match source {
                LoadedRuleSet::Binary(_, bytes) => bytes.clone(),
                LoadedRuleSet::Source(_, text) => text.as_bytes().to_vec(),
            };
            cache.insert(&self.tag, url, self.binary, bytes).await;
        }
    }
}

/// Scheduled refresh of a set of loaded rules.
pub struct Refresh {
    sources: Vec<LoadedRuleSet>,
    definitions: RuleDefinitions,
    scheduled: Vec<(Source, Instant)>,
    cache: Option<cache::Cache>,
}

impl Refresh {
    /// Schedules checks for the supplied local and remote sources.
    pub fn new(
        resources: Vec<ExternalRuleSet<'_>>,
        loaded: Vec<LoadedRuleSet>,
        definitions: RuleDefinitions,
        cache: Option<Cache>,
    ) -> io::Result<Option<Self>> {
        let resources = sources(resources)?;
        if resources.is_empty() {
            return Ok(None);
        }
        if resources.len() != loaded.len()
            || resources.iter().zip(&loaded).any(|(source, loaded)| {
                let tag = match loaded {
                    LoadedRuleSet::Source(tag, _) | LoadedRuleSet::Binary(tag, _) => tag,
                };
                source.tag != *tag
            })
        {
            return Err(invalid("loaded rules do not match the scheduled sources"));
        }
        let scheduled = resources
            .into_iter()
            .map(|source| {
                let next = Instant::now() + source.interval;
                (source, next)
            })
            .collect();
        Ok(Some(Self {
            sources: loaded,
            definitions,
            scheduled,
            cache,
        }))
    }

    /// Refreshes sources and publishes validated route and DNS programs together.
    pub async fn run(
        mut self,
        fetch: impl AsyncFn(Option<String>, String) -> io::Result<Vec<u8>>,
        mut publish: impl FnMut(RuleProgram, RuleProgram, AddressSets),
    ) -> io::Result<()> {
        loop {
            let Some((index, (source, next))) = self
                .scheduled
                .iter_mut()
                .enumerate()
                .min_by_key(|(_, (_, next))| *next)
            else {
                return Ok(());
            };
            tokio::time::sleep_until(*next).await;
            let result = source
                .read(&fetch)
                .await
                .and_then(|bytes| source.decode(bytes))
                .and_then(|updated| replace(&mut self.sources, &self.definitions, index, updated));
            *next = Instant::now() + source.interval;
            match result {
                Ok(Some((route, dns, prefixes))) => {
                    if let Some(cache) = &self.cache {
                        source.persist(cache, &self.sources[index]).await;
                    }
                    publish(route, dns, prefixes);
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(tag = %source.tag, %error, "rule-set refresh failed"),
            }
        }
    }
}

/// Destination prefixes extracted from named rule sets.
pub type AddressSets = std::collections::HashMap<String, Vec<ipnet::IpNet>>;

type Compiled = (RuleProgram, RuleProgram, AddressSets);

fn compile(definitions: &RuleDefinitions, sources: &[LoadedRuleSet]) -> io::Result<Compiled> {
    let route = compile_rule_program(
        &definitions.route,
        &definitions.sets,
        RuleKind::Route,
        sources,
    )
    .map_err(invalid)?;
    let dns = compile_rule_program(&definitions.dns, &definitions.sets, RuleKind::Dns, sources)
        .map_err(invalid)?;
    let prefixes = definitions.address_sets(sources).map_err(invalid)?;
    Ok((route, dns, prefixes))
}

fn replace(
    sources: &mut [LoadedRuleSet],
    definitions: &RuleDefinitions,
    index: usize,
    source: LoadedRuleSet,
) -> io::Result<Option<Compiled>> {
    if sources[index] == source {
        return Ok(None);
    }
    let previous = std::mem::replace(&mut sources[index], source);
    compile(definitions, sources)
        .inspect_err(|_| sources[index] = previous)
        .map(Some)
}

/// Input rules and named rule-set declarations for both rule programs.
pub struct RuleDefinitions {
    /// Rules for transport traffic.
    pub route: crate::RuleSection,
    /// Rules for DNS queries.
    pub dns: crate::RuleSection,
    /// Named rule-set definitions.
    pub sets: crate::RuleSetOptions,
    /// Additional named sets used by operating-system capture routes.
    pub route_sets: Vec<String>,
}

impl RuleDefinitions {
    /// Loads route-address sets from the compiled definitions and current source data.
    pub fn address_sets(
        &self,
        loaded: &[LoadedRuleSet],
    ) -> Result<AddressSets, crate::CompileError> {
        self.sets
            .address_sets(&self.route_sets, &source_contents(loaded))
    }
}

/// Compiles a rule program using the supplied external rule-set contents.
pub fn compile_rule_program(
    rules: &crate::RuleSection,
    definitions: &crate::RuleSetOptions,
    kind: crate::RuleKind,
    sources: &[LoadedRuleSet],
) -> Result<crate::RuleProgram, crate::CompileError> {
    crate::RuleProgram::from_rules(rules, definitions, kind, &source_contents(sources))
}

fn source_contents(sources: &[LoadedRuleSet]) -> Vec<(&str, crate::RuleSetSource<'_>)> {
    sources
        .iter()
        .map(|source| match source {
            LoadedRuleSet::Source(tag, text) => (tag.as_str(), crate::RuleSetSource::Json(text)),
            LoadedRuleSet::Binary(tag, data) => (tag.as_str(), crate::RuleSetSource::Srs(data)),
        })
        .collect()
}

#[derive(Clone, PartialEq)]
/// Contents of a local or downloaded rule set.
pub enum LoadedRuleSet {
    /// Tag and JSON source.
    Source(String, String),
    /// Tag and binary SRS data.
    Binary(String, Vec<u8>),
}
