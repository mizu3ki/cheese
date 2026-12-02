mod cache;

use std::{io, path::PathBuf, sync::Arc, time::Duration};

use cheese_rules::{ExternalRuleSet, RuleKind, RuleProgram, RuleSetLocation};
use tokio::time::Instant;

use crate::config::{Config, LoadedRuleSet, RuleDefinitions, compile_rule_program};

use super::{fetch::download_rule_set, invalid, outbound::Outbounds};

pub(super) async fn prepare(config: &Config) -> io::Result<()> {
    config
        .rule_sources()
        .get_or_try_init(|| load(config))
        .await?;
    Ok(())
}

async fn load(config: &Config) -> io::Result<Vec<LoadedRuleSet>> {
    let resources = Source::from_config(config)?;
    if resources.is_empty() {
        return Ok(Vec::new());
    }
    let cache = cache::Cache::new(config)?;
    let mut bootstrap = None;
    let mut sources = Vec::new();
    for resource in &resources {
        let bytes = resource
            .initial(config, &mut bootstrap, cache.as_ref())
            .await
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("rule-set {:?}: {error}", resource.tag),
                )
            })?;
        sources.push(resource.decode(bytes)?);
    }
    compile(&config.rule_definitions(), &sources)?;
    if let Some(cache) = &cache {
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

impl Source {
    fn from_config(config: &Config) -> io::Result<Vec<Self>> {
        config
            .rule_resources()
            .map_err(invalid)?
            .into_iter()
            .map(Self::new)
            .collect()
    }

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
                let interval =
                    crate::config::dns_duration(update_interval, "rule-set update_interval")
                        .map_err(invalid)?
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
        config: &Config,
        bootstrap: &mut Option<Arc<Outbounds>>,
        cache: Option<&cache::Cache>,
    ) -> io::Result<Vec<u8>> {
        let Input::Remote { url, initial, .. } = &self.input else {
            return self.read(None).await;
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
        let outbounds = match bootstrap {
            Some(outbounds) => outbounds.clone(),
            None => bootstrap
                .insert(Arc::new(Outbounds::bootstrap(config)?))
                .clone(),
        };
        self.read(Some(outbounds)).await
    }

    async fn read(&self, outbounds: Option<Arc<Outbounds>>) -> io::Result<Vec<u8>> {
        match &self.input {
            Input::Local(path) => tokio::fs::read(path).await,
            Input::Remote { url, detour, .. } => {
                download_rule_set(
                    outbounds.expect("remote source needs an outbound graph"),
                    detour.clone(),
                    url.clone(),
                )
                .await
            }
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

pub(super) struct Refresh {
    sources: Vec<LoadedRuleSet>,
    definitions: RuleDefinitions,
    scheduled: Vec<(Source, Instant)>,
    cache: Option<cache::Cache>,
}

impl Refresh {
    pub fn new(config: &Config) -> io::Result<Option<Self>> {
        let resources = Source::from_config(config)?;
        if resources.is_empty() {
            return Ok(None);
        }
        let scheduled = resources
            .into_iter()
            .map(|source| {
                let next = Instant::now() + source.interval;
                (source, next)
            })
            .collect();
        Ok(Some(Self {
            sources: config.rule_sources().get().cloned().unwrap_or_default(),
            definitions: config.rule_definitions(),
            scheduled,
            cache: cache::Cache::new(config)?,
        }))
    }

    pub async fn run(mut self, state: Arc<super::State>) -> io::Result<()> {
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
                .read(Some(state.router.outbounds.clone()))
                .await
                .and_then(|bytes| source.decode(bytes))
                .and_then(|updated| replace(&mut self.sources, &self.definitions, index, updated));
            *next = Instant::now() + source.interval;
            match result {
                Ok(Some((route, dns))) => {
                    if let Some(cache) = &self.cache {
                        source.persist(cache, &self.sources[index]).await;
                    }
                    *state.router.rules.write().unwrap() = Arc::new(route);
                    state.router.outbounds.replace_dns_rules(dns);
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(tag = %source.tag, %error, "rule-set refresh failed"),
            }
        }
    }
}

fn compile(
    definitions: &RuleDefinitions,
    sources: &[LoadedRuleSet],
) -> io::Result<(RuleProgram, RuleProgram)> {
    let route = compile_rule_program(
        &definitions.route,
        &definitions.sets,
        RuleKind::Route,
        sources,
    )
    .map_err(invalid)?;
    let dns = compile_rule_program(&definitions.dns, &definitions.sets, RuleKind::Dns, sources)
        .map_err(invalid)?;
    Ok((route, dns))
}

fn replace(
    sources: &mut [LoadedRuleSet],
    definitions: &RuleDefinitions,
    index: usize,
    source: LoadedRuleSet,
) -> io::Result<Option<(RuleProgram, RuleProgram)>> {
    if sources[index] == source {
        return Ok(None);
    }
    let previous = std::mem::replace(&mut sources[index], source);
    compile(definitions, sources)
        .inspect_err(|_| sources[index] = previous)
        .map(Some)
}
