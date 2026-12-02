//! Reading sing-box configuration documents.
//!
//! Sources are normalized and merged before deserialization. The runtime
//! receives typed settings and builds services and rule programs from them.

mod dns;
mod input;
mod log;
mod merge;
mod service;

use serde::{Deserialize, de::IgnoredAny};
use std::{
    borrow::Borrow,
    collections::HashMap,
    path::{Path, PathBuf},
};

pub use cheeze_rules::config_json::ParseError;
use cheeze_rules::config_json::section_field;
pub use dns::InboundDns;
pub(crate) use dns::{
    CacheFile as DnsCacheFile, DnsServer, ResolvedConfig, duration as dns_duration,
};

pub(crate) use cheeze_rules::config_json::parse_duration;
pub use log::{LogConfig, LogConfigError, LogLevel, LogOutput};
pub use merge::MergeError;
use serde_json::{Map, Value};
pub(crate) use service::NtpConfig;
pub use service::{
    DomainResolverConfig, DomainStrategy, Hysteria2Inbound, Hysteria2Outbound, InboundConfig,
    InboundKind, InboundTlsConfig, OutboundConfig, OutboundKind, OutboundTlsConfig, ServiceConfig,
    ServiceConfigError, Socks5Network, TrojanInbound, TrojanOutbound, TuicInbound, TuicOutbound,
};

#[derive(Deserialize)]
struct ConfigInput {
    log: Option<log::LogInput>,
    inbounds: Option<Vec<service::InboundInput>>,
    outbounds: Option<Vec<service::OutboundInput>>,
    endpoints: Option<Vec<IgnoredAny>>,
    network_namespaces: Option<Vec<NamespaceInput>>,
    dns: Option<dns::DnsInput>,
    route: Option<RouteInput>,
    ntp: Option<service::NtpInput>,
    experimental: Option<dns::ExperimentalInput>,
    services: Option<Vec<dns::ServiceInput>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamespaceInput {
    tag: String,
    #[serde(rename = "type", default)]
    kind: NamespaceKind,
    path: Option<PathBuf>,
    pid_file: Option<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum NamespaceKind {
    #[default]
    Default,
    Unshare,
}

fn namespace_paths(
    input: Vec<NamespaceInput>,
) -> Result<HashMap<PathBuf, PathBuf>, ServiceConfigError> {
    let mut paths = HashMap::new();
    for (index, namespace) in input.into_iter().enumerate() {
        let path = format!("network_namespaces[{index}]");
        let tag = input::present(Some(namespace.tag))
            .ok_or_else(|| service::invalid(format!("{path}.tag: expected a nonempty tag")))?;
        if matches!(namespace.kind, NamespaceKind::Unshare) || namespace.pid_file.is_some() {
            return Err(service::invalid(format!(
                "{path}: managed network namespaces are unavailable"
            )));
        }
        let target = namespace
            .path
            .filter(|path| !path.as_os_str().is_empty())
            .ok_or_else(|| {
                service::invalid(format!("{path}.path: expected a namespace name or path"))
            })?;
        if paths.insert(PathBuf::from(&tag), target).is_some() {
            return Err(service::invalid(format!(
                "{path}.tag: duplicate network namespace {tag:?}"
            )));
        }
    }
    Ok(paths)
}

fn resolve_namespace(
    socket: &mut cheeze_transport::socket::Options,
    paths: &HashMap<PathBuf, PathBuf>,
) {
    if let Some(path) = socket.namespace.as_mut()
        && let Some(resolved) = paths.get(path)
    {
        path.clone_from(resolved);
    }
}

#[derive(Default, Deserialize)]
struct RouteInput {
    #[serde(flatten)]
    rules: cheeze_rules::RuleSection,
    #[serde(flatten)]
    rule_sets: cheeze_rules::RuleSetOptions,
    default_domain_resolver: Option<service::ResolverInput>,
    dhcp_lease_files: Option<input::OneOrMany<std::path::PathBuf>>,
}

/// A configuration object and its original text, including comments.
pub struct Config {
    source: String,
    document: Map<String, Value>,
    log: LogConfig,
    service: ServiceConfig,
    ntp: Option<NtpConfig>,
    dns: dns::DnsConfig,
    route: cheeze_rules::RuleSection,
    rule_sets: cheeze_rules::RuleSetOptions,
    default_domain_resolver: Option<DomainResolverConfig>,
    cache_file: Option<dns::CacheFile>,
    dns_services: Vec<ResolvedConfig>,
    dhcp_lease_files: Vec<std::path::PathBuf>,
    rule_sources: tokio::sync::OnceCell<Vec<LoadedRuleSet>>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Config").finish_non_exhaustive()
    }
}

impl Config {
    /// Parses and validates typed settings from a JSON object with sing-box syntax.
    /// A top-level JSON null is treated as an empty configuration.
    pub fn parse(source: impl Into<String>) -> Result<Self, ParseError> {
        let source = source.into();
        let document = cheeze_rules::config_json::parse(&source)?;
        Self::from_document(source, document).map_err(|error| ParseError::Config(error.to_string()))
    }

    /// Merges parsed configurations in lexical order of their supplied paths.
    ///
    /// Earlier scalar values win, objects merge recursively, and arrays append
    /// later values. The result has a newly generated, pretty-printed JSON source.
    pub fn merge<'a, P: AsRef<Path>>(
        configs: impl IntoIterator<Item = (P, &'a Self)>,
    ) -> Result<Self, MergeError> {
        merge::merge(
            configs
                .into_iter()
                .map(|(path, config)| (path, &config.document)),
        )
    }

    /// Reads one or more named source strings, merging before field validation.
    pub fn parse_files<P: AsRef<Path>>(sources: Vec<(P, String)>) -> Result<Self, String> {
        let mut sources = sources;
        if sources.len() == 1
            && let Some((path, source)) = sources.pop()
        {
            return Self::parse(source)
                .map_err(|error| format!("decode config at {}: {error}", path.as_ref().display()));
        }
        let documents = sources
            .into_iter()
            .map(|(path, source)| {
                let document = cheeze_rules::config_json::parse(source).map_err(|error| {
                    format!("decode config at {}: {error}", path.as_ref().display())
                })?;
                Ok::<_, String>((path, document))
            })
            .collect::<Result<Vec<_>, _>>()?;
        merge::merge(documents.iter().map(|(path, document)| (path, document)))
            .map_err(|error| format!("merge configuration: {error}"))
    }

    fn from_document(
        source: String,
        document: Map<String, Value>,
    ) -> Result<Self, ServiceConfigError> {
        use service::invalid;
        let input: ConfigInput =
            serde_path_to_error::deserialize(input::canonicalize_fields(document.clone()))
                .map_err(|error| invalid(error.to_string()))?;
        if input
            .endpoints
            .is_some_and(|endpoints| !endpoints.is_empty())
        {
            return Err(invalid("endpoints are not supported by the proxy service"));
        }
        let namespaces = namespace_paths(input.network_namespaces.unwrap_or_default())?;
        let mut inbounds = input
            .inbounds
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(index, input)| input.build(index))
            .collect::<Result<Vec<_>, _>>()?;
        let mut tags = std::collections::HashSet::new();
        for (index, inbound) in inbounds.iter_mut().enumerate() {
            resolve_namespace(&mut inbound.socket, &namespaces);
            if !tags.insert(&inbound.tag) {
                return Err(invalid(format!(
                    "inbounds[{index}].tag: duplicate inbound tag {:?}",
                    inbound.tag
                )));
            }
        }
        let mut outbounds = input
            .outbounds
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(index, input)| input.build(index))
            .collect::<Result<Vec<_>, _>>()?;
        for outbound in &mut outbounds {
            resolve_namespace(&mut outbound.socket, &namespaces);
        }
        let route = input.route.unwrap_or_default();
        let mut dns = input.dns.unwrap_or_default().build()?;
        for (_, server) in &mut dns.servers {
            if let DnsServer::Remote(server) = server {
                resolve_namespace(&mut server.socket, &namespaces);
            }
        }
        let cache_file = build_cache_file(input.experimental, &document)?;
        Ok(Self {
            source,
            document,
            log: input.log.unwrap_or_default().into(),
            service: ServiceConfig {
                inbounds,
                outbounds,
            },
            ntp: input
                .ntp
                .map(service::NtpInput::build)
                .transpose()?
                .flatten(),
            dns,
            route: route.rules,
            rule_sets: route.rule_sets,
            default_domain_resolver: service::resolver(
                route.default_domain_resolver,
                "route.default_domain_resolver",
            )?,
            cache_file,
            dns_services: dns::build_services(input.services.unwrap_or_default())?,
            dhcp_lease_files: input::OneOrMany::into_vec(route.dhcp_lease_files),
            rule_sources: tokio::sync::OnceCell::new(),
        })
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

    /// Returns the validated logging settings.
    pub fn log_config(&self) -> Result<LogConfig, LogConfigError> {
        Ok(self.log.clone())
    }

    /// Returns validated proxy settings for a service with at least one inbound.
    /// The runtime resolves outbound detour tags when assembling its graph.
    pub fn service_config(&self) -> Result<ServiceConfig, ServiceConfigError> {
        if self.service.inbounds.is_empty() && self.dns_services.is_empty() {
            return Err(service::invalid("expected at least one inbound"));
        }
        Ok(self.service.clone())
    }
    pub(crate) fn inbounds(&self) -> &[InboundConfig] {
        &self.service.inbounds
    }
    pub(crate) fn outbounds(&self) -> &[OutboundConfig] {
        &self.service.outbounds
    }
    pub(crate) fn ntp(&self) -> Option<&NtpConfig> {
        self.ntp.as_ref()
    }
    pub(crate) fn dns(&self) -> &dns::DnsConfig {
        &self.dns
    }
    pub(crate) fn route_final(&self) -> Option<&str> {
        self.route.final_tag()
    }
    pub(crate) fn default_domain_resolver(&self) -> Option<&DomainResolverConfig> {
        self.default_domain_resolver.as_ref()
    }
    pub(crate) fn dhcp_lease_files(&self) -> &[std::path::PathBuf] {
        &self.dhcp_lease_files
    }
    pub(crate) fn dns_services(&self) -> &[ResolvedConfig] {
        &self.dns_services
    }
    pub(crate) fn cache_file(&self) -> Option<&DnsCacheFile> {
        self.cache_file.as_ref()
    }
    pub(crate) fn rule_sources(&self) -> &tokio::sync::OnceCell<Vec<LoadedRuleSet>> {
        &self.rule_sources
    }

    pub(crate) fn rule_resources(
        &self,
    ) -> Result<Vec<cheeze_rules::ExternalRuleSet<'_>>, cheeze_rules::CompileError> {
        self.rule_sets
            .external_sources(&[&self.route, &self.dns.rules])
    }

    pub(crate) fn rule_definitions(&self) -> RuleDefinitions {
        RuleDefinitions {
            route: self.route.clone(),
            dns: self.dns.rules.clone(),
            sets: self.rule_sets.clone(),
        }
    }

    pub(crate) fn compile_rules(
        &self,
        kind: cheeze_rules::RuleKind,
    ) -> Result<cheeze_rules::RuleProgram, cheeze_rules::CompileError> {
        let sources = self
            .rule_sources
            .get()
            .map(Vec::as_slice)
            .unwrap_or_default();
        self.compile_rules_with(kind, sources)
    }

    pub(crate) fn compile_rules_with(
        &self,
        kind: cheeze_rules::RuleKind,
        sources: &[LoadedRuleSet],
    ) -> Result<cheeze_rules::RuleProgram, cheeze_rules::CompileError> {
        let rules = match kind {
            cheeze_rules::RuleKind::Route => &self.route,
            cheeze_rules::RuleKind::Dns => &self.dns.rules,
        };
        compile_rule_program(rules, &self.rule_sets, kind, sources)
    }
}

pub(crate) struct RuleDefinitions {
    pub route: cheeze_rules::RuleSection,
    pub dns: cheeze_rules::RuleSection,
    pub sets: cheeze_rules::RuleSetOptions,
}

pub(crate) fn compile_rule_program(
    rules: &cheeze_rules::RuleSection,
    definitions: &cheeze_rules::RuleSetOptions,
    kind: cheeze_rules::RuleKind,
    sources: &[LoadedRuleSet],
) -> Result<cheeze_rules::RuleProgram, cheeze_rules::CompileError> {
    let sources: Vec<_> = sources
        .iter()
        .map(|source| match source {
            LoadedRuleSet::Source(tag, text) => {
                (tag.as_str(), cheeze_rules::RuleSetSource::Json(text))
            }
            LoadedRuleSet::Binary(tag, data) => {
                (tag.as_str(), cheeze_rules::RuleSetSource::Srs(data))
            }
        })
        .collect();
    cheeze_rules::RuleProgram::from_rules(rules, definitions, kind, &sources)
}

#[derive(Clone, PartialEq)]
pub(crate) enum LoadedRuleSet {
    Source(String, String),
    Binary(String, Vec<u8>),
}

fn build_cache_file(
    input: Option<dns::ExperimentalInput>,
    document: &Map<String, Value>,
) -> Result<Option<dns::CacheFile>, ServiceConfigError> {
    input
        .and_then(|experimental| experimental.cache_file)
        .filter(|file| file.enabled == Some(true))
        .map(|file| {
            let id = file.cache_id.unwrap_or_default();
            Ok(dns::CacheFile {
                namespace: cache_namespace(document, &id)?,
                id: id.clone(),
                path: file.path.filter(|path| !path.as_os_str().is_empty()),
                store_dns: file.store_dns == Some(true),
                rdrc_timeout: if file.store_rdrc == Some(true) {
                    Some(
                        dns::duration(
                            file.rdrc_timeout.as_deref(),
                            "experimental.cache_file.rdrc_timeout",
                        )?
                        .unwrap_or(std::time::Duration::from_secs(7 * 86_400)),
                    )
                } else {
                    None
                },
                fakeip_namespace: (file.store_fakeip == Some(true)).then_some(id),
            })
        })
        .transpose()
}

fn cache_namespace(document: &Map<String, Value>, id: &str) -> Result<Vec<u8>, ServiceConfigError> {
    let empty = Map::new();
    let dns = section_field(document, "dns")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    // Include the original upstream and detour options for cache compatibility.
    serde_json::to_vec(&(
        id,
        dns,
        section_field(document, "outbounds"),
        section_field(document, "route")
            .and_then(Value::as_object)
            .and_then(|route| section_field(route, "default_domain_resolver")),
    ))
    .map_err(|error| service::invalid(format!("DNS cache namespace: {error}")))
}

impl Borrow<Map<String, Value>> for Config {
    fn borrow(&self) -> &Map<String, Value> {
        self.document()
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
    fn validates_all_supported_sections_when_reading_the_configuration() {
        assert!(Config::parse(r#"{"unknown":true}"#).is_ok());
        for (source, path) in [
            (r#"{"outbounds":[{"type":"unknown"}]}"#, "outbounds[0]"),
            (
                r#"{"dns":{"servers":[{"tag":"local","address":"local"}]}}"#,
                "dns.servers[0]",
            ),
            (r#"{"log":{"disabled":"true"}}"#, "log.disabled"),
            (
                r#"{"route":{"rules":[{"port":"80","outbound":"direct"}]}}"#,
                "route",
            ),
            (r#"{"ntp":{"enabled":"true"}}"#, "ntp.enabled"),
        ] {
            let error = Config::parse(source).unwrap_err().to_string();
            assert!(error.contains(path), "{source}: {error}");
        }
    }

    #[test]
    fn compiles_typed_rules_and_shared_rule_sets_from_one_configuration() {
        use cheeze_rules::{ActionKind, MatchContext, RuleKind, Step};

        let config = Config::parse(
            r#"{
            "ROUTE": {
                "RULE_SET": [{"tag":"set","rules":[{"domain":"fixture.test"}]}],
                "RULES": [{"rule_set":"set","outbound":"exit"}],
                "FINAL":"direct"
            },
            "DNS": {"RULES": [{"rule_set":"set","server":"local"}]}
        }"#,
        )
        .unwrap();
        let context = MatchContext {
            domain: Some("fixture.test"),
            ..Default::default()
        };
        assert_eq!(config.route_final(), Some("direct"));
        for kind in [RuleKind::Route, RuleKind::Dns] {
            let program = config.compile_rules(kind).unwrap();
            let Some(Step::Match { action, .. }) = program.cursor().advance(&context) else {
                panic!("expected a matched rule for {kind:?}");
            };
            assert_eq!(action.kind(), ActionKind::Route);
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
