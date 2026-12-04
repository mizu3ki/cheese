//! Reading sing-box configuration documents.
//!
//! Sources are normalized and merged before deserialization. The runtime
//! receives typed settings and builds services and rule programs from them.

mod dns;
mod input;
mod log;
mod merge;
mod service;

use cheese_rules::sources::{LoadedRuleSet, RuleDefinitions, compile_rule_program};
use serde::{Deserialize, de::IgnoredAny};
use std::{
    borrow::Borrow,
    collections::HashMap,
    path::{Path, PathBuf},
};

use cheese_dns::runtime::{CacheFile, DnsServer, DomainResolverConfig, ResolvedConfig};
pub use cheese_rules::config_json::ParseError;
use cheese_rules::config_json::section_field;
pub use dns::InboundDns;

pub(crate) use cheese_rules::config_json::parse_duration;
pub use log::{LogConfig, LogConfigError, LogLevel, LogOutput};
pub use merge::MergeError;
use serde_json::{Map, Value};
#[cfg(feature = "naiveproxy")]
pub use service::NaiveOutbound;
pub(crate) use service::NtpConfig;
pub use service::{
    GroupConfig, Hysteria2Inbound, Hysteria2Outbound, InboundConfig, InboundKind, InboundTlsConfig,
    OutboundConfig, OutboundKind, OutboundTlsConfig, ServiceConfig, ServiceConfigError,
    ShadowsocksInbound, ShadowsocksOutbound, ShadowsocksPlugin, ShadowsocksPluginTls,
    Socks5Network, TrojanInbound, TrojanOutbound, TuicInbound, TuicOutbound, UrlTestConfig,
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

enum Namespace {
    Existing(PathBuf),
    Managed(std::sync::Arc<cheese_platform::namespace::Managed>),
}

fn namespace_paths(
    input: Vec<NamespaceInput>,
) -> Result<HashMap<PathBuf, Namespace>, ServiceConfigError> {
    let mut paths = HashMap::new();
    for (index, namespace) in input.into_iter().enumerate() {
        let path = format!("network_namespaces[{index}]");
        let tag = input::present(Some(namespace.tag))
            .ok_or_else(|| service::invalid(format!("{path}.tag: expected a nonempty tag")))?;
        if !cfg!(target_os = "linux") {
            return Err(service::invalid(format!(
                "{path}: network namespaces require Linux"
            )));
        }
        let target = match namespace.kind {
            NamespaceKind::Default if namespace.pid_file.is_none() => Namespace::Existing(
                namespace
                    .path
                    .filter(|path| !path.as_os_str().is_empty())
                    .ok_or_else(|| {
                        service::invalid(format!("{path}.path: expected a namespace name or path"))
                    })?,
            ),
            NamespaceKind::Unshare if namespace.path.is_none() => Namespace::Managed(
                std::sync::Arc::new(cheese_platform::namespace::Managed::new(namespace.pid_file)),
            ),
            _ => {
                return Err(service::invalid(format!(
                    "{path}: invalid fields for network namespace type"
                )));
            }
        };
        if paths.insert(PathBuf::from(&tag), target).is_some() {
            return Err(service::invalid(format!(
                "{path}.tag: duplicate network namespace {tag:?}"
            )));
        }
    }
    Ok(paths)
}

fn resolve_namespace(
    socket: &mut cheese_transport::socket::Options,
    paths: &HashMap<PathBuf, Namespace>,
) {
    match socket.namespace.as_ref().and_then(|path| paths.get(path)) {
        Some(Namespace::Existing(path)) => socket.namespace = Some(path.clone()),
        Some(Namespace::Managed(namespace)) => {
            socket.namespace = None;
            socket.managed_namespace = Some(namespace.clone());
        }
        None => {}
    }
}

#[derive(Default, Deserialize)]
struct RouteInput {
    #[serde(flatten)]
    rules: cheese_rules::RuleSection,
    #[serde(flatten)]
    rule_sets: cheese_rules::RuleSetOptions,
    default_domain_resolver: Option<service::ResolverInput>,
    auto_detect_interface: Option<bool>,
    find_process: Option<bool>,
    find_neighbor: Option<bool>,
    default_interface: Option<String>,
    default_network_strategy: Option<service::socket::NetworkStrategy>,
    default_network_type: Option<input::OneOrMany<service::socket::NetworkType>>,
    default_fallback_network_type: Option<input::OneOrMany<service::socket::NetworkType>>,
    default_fallback_delay: Option<String>,
    default_mark: Option<service::socket::Mark>,
    dhcp_lease_files: Option<input::OneOrMany<std::path::PathBuf>>,
}

impl RouteInput {
    fn outbound_defaults(
        &mut self,
        inbounds: &[InboundConfig],
    ) -> Result<cheese_transport::socket::Options, ServiceConfigError> {
        let tun_routes = inbounds.iter().filter_map(|inbound| match &inbound.kind {
            InboundKind::Tun(tun)
                if tun.auto_route
                    && inbound.socket.namespace.is_none()
                    && inbound.socket.managed_namespace.is_none() =>
            {
                Some(tun)
            }
            _ => None,
        });
        let auto_route = tun_routes.clone().next().is_some();
        let mut marks = tun_routes
            .filter(|tun| tun.redirect.enabled)
            .map(|tun| tun.redirect.output_mark);
        let auto_redirect_mark = marks.next();
        if marks.any(|mark| Some(mark) != auto_redirect_mark) {
            return Err(service::invalid(
                "root TUN listeners must use the same auto_redirect output mark",
            ));
        }
        let interface = input::present(self.default_interface.clone());
        let routing_mark = self
            .default_mark
            .take()
            .map(|mark| mark.build("route.default_mark"))
            .transpose()?
            .flatten();
        if routing_mark.is_some() && !cfg!(target_os = "linux") {
            return Err(service::invalid("route.default_mark requires Linux"));
        }
        if let (Some(configured), Some(bypass)) = (routing_mark, auto_redirect_mark)
            && configured != bypass
        {
            return Err(service::invalid(
                "route.default_mark conflicts with TUN auto_redirect output mark",
            ));
        }
        let network = self.network_defaults()?;
        if interface.is_some() && network.is_some() {
            return Err(service::invalid(
                "route.default_interface conflicts with the default network strategy",
            ));
        }
        let egress = (interface.is_none()
            && (self.auto_detect_interface.unwrap_or(false) || auto_route))
            .then(|| std::sync::Arc::new(cheese_platform::Egress::default()));
        Ok(cheese_transport::socket::Options {
            interface,
            routing_mark: routing_mark.or(auto_redirect_mark),
            egress,
            network,
            ..Default::default()
        })
    }

    fn network_defaults(
        &mut self,
    ) -> Result<Option<cheese_transport::socket::Selection>, ServiceConfigError> {
        use cheese_transport::socket::{Selection, Strategy};
        let primary = input::OneOrMany::into_vec(self.default_network_type.take());
        let fallback = input::OneOrMany::into_vec(self.default_fallback_network_type.take());
        let delay = service::socket::duration(
            self.default_fallback_delay.as_deref(),
            "route",
            "default_fallback_delay",
        )?;
        let strategy = match self.default_network_strategy.take() {
            Some(strategy) => strategy.into(),
            None if !fallback.is_empty() => Strategy::Fallback,
            None if !primary.is_empty() || delay.is_some() => Strategy::Default,
            None => return Ok(None),
        };
        Ok(Some(Selection {
            strategy,
            primary: primary.into_iter().map(Into::into).collect(),
            fallback: fallback.into_iter().map(Into::into).collect(),
            delay,
        }))
    }
}

/// A configuration object and its original text, including comments.
pub struct Config {
    source: String,
    document: Map<String, Value>,
    log: LogConfig,
    service: ServiceConfig,
    ntp: Option<NtpConfig>,
    dns: dns::DnsConfig,
    route: cheese_rules::RuleSection,
    rule_sets: cheese_rules::RuleSetOptions,
    default_domain_resolver: Option<DomainResolverConfig>,
    outbound_socket_defaults: cheese_transport::socket::Options,
    namespaces: HashMap<PathBuf, Namespace>,
    find_process: bool,
    find_neighbor: bool,
    cache_file: Option<CacheFile>,
    clash: Option<cheese_control::clash::Options>,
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
        let document = cheese_rules::config_json::parse(&source)?;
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
                let document = cheese_rules::config_json::parse(source).map_err(|error| {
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
        let mut route = input.route.unwrap_or_default();
        let outbound_socket_defaults = route.outbound_defaults(&inbounds)?;
        let mut dns = input.dns.unwrap_or_default().build()?;
        for (_, server) in &mut dns.servers {
            if let DnsServer::Remote(server) = server {
                resolve_namespace(&mut server.socket, &namespaces);
                server.socket.inherit_egress(&outbound_socket_defaults);
            }
        }
        let experimental = input.experimental.unwrap_or_default();
        let cache_file = build_cache_file(experimental.cache_file, &document)?;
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
            outbound_socket_defaults,
            namespaces,
            find_process: route.find_process.unwrap_or_default(),
            find_neighbor: route.find_neighbor.unwrap_or_default(),
            default_domain_resolver: service::resolver(
                route.default_domain_resolver,
                "route.default_domain_resolver",
            )?,
            cache_file,
            clash: experimental.clash_api,
            dns_services: dns::build_services(input.services.unwrap_or_default())?,
            dhcp_lease_files: input::OneOrMany::into_vec(route.dhcp_lease_files),
            rule_sources: tokio::sync::OnceCell::new(),
        })
    }

    pub(crate) fn force_platform_metadata(&self) -> (bool, bool) {
        (self.find_process, self.find_neighbor)
    }

    pub(crate) fn managed_namespaces(
        &self,
    ) -> impl Iterator<Item = std::sync::Arc<cheese_platform::namespace::Managed>> + '_ {
        self.namespaces
            .values()
            .filter_map(|namespace| match namespace {
                Namespace::Existing(_) => None,
                Namespace::Managed(namespace) => Some(namespace.clone()),
            })
    }

    pub(crate) fn outbound_socket_defaults(&self) -> &cheese_transport::socket::Options {
        &self.outbound_socket_defaults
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
        if self.service.inbounds.is_empty()
            && self.dns_services.is_empty()
            && self
                .clash
                .as_ref()
                .is_none_or(|options| options.external_controller.is_empty())
        {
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
    pub(crate) fn clash(&self) -> Option<&cheese_control::clash::Options> {
        self.clash.as_ref()
    }
    pub(crate) fn clash_modes(&self) -> Vec<String> {
        self.route
            .clash_modes()
            .into_iter()
            .chain(self.dns.rules.clash_modes())
            .collect()
    }
    pub(crate) fn cache_file(&self) -> Option<&CacheFile> {
        self.cache_file.as_ref()
    }
    pub(crate) fn rule_sources(&self) -> &tokio::sync::OnceCell<Vec<LoadedRuleSet>> {
        &self.rule_sources
    }

    pub(crate) fn rule_resources(
        &self,
    ) -> Result<Vec<cheese_rules::ExternalRuleSet<'_>>, cheese_rules::CompileError> {
        let sets = self.tun_rule_sets().map(String::as_str).collect::<Vec<_>>();
        self.rule_sets
            .external_sources_for(&[&self.route, &self.dns.rules], &sets)
    }

    fn tun_rule_sets(&self) -> impl Iterator<Item = &String> {
        self.inbounds()
            .iter()
            .filter_map(|inbound| match &inbound.kind {
                InboundKind::Tun(tun) => Some(tun.include_sets.iter().chain(&tun.exclude_sets)),
                _ => None,
            })
            .flatten()
    }

    pub(crate) fn rule_definitions(&self) -> RuleDefinitions {
        RuleDefinitions {
            route: self.route.clone(),
            dns: self.dns.rules.clone(),
            sets: self.rule_sets.clone(),
            route_sets: self.tun_rule_sets().cloned().collect(),
        }
    }

    pub(crate) fn compile_rules(
        &self,
        kind: cheese_rules::RuleKind,
    ) -> Result<cheese_rules::RuleProgram, cheese_rules::CompileError> {
        let sources = self
            .rule_sources
            .get()
            .map(Vec::as_slice)
            .unwrap_or_default();
        self.compile_rules_with(kind, sources)
    }

    pub(crate) fn compile_rules_with(
        &self,
        kind: cheese_rules::RuleKind,
        sources: &[LoadedRuleSet],
    ) -> Result<cheese_rules::RuleProgram, cheese_rules::CompileError> {
        let rules = match kind {
            cheese_rules::RuleKind::Route => &self.route,
            cheese_rules::RuleKind::Dns => &self.dns.rules,
        };
        compile_rule_program(rules, &self.rule_sets, kind, sources)
    }
}

fn build_cache_file(
    input: Option<dns::CacheFileInput>,
    document: &Map<String, Value>,
) -> Result<Option<CacheFile>, ServiceConfigError> {
    input
        .filter(|file| file.enabled == Some(true))
        .map(|file| {
            let id = file.cache_id.unwrap_or_default();
            Ok(CacheFile {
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
        use cheese_rules::{ActionKind, MatchContext, RuleKind, Step};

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
