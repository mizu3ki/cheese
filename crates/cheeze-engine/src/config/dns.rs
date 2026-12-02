use std::path::PathBuf;

use cheeze_transport::tcp::Destination;
use serde::Deserialize;

use super::DomainResolverConfig;
use super::input::present;
use super::service::{DecodeResult, ResolverInput, ServerInput, StrategyInput, invalid, resolver};

#[derive(Default, Deserialize)]
pub(super) struct DnsInput {
    servers: Option<Vec<ServerOptions>>,
    strategy: Option<StrategyInput>,
    #[serde(flatten)]
    rules: cheeze_rules::RuleSection,
    reverse_mapping: Option<bool>,
    disable_cache: Option<bool>,
    cache_capacity: Option<u32>,
}

#[derive(Deserialize)]
struct ServerOptions {
    #[serde(rename = "type")]
    kind: String,
    tag: Option<String>,
    #[serde(flatten)]
    server: ServerInput,
    detour: Option<String>,
    domain_resolver: Option<ResolverInput>,
    inet4_range: Option<String>,
    inet6_range: Option<String>,
}

#[derive(Default, Deserialize)]
pub(super) struct ExperimentalInput {
    pub(super) cache_file: Option<CacheFileInput>,
}

#[derive(Deserialize)]
pub(super) struct CacheFileInput {
    pub(super) enabled: Option<bool>,
    pub(super) store_dns: Option<bool>,
    pub(super) path: Option<PathBuf>,
    pub(super) cache_id: Option<String>,
}

pub(crate) struct CacheFile {
    pub path: Option<PathBuf>,
    pub namespace: Vec<u8>,
}

pub(crate) struct DnsConfig {
    pub servers: Vec<(String, DnsServer)>,
    pub strategy: cheeze_dns::Strategy,
    pub rules: cheeze_rules::RuleSection,
    pub reverse_mapping: bool,
    pub disable_cache: bool,
    pub cache_capacity: u64,
}

pub(crate) enum DnsServer {
    Local,
    FakeIp {
        v4: Option<ipnet::IpNet>,
        v6: Option<ipnet::IpNet>,
    },
    Remote {
        tcp: bool,
        target: Destination,
        detour: Option<String>,
        bootstrap: Option<DomainResolverConfig>,
    },
    Unsupported(String),
}

impl DnsInput {
    pub(super) fn build(self) -> DecodeResult<DnsConfig> {
        let mut tags = std::collections::HashSet::new();
        let servers = self
            .servers
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(index, options)| {
                let tag = present(options.tag.clone()).unwrap_or_else(|| index.to_string());
                if !tags.insert(tag.clone()) {
                    return Err(invalid(format!("duplicate DNS server tag {tag:?}")));
                }
                let server = options.build(&tag)?;
                Ok((tag, server))
            })
            .collect::<DecodeResult<_>>()?;
        Ok(DnsConfig {
            servers,
            strategy: self
                .strategy
                .and_then(StrategyInput::strategy)
                .unwrap_or_default(),
            rules: self.rules,
            reverse_mapping: self.reverse_mapping.unwrap_or_default(),
            disable_cache: self.disable_cache.unwrap_or_default(),
            cache_capacity: u64::from(self.cache_capacity.unwrap_or_default()).max(1024),
        })
    }
}

impl ServerOptions {
    fn build(self, tag: &str) -> DecodeResult<DnsServer> {
        match self.kind.as_str() {
            "local" => Ok(DnsServer::Local),
            "fakeip" => {
                let range = |text: Option<String>, name, ipv4| {
                    text.map(|text| {
                        text.parse::<ipnet::IpNet>()
                            .ok()
                            .filter(|prefix| prefix.addr().is_ipv4() == ipv4)
                            .ok_or_else(|| invalid(format!("FakeIP {name}: invalid prefix")))
                    })
                    .transpose()
                };
                Ok(DnsServer::FakeIp {
                    v4: range(self.inet4_range, "inet4_range", true)?,
                    v6: range(self.inet6_range, "inet6_range", false)?,
                })
            }
            "tcp" | "udp" => {
                let path = format!("DNS server {tag:?}");
                let target = self.server.destination(&path, Some(53))?;
                let bootstrap = resolver(self.domain_resolver, &format!("{path}.domain_resolver"))?;
                let detour = present(self.detour);
                if matches!(target, Destination::Domain(..))
                    && bootstrap.is_none()
                    && detour.is_none()
                {
                    return Err(invalid(format!(
                        "{path}: missing domain_resolver for DNS server host"
                    )));
                }
                Ok(DnsServer::Remote {
                    tcp: self.kind == "tcp",
                    target,
                    detour,
                    bootstrap,
                })
            }
            _ => Ok(DnsServer::Unsupported(self.kind)),
        }
    }
}
