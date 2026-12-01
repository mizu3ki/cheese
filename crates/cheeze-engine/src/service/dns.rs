use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use cheeze_dns::{Resolver, Strategy};
use serde_json::{Map, Value};

use super::invalid;
use crate::config::{DomainResolverConfig, parse_domain_strategy, section_field};

fn server_address(fields: &Map<String, Value>, tag: &str) -> io::Result<SocketAddr> {
    if section_field(fields, "type").and_then(Value::as_str) != Some("udp") {
        return Err(invalid(format!("DNS server {tag:?}: expected type udp")));
    }
    if let Some(field) = fields.keys().find(|field| {
        !["type", "tag", "server", "server_port"]
            .iter()
            .any(|name| field.eq_ignore_ascii_case(name))
    }) {
        return Err(invalid(format!(
            "DNS server {tag:?}: unsupported option {field}"
        )));
    }
    let address = section_field(fields, "server")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<IpAddr>().ok())
        .ok_or_else(|| invalid(format!("DNS server {tag:?}.server: expected an IP address")))?;
    let port = match section_field(fields, "server_port") {
        None | Some(Value::Null) => 53,
        Some(value) => value
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| invalid(format!("DNS server {tag:?}.server_port: expected a port")))?,
    };
    Ok(SocketAddr::new(address, if port == 0 { 53 } else { port }))
}

pub(super) struct ConfiguredResolver {
    resolver: Resolver,
    strategy: Strategy,
}

impl ConfiguredResolver {
    pub fn new(config: DomainResolverConfig, dns: Option<&Value>) -> io::Result<Self> {
        let section = dns
            .and_then(Value::as_object)
            .ok_or_else(|| invalid("domain_resolver requires a dns configuration"))?;
        let servers = section_field(section, "servers")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("dns.servers: expected an array"))?;
        let mut matches = servers
            .iter()
            .filter_map(Value::as_object)
            .filter(|fields| {
                section_field(fields, "tag").and_then(Value::as_str) == Some(&config.server)
            });
        let settings = matches
            .next()
            .ok_or_else(|| invalid(format!("DNS server not found: {:?}", config.server)))?;
        if matches.next().is_some() {
            return Err(invalid(format!(
                "duplicate DNS server tag {:?}",
                config.server
            )));
        }
        let address = server_address(settings, &config.server)?;
        let strategy = match (config.strategy, section_field(section, "strategy")) {
            (Some(strategy), _) => strategy,
            (None, None | Some(Value::Null)) => Strategy::default(),
            (None, Some(Value::String(value))) if value.is_empty() => Strategy::default(),
            (None, Some(value)) => value
                .as_str()
                .and_then(parse_domain_strategy)
                .ok_or_else(|| invalid("dns.strategy: invalid DNS strategy"))?,
        };
        Ok(Self {
            resolver: Resolver::new(address),
            strategy,
        })
    }

    pub async fn lookup(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        Ok(self
            .resolver
            .lookup_host(host, self.strategy)
            .await?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }
}

pub(super) struct DnsRuntime {
    policy: cheeze_dns::Policy,
    servers: Vec<(String, Map<String, Value>)>,
    strategy: Strategy,
}

impl DnsRuntime {
    pub fn new(config: &crate::config::Config) -> io::Result<Option<Self>> {
        let Some(section) =
            section_field(config.document(), "dns").filter(|value| !value.is_null())
        else {
            return Ok(None);
        };
        let section = section
            .as_object()
            .ok_or_else(|| invalid("dns: expected an object"))?;
        let mut servers = Vec::new();
        let entries = match section_field(section, "servers") {
            None | Some(Value::Null) => &[][..],
            Some(Value::Array(entries)) => entries,
            _ => return Err(invalid("dns.servers: expected an array")),
        };
        for (index, value) in entries.iter().enumerate() {
            let fields = value
                .as_object()
                .ok_or_else(|| invalid(format!("dns.servers[{index}]: expected an object")))?;
            let tag = section_field(fields, "tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .map_or_else(|| index.to_string(), str::to_owned);
            if servers.iter().any(|(known, _)| known == &tag) {
                return Err(invalid(format!("duplicate DNS server tag {tag:?}")));
            }
            servers.push((tag, fields.clone()));
        }
        let rules = cheeze_rules::RuleProgram::from_config(config, cheeze_rules::RuleKind::Dns)
            .map_err(invalid)?;
        if servers.is_empty()
            && rules.rule_count() == 0
            && section_field(section, "final")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        {
            return Ok(None);
        }
        let strategy = match section_field(section, "strategy") {
            None | Some(Value::Null) => Strategy::default(),
            Some(Value::String(value)) if value.is_empty() => Strategy::default(),
            Some(value) => value
                .as_str()
                .and_then(parse_domain_strategy)
                .ok_or_else(|| invalid("dns.strategy: invalid DNS strategy"))?,
        };
        Ok(Some(Self {
            policy: cheeze_dns::Policy::new(rules),
            servers,
            strategy,
        }))
    }

    fn server(&self, tag: Option<&str>) -> io::Result<Resolver> {
        let selected = match tag {
            Some(tag) => self.servers.iter().find(|(key, _)| key == tag),
            None => self.servers.first(),
        };
        let (tag, fields) = selected.ok_or_else(|| match tag {
            Some(tag) => invalid(format!("DNS server not found: {tag:?}")),
            None => invalid("no default DNS server configured"),
        })?;
        server_address(fields, tag).map(Resolver::new)
    }

    pub async fn lookup(
        &self,
        host: &str,
        tag: Option<&str>,
        strategy: Option<Strategy>,
        context: &cheeze_rules::MatchContext<'_>,
    ) -> io::Result<Vec<IpAddr>> {
        let strategy = strategy.unwrap_or(self.strategy);
        if tag.is_some() {
            self.server(tag)?.lookup_host(host, strategy).await
        } else {
            self.policy
                .lookup_host(host, strategy, context, |tag| self.server(tag))
                .await
        }
    }
}
