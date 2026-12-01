use std::{io, net::SocketAddr, sync::Arc};

use cheeze_rules::{Action, ActionKind, MatchContext, Network, RuleProgram, Step};
use cheeze_transport::tcp::Destination;
use serde_json::Value;

use super::{
    invalid,
    outbound::Outbounds,
    sniff::{Plan, Sniffed, Sniffer},
};
use crate::config::{dns_exchange_options, parse_domain_strategy};

pub(super) struct Router {
    pub rules: RuleProgram,
    pub outbounds: Arc<Outbounds>,
}

#[derive(Debug)]
pub(super) enum RouteError {
    Rejected,
    Unavailable,
    Resolve(io::Error),
}

#[derive(Debug)]
pub(super) enum RouteDecision {
    Dial(Selection),
    HijackDns,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Selection {
    pub outbound: usize,
    pub targets: Vec<Destination>,
}

impl Router {
    pub async fn select(
        &self,
        inbound: Option<(&str, SocketAddr)>,
        destination: &Destination,
        auth_user: Option<&str>,
        network: Network,
        sniffer: &mut impl Sniffer,
    ) -> Result<RouteDecision, RouteError> {
        let fake_domain = self.mapped_destination(destination)?;
        let reverse_domain = match (destination, &fake_domain) {
            (Destination::Ip(address), None) => self.outbounds.reverse_domain(address.ip()),
            _ => None,
        };
        let mut context = match_context(
            inbound,
            destination,
            auth_user,
            network.clone(),
            fake_domain.as_deref(),
            reverse_domain.as_deref(),
        );
        let mut resolved = Vec::new();
        let mut sniffed = None;
        let mut cursor = self.rules.cursor();
        let (tag, rule) = loop {
            let probe = MatchContext {
                resolved_ips: &resolved,
                ..with_sniffed(&context, sniffed.as_ref())
            };
            match cursor.advance(&probe) {
                Some(Step::Match { action, index }) => match action.kind() {
                    ActionKind::RouteOptions | ActionKind::Route | ActionKind::Bypass => {
                        apply_options(action, &mut context, &mut resolved)?;
                        if action.kind() != ActionKind::RouteOptions {
                            break (
                                action.parameters().get("outbound").and_then(Value::as_str),
                                Some(index),
                            );
                        }
                    }
                    ActionKind::Resolve => {
                        if let Some(host) = context.destination_domain {
                            resolved = self
                                .resolve(host, action, &probe)
                                .await
                                .map_err(RouteError::Resolve)?;
                        }
                    }
                    ActionKind::Sniff => {
                        if let Some(protocol) = probe.protocol {
                            tracing::debug!(
                                inbound = probe.inbound,
                                protocol,
                                "duplicate sniff skipped"
                            );
                        } else {
                            sniffed = sniff_route(action, &context, &network, sniffer).await?;
                        }
                    }
                    ActionKind::Reject | ActionKind::HijackDns => {
                        return terminate_route(
                            inbound,
                            &network,
                            destination,
                            index,
                            action.kind(),
                        );
                    }
                    _ => return Err(RouteError::Unavailable),
                },
                Some(Step::Final(tag)) => break (tag, None),
                _ => return Err(RouteError::Unavailable),
            }
        };
        let selection = self
            .selection(tag, &with_sniffed(&context, sniffed.as_ref()), resolved)
            .await;
        log_selection(
            &context,
            destination,
            tag,
            rule,
            &self.outbounds,
            &selection,
        );
        selection.map(RouteDecision::Dial)
    }

    fn mapped_destination(&self, destination: &Destination) -> Result<Option<String>, RouteError> {
        match destination {
            Destination::Ip(address) => self
                .outbounds
                .fake_domain(address.ip())
                .map_err(RouteError::Resolve),
            Destination::Domain(..) => Ok(None),
        }
    }

    async fn selection(
        &self,
        tag: Option<&str>,
        context: &MatchContext<'_>,
        mut resolved: Vec<std::net::IpAddr>,
    ) -> Result<Selection, RouteError> {
        let outbound = self.outbounds.index(tag).ok_or(RouteError::Unavailable)?;
        let port = context.destination_port;
        let target = match (context.destination_ip, context.destination_domain) {
            (Some(ip), _) => Destination::Ip(SocketAddr::new(ip, port)),
            (None, Some(host)) => Destination::Domain(host.to_owned(), port),
            _ => return Err(RouteError::Unavailable),
        };
        if resolved.is_empty() && matches!(target, Destination::Domain(..)) {
            resolved = self
                .outbounds
                .resolve_direct(outbound, &target, context)
                .await
                .map_err(RouteError::Resolve)?;
        }
        let targets = if resolved.is_empty() {
            vec![target]
        } else {
            resolved
                .into_iter()
                .map(|ip| Destination::Ip(SocketAddr::new(ip, port)))
                .collect()
        };
        Ok(Selection { outbound, targets })
    }

    async fn resolve(
        &self,
        host: &str,
        action: &Action,
        context: &MatchContext<'_>,
    ) -> io::Result<Vec<std::net::IpAddr>> {
        let fields = action.parameters();
        let server = fields
            .get("server")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty());
        let strategy = fields
            .get("strategy")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .map(|name| {
                parse_domain_strategy(name).ok_or_else(|| invalid("invalid route resolve strategy"))
            })
            .transpose()?;
        if let Some(key) = fields.keys().find(|key| {
            !matches!(
                key.as_str(),
                "server"
                    | "strategy"
                    | "disable_cache"
                    | "disable_optimistic_cache"
                    | "rewrite_ttl"
            )
        }) {
            return Err(invalid(format!("unsupported route resolve option {key}")));
        }
        self.outbounds
            .resolve(
                host,
                server,
                strategy,
                context,
                dns_exchange_options(fields, "route.resolve").map_err(invalid)?,
            )
            .await
    }
}

fn terminate_route(
    inbound: Option<(&str, SocketAddr)>,
    network: &Network,
    destination: &Destination,
    rule: usize,
    action: ActionKind,
) -> Result<RouteDecision, RouteError> {
    tracing::debug!(
        inbound = inbound.map(|(tag, _)| tag), source = ?inbound.map(|(_, source)| source),
        network = network.as_str(), ?destination, rule, ?action, "route decided"
    );
    if action == ActionKind::Reject {
        Err(RouteError::Rejected)
    } else {
        Ok(RouteDecision::HijackDns)
    }
}

fn log_selection(
    context: &MatchContext<'_>,
    destination: &Destination,
    requested_outbound: Option<&str>,
    rule: Option<usize>,
    outbounds: &Outbounds,
    result: &Result<Selection, RouteError>,
) {
    let inbound = context.inbound;
    let source = context
        .source_ip
        .map(|ip| SocketAddr::new(ip, context.source_port));
    let network = context.network.as_ref().map(Network::as_str);
    match result {
        Ok(selection) => tracing::debug!(
            inbound, ?source, network, ?destination, rule, fallback = rule.is_none(),
            outbound = outbounds.tag(selection.outbound), targets = ?selection.targets,
            "route selected outbound"
        ),
        Err(error) => tracing::debug!(
            inbound,
            ?source,
            network,
            ?destination,
            rule,
            requested_outbound,
            ?error,
            "route selection failed"
        ),
    }
}

fn match_context<'a>(
    inbound: Option<(&'a str, SocketAddr)>,
    destination: &'a Destination,
    auth_user: Option<&'a str>,
    network: Network,
    fake_domain: Option<&'a str>,
    reverse_domain: Option<&'a str>,
) -> MatchContext<'a> {
    let (destination_ip, destination_domain, destination_port) = match destination {
        Destination::Ip(address) if fake_domain.is_some() => (None, fake_domain, address.port()),
        Destination::Ip(address) => (Some(address.ip()), None, address.port()),
        Destination::Domain(host, port) => (None, Some(host.as_str()), *port),
    };
    MatchContext {
        inbound: inbound.map(|(tag, _)| tag),
        auth_user,
        source_ip: inbound.map(|(_, peer)| peer.ip()),
        source_port: inbound.map_or(0, |(_, peer)| peer.port()),
        network: Some(network),
        destination_ip,
        domain: reverse_domain,
        destination_domain,
        destination_port,
        ..Default::default()
    }
}

fn with_sniffed<'a>(context: &MatchContext<'a>, sniffed: Option<&'a Sniffed>) -> MatchContext<'a> {
    let mut context = context.clone();
    if let Some(sniffed) = sniffed {
        context.protocol = Some(sniffed.protocol.name());
        context.domain = sniffed.domain.as_deref().or(context.domain);
        context.client = sniffed.client.as_deref();
    }
    context
}

async fn sniff_route(
    action: &Action,
    context: &MatchContext<'_>,
    network: &Network,
    sniffer: &mut impl Sniffer,
) -> Result<Option<Sniffed>, RouteError> {
    let inbound = context.inbound;
    let port = context.destination_port;
    let transport = network.as_str();
    if matches!(port, 25 | 465 | 587 | 143 | 993 | 110 | 995) {
        tracing::debug!(
            inbound,
            network = transport,
            port,
            "sniff skipped on server-first port"
        );
        return Ok(None);
    }
    let plan = Plan::from_action(action, network).ok_or(RouteError::Unavailable)?;
    if plan.is_empty() {
        return Ok(None);
    }
    let result = sniffer.sniff(plan).await;
    if let Some(found) = &result {
        tracing::debug!(
            inbound,
            network = transport,
            port,
            protocol = found.protocol.name(),
            domain = found.domain.as_deref(),
            client = found.client.as_deref(),
            "sniffed protocol"
        );
    } else {
        tracing::debug!(
            inbound,
            network = transport,
            port,
            "sniff did not identify a protocol"
        );
    }
    Ok(result)
}

fn apply_options<'a>(
    action: &'a Action,
    context: &mut MatchContext<'a>,
    resolved: &mut Vec<std::net::IpAddr>,
) -> Result<(), RouteError> {
    for (key, value) in action.parameters() {
        let supported = match key.as_str() {
            "outbound" => true,
            "override_address" => {
                value.is_null() || value.as_str().is_some_and(|host| !host.contains('\0'))
            }
            "override_port" => {
                value.is_null()
                    || value
                        .as_u64()
                        .is_some_and(|port| u16::try_from(port).is_ok())
            }
            _ => false,
        };
        if !supported {
            tracing::debug!(key, "invalid or unsupported TCP route option");
            return Err(RouteError::Unavailable);
        }
    }
    let previous = (context.destination_ip, context.destination_domain);
    action.apply_route_options(context);
    if previous != (context.destination_ip, context.destination_domain) {
        resolved.clear();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::config::{OutboundConfig, OutboundKind};
    use cheeze_rules::RuleKind;

    #[tokio::test]
    async fn matches_later_rules_against_the_overridden_destination() {
        let config = Config::parse(r#"{"route":{"rules":[
            {"inbound":"socks","action":"route-options","override_address":"127.0.0.1","override_port":4321},
            {"ip_cidr":"127.0.0.0/8","port":4321,"outbound":"matched"}
        ]}}"#).unwrap();
        let router = Router {
            rules: RuleProgram::from_config(&config, RuleKind::Route).unwrap(),
            outbounds: Arc::new(
                Outbounds::new(
                    ["default", "matched"]
                        .map(|tag| OutboundConfig {
                            tag: tag.into(),
                            kind: OutboundKind::Direct,
                            detour: None,
                            tls: None,
                            domain_resolver: None,
                        })
                        .into(),
                    None,
                )
                .unwrap(),
            ),
        };
        let Ok(RouteDecision::Dial(selection)) = router
            .select(
                Some(("socks", "127.0.0.1:12345".parse().unwrap())),
                &Destination::Domain("example.invalid".into(), 80),
                None,
                Network::Tcp,
                &mut None,
            )
            .await
        else {
            panic!("expected a route to the overridden IP address");
        };
        assert_eq!(
            Some(selection.outbound),
            router.outbounds.index(Some("matched"))
        );
        assert_eq!(
            selection.targets,
            [Destination::Ip(SocketAddr::from(([127, 0, 0, 1], 4321)))]
        );
    }
}
