//! Evaluates routing rules using caller-supplied network and sniffing capabilities.

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
};

use cheese_rules::{Action, ActionKind, MatchContext, Network, RuleProgram, Step};
use cheese_transport::tcp::Destination;

mod sniff;
use cheese_sniff::Sniffed;
pub use sniff::{Plan, Sniffer};

/// Services available while evaluating a route.
pub trait NetworkContext: Send + Sync {
    /// Returns the active control-plane mode, if configured.
    fn clash_mode(&self) -> Option<Arc<str>> {
        None
    }

    /// Resolves a configured or default outbound to its tag.
    fn outbound_tag(&self, requested: Option<&str>) -> Option<&str>;

    /// Restores a domain from its FakeIP address, when applicable.
    fn fake_domain(&self, address: IpAddr) -> io::Result<Option<String>>;

    /// Retrieves a domain previously observed at this address.
    fn reverse_domain(&self, address: IpAddr) -> Option<String>;

    /// Performs a route resolution action with the supplied DNS policy.
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        server: Option<&'a str>,
        strategy: Option<cheese_dns::Strategy>,
        context: &'a MatchContext<'_>,
        options: cheese_dns::ExchangeOptions,
    ) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a;

    /// Applies any destination resolution required by the selected outbound.
    fn resolve_direct<'a>(
        &'a self,
        outbound: &'a str,
        target: &'a Destination,
        context: &'a MatchContext<'_>,
    ) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a;
}

/// Evaluates one consistent routing program per request.
pub struct Router {
    rules: RwLock<Arc<RuleProgram>>,
}

/// Failure produced during route selection.
#[derive(Debug)]
pub enum RouteError {
    /// A rule rejected the request.
    Rejected,
    /// A rule or outbound cannot be used for the request.
    Unavailable,
    /// Destination resolution failed.
    Resolve(io::Error),
}

/// Terminal routing decision.
#[derive(Debug)]
pub enum RouteDecision {
    /// Forward to the selected outbound and targets.
    Dial(Selection),
    /// Dispatch the request to the DNS service.
    HijackDns,
}

/// Outbound and ordered destination candidates chosen by the policy.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Selection {
    /// Outbound tag resolved by the network context.
    pub outbound: String,
    /// Candidate destinations, in dial order.
    pub targets: Vec<Destination>,
    /// Description of the terminal rule, if a rule selected the outbound.
    pub rule: Option<String>,
    /// Executable path associated with the source socket when available.
    pub process_path: Option<String>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl Router {
    /// Creates a router using the supplied rule program.
    pub fn new(rules: RuleProgram) -> Self {
        Self {
            rules: RwLock::new(Arc::new(rules)),
        }
    }

    /// Publishes a new program for subsequent route selections.
    pub fn replace_rules(&self, rules: RuleProgram) {
        *self.rules.write().unwrap() = Arc::new(rules);
    }

    /// Returns display information for the current routing rules.
    pub fn rules(&self) -> Vec<cheese_rules::RuleDescription> {
        self.rules.read().unwrap().descriptions().cloned().collect()
    }

    /// Reports whether a configured rule can evaluate the specified action.
    pub fn has_action(&self, action: ActionKind) -> bool {
        self.rules.read().unwrap().has_action(action)
    }

    /// Reports which host metadata the current rules can match.
    pub fn platform_needs(&self) -> cheese_rules::PlatformNeeds {
        self.rules.read().unwrap().platform_needs()
    }

    /// Evaluates rules that can be resolved from the packet before interception.
    pub fn pre_match(&self, context: &MatchContext<'_>) -> Option<ActionKind> {
        let rules = self.rules.read().unwrap().clone();
        let mut cursor = rules.cursor();
        let mut candidate = context.clone();
        let original = (
            candidate.destination_ip,
            candidate.destination_domain,
            candidate.destination_port,
        );
        let mut resolved = Vec::new();
        loop {
            match cursor.advance(&candidate) {
                Some(Step::Match { action, .. }) => match action.kind() {
                    ActionKind::RouteOptions => {
                        apply_options(action, &mut candidate, &mut resolved).ok()?
                    }
                    ActionKind::Bypass => {
                        apply_options(action, &mut candidate, &mut resolved).ok()?;
                        let target = (
                            candidate.destination_ip,
                            candidate.destination_domain,
                            candidate.destination_port,
                        );
                        return (target == original).then_some(ActionKind::Bypass);
                    }
                    ActionKind::Reject => return Some(ActionKind::Reject),
                    _ => return None,
                },
                _ => return None,
            }
        }
    }

    /// Evaluates routing rules and returns the terminal action.
    pub async fn select(
        &self,
        outbounds: &impl NetworkContext,
        inbound: Option<(&str, SocketAddr)>,
        destination: &Destination,
        auth_user: Option<&str>,
        network: Network,
        sniffer: &mut impl Sniffer,
    ) -> Result<RouteDecision, RouteError> {
        self.select_with_context(
            outbounds,
            inbound,
            destination,
            MatchContext {
                auth_user,
                network: Some(network),
                ..Default::default()
            },
            sniffer,
        )
        .await
    }

    /// Evaluates routing rules using process and network metadata supplied by the caller.
    pub async fn select_with_context(
        &self,
        outbounds: &impl NetworkContext,
        inbound: Option<(&str, SocketAddr)>,
        destination: &Destination,
        supplied: MatchContext<'_>,
        sniffer: &mut impl Sniffer,
    ) -> Result<RouteDecision, RouteError> {
        let network = supplied.network.clone().unwrap_or(Network::Tcp);
        let (fake_domain, reverse_domain) = destination_domains(outbounds, destination)?;
        let mut context = match_context(
            inbound,
            destination,
            supplied,
            network.clone(),
            fake_domain.as_deref(),
            reverse_domain.as_deref(),
        );
        let mode = outbounds.clash_mode();
        context.clash_mode = mode.as_deref();
        let mut resolved = Vec::new();
        let mut sniffed = None;
        let rules = self.rules.read().unwrap().clone();
        let mut cursor = rules.cursor();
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
                            break (action.parameters().outbound(), Some(index));
                        }
                    }
                    ActionKind::Resolve => {
                        if let Some(host) = context.destination_domain {
                            resolved = resolve(outbounds, host, action, &probe)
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
        let mut selection = selection(
            outbounds,
            tag,
            &with_sniffed(&context, sniffed.as_ref()),
            resolved,
        )
        .await;
        if let (Some(index), Ok(selection)) = (rule, &mut selection)
            && let Some(rule) = rules.descriptions().nth(index)
        {
            selection.rule = Some(format!("{} => {}", rule.payload, rule.action));
        }
        log_selection(&context, destination, tag, rule, &selection);
        selection.map(RouteDecision::Dial)
    }
}

async fn selection(
    outbounds: &impl NetworkContext,
    tag: Option<&str>,
    context: &MatchContext<'_>,
    mut resolved: Vec<std::net::IpAddr>,
) -> Result<Selection, RouteError> {
    let outbound = outbounds.outbound_tag(tag).ok_or(RouteError::Unavailable)?;
    let port = context.destination_port;
    let target = match (context.destination_ip, context.destination_domain) {
        (Some(ip), _) => Destination::Ip(SocketAddr::new(ip, port)),
        (None, Some(host)) => Destination::Domain(host.to_owned(), port),
        _ => return Err(RouteError::Unavailable),
    };
    if resolved.is_empty() && matches!(target, Destination::Domain(..)) {
        resolved = outbounds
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
    Ok(Selection {
        outbound: outbound.to_owned(),
        targets,
        rule: None,
        process_path: context.process.path.map(str::to_owned),
    })
}

async fn resolve(
    outbounds: &impl NetworkContext,
    host: &str,
    action: &Action,
    context: &MatchContext<'_>,
) -> io::Result<Vec<std::net::IpAddr>> {
    let fields = action.parameters();
    let server = fields.server.as_deref().filter(|tag| !tag.is_empty());
    let strategy = fields
        .strategy
        .as_deref()
        .filter(|name| !name.is_empty())
        .map(|name| {
            cheese_dns::parse_strategy(name)
                .ok_or_else(|| invalid("invalid route resolve strategy"))
        })
        .transpose()?;
    outbounds
        .resolve(
            host,
            server,
            strategy,
            context,
            cheese_dns::action_options(action)?,
        )
        .await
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
            outbound = selection.outbound, targets = ?selection.targets,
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

fn destination_domains(
    network: &impl NetworkContext,
    destination: &Destination,
) -> Result<(Option<String>, Option<String>), RouteError> {
    let Destination::Ip(address) = destination else {
        return Ok((None, None));
    };
    let fake_domain = network
        .fake_domain(address.ip())
        .map_err(RouteError::Resolve)?;
    let reverse_domain = if fake_domain.is_none() {
        network.reverse_domain(address.ip())
    } else {
        None
    };
    Ok((fake_domain, reverse_domain))
}

fn match_context<'a>(
    inbound: Option<(&'a str, SocketAddr)>,
    destination: &'a Destination,
    supplied: MatchContext<'a>,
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
        auth_user: supplied.auth_user,
        source_ip: inbound.map(|(_, peer)| peer.ip()),
        source_port: inbound.map_or(0, |(_, peer)| peer.port()),
        network: Some(network),
        destination_ip,
        domain: reverse_domain,
        destination_domain,
        destination_port,
        ..supplied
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
    let options = action.parameters();
    if let Some(key) = options
        .keys()
        .find(|key| !matches!(*key, "outbound" | "override_address" | "override_port"))
    {
        tracing::debug!(key, "unsupported TCP route option");
        return Err(RouteError::Unavailable);
    }
    if options
        .override_address
        .as_ref()
        .is_some_and(|host| host.contains('\0'))
    {
        return Err(RouteError::Unavailable);
    }
    let previous = (context.destination_ip, context.destination_domain);
    action.apply_route_options(context);
    if previous != (context.destination_ip, context.destination_domain) {
        resolved.clear();
    }
    Ok(())
}
