use std::{io, net::IpAddr, sync::OnceLock};

use cheeze_rules::{
    Action, ActionKind, DnsDecision, DnsQueryId, DnsResponse, DnsStep, MatchContext,
    PredefinedResponse, RuleProgram, Step,
};
use hickory_proto::{op::ResponseCode, rr::RecordType};
use tokio::task::JoinSet;

use crate::{ExchangeOptions, Message, RejectedCache, Resolver, Strategy, lookup_host_with};

/// Drives the DNS rule program with real queries to caller-selected upstreams.
pub struct Policy {
    rules: RuleProgram,
    rejected: Option<RejectedCache>,
}

impl Policy {
    /// Creates a resolver policy from a compiled DNS rule program.
    pub fn new(rules: RuleProgram) -> Self {
        Self {
            rules,
            rejected: None,
        }
    }

    /// Attaches persistent legacy address-filter results.
    pub fn with_rejected_cache(mut self, rejected: Option<RejectedCache>) -> Self {
        self.rejected = rejected;
        self
    }

    /// Resolves a hostname by evaluating DNS policy for each address-family query.
    /// The server callback receives the chosen upstream tag, or `None` for the default.
    pub async fn lookup_host(
        &self,
        host: &str,
        strategy: Strategy,
        context: &MatchContext<'_>,
        server: impl Fn(Option<&str>) -> io::Result<Resolver> + Sync,
    ) -> io::Result<Vec<IpAddr>> {
        self.lookup_host_filtered(host, strategy, context, server, |_| true)
            .await
    }

    /// Resolves a hostname while excluding actions rejected by `eligible`.
    /// This lets callers avoid an upstream that would reenter the current resolution path.
    pub async fn lookup_host_filtered(
        &self,
        host: &str,
        strategy: Strategy,
        context: &MatchContext<'_>,
        server: impl Fn(Option<&str>) -> io::Result<Resolver> + Sync,
        eligible: impl Fn(&Action) -> bool + Sync,
    ) -> io::Result<Vec<IpAddr>> {
        let server = &server;
        let eligible = &eligible;
        lookup_host_with(host, strategy, |query| {
            Box::pin(async move {
                self.exchange_filtered(&query, context, server, eligible)
                    .await
            })
        })
        .await
    }

    /// Answers a single question according to DNS rules and returns a complete message.
    /// The policy derives query metadata from the message and uses `context` for
    /// information supplied by the caller. The server callback receives an
    /// upstream tag or `None` for the default upstream.
    pub async fn exchange(
        &self,
        query: &Message,
        context: &MatchContext<'_>,
        server: &(impl Fn(Option<&str>) -> io::Result<Resolver> + Sync),
    ) -> io::Result<Message> {
        self.exchange_filtered(query, context, server, &|_| true)
            .await
    }

    async fn exchange_filtered(
        &self,
        query: &Message,
        context: &MatchContext<'_>,
        server: &(impl Fn(Option<&str>) -> io::Result<Resolver> + Sync),
        eligible: &(impl Fn(&Action) -> bool + Sync),
    ) -> io::Result<Message> {
        let [question] = query.queries.as_slice() else {
            return Err(invalid("expected one DNS question"));
        };
        let name = question.name().to_ascii();
        let context = MatchContext {
            domain: Some(name.trim_end_matches('.')),
            dns_query_type: Some(u16::from(question.query_type()).into()),
            query_client_subnet: crate::options::client_subnet(query)
                .or(context.query_client_subnet),
            query_dnssec: query
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok)
                || context.query_dnssec,
            ip_version: match question.query_type() {
                RecordType::A => Some(4),
                RecordType::AAAA => Some(6),
                _ => None,
            },
            ..context.clone()
        };
        let results: Vec<OnceLock<io::Result<Message>>> = (0..=self.rules.rule_count())
            .map(|_| OnceLock::new())
            .collect();
        if let Some(cursor) = self.rules.dns_cursor() {
            modern(query, &context, &results, cursor, server, eligible).await
        } else {
            self.legacy(query, &context, server, eligible).await
        }
    }

    async fn legacy(
        &self,
        query: &Message,
        context: &MatchContext<'_>,
        server: &(impl Fn(Option<&str>) -> io::Result<Resolver> + Sync),
        eligible: &(impl Fn(&Action) -> bool + Sync),
    ) -> io::Result<Message> {
        let mut cursor = self.rules.cursor();
        let mut options = Vec::new();
        loop {
            match cursor.advance_filtered(context, eligible) {
                Some(Step::Match { action, .. }) if action.kind() == ActionKind::RouteOptions => {
                    options.push(action)
                }
                Some(Step::Match { action, .. }) => {
                    return finish(query, Some(action), None, &options, server).await;
                }
                Some(Step::LegacyQuery { action, .. }) => {
                    let exchange = prepare(Some(action), None, &options, server)?;
                    let cache = self
                        .rejected
                        .as_ref()
                        .filter(|_| !exchange.options.disable_cache);
                    let upstream = action.parameters().server.as_deref().unwrap_or_default();
                    if let Some(cache) = cache
                        && cache.contains(upstream, query).await
                    {
                        cursor.skip_legacy_response();
                        continue;
                    }
                    let response = perform(query, exchange).await?;
                    if !matches!(
                        response.metadata.response_code,
                        ResponseCode::NoError | ResponseCode::NXDomain
                    ) {
                        cursor.skip_legacy_response();
                        continue;
                    }
                    if cursor.finish_legacy_response(context, &view(&response)) == Some(true) {
                        return Ok(response);
                    }
                    if let Some(cache) = cache {
                        cache.insert(upstream, query).await;
                    }
                }
                Some(Step::Final(tag)) => return finish(query, None, tag, &options, server).await,
                _ => return Err(invalid("DNS rule program did not select a response")),
            }
        }
    }
}

async fn modern<'a>(
    query: &Message,
    context: &MatchContext<'_>,
    results: &'a [OnceLock<io::Result<Message>>],
    mut cursor: cheeze_rules::DnsCursor<'_, 'a>,
    server: &(impl Fn(Option<&str>) -> io::Result<Resolver> + Sync),
    eligible: &(impl Fn(&Action) -> bool + Sync),
) -> io::Result<Message> {
    let mut pending = JoinSet::new();
    loop {
        match cursor.advance_filtered(context, eligible) {
            Some(DnsStep::Query {
                id,
                action,
                options,
                ..
            }) => {
                let prepared = prepare(Some(action), None, &options, server);
                let query = query.clone();
                pending.spawn(async move {
                    (
                        id,
                        match prepared {
                            Ok(exchange) => perform(&query, exchange).await,
                            Err(error) => Err(error),
                        },
                    )
                });
            }
            Some(DnsStep::Await) => {
                complete_next(&mut pending, results, &mut cursor).await?;
            }
            Some(DnsStep::Commit {
                decision, options, ..
            }) => {
                if let DnsDecision::Rule {
                    reuse: Some(id), ..
                } = decision
                {
                    while results[id.index()].get().is_none() {
                        complete_next(&mut pending, results, &mut cursor).await?;
                    }
                    pending.abort_all();
                    return match results[id.index()].get().unwrap() {
                        Ok(response) => Ok(response.clone()),
                        Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
                    };
                }
                pending.abort_all();
                return match decision {
                    DnsDecision::Rule { action, .. } => {
                        finish(query, Some(action), None, &options, server).await
                    }
                    DnsDecision::Final(tag) => finish(query, None, tag, &options, server).await,
                    DnsDecision::MissingResponse { .. } => {
                        Err(io::Error::other("DNS evaluate did not produce a response"))
                    }
                };
            }
            None => return Err(invalid("DNS rule program did not select a response")),
        }
    }
}

async fn complete_next<'a>(
    pending: &mut JoinSet<(DnsQueryId, io::Result<Message>)>,
    results: &'a [OnceLock<io::Result<Message>>],
    cursor: &mut cheeze_rules::DnsCursor<'_, 'a>,
) -> io::Result<()> {
    let (id, response) = pending
        .join_next()
        .await
        .ok_or_else(|| io::Error::other("no pending DNS exchange"))?
        .map_err(io::Error::other)?;
    let response = results[id.index()].get_or_init(|| response);
    if let Err(error) = response {
        tracing::debug!(query_id = id.index(), %error, "DNS rule exchange failed");
    }
    cursor.complete(id, response.as_ref().ok().map(view));
    Ok(())
}

fn view(response: &Message) -> DnsResponse<'_> {
    DnsResponse {
        rcode: i64::from(u16::from(response.metadata.response_code)),
        answer: &response.answers,
        authority: &response.authorities,
        additional: &response.additionals,
    }
}

/// A DNS rule deliberately suppressed a response.
#[derive(Debug)]
pub struct QueryDropped;

impl std::fmt::Display for QueryDropped {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DNS query dropped by rule")
    }
}

impl std::error::Error for QueryDropped {}

async fn finish(
    query: &Message,
    action: Option<&Action>,
    fallback: Option<&str>,
    options: &[&Action],
    server: &(impl Fn(Option<&str>) -> io::Result<Resolver> + Sync),
) -> io::Result<Message> {
    match action.map(Action::kind) {
        Some(ActionKind::Reject) => {
            if action.is_some_and(Action::drops_dns_request) {
                return Err(io::Error::new(io::ErrorKind::TimedOut, QueryDropped));
            }
            Ok(response(query, ResponseCode::Refused))
        }
        Some(ActionKind::Predefined) => {
            let records = PredefinedResponse::from_action(action.unwrap()).map_err(invalid)?;
            let mut response = response(query, records.rcode.into());
            response.answers = records.answer;
            response.authorities = records.authority;
            response.additionals = records.additional;
            response.metadata.authoritative = true;
            response.metadata.recursion_desired = true;
            response.metadata.recursion_available = true;
            let question = query.queries[0].name();
            let name = question.to_ascii().to_ascii_lowercase();
            for record in response
                .answers
                .iter_mut()
                .chain(&mut response.authorities)
                .chain(&mut response.additionals)
            {
                let owner = record.name.to_ascii().to_ascii_lowercase();
                if owner.strip_prefix("*.").is_some_and(|suffix| {
                    name.strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
                }) {
                    record.name = question.clone();
                }
            }
            Ok(response)
        }
        Some(ActionKind::Route) | None => {
            perform(query, prepare(action, fallback, options, server)?).await
        }
        _ => Err(invalid("unsupported terminal DNS action")),
    }
}

fn response(query: &Message, code: ResponseCode) -> Message {
    let mut response = Message::error_msg(query.metadata.id, query.metadata.op_code, code);
    response.queries = query.queries.clone();
    response
}

struct Exchange {
    server: Resolver,
    options: ExchangeOptions,
}

fn prepare(
    action: Option<&Action>,
    fallback: Option<&str>,
    options: &[&Action],
    server: &(impl Fn(Option<&str>) -> io::Result<Resolver> + Sync),
) -> io::Result<Exchange> {
    let tag = action
        .and_then(|action| action.parameters().server.as_deref())
        .or(fallback);
    let mut exchange = Exchange {
        server: server(tag)?,
        options: ExchangeOptions::default(),
    };
    for option in options.iter().copied().chain(action) {
        exchange.options = exchange.options.overlay(action_options(option)?);
    }
    Ok(exchange)
}

/// Translates a validated DNS or resolve action to exchange options.
pub fn action_options(action: &Action) -> io::Result<ExchangeOptions> {
    let fields = action.parameters();
    let configured_subnet = fields
        .client_subnet
        .as_deref()
        .filter(|value| !value.is_empty());
    let remove_subnet = fields.remove_client_subnet.unwrap_or_default();
    if remove_subnet && configured_subnet.is_some() {
        return Err(invalid("client_subnet conflicts with remove_client_subnet"));
    }
    let timeout = fields
        .timeout
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|value| {
            cheeze_rules::config_json::parse_duration(value)
                .ok_or_else(|| invalid("invalid DNS timeout"))
        })
        .transpose()?
        .filter(|timeout| !timeout.is_zero());
    Ok(ExchangeOptions {
        strategy: fields.strategy.as_deref().and_then(parse_strategy),
        disable_cache: fields.disable_cache.unwrap_or_default(),
        disable_optimistic_cache: fields.disable_optimistic_cache.unwrap_or_default(),
        rewrite_ttl: fields.rewrite_ttl,
        timeout,
        client_subnet: if remove_subnet {
            Some(crate::Subnet::Remove)
        } else {
            configured_subnet.map(crate::Subnet::parse).transpose()?
        },
    })
}

/// Parses a case-sensitive address strategy name used in configuration.
/// Returns `None` for unsupported names.
pub fn parse_strategy(value: &str) -> Option<Strategy> {
    match value {
        "prefer_ipv4" => Some(Strategy::PreferIpv4),
        "prefer_ipv6" => Some(Strategy::PreferIpv6),
        "ipv4_only" => Some(Strategy::Ipv4Only),
        "ipv6_only" => Some(Strategy::Ipv6Only),
        _ => None,
    }
}

async fn perform(query: &Message, exchange: Exchange) -> io::Result<Message> {
    exchange
        .server
        .exchange_with_options(query, exchange.options)
        .await
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

#[cfg(test)]
mod tests {
    use cheeze_rules::{RuleKind, config_json};

    use super::*;

    #[tokio::test]
    async fn reject_drops_floods_unless_configured_to_always_reply() {
        let config = config_json::parse(
            r#"{"dns":{"rules":[
            {"domain":"limited.example","action":"reject"},
            {"domain":"always.example","action":"reject","no_drop":true}
        ]}}"#,
        )
        .unwrap();
        let program = RuleProgram::from_config(&config, RuleKind::Dns).unwrap();
        let policy = Policy::new(program);
        let context = MatchContext::default();
        let limited = crate::named_query("limited.example", RecordType::A).unwrap();
        let always = crate::named_query("always.example", RecordType::A).unwrap();
        fn server(_: Option<&str>) -> io::Result<Resolver> {
            panic!("reject opened an upstream");
        }
        for _ in 0..50 {
            assert_eq!(
                policy
                    .exchange(&limited, &context, &server)
                    .await
                    .unwrap()
                    .metadata
                    .response_code,
                ResponseCode::Refused
            );
            assert_eq!(
                policy
                    .exchange(&always, &context, &server)
                    .await
                    .unwrap()
                    .metadata
                    .response_code,
                ResponseCode::Refused
            );
        }
        let error = policy
            .exchange(&limited, &context, &server)
            .await
            .unwrap_err();
        assert!(error.get_ref().unwrap().is::<QueryDropped>());
        assert_eq!(
            policy
                .exchange(&always, &context, &server)
                .await
                .unwrap()
                .metadata
                .response_code,
            ResponseCode::Refused
        );
    }

    #[tokio::test]
    async fn skips_persistently_rejected_legacy_answers_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rdrc.db");
        let config = config_json::parse(
            r#"{"dns":{"rules":[
            {"ip_cidr":"192.0.2.0/24","server":"filtered"},
            {"action":"predefined","answer":["legacy.example. 60 IN A 192.0.2.7"]}
        ]}}"#,
        )
        .unwrap();
        let query = crate::named_query("legacy.example", RecordType::A).unwrap();
        let forwarded = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for _ in 0..2 {
            let rejected = RejectedCache::persistent(
                path.clone(),
                b"legacy",
                std::time::Duration::from_secs(60),
            );
            let policy = Policy::new(RuleProgram::from_config(&config, RuleKind::Dns).unwrap())
                .with_rejected_cache(Some(rejected));
            let response = policy
                .exchange(&query, &MatchContext::default(), &|tag| {
                    use std::sync::atomic::Ordering;
                    assert_eq!(tag, Some("filtered"));
                    let forwarded = forwarded.clone();
                    Ok(Resolver::with_exchange(move |query| {
                        let forwarded = forwarded.clone();
                        Box::pin(async move {
                            forwarded.fetch_add(1, Ordering::Relaxed);
                            let mut answer = response(&query, ResponseCode::NoError);
                            answer.answers.push(crate::Record::from_rdata(
                                query.queries[0].name().clone(),
                                60,
                                crate::RData::from(std::net::Ipv4Addr::new(203, 0, 113, 3)),
                            ));
                            Ok(answer)
                        })
                    }))
                })
                .await
                .unwrap();
            assert_eq!(response.answers[0].data.to_string(), "192.0.2.7");
        }
        assert_eq!(forwarded.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn predefined_and_rejected_queries_do_not_open_an_upstream() {
        let config = config_json::parse(r#"{"dns":{"rules":[
            {"domain":"yes.example","query_type":"A","action":"predefined","answer":["yes.example. 30 IN A 127.0.0.1"]},
            {"action":"reject"}
        ]}}"#).unwrap();
        let policy = Policy::new(RuleProgram::from_config(&config, RuleKind::Dns).unwrap());
        let server =
            |_: Option<&str>| panic!("this policy should respond without selecting a server");
        let context = MatchContext::default();
        let addresses = policy
            .lookup_host("yes.example", Strategy::Ipv4Only, &context, server)
            .await
            .unwrap();
        assert_eq!(addresses, ["127.0.0.1".parse::<IpAddr>().unwrap()]);
        let error = policy
            .lookup_host("no.example", Strategy::Ipv4Only, &context, server)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Refused"));
    }
}
