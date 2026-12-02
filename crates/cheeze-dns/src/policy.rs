use std::{io, net::IpAddr, sync::OnceLock};

use cheeze_rules::{
    Action, ActionKind, DnsDecision, DnsQueryId, DnsResponse, DnsStep, MatchContext,
    PredefinedResponse, RuleProgram, Step,
};
use hickory_proto::{op::ResponseCode, rr::RecordType};
use tokio::task::JoinSet;

use crate::{ExchangeOptions, Message, Resolver, Strategy, lookup_host_with};

/// Drives the DNS rule program with real queries to caller-selected upstreams.
pub struct Policy {
    rules: RuleProgram,
}

impl Policy {
    /// Creates a resolver policy from a compiled DNS rule program.
    pub fn new(rules: RuleProgram) -> Self {
        Self { rules }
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
                    let response = finish(query, Some(action), None, &options, server).await?;
                    if cursor.finish_legacy_response(context, &view(&response)) == Some(true) {
                        return Ok(response);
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

async fn finish(
    query: &Message,
    action: Option<&Action>,
    fallback: Option<&str>,
    options: &[&Action],
    server: &(impl Fn(Option<&str>) -> io::Result<Resolver> + Sync),
) -> io::Result<Message> {
    match action.map(Action::kind) {
        Some(ActionKind::Reject) => {
            if action
                .and_then(|rule| rule.parameters().get("method"))
                .and_then(|value| value.as_str())
                == Some("drop")
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "DNS query dropped by rule",
                ));
            }
            Ok(response(query, ResponseCode::Refused))
        }
        Some(ActionKind::Predefined) => {
            let records = PredefinedResponse::from_action(action.unwrap()).map_err(invalid)?;
            let mut response = response(query, records.rcode.into());
            response.answers = records.answer;
            response.authorities = records.authority;
            response.additionals = records.additional;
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
    strategy: Option<Strategy>,
}

fn prepare(
    action: Option<&Action>,
    fallback: Option<&str>,
    options: &[&Action],
    server: &(impl Fn(Option<&str>) -> io::Result<Resolver> + Sync),
) -> io::Result<Exchange> {
    let tag = action
        .and_then(|action| action.parameters().get("server"))
        .and_then(|value| value.as_str())
        .or(fallback);
    let mut exchange = Exchange {
        server: server(tag)?,
        options: ExchangeOptions::default(),
        strategy: None,
    };
    for option in options.iter().copied().chain(action) {
        for (key, value) in option.parameters() {
            if value.is_null() {
                continue;
            }
            match key.as_str() {
                "rewrite_ttl" => {
                    exchange.options.rewrite_ttl = Some(
                        value
                            .as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .ok_or_else(|| invalid("invalid DNS rewrite_ttl"))?,
                    )
                }
                "strategy" => {
                    exchange.strategy = parse_strategy(value.as_str().unwrap_or_default())
                }
                "disable_cache" => {
                    exchange.options.disable_cache |= value
                        .as_bool()
                        .ok_or_else(|| invalid("invalid DNS disable_cache value"))?;
                }
                "tag" | "server" | "race" | "speculative" | "disable_optimistic_cache" => {}
                _ => return Err(invalid(format!("unsupported DNS action option {key}"))),
            }
        }
    }
    Ok(exchange)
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
    let record_type = query.queries[0].query_type();
    if matches!(
        (record_type, exchange.strategy),
        (RecordType::A, Some(Strategy::Ipv6Only)) | (RecordType::AAAA, Some(Strategy::Ipv4Only))
    ) {
        return Ok(response(query, ResponseCode::NoError));
    }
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
