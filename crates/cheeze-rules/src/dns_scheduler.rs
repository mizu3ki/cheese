use std::collections::HashMap;

use super::{Action, ActionKind, DnsResponse, MatchContext, Rule, RuleProgram, normalized_domain};

/// Identifier for a query started by one DNS cursor.
/// Use it with the cursor that issued it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsQueryId(usize);

impl DnsQueryId {
    /// Returns the zero-based query number within the issuing cursor.
    pub fn index(self) -> usize {
        self.0
    }
}

/// Terminal result of evaluating a DNS rule program.
#[derive(Debug)]
pub enum DnsDecision<'program> {
    /// A matched rule determines what to do with the request.
    Rule {
        /// Zero-based rule index.
        index: usize,
        /// Terminal action the caller should execute.
        action: &'program Action,
        /// Query to reuse, such as a prior evaluation or speculative upstream query.
        reuse: Option<DnsQueryId>,
    },
    /// No rule committed. Use the explicit final upstream or the host's default.
    Final(Option<&'program str>),
    /// A respond action matched but the response it references is unavailable.
    MissingResponse {
        /// Zero-based index of the respond rule.
        index: usize,
    },
}

/// Work requested from the host as a DNS cursor advances.
#[derive(Debug)]
pub enum DnsStep<'program> {
    /// Perform the action's query and report its result using its ID.
    Query {
        /// Identifier to pass to [`DnsCursor::complete`] when the query finishes.
        id: DnsQueryId,
        /// Zero-based index of the rule that issued the query.
        index: usize,
        /// Action selecting the upstream and query behavior.
        action: &'program Action,
        /// DNS option actions accumulated before the query was issued, in rule order.
        options: Vec<&'program Action>,
    },
    /// Wait for a pending query to complete before advancing again.
    Await,
    /// Apply the final decision and stop advancing the cursor.
    Commit {
        /// Selected DNS outcome.
        decision: DnsDecision<'program>,
        /// DNS option actions accumulated for the selected outcome, in rule order.
        options: Vec<&'program Action>,
        /// Outstanding queries the caller can cancel. A query retained by the
        /// decision is excluded.
        cancel: Vec<DnsQueryId>,
    },
}

/// Per-request evaluator for a modern DNS rule program.
///
/// Drive it with [`Self::advance`], run the requested queries, and report their
/// outcomes with [`Self::complete`]. Completed response records stay borrowed
/// for the lifetime parameter `'response`.
#[derive(Debug)]
pub struct DnsCursor<'program, 'response> {
    program: &'program RuleProgram,
    next: usize,
    finished: bool,
    queries: Vec<Query<'response>>,
    anonymous: Option<DnsQueryId>,
    named: HashMap<&'program str, DnsQueryId>,
    armed: Vec<Armed<'program>>,
    speculative: Option<DnsQueryId>,
    options: Vec<&'program Action>,
}

#[derive(Debug)]
enum Query<'response> {
    Pending,
    Ready(DnsResponse<'response>),
    Failed,
}

#[derive(Debug)]
struct Armed<'program> {
    index: usize,
    waits: Vec<DnsQueryId>,
    anonymous: Option<DnsQueryId>,
    options: Vec<&'program Action>,
}

impl<'program, 'response> DnsCursor<'program, 'response> {
    pub(super) fn new(program: &'program RuleProgram) -> Self {
        Self {
            program,
            next: 0,
            finished: false,
            queries: Vec::new(),
            anonymous: None,
            named: HashMap::new(),
            armed: Vec::new(),
            speculative: None,
            options: Vec::new(),
        }
    }

    /// Reports a completed query. None indicates the query failed.
    /// Returns false for unknown, duplicate, or already cancelled completions.
    pub fn complete(&mut self, id: DnsQueryId, response: Option<DnsResponse<'response>>) -> bool {
        if self.finished || !self.is_pending(id) {
            return false;
        }
        self.queries[id.0] = response.map_or(Query::Failed, Query::Ready);
        true
    }

    /// Advances until the host must start a query, wait, or commit a result.
    /// Returns `None` after a terminal decision has been emitted.
    pub fn advance(&mut self, context: &MatchContext<'_>) -> Option<DnsStep<'program>> {
        self.advance_filtered(context, |_| true)
    }

    /// Advances while skipping rules whose action is rejected by `eligible`.
    pub fn advance_filtered(
        &mut self,
        context: &MatchContext<'_>,
        eligible: impl Fn(&Action) -> bool,
    ) -> Option<DnsStep<'program>> {
        if self.finished {
            return None;
        }
        let domain = normalized_domain(context);
        loop {
            if let Some(step) = self.commit_ready_race(context, domain.as_deref()) {
                return Some(step);
            }
            let Some(rule) = self.program.rules.get(self.next) else {
                return Some(if self.armed.is_empty() {
                    self.commit(
                        DnsDecision::Final(self.program.final_tag.as_deref()),
                        self.options.clone(),
                    )
                } else {
                    DnsStep::Await
                });
            };
            if !eligible(&rule.action) {
                self.next += 1;
                continue;
            }
            let matches = self.walk_rule(rule, context, domain.as_deref());
            if let Some(step) = matches {
                return Some(step);
            }
        }
    }

    fn walk_rule(
        &mut self,
        rule: &'program Rule,
        context: &MatchContext<'_>,
        domain: Option<&str>,
    ) -> Option<DnsStep<'program>> {
        let waits = self.pending_references(rule);
        if rule.action.is_race() {
            self.armed.push(Armed {
                index: self.next,
                waits,
                anonymous: self.anonymous,
                options: self.options.clone(),
            });
            self.next += 1;
            return None;
        }
        if !waits.is_empty() {
            return Some(DnsStep::Await);
        }
        if !self.matches(rule, context, domain, self.anonymous) {
            self.next += 1;
            return None;
        }
        let index = self.next;
        let action = &rule.action;
        match action.kind() {
            ActionKind::RouteOptions => {
                self.options.push(action);
                self.next += 1;
                None
            }
            ActionKind::Evaluate => {
                if !self.armed.is_empty() && !action.is_speculative() {
                    return Some(DnsStep::Await);
                }
                let id = self.start_query();
                let tag = action
                    .parameters()
                    .get("tag")
                    .and_then(serde_json::Value::as_str);
                if let Some(tag) = tag.filter(|tag| !tag.is_empty()) {
                    self.named.insert(tag, id);
                } else {
                    self.anonymous = Some(id);
                }
                self.next += 1;
                Some(DnsStep::Query {
                    id,
                    index,
                    action,
                    options: self.options.clone(),
                })
            }
            _ if !self.armed.is_empty() => {
                if action.kind() == ActionKind::Route
                    && action.is_speculative()
                    && self.speculative.is_none()
                {
                    let id = self.start_query();
                    self.speculative = Some(id);
                    return Some(DnsStep::Query {
                        id,
                        index,
                        action,
                        options: self.options.clone(),
                    });
                }
                Some(DnsStep::Await)
            }
            ActionKind::Respond
                if self
                    .response_query(action, self.anonymous)
                    .is_some_and(|id| self.is_pending(id)) =>
            {
                Some(DnsStep::Await)
            }
            _ => Some(self.commit_rule(
                index,
                self.anonymous,
                self.options.clone(),
                self.speculative,
            )),
        }
    }

    fn pending_references(&self, rule: &Rule) -> Vec<DnsQueryId> {
        let mut refs = Vec::new();
        rule.matcher.response_references(&mut refs);
        refs.into_iter()
            .filter_map(|tag| match tag {
                Some(tag) => self.named.get(tag).copied(),
                None => self.anonymous,
            })
            .filter(|id| self.is_pending(*id))
            .collect()
    }

    fn start_query(&mut self) -> DnsQueryId {
        let id = DnsQueryId(self.queries.len());
        self.queries.push(Query::Pending);
        id
    }

    fn is_pending(&self, id: DnsQueryId) -> bool {
        matches!(self.queries.get(id.0), Some(Query::Pending))
    }

    fn response(&self, id: DnsQueryId) -> Option<&DnsResponse<'response>> {
        match self.queries.get(id.0) {
            Some(Query::Ready(response)) => Some(response),
            _ => None,
        }
    }

    fn response_query(&self, action: &Action, anonymous: Option<DnsQueryId>) -> Option<DnsQueryId> {
        match action.response_tag() {
            Some(tag) => self.named.get(tag).copied(),
            None => anonymous,
        }
    }

    fn matches(
        &self,
        rule: &Rule,
        context: &MatchContext<'_>,
        domain: Option<&str>,
        anonymous: Option<DnsQueryId>,
    ) -> bool {
        let responses: Vec<_> = self
            .named
            .iter()
            .filter_map(|(&tag, &id)| self.response(id).map(|response| (tag, *response)))
            .collect();
        let context = MatchContext {
            dns_response: anonymous.and_then(|id| self.response(id)),
            named_dns_responses: &responses,
            ..context.clone()
        };
        rule.matcher.matches(&context, domain)
    }

    fn commit_ready_race(
        &mut self,
        context: &MatchContext<'_>,
        domain: Option<&str>,
    ) -> Option<DnsStep<'program>> {
        let mut index = 0;
        while index < self.armed.len() {
            if self.armed[index]
                .waits
                .iter()
                .any(|id| self.is_pending(*id))
            {
                index += 1;
                continue;
            }
            let armed = self.armed.remove(index);
            let rule = &self.program.rules[armed.index];
            if self.matches(rule, context, domain, armed.anonymous) {
                return Some(self.commit_rule(armed.index, armed.anonymous, armed.options, None));
            }
        }
        None
    }

    fn commit_rule(
        &mut self,
        index: usize,
        anonymous: Option<DnsQueryId>,
        options: Vec<&'program Action>,
        speculative: Option<DnsQueryId>,
    ) -> DnsStep<'program> {
        let action = &self.program.rules[index].action;
        let reuse = match action.kind() {
            ActionKind::Respond => {
                let id = self
                    .response_query(action, anonymous)
                    .filter(|id| self.response(*id).is_some());
                if id.is_none() {
                    return self.commit(DnsDecision::MissingResponse { index }, options);
                }
                id
            }
            ActionKind::Route => speculative,
            _ => None,
        };
        self.commit(
            DnsDecision::Rule {
                index,
                action,
                reuse,
            },
            options,
        )
    }

    fn commit(
        &mut self,
        decision: DnsDecision<'program>,
        options: Vec<&'program Action>,
    ) -> DnsStep<'program> {
        self.finished = true;
        let keep = match decision {
            DnsDecision::Rule {
                index,
                action,
                reuse,
            } => {
                tracing::trace!(section = "dns", index, action = ?action.kind(), "matched rule");
                reuse
            }
            _ => None,
        };
        let cancel = (0..self.queries.len())
            .map(DnsQueryId)
            .filter(|id| Some(*id) != keep && self.is_pending(*id))
            .collect();
        DnsStep::Commit {
            decision,
            options,
            cancel,
        }
    }
}
