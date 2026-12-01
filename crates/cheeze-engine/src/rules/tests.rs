use super::*;

const POLICIES: &str = r#"{
  "outbounds": [
    {"type":"direct","tag":"direct"}, {"type":"direct","tag":"fallback"}
  ],
  "route": {
    "rules": [
      {"inbound":"tun","action":"sniff"},
      {"network":"tcp","domain_suffix":"example.com","ip_cidr":"203.0.113.0/24",
       "port":443,"port_range":"8000:9000","outbound":"direct"}
    ],
    "final":"fallback"
  },
  "dns": {
    "servers":[{"type":"local","tag":"local"}],
    "rules":[
      {"query_type":"A","action":"route-options","disable_cache":true},
      {"type":"logical","mode":"and","rules":[
        {"query_type":["A",28]},
        {"type":"logical","mode":"or","invert":true,"rules":[
          {"domain_suffix":".example.org"}, {"domain":"blocked.example"}
        ]}
      ],"server":"local"},
      {"query_type":28,"action":"predefined","rcode":"NXDOMAIN"}
    ],
    "final":"local"
  }
}"#;

fn match_at<'a>(step: Option<Step<'a>>, expected: usize, kind: ActionKind) -> &'a Action {
    let Some(Step::Match { index, action }) = step else {
        panic!("expected rule {expected}, got {step:?}");
    };
    assert_eq!(index, expected);
    assert_eq!(action.kind(), kind);
    action
}

#[test]
fn route_can_match_new_metadata_after_a_continuing_action() {
    let config = Config::parse(POLICIES).unwrap();
    let program = RuleProgram::from_config(&config, RuleKind::Route).unwrap();
    let mut cursor = program.cursor();
    let mut context = MatchContext {
        inbound: Some("tun"),
        network: Some(Network::Tcp),
        destination_port: 8443,
        ..Default::default()
    };

    match_at(cursor.advance(&context), 0, ActionKind::Sniff);
    context.domain = Some("MEDIA.EXAMPLE.COM");
    let action = match_at(cursor.advance(&context), 1, ActionKind::Route);
    assert_eq!(action.parameters()["outbound"], "direct");
    assert!(cursor.advance(&context).is_none());
}

#[test]
fn route_combines_address_and_port_alternatives_but_requires_each_group() {
    let config = Config::parse(POLICIES).unwrap();
    let program = RuleProgram::from_config(&config, RuleKind::Route).unwrap();
    let ips = ["203.0.113.9".parse().unwrap()];
    let mut context = MatchContext {
        network: Some(Network::Tcp),
        resolved_ips: &ips,
        destination_port: 443,
        ..Default::default()
    };

    match_at(program.cursor().advance(&context), 1, ActionKind::Route);
    context.destination_port = 80;
    assert!(matches!(
        program.cursor().advance(&context),
        Some(Step::Final(Some("fallback")))
    ));
    context.destination_port = 443;
    context.resolved_ips = &[];
    context.domain = Some("notexample.com");
    assert!(matches!(
        program.cursor().advance(&context),
        Some(Step::Final(Some("fallback")))
    ));
}

#[test]
fn dns_supports_query_type_names_and_codes_and_nested_inversion() {
    let config = Config::parse(POLICIES).unwrap();
    let program = RuleProgram::from_config(&config, RuleKind::Dns).unwrap();
    let mut cursor = program.cursor();
    let mut query = MatchContext {
        domain: Some("example.org"),
        dns_query_type: Some(DnsQueryType::A),
        ..Default::default()
    };

    let options = match_at(cursor.advance(&query), 0, ActionKind::RouteOptions);
    assert_eq!(options.parameters()["disable_cache"], true);
    let route = match_at(cursor.advance(&query), 1, ActionKind::Route);
    assert_eq!(route.parameters()["server"], "local");
    assert!(cursor.advance(&query).is_none());

    query.domain = Some("www.example.org");
    query.dns_query_type = Some(DnsQueryType::Aaaa);
    match_at(program.cursor().advance(&query), 2, ActionKind::Predefined);
    query.dns_query_type = Some(DnsQueryType::Mx);
    let mut cursor = program.cursor();
    assert!(matches!(
        cursor.advance(&query),
        Some(Step::Final(Some("local")))
    ));
    assert!(cursor.advance(&query).is_none());
}

#[test]
fn enums_preserve_custom_network_names_and_dns_codes() {
    let source = r#"{
        "route":{"rules":[{"network":["icmp","custom"],"outbound":"direct"}]},
        "dns":{"rules":[{"query_type":[0,65280,"AAAA"],"server":"local"}]}
    }"#;
    let config = Config::parse(source).unwrap();
    let route = RuleProgram::from_config(&config, RuleKind::Route).unwrap();
    let dns = RuleProgram::from_config(&config, RuleKind::Dns).unwrap();

    let mut context = MatchContext {
        network: Some(Network::from("custom")),
        ..Default::default()
    };
    assert_eq!(context.network, Some(Network::Other("custom".into())));
    match_at(route.cursor().advance(&context), 0, ActionKind::Route);
    context.network = Some(Network::Icmp);
    match_at(route.cursor().advance(&context), 0, ActionKind::Route);

    for kind in [DnsQueryType::from(65280), DnsQueryType::from(28)] {
        context.dns_query_type = Some(kind);
        match_at(dns.cursor().advance(&context), 0, ActionKind::Route);
    }
    assert_eq!(DnsQueryType::from(65280), DnsQueryType::Other(65280));
    assert_eq!(DnsQueryType::from(28), DnsQueryType::Aaaa);
    context.dns_query_type = Some(DnsQueryType::from(0));
    assert!(matches!(
        dns.cursor().advance(&context),
        Some(Step::Final(None))
    ));
    assert_eq!(config.source(), source);
}

#[test]
fn reports_unsupported_conditions_and_nested_actions_at_their_rule() {
    for (source, location) in [
        (
            r#"{"route":{"rules":[{"rule_set":"geo","outbound":"direct"}]}}"#,
            "route.rules[0]",
        ),
        (
            r#"{"dns":{"rules":[{"match_response":true,"server":"local"}]}}"#,
            "dns.rules[0]",
        ),
        (
            r#"{"route":{"rules":[{"type":"logical","mode":"and","rules":[{"domain":"example.org","outbound":"direct"}],"outbound":"direct"}]}}"#,
            "route.rules[0].rules[0]",
        ),
    ] {
        let config = Config::parse(source).unwrap();
        let kind = if location.starts_with("dns.") {
            RuleKind::Dns
        } else {
            RuleKind::Route
        };
        let error = RuleProgram::from_config(&config, kind).unwrap_err();
        assert_eq!(error.path, location);
    }
}
