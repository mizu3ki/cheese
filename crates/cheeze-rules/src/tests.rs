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
    let config = config_json::parse(POLICIES).unwrap();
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
    assert_eq!(action.parameters().outbound(), Some("direct"));
    assert!(cursor.advance(&context).is_none());
}

#[test]
fn route_combines_address_and_port_alternatives_but_requires_each_group() {
    let config = config_json::parse(POLICIES).unwrap();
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
    let config = config_json::parse(POLICIES).unwrap();
    let program = RuleProgram::from_config(&config, RuleKind::Dns).unwrap();
    let mut cursor = program.cursor();
    let mut query = MatchContext {
        domain: Some("example.org"),
        dns_query_type: Some(DnsQueryType::A),
        ..Default::default()
    };

    let options = match_at(cursor.advance(&query), 0, ActionKind::RouteOptions);
    assert_eq!(options.parameters().disable_cache, Some(true));
    let route = match_at(cursor.advance(&query), 1, ActionKind::Route);
    assert_eq!(route.parameters().server.as_deref(), Some("local"));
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
    let config = config_json::parse(source).unwrap();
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
}

#[test]
fn reports_unsupported_conditions_and_nested_actions_at_their_rule() {
    for (source, location) in [
        (
            r#"{"route":{"rules":[{"rule_set":"geo","outbound":"direct"}]}}"#,
            "route.rules[0]",
        ),
        (
            r#"{"dns":{"rules":[{"race":true,"match_response":true,"server":"local"}]}}"#,
            "dns.rules[0]",
        ),
        (
            r#"{"route":{"rules":[{"type":"logical","mode":"and","rules":[{"domain":"example.org","outbound":"direct"}],"outbound":"direct"}]}}"#,
            "route.rules[0].rules[0]",
        ),
    ] {
        let config = config_json::parse(source).unwrap();
        let kind = if location.starts_with("dns.") {
            RuleKind::Dns
        } else {
            RuleKind::Route
        };
        let error = RuleProgram::from_config(&config, kind).unwrap_err();
        assert_eq!(error.path, location);
    }
}

const INLINE_RULE_SETS: &str = r#"{
  "outbounds":[{"type":"direct","tag":"direct"}],
  "dns":{"servers":[{"type":"local","tag":"local"}],"rules":[
    {"rule_set":"query","domain":"outer.example","server":"local"},
    {"rule_set":"source","rule_set_ip_cidr_match_source":true,"server":"local"}
  ]},
  "route":{
    "rule_set":[
      {"tag":"single","rules":[{"domain":"inner.example","network":"tcp"}]},
      {"type":"inline","tag":"multiple","rules":[{"domain":"inner.example"},{"domain":"second.example"}]},
      {"tag":"inverted","rules":[{"domain":"blocked.example","invert":true}]},
      {"tag":"logical","rules":[{"type":"logical","mode":"and","rules":[{"domain":"inner.example"},{"network":"tcp"}]}]},
      {"tag":"port","rules":[{"port":853}]},
      {"tag":"source","rules":[{"ip_cidr":"192.0.2.0/24","domain":"outer.example"}]},
      {"tag":"query","rules":[{"domain":"inner.example","query_type":"AAAA"}]}
    ],
    "rules":[
      {"domain":"outer.example","rule_set":"single","outbound":"direct"},
      {"domain":"outer.example","rule_set":"multiple","outbound":"direct"},
      {"domain":"invert.example","rule_set":"inverted","outbound":"direct"},
      {"domain":"outer.example","rule_set":"logical","outbound":"direct"},
      {"domain":"ports.example","port":53,"rule_set":["single","port"],"outbound":"direct"}
    ]
  }
}"#;

#[test]
fn inline_rule_set_grouping_depends_on_the_shape_of_each_set() {
    let config = config_json::parse(INLINE_RULE_SETS).unwrap();
    let program = RuleProgram::from_config(&config, RuleKind::Route).unwrap();
    let cases = [
        ("inner.example", Network::Tcp, 443, Some(0)),
        ("outer.example", Network::Tcp, 443, Some(0)),
        ("outer.example", Network::Udp, 443, None),
        ("second.example", Network::Udp, 443, None),
        ("invert.example", Network::Udp, 443, Some(2)),
        ("ports.example", Network::Udp, 853, Some(4)),
        ("unrelated.example", Network::Udp, 853, None),
    ];
    for (domain, network, destination_port, expected) in cases {
        let context = MatchContext {
            domain: Some(domain),
            network: Some(network),
            destination_port,
            ..Default::default()
        };
        let step = program.cursor().advance(&context);
        match expected {
            Some(index) => {
                match_at(step, index, ActionKind::Route);
            }
            None => assert!(
                matches!(step, Some(Step::Final(None))),
                "{domain}: {step:?}"
            ),
        }
    }
}

#[test]
fn dns_reuses_inline_sets_and_applies_source_cidr_only_inside_the_set() {
    let config = config_json::parse(INLINE_RULE_SETS).unwrap();
    let program = RuleProgram::from_config(&config, RuleKind::Dns).unwrap();
    let mut context = MatchContext {
        domain: Some("outer.example"),
        dns_query_type: Some(DnsQueryType::Aaaa),
        ..Default::default()
    };
    match_at(program.cursor().advance(&context), 0, ActionKind::Route);

    context.dns_query_type = Some(DnsQueryType::A);
    context.destination_ip = Some("192.0.2.9".parse().unwrap());
    assert!(matches!(
        program.cursor().advance(&context),
        Some(Step::Final(None))
    ));
    context.source_ip = context.destination_ip.take();
    match_at(program.cursor().advance(&context), 1, ActionKind::Route);
}

#[test]
fn reports_unsupported_inline_fields_and_ruleset_types() {
    for (definition, location) in [
        (
            r#"{"tag":"set","rules":[{"domain":"example.com","action":"reject"}]}"#,
            "route.rule_set[0].rules[0]",
        ),
        (
            r#"{"type":"remote","tag":"set","url":"https://example.com/rules.srs"}"#,
            "route.rule_set[0]",
        ),
    ] {
        let config = config_json::parse(format!(r#"{{"route":{{"rule_set":[{definition}],"rules":[{{"rule_set":"set","outbound":"direct"}}]}}}}"#)).unwrap();
        let error = RuleProgram::from_config(&config, RuleKind::Route).unwrap_err();
        assert_eq!(error.path, location);
    }
}

#[test]
fn compiles_ascii_case_variants_of_rule_section_fields() {
    let config = config_json::parse(r#"{"ROUTE":{"RULE_SET":[{"tag":"set","rules":[{"domain":"example.com"}]}],"RULES":[{"rule_set":"set","outbound":"direct"}],"FINAL":"fallback"}}"#).unwrap();
    let route = RuleProgram::from_config(&config, RuleKind::Route).unwrap();
    let context = MatchContext {
        domain: Some("example.com"),
        ..Default::default()
    };
    match_at(route.cursor().advance(&context), 0, ActionKind::Route);
    assert!(matches!(
        route.cursor().advance(&MatchContext::default()),
        Some(Step::Final(Some("fallback")))
    ));
}

#[test]
fn decodes_rule_sections_without_validating_unrelated_config() {
    let config = config_json::parse(
        r#"{
            "route": {"rules": [], "final": "ignored"},
            "ROUTE": {"rules": null, "final": null, "unknown": true},
            "dns": {"rules": "invalid", "final": "dns-default"},
            "outbounds": [{"type": "unknown"}]
        }"#,
    )
    .unwrap();
    let route = RuleProgram::from_config(&config, RuleKind::Route).unwrap();
    assert!(matches!(
        route.cursor().advance(&MatchContext::default()),
        Some(Step::Final(None))
    ));
    let error = RuleProgram::from_config(&config, RuleKind::Dns).unwrap_err();
    assert_eq!(error.path, "dns.rules");
}

#[test]
fn validates_the_shape_of_rule_set_declarations_before_compiling() {
    let config = config_json::parse(
        r#"{
            "route": {
                "rule_set": [
                    {"tag": "unused", "type": "unknown"},
                    {"tag": "bad", "type": "local", "path": 123}
                ]
            },
            "dns": {"rules": [{"rule_set": "bad", "server": "local"}]}
        }"#,
    )
    .unwrap();
    for kind in [RuleKind::Route, RuleKind::Dns] {
        let error = RuleProgram::from_config(&config, kind).unwrap_err();
        assert!(error.path.starts_with("route"), "{error}");
        assert!(error.message.contains("expected a string"), "{error}");
    }
}
