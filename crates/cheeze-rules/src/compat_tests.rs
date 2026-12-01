use base64::{Engine as _, engine::general_purpose::STANDARD};
use hickory_proto::rr::{Name, RData, rdata::A};

use super::*;

#[test]
fn route_options_override_destination_used_by_later_rules() {
    let config = config_json::parse(r#"{"route":{"rules":[
        {"inbound":"tun","action":"route-options","override_address":"updated.example","override_port":853},
        {"domain":"updated.example","port":853,"outbound":"direct"}
    ]}}"#).unwrap();
    let program = RuleProgram::from_config(&config, RuleKind::Route).unwrap();
    let mut input = MatchContext {
        inbound: Some("tun"),
        destination_domain: Some("original.example"),
        destination_port: 53,
        resolved_ips: &["192.0.2.1".parse().unwrap()],
        ..Default::default()
    };
    let mut cursor = program.cursor();
    let Some(Step::Match { index: 0, action }) = cursor.advance(&input) else {
        panic!("expected route options");
    };
    action.apply_route_options(&mut input);
    assert!(input.resolved_ips.is_empty());
    assert!(matches!(
        cursor.advance(&input),
        Some(Step::Match { index: 1, .. })
    ));
}

#[test]
fn rejects_empty_route_options_and_go_incompatible_port_ranges() {
    for rule in [
        r#"{"network":"tcp","action":"route-options","udp_connect":false,"override_port":0}"#,
        r#"{"port_range":"+53:443","outbound":"direct"}"#,
    ] {
        let config = config_json::parse(format!(r#"{{"route":{{"rules":[{rule}]}}}}"#)).unwrap();
        assert!(RuleProgram::from_config(&config, RuleKind::Route).is_err());
    }
}

#[test]
fn metadata_predicates_use_supplied_snapshots_and_go_regex_character_classes() {
    let config = config_json::parse(
        r#"{"route":{"rules":[{
      "domain_regex":"^\\w+\\.test$",
      "source_ip_is_private":true,"ip_version":4,"client":"firefox",
      "process_name":"browser","process_path_regex":"/browser$",
      "package_name_regex":"^com\\.example\\.","user":"alice","user_id":1000,
      "network_type":"wifi","network_is_expensive":true,
      "interface_address":{"wlan0":"10.0.0.0/8"},
      "network_interface_address":{"wifi":"10.0.0.0/8"},
      "default_interface_address":"10.0.0.0/8",
      "source_mac_address":"AA-BB-CC-DD-EE-FF","source_hostname":"laptop",
      "clash_mode":"Rule","preferred_by":"proxy","outbound":"direct"
    }]}}"#,
    )
    .unwrap();
    let route = RuleProgram::from_config(&config, RuleKind::Route).unwrap();
    let default = Interface {
        name: "wlan0",
        kind: InterfaceKind::Wifi,
        addresses: &["10.1.2.0/24".parse().unwrap()],
        expensive: true,
        constrained: false,
        owned_by_engine: false,
    };
    let mut input = MatchContext {
        domain: Some("abc.test"),
        source_ip: Some("192.168.1.1".parse().unwrap()),
        ip_version: Some(4),
        client: Some("firefox"),
        process: ProcessMetadata {
            path: Some("/usr/bin/browser"),
            user: Some("alice"),
            user_id: Some(1000),
            package_names: &["com.example.browser"],
            ..Default::default()
        },
        interfaces: NetworkMetadata {
            default: Some(&default),
            available: &[default],
            ..Default::default()
        },
        source_mac_address: Some("aa:bb:cc:dd:ee:ff"),
        source_hostname: Some("laptop"),
        clash_mode: Some("rule"),
        preferred_by: &["proxy"],
        ..Default::default()
    };
    assert!(matches!(
        route.cursor().advance(&input),
        Some(Step::Match { index: 0, .. })
    ));
    input.domain = Some("é.test");
    assert!(matches!(
        route.cursor().advance(&input),
        Some(Step::Final(None))
    ));
    input.domain = Some("abc.test");
    let owned_interfaces = [Interface {
        owned_by_engine: true,
        ..default
    }];
    input.interfaces.available = &owned_interfaces;
    assert!(matches!(
        route.cursor().advance(&input),
        Some(Step::Final(None))
    ));
}

const DNS_RESPONSES: &str = r#"{
  "dns":{"servers":[{"type":"local","tag":"local"}],"rules":[
    {"query_type":["A","CAA"],"query_client_subnet":"192.0.2.0/24","query_dnssec":true,
     "action":"evaluate","server":"local","tag":"candidate"},
    {"match_response":"candidate","response_rcode":"NOERROR","ip_cidr":"192.0.2.0/24",
     "response_answer":"example.com. IN A 192.0.2.9","action":"respond"},
    {"action":"reject"}
  ]}
}"#;

#[test]
fn dns_can_match_and_select_an_injected_named_response() {
    let config = config_json::parse(DNS_RESPONSES).unwrap();
    let program = RuleProgram::from_config(&config, RuleKind::Dns).unwrap();
    assert_eq!(
        DnsQueryType::from_name("CAA"),
        Some(DnsQueryType::Other(257))
    );
    let mut input = MatchContext {
        dns_query_type: Some(DnsQueryType::A),
        query_client_subnet: Some("192.0.2.128/25".parse().unwrap()),
        query_dnssec: true,
        ..Default::default()
    };
    let mut cursor = program.cursor();
    let Some(Step::Match { index: 0, action }) = cursor.advance(&input) else {
        panic!("expected evaluate");
    };
    assert_eq!(action.kind(), ActionKind::Evaluate);
    let answer = [DnsRecord::from_rdata(
        Name::from_ascii("EXAMPLE.COM.").unwrap(),
        1,
        RData::A(A::new(192, 0, 2, 9)),
    )];
    let responses = [(
        "candidate",
        DnsResponse {
            answer: &answer,
            ..Default::default()
        },
    )];
    input.named_dns_responses = &responses;
    let Some(Step::Match { index: 1, action }) = cursor.advance(&input) else {
        panic!("expected respond");
    };
    assert_eq!(action.kind(), ActionKind::Respond);
    assert_eq!(action.response_tag(), Some("candidate"));
    assert!(cursor.advance(&input).is_none());

    let mut cursor = program.cursor();
    assert!(matches!(
        cursor.advance(&input),
        Some(Step::Match { index: 0, .. })
    ));
    input.named_dns_responses = &[];
    assert!(matches!(
        cursor.advance(&input),
        Some(Step::Match { index: 2, .. })
    ));
}

#[test]
fn dns_record_matching_cannot_read_zone_includes() {
    let config = config_json::parse(
        r#"{"dns":{"rules":[{"match_response":true,
        "response_answer":"$INCLUDE /does-not-exist","action":"reject"}]}}"#,
    )
    .unwrap();
    let error = RuleProgram::from_config(&config, RuleKind::Dns).unwrap_err();
    assert!(error.to_string().contains("$INCLUDE is not allowed"));
}

// Generated by sing-box v1.14.6 rule-set compile. Each source contains a logical
// rule with domain/suffix and both IPv4/IPv6 CIDRs; versions 3–5 add their items.
const SRS_FIXTURES: &[&str] = &[
    "U1JTAXjaYmRkYGJgYmBkYGB4yMDAwMC0CgJWMIBB1Sr11PSSnKLigvzUXL2SxFS9ipyK1IJMvdy0ksS05IrSxNTiCj29VF7e/wwMbIwQTQxMLAcYmBhAxH8BBUbeHQxIACzwHwlwMjHuZg79z8AAGAAloimf",
    "U1JTAnjaYmRkYGJgYmBkYGDIYGBgYGBaBQErGMBAdpVaanpJTlFxQX5qrl5JYqpeRU5FakGmXm5aSWJackVpYmpxBZdeKu9/BgY2RogeBiaWAwxMDCDiv4ACI+8OBiQAFviPBDiZGHczh/5nYAAMAJ8EKJc=",
    "U1JTA3jaTMsxCsJAEIXhf0YRFAKitWBlubfxAItMVEgwmBX2SJITCDbebCRJs1/xige/CooiwA1Ah9mbyWE42TU1z757WBtStJCbbN09tHWK9SW/ovV5E6xyWMncoMsfyji+PUr1oTAdXlirfBdnB3bC3vkPAL5tKb0=",
    "U1JTBHjaTMtBCoJQFIXh/14lShCiaBg0avh20wIkrhUoSb7gLSlcQdCknd1IJ36DMzjwZ4KiCHAF0GHyYrQfjnaJzaPv7taGWFlITbLuFto6VvU5PSvrUxGsdFjI1KD5F+U/vj5I+WZmPHxmpfLJTg5shK3DTpC8AJbObwDhTirq",
    "U1JTBXjaTMtBCoJAGIbh958kSpCiiFZBq5Zzm3YSDPJbgYOSBnOk8ARBm242kW58Ft/igzcRDAYBbgCmH70YHPqTXrvq0Ta1ets5taEK2tytLztXFuHptA2p1SzCXMYGk3wx/Ceuj5K9mRiOOLE08pmdI7ARthF2giQpsIiwl9WlqH1uNTjfVJrbyG8ApXYxrg==",
];

#[test]
fn reads_upstream_srs_versions_from_memory() {
    let config = config_json::parse(
        r#"{"route":{"rule_set":[{"type":"local","tag":"set","path":"rules.srs"}],
        "rules":[{"rule_set":"set","outbound":"direct"}]}}"#,
    )
    .unwrap();
    for fixture in SRS_FIXTURES {
        let data = STANDARD.decode(fixture).unwrap();
        let program = RuleProgram::with_rule_sets(
            &config,
            RuleKind::Route,
            &[("set", RuleSetSource::Srs(&data))],
        )
        .unwrap();
        let mut input = MatchContext {
            domain: Some("www.example.org"),
            destination_ip: Some("2001:db8::1".parse().unwrap()),
            destination_port: 443,
            ..Default::default()
        };
        assert!(matches!(
            program.cursor().advance(&input),
            Some(Step::Match { index: 0, .. })
        ));
        input.domain = Some("suffix.test");
        assert!(matches!(
            program.cursor().advance(&input),
            Some(Step::Final(None))
        ));
        input.domain = Some("sub.suffix.test");
        input.destination_ip = Some("192.0.2.1".parse().unwrap());
        assert!(matches!(
            program.cursor().advance(&input),
            Some(Step::Match { index: 0, .. })
        ));
        let truncated = &data[..data.len() / 2];
        assert!(
            RuleProgram::with_rule_sets(
                &config,
                RuleKind::Route,
                &[("set", RuleSetSource::Srs(truncated))]
            )
            .is_err()
        );
    }
}

#[test]
fn consumes_external_source_rule_sets_without_reading_their_url() {
    let config = config_json::parse(r#"{"route":{"rule_set":[{"type":"remote","tag":"set","url":"https://example.com/rules.json?rev=5"}],
        "rules":[{"rule_set":"set","outbound":"direct"}]}}"#).unwrap();
    let source = RuleSetSource::Json(r#"{"version":5,"rules":[{"domain_suffix":"example.org"}]}"#);
    let program =
        RuleProgram::with_rule_sets(&config, RuleKind::Route, &[("set", source)]).unwrap();
    let input = MatchContext {
        domain: Some("www.example.org"),
        ..Default::default()
    };
    assert!(matches!(
        program.cursor().advance(&input),
        Some(Step::Match { index: 0, .. })
    ));
}

#[test]
fn matches_upstream_binary_adguard_rules() {
    let config = config_json::parse(
        r#"{"route":{"rule_set":[{"type":"local","tag":"set","path":"filter.srs"}],
        "rules":[{"rule_set":"set","outbound":"direct"}]}}"#,
    )
    .unwrap();
    // Generated by sing-box rule-set convert from ||ads.example^, |tracker*.example^, exact.example^.
    let data = STANDARD.decode("U1JTAnjaYmQQYGBkYGBgYOVgYGBkkA5dtWrFqlVSqTkFuYkVqXpaxSVFKcmpiYnZXBXJqYm8RSX/GQADABxqDo4=").unwrap();
    let program = RuleProgram::with_rule_sets(
        &config,
        RuleKind::Route,
        &[("set", RuleSetSource::Srs(&data))],
    )
    .unwrap();
    for (domain, expected) in [
        ("ads.example", true),
        ("sub.ads.example", true),
        ("notads.example", false),
        ("tracker01.example", true),
        ("other.example", false),
        ("exact.example", true),
        ("sub.exact.example", true),
        ("tracker.example", true),
    ] {
        let context = MatchContext {
            domain: Some(domain),
            ..Default::default()
        };
        let step = program.cursor().advance(&context);
        assert_eq!(
            matches!(step, Some(Step::Match { index: 0, .. })),
            expected,
            "{domain}"
        );
    }
}

#[test]
fn legacy_dns_filters_injected_addresses_before_commit() {
    let config = config_json::parse(r#"{"dns":{"rules":[
        {"type":"logical","mode":"and","rules":[{"domain":"example.com"},{"ip_cidr":"192.0.2.0/24"}],"server":"one"},
        {"action":"reject"}
    ]}}"#).unwrap();
    let program = RuleProgram::from_config(&config, RuleKind::Dns).unwrap();
    let mut context = MatchContext {
        domain: Some("example.com"),
        dns_query_type: Some(DnsQueryType::A),
        ..Default::default()
    };
    let mut cursor = program.cursor();
    assert!(matches!(
        cursor.advance(&context),
        Some(Step::LegacyQuery { index: 0, .. })
    ));
    assert_eq!(
        cursor.finish_legacy_response(&context, &DnsResponse::default()),
        Some(false)
    );
    assert!(matches!(
        cursor.advance(&context),
        Some(Step::Match { index: 1, .. })
    ));

    let mut cursor = program.cursor();
    assert!(matches!(
        cursor.advance(&context),
        Some(Step::LegacyQuery { index: 0, .. })
    ));
    let answer = [DnsRecord::from_rdata(
        Name::from_ascii("example.com.").unwrap(),
        1,
        RData::A(A::new(192, 0, 2, 9)),
    )];
    let response = DnsResponse {
        answer: &answer,
        ..Default::default()
    };
    assert_eq!(
        cursor.finish_legacy_response(&context, &response),
        Some(true)
    );
    assert!(cursor.advance(&context).is_none());

    context.dns_query_type = Some(DnsQueryType::Txt);
    assert!(matches!(
        program.cursor().advance(&context),
        Some(Step::Match { index: 1, .. })
    ));
}

#[test]
fn dns_references_must_follow_their_evaluate_action() {
    let config = config_json::parse(
        r#"{"dns":{"rules":[
        {"match_response":"later","action":"respond"},
        {"action":"evaluate","server":"server","tag":"later"}
    ]}}"#,
    )
    .unwrap();
    let error = RuleProgram::from_config(&config, RuleKind::Dns).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("dns.rules[0]: undefined evaluate tag")
    );
}

const DNS_RACE: &str = r#"{
    "dns":{"servers":[
        {"type":"local","tag":"slow"},{"type":"local","tag":"fast"},{"type":"local","tag":"fallback"}
    ],"rules":[
        {"action":"evaluate","server":"slow","tag":"slow"},
        {"action":"evaluate","server":"fast","tag":"fast"},
        {"match_response":"slow","response_rcode":"NOERROR","race":true,"action":"respond"},
        {"match_response":"fast","response_rcode":"NOERROR","race":true,"action":"respond"},
        {"action":"route","server":"fallback","speculative":true}
    ]}
}"#;

fn next_dns_query(
    cursor: &mut DnsCursor<'_, '_>,
    context: &MatchContext<'_>,
    expected: usize,
) -> DnsQueryId {
    let Some(DnsStep::Query { index, id, .. }) = cursor.advance(context) else {
        panic!("expected query from rule {expected}");
    };
    assert_eq!(index, expected);
    id
}

#[test]
fn racing_dns_prefers_a_ready_match_and_cancels_losing_queries() {
    let config = config_json::parse(DNS_RACE).unwrap();
    let program = RuleProgram::from_config(&config, RuleKind::Dns).unwrap();
    let context = MatchContext::default();
    assert!(matches!(
        program.cursor().advance(&context),
        Some(Step::UseDnsCursor)
    ));
    let mut cursor = program.dns_cursor().unwrap();
    let slow = next_dns_query(&mut cursor, &context, 0);
    let fast = next_dns_query(&mut cursor, &context, 1);
    let fallback = next_dns_query(&mut cursor, &context, 4);
    assert!(matches!(cursor.advance(&context), Some(DnsStep::Await)));
    assert!(cursor.complete(fast, Some(DnsResponse::default())));

    let Some(DnsStep::Commit {
        decision:
            DnsDecision::Rule {
                index: 3,
                reuse: Some(id),
                ..
            },
        cancel,
        ..
    }) = cursor.advance(&context)
    else {
        panic!("expected the ready response to win");
    };
    assert_eq!(id, fast);
    assert_eq!(cancel, [slow, fallback]);
    assert!(!cursor.complete(slow, Some(DnsResponse::default())));
    assert!(cursor.advance(&context).is_none());
}

#[test]
fn speculative_route_waits_for_race_misses_and_reuses_its_query() {
    let config = config_json::parse(DNS_RACE).unwrap();
    let program = RuleProgram::from_config(&config, RuleKind::Dns).unwrap();
    let context = MatchContext::default();
    let mut cursor = program.dns_cursor().unwrap();
    let slow = next_dns_query(&mut cursor, &context, 0);
    let fast = next_dns_query(&mut cursor, &context, 1);
    let fallback = next_dns_query(&mut cursor, &context, 4);
    let miss = DnsResponse {
        rcode: 3,
        ..Default::default()
    };

    assert!(cursor.complete(fast, Some(miss)));
    assert!(cursor.complete(fallback, Some(DnsResponse::default())));
    assert!(matches!(cursor.advance(&context), Some(DnsStep::Await)));
    assert!(cursor.complete(slow, Some(miss)));
    assert!(matches!(
        cursor.advance(&context),
        Some(DnsStep::Commit { decision: DnsDecision::Rule { index: 4, reuse: Some(id), .. }, .. }) if id == fallback
    ));
}

#[test]
fn ordered_dns_waits_for_the_bound_response() {
    let config = config_json::parse(DNS_RESPONSES).unwrap();
    let program = RuleProgram::from_config(&config, RuleKind::Dns).unwrap();
    let context = MatchContext {
        dns_query_type: Some(DnsQueryType::A),
        query_client_subnet: Some("192.0.2.128/25".parse().unwrap()),
        query_dnssec: true,
        ..Default::default()
    };
    let mut cursor = program.dns_cursor().unwrap();
    let query = next_dns_query(&mut cursor, &context, 0);
    assert!(matches!(cursor.advance(&context), Some(DnsStep::Await)));
    assert!(cursor.complete(query, None));
    assert!(matches!(
        cursor.advance(&context),
        Some(DnsStep::Commit {
            decision: DnsDecision::Rule { index: 2, .. },
            ..
        })
    ));
}
