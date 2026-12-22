//! Validation tests for filter rules.

use opnrs_core::{Id, Severity, ValidationReport};
use opnrs_pf::{
    Action, AddressFamily, AddressSpec, Alias, AliasKind, Endpoint, FilterRule, FirewallConfig,
    PortSpec, Protocol, Schedule, StateMode, TcpFlag, TcpFlags, Weekday,
};

fn alias(name: &str, kind: AliasKind, content: &[&str]) -> Alias {
    Alias {
        id: Id::default(),
        name: name.to_string(),
        kind,
        content: content.iter().map(|s| s.to_string()).collect(),
        description: String::new(),
        enabled: true,
    }
}

fn base_rule() -> FilterRule {
    FilterRule {
        id: Id::parse("r1").unwrap(),
        action: Action::Pass,
        interface: "em0".into(),
        protocol: Protocol::Tcp,
        ..FilterRule::default()
    }
}

fn cfg_with_rule(rule: FilterRule) -> FirewallConfig {
    FirewallConfig {
        rules: vec![rule],
        ..FirewallConfig::default()
    }
}

fn assert_has_issue(report: &ValidationReport, path: &str, code: &str) {
    assert!(
        report
            .issues()
            .iter()
            .any(|i| i.path == path && i.code == code && i.severity == Severity::Error),
        "expected error {path} [{code}], got: {:?}",
        report.issues()
    );
}

fn assert_valid(report: &ValidationReport) {
    assert!(
        report.is_valid(),
        "expected valid config, got: {:?}",
        report.issues()
    );
}

#[test]
fn minimal_rule_is_valid() {
    assert_valid(&cfg_with_rule(base_rule()).validate());
}

#[test]
fn invalid_rule_interface_is_rejected() {
    for bad in ["", "EM0", "em-0", "9em", "abcdefghijklmnop"] {
        let mut rule = base_rule();
        rule.interface = bad.into();
        assert_has_issue(
            &cfg_with_rule(rule).validate(),
            "rules[0].interface",
            "invalid_interface",
        );
    }
}

#[test]
fn duplicate_rule_ids_are_rejected() {
    let mut a = base_rule();
    a.id = Id::parse("dup").unwrap();
    let mut b = base_rule();
    b.id = Id::parse("dup").unwrap();
    b.interface = "em1".into();
    let cfg = FirewallConfig {
        rules: vec![a, b],
        ..FirewallConfig::default()
    };
    assert_has_issue(&cfg.validate(), "rules[1].id", "duplicate_id");
}

#[test]
fn disabled_rule_is_still_validated() {
    let mut rule = base_rule();
    rule.enabled = false;
    rule.interface = "BAD".into();
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].interface",
        "invalid_interface",
    );
}

#[test]
fn empty_rule_interface_default_is_invalid() {
    let mut rule = base_rule();
    rule.interface = String::new();
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].interface",
        "invalid_interface",
    );
}

#[test]
fn label_length_boundary() {
    let mut rule = base_rule();
    rule.label = "a".repeat(63);
    assert_valid(&cfg_with_rule(rule.clone()).validate());

    rule.label = "a".repeat(64);
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].label",
        "label_too_long",
    );
}

#[test]
fn label_rejects_quotes_and_control_chars() {
    for bad in ["say \"hi\"", "line\nbreak", "tab\there", "nul\0byte"] {
        let mut rule = base_rule();
        rule.label = bad.into();
        assert_has_issue(
            &cfg_with_rule(rule).validate(),
            "rules[0].label",
            "label_invalid_chars",
        );
    }
}

#[test]
fn empty_label_is_valid_and_omitted() {
    let mut rule = base_rule();
    rule.label.clear();
    assert_valid(&cfg_with_rule(rule).validate());
}

#[test]
fn description_length_boundary() {
    let mut rule = base_rule();
    rule.description = "d".repeat(256);
    assert_valid(&cfg_with_rule(rule.clone()).validate());

    rule.description = "d".repeat(257);
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].description",
        "description_too_long",
    );
}

#[test]
fn description_rejects_control_chars_including_newline() {
    for bad in [
        "line1\nline2",
        "tab\there",
        "bell\u{7}",
        "nul\0",
        "del\u{7f}",
    ] {
        let mut rule = base_rule();
        rule.description = bad.into();
        assert_has_issue(
            &cfg_with_rule(rule).validate(),
            "rules[0].description",
            "description_invalid_chars",
        );
    }
}

#[test]
fn source_host_family_mismatch() {
    let mut rule = base_rule();
    rule.family = AddressFamily::Inet;
    rule.source = Endpoint::address(AddressSpec::Host("2001:db8::1".into()));
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].source.address",
        "address_family_mismatch",
    );

    let mut rule = base_rule();
    rule.family = AddressFamily::Inet6;
    rule.source = Endpoint::address(AddressSpec::Host("192.0.2.1".into()));
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].source.address",
        "address_family_mismatch",
    );
}

#[test]
fn destination_network_family_mismatch() {
    let mut rule = base_rule();
    rule.family = AddressFamily::Inet;
    rule.destination = Endpoint::address(AddressSpec::Network("2001:db8::/32".into()));
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].destination.address",
        "address_family_mismatch",
    );

    let mut rule = base_rule();
    rule.family = AddressFamily::Inet6;
    rule.destination = Endpoint::address(AddressSpec::Network("10.0.0.0/24".into()));
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].destination.address",
        "address_family_mismatch",
    );
}

#[test]
fn family_any_accepts_both_families() {
    let mut rule = base_rule();
    rule.family = AddressFamily::Any;
    rule.source = Endpoint::address(AddressSpec::Host("2001:db8::1".into()));
    rule.destination = Endpoint::address(AddressSpec::Network("10.0.0.0/8".into()));
    assert_valid(&cfg_with_rule(rule).validate());
}

#[test]
fn matching_family_is_valid() {
    let mut rule = base_rule();
    rule.family = AddressFamily::Inet6;
    rule.source = Endpoint::address(AddressSpec::Host("2001:db8::1".into()));
    rule.destination = Endpoint::address(AddressSpec::Network("2001:db8::/32".into()));
    assert_valid(&cfg_with_rule(rule).validate());
}

#[test]
fn invalid_host_address_is_rejected() {
    for bad in [
        "example.com",
        "not-an-ip",
        "999.1.1.1",
        "1.2.3.4/24",
        "",
        " 1.2.3.4",
    ] {
        let mut rule = base_rule();
        rule.source = Endpoint::address(AddressSpec::Host(bad.into()));
        assert_has_issue(
            &cfg_with_rule(rule).validate(),
            "rules[0].source.address",
            "invalid_address",
        );
    }
}

#[test]
fn invalid_network_address_is_rejected() {
    for bad in [
        "10.0.0.1",
        "10.0.0.0/33",
        "256.0.0.0/8",
        "nope",
        "",
        "2001:db8::/129",
    ] {
        let mut rule = base_rule();
        rule.destination = Endpoint::address(AddressSpec::Network(bad.into()));
        assert_has_issue(
            &cfg_with_rule(rule).validate(),
            "rules[0].destination.address",
            "invalid_address",
        );
    }
}

#[test]
fn valid_host_and_network_addresses() {
    let mut rule = base_rule();
    rule.family = AddressFamily::Inet;
    rule.source = Endpoint::address(AddressSpec::Host("192.0.2.10".into()));
    rule.destination = Endpoint::address(AddressSpec::Network("192.0.2.0/24".into()));
    assert_valid(&cfg_with_rule(rule).validate());
}

#[test]
fn interface_address_variant_requires_valid_ifname() {
    let mut rule = base_rule();
    rule.source = Endpoint::address(AddressSpec::Interface("em1".into()));
    assert_valid(&cfg_with_rule(rule.clone()).validate());

    rule.source = Endpoint::address(AddressSpec::Interface("BAD".into()));
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].source.address",
        "invalid_interface",
    );
}

#[test]
fn unknown_address_alias_is_rejected() {
    let mut rule = base_rule();
    rule.source = Endpoint::address(AddressSpec::Alias("NOPE".into()));
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].source.address",
        "unknown_alias",
    );
}

#[test]
fn disabled_address_alias_is_rejected() {
    let mut a = alias("LAN", AliasKind::Network, &["10.0.0.0/24"]);
    a.enabled = false;
    let mut rule = base_rule();
    rule.source = Endpoint::address(AddressSpec::Alias("LAN".into()));
    let cfg = FirewallConfig {
        aliases: vec![a],
        rules: vec![rule],
        ..FirewallConfig::default()
    };
    assert_has_issue(&cfg.validate(), "rules[0].source.address", "alias_disabled");
}

#[test]
fn address_alias_must_be_address_kind() {
    let mut rule = base_rule();
    rule.source = Endpoint::address(AddressSpec::Alias("WEB_PORTS".into()));
    let cfg = FirewallConfig {
        aliases: vec![alias("WEB_PORTS", AliasKind::Port, &["80", "443"])],
        rules: vec![rule],
        ..FirewallConfig::default()
    };
    assert_has_issue(
        &cfg.validate(),
        "rules[0].source.address",
        "wrong_alias_kind",
    );
}

#[test]
fn address_alias_accepts_host_network_and_url_kinds() {
    for (name, kind, content) in [
        ("HOSTS", AliasKind::Host, vec!["192.0.2.1"]),
        ("NETS", AliasKind::Network, vec!["10.0.0.0/8"]),
        ("URLS", AliasKind::Url, vec!["https://example.com/list"]),
    ] {
        let mut rule = base_rule();
        rule.source = Endpoint::address(AddressSpec::Alias(name.into()));
        let cfg = FirewallConfig {
            aliases: vec![alias(name, kind, &content)],
            rules: vec![rule],
            ..FirewallConfig::default()
        };
        assert_valid(&cfg.validate());
    }
}

#[test]
fn alias_reference_is_case_sensitive() {
    let mut rule = base_rule();
    rule.source = Endpoint::address(AddressSpec::Alias("lan_net".into()));
    let cfg = FirewallConfig {
        aliases: vec![alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24"])],
        rules: vec![rule],
        ..FirewallConfig::default()
    };
    assert_has_issue(&cfg.validate(), "rules[0].source.address", "unknown_alias");
}

#[test]
fn port_alias_unknown_disabled_and_wrong_kind() {
    let mut rule = base_rule();
    rule.destination = Endpoint::any().with_port(PortSpec::Alias("NOPE".into()));
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].destination.port",
        "unknown_alias",
    );

    let mut disabled = alias("WEB_PORTS", AliasKind::Port, &["80"]);
    disabled.enabled = false;
    let mut rule = base_rule();
    rule.destination = Endpoint::any().with_port(PortSpec::Alias("WEB_PORTS".into()));
    let cfg = FirewallConfig {
        aliases: vec![disabled],
        rules: vec![rule],
        ..FirewallConfig::default()
    };
    assert_has_issue(
        &cfg.validate(),
        "rules[0].destination.port",
        "alias_disabled",
    );

    let mut rule = base_rule();
    rule.source = Endpoint::any().with_port(PortSpec::Alias("HOSTS".into()));
    let cfg = FirewallConfig {
        aliases: vec![alias("HOSTS", AliasKind::Host, &["192.0.2.1"])],
        rules: vec![rule],
        ..FirewallConfig::default()
    };
    assert_has_issue(&cfg.validate(), "rules[0].source.port", "wrong_alias_kind");
}

#[test]
fn port_alias_of_port_kind_is_valid() {
    let mut rule = base_rule();
    rule.protocol = Protocol::TcpUdp;
    rule.source = Endpoint::any().with_port(PortSpec::Alias("WEB_PORTS".into()));
    rule.destination = Endpoint::any().with_port(PortSpec::Port(443));
    let cfg = FirewallConfig {
        aliases: vec![alias(
            "WEB_PORTS",
            AliasKind::Port,
            &["80", "443", "8000:8010"],
        )],
        rules: vec![rule],
        ..FirewallConfig::default()
    };
    assert_valid(&cfg.validate());
}

#[test]
fn port_zero_is_invalid() {
    let mut rule = base_rule();
    rule.source = Endpoint::any().with_port(PortSpec::Port(0));
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].source.port",
        "invalid_port",
    );

    let mut rule = base_rule();
    rule.destination = Endpoint::any().with_port(PortSpec::Port(0));
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].destination.port",
        "invalid_port",
    );
}

#[test]
fn invalid_port_ranges_are_rejected() {
    for (a, b) in [(0u16, 80u16), (80, 0), (81, 80), (0, 0)] {
        let mut rule = base_rule();
        rule.destination = Endpoint::any().with_port(PortSpec::Range(a, b));
        assert_has_issue(
            &cfg_with_rule(rule).validate(),
            "rules[0].destination.port",
            "invalid_port",
        );
    }
}

#[test]
fn valid_port_ranges_pass() {
    for (a, b) in [(1u16, 1u16), (80, 80), (8000, 8010), (1, 65535)] {
        let mut rule = base_rule();
        rule.destination = Endpoint::any().with_port(PortSpec::Range(a, b));
        assert_valid(&cfg_with_rule(rule).validate());
    }
}

#[test]
fn ports_require_tcp_or_udp_protocol() {
    for protocol in [
        Protocol::Any,
        Protocol::Icmp,
        Protocol::Icmp6,
        Protocol::Gre,
        Protocol::Esp,
        Protocol::Ah,
    ] {
        let mut rule = base_rule();
        rule.protocol = protocol;
        rule.destination = Endpoint::any().with_port(PortSpec::Port(80));
        let report = cfg_with_rule(rule).validate();
        assert_has_issue(&report, "rules[0].protocol", "port_protocol_mismatch");
    }
    for protocol in [Protocol::Tcp, Protocol::Udp, Protocol::TcpUdp] {
        let mut rule = base_rule();
        rule.protocol = protocol;
        rule.destination = Endpoint::any().with_port(PortSpec::Port(80));
        assert_valid(&cfg_with_rule(rule).validate());
    }
}

#[test]
fn source_port_also_requires_tcp_or_udp() {
    let mut rule = base_rule();
    rule.protocol = Protocol::Any;
    rule.source = Endpoint::any().with_port(PortSpec::Range(1024, 65535));
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].protocol",
        "port_protocol_mismatch",
    );
}

#[test]
fn port_alias_counts_as_port_for_protocol_check() {
    let mut rule = base_rule();
    rule.protocol = Protocol::Any;
    rule.destination = Endpoint::any().with_port(PortSpec::Alias("WEB_PORTS".into()));
    let cfg = FirewallConfig {
        aliases: vec![alias("WEB_PORTS", AliasKind::Port, &["80"])],
        rules: vec![rule],
        ..FirewallConfig::default()
    };
    assert_has_issue(
        &cfg.validate(),
        "rules[0].protocol",
        "port_protocol_mismatch",
    );
}

#[test]
fn all_documented_icmp_types_are_valid() {
    let v4_types = [
        "echoreq",
        "echorep",
        "unreach",
        "timex",
        "paramprob",
        "routeradv",
        "routersol",
        "redir",
        "needfrag",
        "ttlzero",
        "ttlrepl",
        "squench",
    ];
    for t in v4_types {
        let mut rule = base_rule();
        rule.protocol = Protocol::Icmp;
        rule.family = AddressFamily::Inet;
        rule.icmp_type = Some(t.into());
        assert_valid(&cfg_with_rule(rule).validate());
    }
    let v6_types = [
        "echoreq",
        "echorep",
        "unreach",
        "timex",
        "paramprob",
        "toobig",
        "neighbrsol",
        "neighbradv",
        "routeradv",
        "routersol",
        "redir",
    ];
    for t in v6_types {
        let mut rule = base_rule();
        rule.protocol = Protocol::Icmp6;
        rule.family = AddressFamily::Inet6;
        rule.icmp_type = Some(t.into());
        assert_valid(&cfg_with_rule(rule).validate());
    }
}

#[test]
fn icmp_protocol_family_combinations_are_validated() {
    for (protocol, family) in [
        (Protocol::Icmp, AddressFamily::Inet6),
        (Protocol::Icmp6, AddressFamily::Inet),
    ] {
        let mut rule = base_rule();
        rule.protocol = protocol;
        rule.family = family;
        assert_has_issue(
            &cfg_with_rule(rule).validate(),
            "rules[0].protocol",
            "protocol_family_mismatch",
        );
    }
    for (protocol, family) in [
        (Protocol::Icmp, AddressFamily::Inet),
        (Protocol::Icmp6, AddressFamily::Inet6),
        (Protocol::Icmp, AddressFamily::Any),
        (Protocol::Icmp6, AddressFamily::Any),
    ] {
        let mut rule = base_rule();
        rule.protocol = protocol;
        rule.family = family;
        assert_valid(&cfg_with_rule(rule).validate());
    }
}

#[test]
fn icmp_types_must_match_icmp_protocol() {
    let mut rule = base_rule();
    rule.protocol = Protocol::Icmp;
    rule.family = AddressFamily::Inet;
    rule.icmp_type = Some("neighbradv".into());
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].icmp_type",
        "icmp_type_protocol_mismatch",
    );

    let mut rule = base_rule();
    rule.protocol = Protocol::Icmp6;
    rule.family = AddressFamily::Inet6;
    rule.icmp_type = Some("squench".into());
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].icmp_type",
        "icmp_type_protocol_mismatch",
    );
}

#[test]
fn pass_rule_with_no_state_rejects_limiters() {
    let mut cfg = FirewallConfig {
        traffic_shaping: opnrs_pf::TrafficShapingConfig {
            enabled: true,
            state_limiters: vec![opnrs_pf::StateLimiter {
                name: "web".into(),
                id: 1,
                limit: 100,
                rate: None,
                description: String::new(),
            }],
            source_limiters: vec![opnrs_pf::SourceLimiter {
                name: "srcs".into(),
                id: 2,
                entries: 100,
                limit: 10,
                rate: None,
                inet_mask: None,
                inet6_mask: None,
                description: String::new(),
            }],
            classes: vec![],
            queues: vec![],
            policies: vec![],
        },
        ..FirewallConfig::default()
    };
    let mut rule = base_rule();
    rule.state = StateMode::None;
    rule.state_limiter = Some("web".into());
    rule.source_limiter = Some("srcs".into());
    cfg.rules.push(rule);
    let report = cfg.validate();
    assert_has_issue(&report, "rules[0].state_limiter", "limiter_not_allowed");
    assert_has_issue(&report, "rules[0].source_limiter", "limiter_not_allowed");

    // State tracking with limiters remains valid.
    cfg.rules[0].state = StateMode::Keep;
    assert_valid(&cfg.validate());
}

#[test]
fn invalid_icmp_types_are_rejected() {
    for bad in ["", "bogus", "ECHOREQ", "echoreq ", "8"] {
        let mut rule = base_rule();
        rule.protocol = Protocol::Icmp;
        rule.icmp_type = Some(bad.into());
        assert_has_issue(
            &cfg_with_rule(rule).validate(),
            "rules[0].icmp_type",
            "invalid_icmp_type",
        );
    }
}

#[test]
fn icmp_type_requires_icmp_protocol() {
    for protocol in [Protocol::Any, Protocol::Tcp, Protocol::Udp, Protocol::Gre] {
        let mut rule = base_rule();
        rule.protocol = protocol;
        rule.icmp_type = Some("echoreq".into());
        assert_has_issue(
            &cfg_with_rule(rule).validate(),
            "rules[0].icmp_type",
            "icmp_type_protocol_mismatch",
        );
    }
}

#[test]
fn tcp_flags_valid_with_tcp() {
    let mut rule = base_rule();
    rule.protocol = Protocol::Tcp;
    rule.tcp_flags = Some(TcpFlags {
        set: vec![TcpFlag::Syn],
        keep: vec![TcpFlag::Syn, TcpFlag::Ack],
    });
    assert_valid(&cfg_with_rule(rule).validate());
}

#[test]
fn tcp_flags_require_non_empty_set() {
    let mut rule = base_rule();
    rule.protocol = Protocol::Tcp;
    rule.tcp_flags = Some(TcpFlags {
        set: vec![],
        keep: vec![TcpFlag::Syn],
    });
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].tcp_flags.set",
        "empty_tcp_flags",
    );
}

#[test]
fn tcp_flags_only_allowed_with_tcp() {
    for protocol in [
        Protocol::Any,
        Protocol::Udp,
        Protocol::TcpUdp,
        Protocol::Icmp,
    ] {
        let mut rule = base_rule();
        rule.protocol = protocol;
        rule.tcp_flags = Some(TcpFlags {
            set: vec![TcpFlag::Syn],
            keep: vec![TcpFlag::Ack],
        });
        assert_has_issue(
            &cfg_with_rule(rule).validate(),
            "rules[0].tcp_flags",
            "tcp_flags_protocol_mismatch",
        );
    }
}

#[test]
fn pass_rule_allows_every_state_mode() {
    for state in [
        StateMode::Keep,
        StateMode::Modulate,
        StateMode::Synproxy,
        StateMode::None,
    ] {
        let mut rule = base_rule();
        rule.state = state;
        assert_valid(&cfg_with_rule(rule).validate());
    }
}

#[test]
fn non_pass_actions_require_no_state() {
    for action in [Action::Block, Action::Reject, Action::Match] {
        for state in [StateMode::Keep, StateMode::Modulate, StateMode::Synproxy] {
            let mut rule = base_rule();
            rule.action = action;
            rule.state = state;
            assert_has_issue(
                &cfg_with_rule(rule).validate(),
                "rules[0].state",
                "state_not_allowed",
            );
        }
        let mut rule = base_rule();
        rule.action = action;
        rule.state = StateMode::None;
        assert_valid(&cfg_with_rule(rule).validate());
    }
}

#[test]
fn schedule_reference_must_exist() {
    let mut rule = base_rule();
    rule.schedule = Some("missing".into());
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].schedule",
        "unknown_schedule",
    );
}

#[test]
fn empty_schedule_reference_is_unknown() {
    let mut rule = base_rule();
    rule.schedule = Some(String::new());
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].schedule",
        "unknown_schedule",
    );
}

#[test]
fn existing_schedule_reference_is_valid() {
    let mut rule = base_rule();
    rule.schedule = Some("work".into());
    let cfg = FirewallConfig {
        rules: vec![rule],
        schedules: vec![Schedule {
            id: Id::default(),
            name: "work".into(),
            days: vec![Weekday::Mon],
            start_time: "08:00".into(),
            end_time: "17:00".into(),
            description: String::new(),
        }],
        ..FirewallConfig::default()
    };
    assert_valid(&cfg.validate());
}

#[test]
fn comprehensive_rule_is_valid() {
    let mut rule = FilterRule {
        id: Id::parse("web-rule").unwrap(),
        enabled: true,
        action: Action::Pass,
        direction: opnrs_pf::Direction::In,
        interface: "em0".into(),
        rdomain: None,
        rtable: None,
        family: AddressFamily::Inet,
        protocol: Protocol::Tcp,
        source: Endpoint::address(AddressSpec::Network("192.168.1.0/24".into()))
            .negate(true)
            .with_port(PortSpec::Range(1024, 65535)),
        destination: Endpoint::address(AddressSpec::Alias("LAN_NET".into()))
            .with_port(PortSpec::Alias("WEB_PORTS".into())),
        icmp_type: None,
        tcp_flags: Some(TcpFlags {
            set: vec![TcpFlag::Syn],
            keep: vec![TcpFlag::Syn, TcpFlag::Ack],
        }),
        state: StateMode::Modulate,
        log: true,
        quick: true,
        label: "web".into(),
        schedule: Some("work".into()),
        gateway: None,
        reply_to: None,
        pflow: false,
        max_src_states: None,
        max_src_nodes: None,
        max_src_conn: None,
        max_src_conn_rate: None,
        source_track: None,
        overload_table: None,
        overload_flush: opnrs_pf::OverloadFlush::None,
        no_sync: false,
        delay_ms: None,
        prio: None,
        state_limiter: None,
        source_limiter: None,
        shaper_class: None,
        queue: None,
        description: "allow LAN web traffic".into(),
    };
    let mut cfg = FirewallConfig {
        rules: vec![rule.clone()],
        aliases: vec![
            alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24"]),
            alias("WEB_PORTS", AliasKind::Port, &["80", "443"]),
        ],
        schedules: vec![Schedule {
            id: Id::default(),
            name: "work".into(),
            days: vec![Weekday::Mon],
            start_time: "08:00".into(),
            end_time: "17:00".into(),
            description: String::new(),
        }],
        ..FirewallConfig::default()
    };
    assert_valid(&cfg.validate());

    // Break one thing at a time and ensure it surfaces.
    rule.label = "bad\"label".into();
    cfg.rules[0] = rule;
    assert_has_issue(&cfg.validate(), "rules[0].label", "label_invalid_chars");
}

#[test]
fn multiple_rule_errors_are_all_reported() {
    let rule = FilterRule {
        id: Id::parse("bad").unwrap(),
        interface: "BAD".into(),
        label: "\"".into(),
        schedule: Some("nope".into()),
        protocol: Protocol::TcpUdp,
        tcp_flags: Some(TcpFlags {
            set: vec![TcpFlag::Syn],
            keep: vec![],
        }),
        ..FilterRule::default()
    };
    let report = cfg_with_rule(rule).validate();
    assert_has_issue(&report, "rules[0].interface", "invalid_interface");
    assert_has_issue(&report, "rules[0].label", "label_invalid_chars");
    assert_has_issue(&report, "rules[0].schedule", "unknown_schedule");
    assert_has_issue(&report, "rules[0].tcp_flags", "tcp_flags_protocol_mismatch");
}

#[test]
fn rdomain_rule_requires_empty_interface_and_conflicts_when_both_set() {
    let mut rule = base_rule();
    rule.interface.clear();
    rule.rdomain = Some(3);
    assert_valid(&cfg_with_rule(rule).validate());

    // rdomain 0 is valid, as is the full u8 range.
    for value in [0u8, 255] {
        let mut rule = base_rule();
        rule.interface.clear();
        rule.rdomain = Some(value);
        assert_valid(&cfg_with_rule(rule).validate());
    }

    // Both interface and rdomain are rejected.
    let mut rule = base_rule();
    rule.rdomain = Some(3);
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].rdomain",
        "conflicting_interface_rdomain",
    );

    // rdomain 0 with non-empty interface is also a conflict.
    let mut rule = base_rule();
    rule.rdomain = Some(0);
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].rdomain",
        "conflicting_interface_rdomain",
    );

    // Empty interface without rdomain remains invalid.
    let mut rule = base_rule();
    rule.interface.clear();
    rule.rdomain = None;
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].interface",
        "invalid_interface",
    );

    // rtable alone does not replace the interface requirement.
    let mut rule = base_rule();
    rule.rtable = Some(4);
    assert_valid(&cfg_with_rule(rule).validate());
    let mut rule = base_rule();
    rule.interface.clear();
    rule.rtable = Some(4);
    assert_has_issue(
        &cfg_with_rule(rule).validate(),
        "rules[0].interface",
        "invalid_interface",
    );
}

#[test]
fn rtable_rule_accepts_full_u8_range() {
    for value in [0u8, 1, 255] {
        let mut rule = base_rule();
        rule.rtable = Some(value);
        assert_valid(&cfg_with_rule(rule).validate());
    }
}

#[test]
fn rdomain_and_rtable_toml_and_json_roundtrip() {
    let rule = FilterRule {
        interface: String::new(),
        rdomain: Some(7),
        rtable: Some(2),
        ..FilterRule::default()
    };
    let cfg = cfg_with_rule(rule.clone());
    let json = serde_json::to_string(&cfg).unwrap();
    let back: FirewallConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back.rules[0].rdomain, Some(7));
    assert_eq!(back.rules[0].rtable, Some(2));

    // Old documents without the new fields deserialize to None.
    let old: FirewallConfig = serde_json::from_str(r#"{"rules":[{"interface":"em0"}]}"#).unwrap();
    assert_eq!(old.rules[0].rdomain, None);
    assert_eq!(old.rules[0].rtable, None);
    assert_valid(&old.validate());

    // Out-of-range values are rejected by serde.
    assert!(serde_json::from_str::<FirewallConfig>(r#"{"rules":[{"rdomain":256}]}"#).is_err());
    assert!(serde_json::from_str::<FirewallConfig>(
        r#"{"rules":[{"interface":"em0","rtable":-1}]}"#
    )
    .is_err());
}
