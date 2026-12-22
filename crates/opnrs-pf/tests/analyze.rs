//! Shadowed-rule analysis tests.

use opnrs_core::Id;
use opnrs_pf::{
    find_shadowed_rules, Action, AddressFamily, AddressSpec, Alias, AliasKind, Direction, Endpoint,
    FilterRule, FirewallConfig, PortSpec, Protocol, Schedule, ShadowedRule, TcpFlag, TcpFlags,
    Weekday,
};

fn rule(id: &str, action: Action, interface: &str) -> FilterRule {
    FilterRule {
        id: Id::parse(id).unwrap(),
        action,
        interface: interface.into(),
        quick: true,
        ..FilterRule::default()
    }
}

fn pass(id: &str, interface: &str) -> FilterRule {
    rule(id, Action::Pass, interface)
}

fn cfg(rules: Vec<FilterRule>) -> FirewallConfig {
    FirewallConfig {
        rules,
        ..FirewallConfig::default()
    }
}

fn shadowed(rule_id: &str, shadowed_by: &str) -> ShadowedRule {
    ShadowedRule {
        rule_id: Id::parse(rule_id).unwrap(),
        shadowed_by: Id::parse(shadowed_by).unwrap(),
    }
}

#[test]
fn empty_config_has_no_shadowed_rules() {
    assert!(find_shadowed_rules(&FirewallConfig::default()).is_empty());
}

#[test]
fn simple_quick_pass_shadows_later_rule() {
    let mut b = rule("b", Action::Block, "em0");
    b.state = opnrs_pf::StateMode::None;
    let found = find_shadowed_rules(&cfg(vec![pass("a", "em0"), b]));
    assert_eq!(found, vec![shadowed("b", "a")]);
}

#[test]
fn result_is_deterministic_across_calls() {
    let c = cfg(vec![
        pass("a", "em0"),
        rule("b", Action::Block, "em0"),
        rule("c", Action::Pass, "em1"),
    ]);
    let first = find_shadowed_rules(&c);
    let second = find_shadowed_rules(&c);
    assert_eq!(first, second);
    assert_eq!(first, vec![shadowed("b", "a")]);
}

#[test]
fn disabled_rules_are_ignored() {
    let mut a = pass("a", "em0");
    a.enabled = false;
    let mut b = rule("b", Action::Block, "em0");
    b.state = opnrs_pf::StateMode::None;
    assert!(find_shadowed_rules(&cfg(vec![a, b])).is_empty());

    let mut b = rule("b", Action::Block, "em0");
    b.enabled = false;
    assert!(find_shadowed_rules(&cfg(vec![pass("a", "em0"), b])).is_empty());
}

#[test]
fn scheduled_rules_are_ignored() {
    let mut scheduled_a = pass("a", "em0");
    scheduled_a.schedule = Some("work".into());
    let b = rule("b", Action::Block, "em0");
    let mut c = FirewallConfig {
        rules: vec![scheduled_a, b],
        ..FirewallConfig::default()
    };
    assert!(find_shadowed_rules(&c).is_empty());

    // Scheduled later rule is never reported, even if an earlier rule covers it.
    c.rules = vec![pass("a", "em0"), {
        let mut r = rule("b", Action::Block, "em0");
        r.schedule = Some("work".into());
        r
    }];
    c.schedules = vec![Schedule {
        name: "work".into(),
        days: vec![Weekday::Mon],
        start_time: "08:00".into(),
        end_time: "17:00".into(),
        ..Schedule::default()
    }];
    assert!(find_shadowed_rules(&c).is_empty());
}

#[test]
fn non_quick_rule_does_not_shadow() {
    let mut a = pass("a", "em0");
    a.quick = false;
    let b = rule("b", Action::Block, "em0");
    assert!(find_shadowed_rules(&cfg(vec![a, b])).is_empty());
}

#[test]
fn match_rules_never_shadow() {
    let a = rule("a", Action::Match, "em0");
    let b = pass("b", "em0");
    assert!(find_shadowed_rules(&cfg(vec![a, b])).is_empty());
}

#[test]
fn same_action_rules_are_still_flagged_as_redundant() {
    let found = find_shadowed_rules(&cfg(vec![pass("a", "em0"), pass("b", "em0")]));
    assert_eq!(found, vec![shadowed("b", "a")]);
}

#[test]
fn different_interfaces_do_not_shadow() {
    let found = find_shadowed_rules(&cfg(vec![
        pass("a", "em0"),
        rule("b", Action::Block, "em1"),
    ]));
    assert!(found.is_empty());
}

#[test]
fn first_shadowing_rule_wins() {
    let found = find_shadowed_rules(&cfg(vec![
        pass("a1", "em0"),
        pass("a2", "em0"),
        rule("b", Action::Block, "em0"),
    ]));
    assert_eq!(found, vec![shadowed("a2", "a1"), shadowed("b", "a1")]);
}

#[test]
fn direction_coverage() {
    let mut a = pass("a", "em0");
    a.direction = Direction::In;
    let mut b = rule("b", Action::Block, "em0");
    b.direction = Direction::In;
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a.clone(), b])),
        vec![shadowed("b", "a")]
    );

    let mut b_any = rule("b", Action::Block, "em0");
    b_any.direction = Direction::Any;
    assert!(find_shadowed_rules(&cfg(vec![a.clone(), b_any])).is_empty());

    let mut a_any = pass("a", "em0");
    a_any.direction = Direction::Any;
    for dir in [Direction::In, Direction::Out, Direction::Any] {
        let mut b = rule("b", Action::Block, "em0");
        b.direction = dir;
        assert_eq!(
            find_shadowed_rules(&cfg(vec![a_any.clone(), b])),
            vec![shadowed("b", "a")]
        );
    }

    let mut a_out = pass("a", "em0");
    a_out.direction = Direction::Out;
    let mut b_in = rule("b", Action::Block, "em0");
    b_in.direction = Direction::In;
    assert!(find_shadowed_rules(&cfg(vec![a_out, b_in])).is_empty());
}

#[test]
fn family_coverage() {
    let a_any = pass("a", "em0");
    for family in [
        AddressFamily::Inet,
        AddressFamily::Inet6,
        AddressFamily::Any,
    ] {
        let mut b = rule("b", Action::Block, "em0");
        b.family = family;
        assert_eq!(
            find_shadowed_rules(&cfg(vec![a_any.clone(), b])),
            vec![shadowed("b", "a")]
        );
    }

    let mut a_inet = pass("a", "em0");
    a_inet.family = AddressFamily::Inet;
    let mut b_inet = rule("b", Action::Block, "em0");
    b_inet.family = AddressFamily::Inet;
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a_inet.clone(), b_inet])),
        vec![shadowed("b", "a")]
    );
    for family in [AddressFamily::Inet6, AddressFamily::Any] {
        let mut b = rule("b", Action::Block, "em0");
        b.family = family;
        assert!(find_shadowed_rules(&cfg(vec![a_inet.clone(), b])).is_empty());
    }
}

#[test]
fn protocol_coverage() {
    let mut a_tcp = pass("a", "em0");
    a_tcp.protocol = Protocol::Tcp;
    for (protocol, expected) in [
        (Protocol::Any, false),
        (Protocol::Tcp, true),
        (Protocol::Udp, false),
        (Protocol::TcpUdp, false),
        (Protocol::Icmp, false),
        (Protocol::Gre, false),
    ] {
        let mut b = rule("b", Action::Block, "em0");
        b.protocol = protocol;
        let found = find_shadowed_rules(&cfg(vec![a_tcp.clone(), b]));
        assert_eq!(!found.is_empty(), expected, "A=tcp B={protocol:?}");
    }

    let mut a_any = pass("a", "em0");
    a_any.protocol = Protocol::Any;
    for protocol in [
        Protocol::Any,
        Protocol::Tcp,
        Protocol::Udp,
        Protocol::TcpUdp,
        Protocol::Icmp,
        Protocol::Icmp6,
        Protocol::Gre,
        Protocol::Esp,
        Protocol::Ah,
    ] {
        let mut b = rule("b", Action::Block, "em0");
        b.protocol = protocol;
        assert_eq!(
            find_shadowed_rules(&cfg(vec![a_any.clone(), b])),
            vec![shadowed("b", "a")],
            "A=any B={protocol:?}"
        );
    }

    let mut a_tcpudp = pass("a", "em0");
    a_tcpudp.protocol = Protocol::TcpUdp;
    for (protocol, expected) in [
        (Protocol::Tcp, true),
        (Protocol::Udp, true),
        (Protocol::TcpUdp, true),
        (Protocol::Any, false),
        (Protocol::Icmp, false),
        (Protocol::Gre, false),
    ] {
        let mut b = rule("b", Action::Block, "em0");
        b.protocol = protocol;
        let found = find_shadowed_rules(&cfg(vec![a_tcpudp.clone(), b]));
        assert_eq!(!found.is_empty(), expected, "A=tcp_udp B={protocol:?}");
    }

    let mut a_udp = pass("a", "em0");
    a_udp.protocol = Protocol::Udp;
    let mut b_udp = rule("b", Action::Block, "em0");
    b_udp.protocol = Protocol::Udp;
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a_udp.clone(), b_udp])),
        vec![shadowed("b", "a")]
    );
    let mut b_tcp = rule("b", Action::Block, "em0");
    b_tcp.protocol = Protocol::Tcp;
    assert!(find_shadowed_rules(&cfg(vec![a_udp, b_tcp])).is_empty());
}

#[test]
fn tcp_flags_caveat_with_tcp_or_tcpudp() {
    let flags = TcpFlags {
        set: vec![TcpFlag::Syn],
        keep: vec![TcpFlag::Syn, TcpFlag::Ack],
    };

    let mut a_tcp = pass("a", "em0");
    a_tcp.protocol = Protocol::Tcp;
    let mut b_flagged = rule("b", Action::Block, "em0");
    b_flagged.protocol = Protocol::Tcp;
    b_flagged.tcp_flags = Some(flags.clone());
    assert!(find_shadowed_rules(&cfg(vec![a_tcp.clone(), b_flagged])).is_empty());

    let mut a_flagged = a_tcp.clone();
    a_flagged.tcp_flags = Some(flags.clone());
    let mut b_plain = rule("b", Action::Block, "em0");
    b_plain.protocol = Protocol::Tcp;
    assert!(find_shadowed_rules(&cfg(vec![a_flagged.clone(), b_plain.clone()])).is_empty());

    let mut b_flagged2 = b_plain.clone();
    b_flagged2.tcp_flags = Some(flags.clone());
    assert!(find_shadowed_rules(&cfg(vec![a_flagged, b_flagged2])).is_empty());

    // Both plain: shadowed.
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a_tcp.clone(), b_plain.clone()])),
        vec![shadowed("b", "a")]
    );

    // TcpUdp with flags caveat still applies.
    let mut a_tcpudp = pass("a", "em0");
    a_tcpudp.protocol = Protocol::TcpUdp;
    let mut b_udp_flagged = rule("b", Action::Block, "em0");
    b_udp_flagged.protocol = Protocol::Udp;
    b_udp_flagged.tcp_flags = Some(flags.clone());
    assert!(find_shadowed_rules(&cfg(vec![a_tcpudp.clone(), b_udp_flagged])).is_empty());
    let mut b_udp = rule("b", Action::Block, "em0");
    b_udp.protocol = Protocol::Udp;
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a_tcpudp, b_udp])),
        vec![shadowed("b", "a")]
    );

    // A protocol any ignores B flags.
    let a_any = pass("a", "em0");
    let mut b_tcp_flagged = rule("b", Action::Block, "em0");
    b_tcp_flagged.protocol = Protocol::Tcp;
    b_tcp_flagged.tcp_flags = Some(flags);
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a_any, b_tcp_flagged])),
        vec![shadowed("b", "a")]
    );
}

#[test]
fn icmp_type_coverage() {
    let mut a = pass("a", "em0");
    a.protocol = Protocol::Icmp;

    let mut b_any_type = rule("b", Action::Block, "em0");
    b_any_type.protocol = Protocol::Icmp;
    b_any_type.state = opnrs_pf::StateMode::None;
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a.clone(), b_any_type])),
        vec![shadowed("b", "a")]
    );

    let mut b_typed = rule("b", Action::Block, "em0");
    b_typed.protocol = Protocol::Icmp;
    b_typed.icmp_type = Some("echoreq".into());
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a.clone(), b_typed.clone()])),
        vec![shadowed("b", "a")]
    );

    let mut a_typed = a.clone();
    a_typed.icmp_type = Some("echoreq".into());
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a_typed.clone(), b_typed])),
        vec![shadowed("b", "a")]
    );

    let mut b_other = rule("b", Action::Block, "em0");
    b_other.protocol = Protocol::Icmp;
    b_other.icmp_type = Some("echorep".into());
    assert!(find_shadowed_rules(&cfg(vec![a_typed.clone(), b_other.clone()])).is_empty());

    let mut b_none = rule("b", Action::Block, "em0");
    b_none.protocol = Protocol::Icmp;
    assert!(find_shadowed_rules(&cfg(vec![a_typed.clone(), b_none])).is_empty());
}

#[test]
fn any_address_contains_all_address_variants() {
    let a = pass("a", "em0");
    for spec in [
        AddressSpec::Host("192.0.2.1".into()),
        AddressSpec::Network("10.0.0.0/8".into()),
        AddressSpec::Alias("LAN_NET".into()),
        AddressSpec::Interface("em1".into()),
    ] {
        let mut b = rule("b", Action::Block, "em0");
        b.source = Endpoint::address(spec.clone());
        b.destination = Endpoint::address(spec);
        assert_eq!(
            find_shadowed_rules(&cfg(vec![a.clone(), b])),
            vec![shadowed("b", "a")]
        );
    }
}

#[test]
fn network_containment() {
    let mut a = pass("a", "em0");
    a.source = Endpoint::address(AddressSpec::Network("10.0.0.0/8".into()));

    let contained = [
        AddressSpec::Network("10.0.0.0/8".into()),
        AddressSpec::Network("10.1.0.0/16".into()),
        AddressSpec::Network("10.1.2.0/24".into()),
        AddressSpec::Host("10.1.2.3".into()),
        AddressSpec::Host("10.255.255.255".into()),
    ];
    for spec in contained {
        let mut b = rule("b", Action::Block, "em0");
        b.source = Endpoint::address(spec.clone());
        assert_eq!(
            find_shadowed_rules(&cfg(vec![a.clone(), b])),
            vec![shadowed("b", "a")],
            "expected 10/8 to contain {spec:?}"
        );
    }

    let not_contained = [
        AddressSpec::Network("11.0.0.0/8".into()),
        AddressSpec::Network("10.0.0.0/7".into()),
        AddressSpec::Host("192.0.2.1".into()),
        AddressSpec::Host("2001:db8::1".into()),
        AddressSpec::Alias("IN_10".into()),
        AddressSpec::Interface("em0".into()),
    ];
    for spec in not_contained {
        let mut b = rule("b", Action::Block, "em0");
        b.source = Endpoint::address(spec.clone());
        assert!(
            find_shadowed_rules(&cfg(vec![a.clone(), b])).is_empty(),
            "10/8 must not contain {spec:?}"
        );
    }
}

#[test]
fn ipv6_network_containment() {
    let mut a = pass("a", "em0");
    a.family = AddressFamily::Inet6;
    a.source = Endpoint::address(AddressSpec::Network("2001:db8::/32".into()));
    let mut b = rule("b", Action::Block, "em0");
    b.family = AddressFamily::Inet6;
    b.source = Endpoint::address(AddressSpec::Network("2001:db8:1::/48".into()));
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a.clone(), b])),
        vec![shadowed("b", "a")]
    );

    let mut b_out = rule("b", Action::Block, "em0");
    b_out.family = AddressFamily::Inet6;
    b_out.source = Endpoint::address(AddressSpec::Host("2001:db8::5".into()));
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a.clone(), b_out])),
        vec![shadowed("b", "a")]
    );

    let mut b_v4 = rule("b", Action::Block, "em0");
    b_v4.family = AddressFamily::Inet6;
    b_v4.source = Endpoint::address(AddressSpec::Host("10.0.0.1".into()));
    assert!(find_shadowed_rules(&cfg(vec![a.clone(), b_v4])).is_empty());

    let mut b_other = rule("b", Action::Block, "em0");
    b_other.family = AddressFamily::Inet6;
    b_other.source = Endpoint::address(AddressSpec::Network("2001:db9::/32".into()));
    assert!(find_shadowed_rules(&cfg(vec![a, b_other])).is_empty());
}

#[test]
fn host_alias_and_interface_containment_is_exact_only() {
    let mut a_host = pass("a", "em0");
    a_host.source = Endpoint::address(AddressSpec::Host("2001:db8::1".into()));
    let mut b_host = rule("b", Action::Block, "em0");
    b_host.source = Endpoint::address(AddressSpec::Host("2001:0db8::1".into()));
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a_host.clone(), b_host])),
        vec![shadowed("b", "a")]
    );
    for spec in [
        AddressSpec::Host("2001:db8::2".into()),
        AddressSpec::Network("2001:db8::/64".into()),
        AddressSpec::Any,
    ] {
        let mut b = rule("b", Action::Block, "em0");
        b.source = Endpoint::address(spec);
        assert!(find_shadowed_rules(&cfg(vec![a_host.clone(), b])).is_empty());
    }

    let mut a_alias = pass("a", "em0");
    a_alias.source = Endpoint::address(AddressSpec::Alias("LAN_NET".into()));
    for (spec, expect) in [
        (AddressSpec::Alias("LAN_NET".into()), true),
        (AddressSpec::Alias("lan_net".into()), false),
        (AddressSpec::Alias("OTHER".into()), false),
        (AddressSpec::Network("10.0.0.0/8".into()), false),
        (AddressSpec::Host("10.0.0.5".into()), false),
    ] {
        let mut b = rule("b", Action::Block, "em0");
        b.source = Endpoint::address(spec);
        assert_eq!(
            !find_shadowed_rules(&cfg(vec![a_alias.clone(), b])).is_empty(),
            expect
        );
    }

    let mut a_if = pass("a", "em0");
    a_if.source = Endpoint::address(AddressSpec::Interface("em1".into()));
    let mut b_if = rule("b", Action::Block, "em0");
    b_if.source = Endpoint::address(AddressSpec::Interface("em1".into()));
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a_if.clone(), b_if])),
        vec![shadowed("b", "a")]
    );
    let mut b_if2 = rule("b", Action::Block, "em0");
    b_if2.source = Endpoint::address(AddressSpec::Interface("em2".into()));
    assert!(find_shadowed_rules(&cfg(vec![a_if, b_if2])).is_empty());
}

#[test]
fn alias_contents_are_not_analyzed() {
    let mut cfg = cfg(vec![
        {
            let mut a = pass("a", "em0");
            a.family = AddressFamily::Inet;
            a.protocol = Protocol::Tcp;
            a.source = Endpoint::address(AddressSpec::Alias("LAN_NET".into()));
            a.destination = Endpoint::any().with_port(PortSpec::Port(80));
            a
        },
        {
            let mut b = rule("b", Action::Block, "em0");
            b.family = AddressFamily::Inet;
            b.protocol = Protocol::Tcp;
            b.source = Endpoint::address(AddressSpec::Host("10.0.0.5".into()));
            b.destination = Endpoint::any().with_port(PortSpec::Port(80));
            b
        },
    ]);
    cfg.aliases = vec![Alias {
        name: "LAN_NET".into(),
        kind: AliasKind::Network,
        content: vec!["10.0.0.0/24".into()],
        ..Alias::default()
    }];
    assert!(find_shadowed_rules(&cfg).is_empty());
}

#[test]
fn destination_must_also_be_contained() {
    let mut a = pass("a", "em0");
    a.destination = Endpoint::address(AddressSpec::Host("203.0.113.5".into()));
    let mut b_same = rule("b", Action::Block, "em0");
    b_same.destination = Endpoint::address(AddressSpec::Host("203.0.113.5".into()));
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a.clone(), b_same])),
        vec![shadowed("b", "a")]
    );
    let mut b_diff = rule("b", Action::Block, "em0");
    b_diff.destination = Endpoint::address(AddressSpec::Host("203.0.113.6".into()));
    assert!(find_shadowed_rules(&cfg(vec![a.clone(), b_diff])).is_empty());

    let mut b_any = rule("b", Action::Block, "em0");
    b_any.destination = Endpoint::any();
    assert!(find_shadowed_rules(&cfg(vec![a, b_any])).is_empty());
}

#[test]
fn negation_must_match_and_negated_any_is_conservative() {
    let mut a_neg = pass("a", "em0");
    a_neg.source = Endpoint::address(AddressSpec::Host("192.0.2.1".into())).negate(true);

    let mut b_neg_same = rule("b", Action::Block, "em0");
    b_neg_same.source = Endpoint::address(AddressSpec::Host("192.0.2.1".into())).negate(true);
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a_neg.clone(), b_neg_same])),
        vec![shadowed("b", "a")]
    );

    let mut b_plain = rule("b", Action::Block, "em0");
    b_plain.source = Endpoint::address(AddressSpec::Host("192.0.2.1".into()));
    assert!(find_shadowed_rules(&cfg(vec![a_neg.clone(), b_plain])).is_empty());

    let mut b_other_neg = rule("b", Action::Block, "em0");
    b_other_neg.source = Endpoint::address(AddressSpec::Host("192.0.2.2".into())).negate(true);
    assert!(find_shadowed_rules(&cfg(vec![a_neg.clone(), b_other_neg])).is_empty());

    // Non-negated any covers a negated endpoint (its traffic set is a subset).
    let mut b_any_negated = rule("b", Action::Block, "em0");
    b_any_negated.source = Endpoint::any().negate(true);
    assert_eq!(
        find_shadowed_rules(&cfg(vec![pass("any", "em0"), b_any_negated])),
        vec![shadowed("b", "any")]
    );

    // Negated any matches nothing and cannot shadow.
    let mut a_neg_any = pass("a", "em0");
    a_neg_any.source = Endpoint::any().negate(true);
    assert!(find_shadowed_rules(&cfg(vec![a_neg_any, rule("b", Action::Block, "em0")])).is_empty());
}

#[test]
fn negated_inner_address_containment_is_reversed() {
    // A = !10.0.0.0/8, B = !10.1.2.3: A covers B if inner(B) ⊆ inner(A)?
    // No: A's match set is complement of 10/8, which is a subset of B's match
    // set (complement of one host). B is not shadowed by A.
    let mut a = pass("a", "em0");
    a.source = Endpoint::address(AddressSpec::Network("10.0.0.0/8".into())).negate(true);
    let mut b = rule("b", Action::Block, "em0");
    b.source = Endpoint::address(AddressSpec::Host("10.1.2.3".into())).negate(true);
    assert!(find_shadowed_rules(&cfg(vec![a.clone(), b])).is_empty());

    // A = !10.1.2.3, B = !10.0.0.0/8: A covers B (complement of a host is a
    // superset of the complement of the enclosing network).
    let mut a_small = pass("a", "em0");
    a_small.source = Endpoint::address(AddressSpec::Host("10.1.2.3".into())).negate(true);
    let mut b_big = rule("b", Action::Block, "em0");
    b_big.source = Endpoint::address(AddressSpec::Network("10.0.0.0/8".into())).negate(true);
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a_small, b_big])),
        vec![shadowed("b", "a")]
    );
}

#[test]
fn port_containment() {
    let cases: Vec<(PortSpec, PortSpec, bool)> = vec![
        (PortSpec::Any, PortSpec::Port(80), true),
        (PortSpec::Any, PortSpec::Range(1, 65535), true),
        (PortSpec::Any, PortSpec::Alias("WEB".into()), true),
        (PortSpec::Port(80), PortSpec::Any, false),
        (PortSpec::Port(80), PortSpec::Port(80), true),
        (PortSpec::Port(80), PortSpec::Port(81), false),
        (PortSpec::Port(80), PortSpec::Range(80, 80), true),
        (PortSpec::Port(80), PortSpec::Range(80, 90), false),
        (PortSpec::Port(80), PortSpec::Alias("WEB".into()), false),
        (PortSpec::Range(8000, 8010), PortSpec::Port(8000), true),
        (PortSpec::Range(8000, 8010), PortSpec::Port(8005), true),
        (PortSpec::Range(8000, 8010), PortSpec::Port(8010), true),
        (PortSpec::Range(8000, 8010), PortSpec::Port(8011), false),
        (
            PortSpec::Range(8000, 8010),
            PortSpec::Range(8000, 8010),
            true,
        ),
        (
            PortSpec::Range(8000, 8010),
            PortSpec::Range(8001, 8009),
            true,
        ),
        (
            PortSpec::Range(8000, 8010),
            PortSpec::Range(7999, 8010),
            false,
        ),
        (
            PortSpec::Range(8000, 8010),
            PortSpec::Range(8000, 8011),
            false,
        ),
        (
            PortSpec::Range(8000, 8010),
            PortSpec::Range(8010, 8010),
            true,
        ),
        (
            PortSpec::Range(8000, 8010),
            PortSpec::Alias("WEB".into()),
            false,
        ),
        (PortSpec::Port(80), PortSpec::Range(8000, 8010), false),
        (PortSpec::Range(8000, 8010), PortSpec::Port(80), false),
        (
            PortSpec::Alias("WEB".into()),
            PortSpec::Alias("WEB".into()),
            true,
        ),
        (
            PortSpec::Alias("WEB".into()),
            PortSpec::Alias("OTHER".into()),
            false,
        ),
        (PortSpec::Alias("WEB".into()), PortSpec::Port(80), false),
        (
            PortSpec::Alias("WEB".into()),
            PortSpec::Range(80, 90),
            false,
        ),
        (PortSpec::Alias("WEB".into()), PortSpec::Any, false),
    ];
    for (a_port, b_port, expected) in cases {
        let mut a = pass("a", "em0");
        a.protocol = Protocol::Tcp;
        a.destination = Endpoint::any().with_port(a_port.clone());
        let mut b = rule("b", Action::Block, "em0");
        b.protocol = Protocol::Tcp;
        b.destination = Endpoint::any().with_port(b_port.clone());
        let found = find_shadowed_rules(&cfg(vec![a, b]));
        assert_eq!(
            !found.is_empty(),
            expected,
            "A port {a_port:?} vs B port {b_port:?}"
        );
    }
}

#[test]
fn source_and_destination_ports_both_checked() {
    let mut a = pass("a", "em0");
    a.protocol = Protocol::Tcp;
    a.source = Endpoint::any().with_port(PortSpec::Range(1024, 65535));
    a.destination = Endpoint::any().with_port(PortSpec::Port(80));

    let mut b = rule("b", Action::Block, "em0");
    b.protocol = Protocol::Tcp;
    b.source = Endpoint::any().with_port(PortSpec::Port(40000));
    b.destination = Endpoint::any().with_port(PortSpec::Port(80));
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a.clone(), b])),
        vec![shadowed("b", "a")]
    );

    let mut b_bad_src = rule("b", Action::Block, "em0");
    b_bad_src.protocol = Protocol::Tcp;
    b_bad_src.source = Endpoint::any().with_port(PortSpec::Port(80));
    b_bad_src.destination = Endpoint::any().with_port(PortSpec::Port(80));
    assert!(find_shadowed_rules(&cfg(vec![a.clone(), b_bad_src])).is_empty());

    let mut b_bad_dst = rule("b", Action::Block, "em0");
    b_bad_dst.protocol = Protocol::Tcp;
    b_bad_dst.source = Endpoint::any().with_port(PortSpec::Port(40000));
    b_bad_dst.destination = Endpoint::any().with_port(PortSpec::Port(443));
    assert!(find_shadowed_rules(&cfg(vec![a, b_bad_dst])).is_empty());
}

#[test]
fn protocol_must_cover_before_ports_matter() {
    let mut a = pass("a", "em0");
    a.protocol = Protocol::Tcp;
    a.destination = Endpoint::any().with_port(PortSpec::Port(80));
    let mut b = rule("b", Action::Block, "em0");
    b.protocol = Protocol::Udp;
    b.destination = Endpoint::any().with_port(PortSpec::Port(80));
    assert!(find_shadowed_rules(&cfg(vec![a, b])).is_empty());
}

#[test]
fn earlier_any_protocol_rule_shadows_ports_rule() {
    let a = pass("a", "em0");
    let mut b = rule("b", Action::Block, "em0");
    b.protocol = Protocol::Tcp;
    b.source = Endpoint::address(AddressSpec::Network("10.0.0.0/8".into()));
    b.destination = Endpoint::any().with_port(PortSpec::Range(8000, 8010));
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a, b])),
        vec![shadowed("b", "a")]
    );
}

#[test]
fn realistic_rule_chain() {
    let mut allow_web = pass("allow-web", "em0");
    allow_web.family = AddressFamily::Inet;
    allow_web.protocol = Protocol::Tcp;
    allow_web.source = Endpoint::address(AddressSpec::Network("10.0.0.0/24".into()));
    allow_web.destination = Endpoint::any().with_port(PortSpec::Port(80));

    let mut allow_web_host = rule("allow-web-host", Action::Pass, "em0");
    allow_web_host.family = AddressFamily::Inet;
    allow_web_host.protocol = Protocol::Tcp;
    allow_web_host.source = Endpoint::address(AddressSpec::Host("10.0.0.5".into()));
    allow_web_host.destination = Endpoint::any().with_port(PortSpec::Port(80));

    let mut allow_web_https = rule("allow-web-https", Action::Pass, "em0");
    allow_web_https.family = AddressFamily::Inet;
    allow_web_https.protocol = Protocol::Tcp;
    allow_web_https.source = Endpoint::address(AddressSpec::Host("10.0.0.5".into()));
    allow_web_https.destination = Endpoint::any().with_port(PortSpec::Port(443));

    let mut block_rest = rule("block-rest", Action::Block, "em0");
    block_rest.state = opnrs_pf::StateMode::None;
    block_rest.quick = false;

    let found = find_shadowed_rules(&cfg(vec![
        allow_web,
        allow_web_host,
        allow_web_https,
        block_rest,
    ]));
    assert_eq!(found, vec![shadowed("allow-web-host", "allow-web")]);
}

#[test]
fn shadowed_rule_can_still_shadow_later_rule() {
    let found = find_shadowed_rules(&cfg(vec![
        pass("a", "em0"),
        pass("b", "em0"),
        pass("c", "em0"),
    ]));
    assert_eq!(found, vec![shadowed("b", "a"), shadowed("c", "a")]);
}

#[test]
fn deeper_chain_without_any_shadow_is_stable() {
    let mut a = pass("a", "em0");
    a.protocol = Protocol::Tcp;
    a.destination = Endpoint::any().with_port(PortSpec::Port(80));
    let mut b = rule("b", Action::Block, "em0");
    b.protocol = Protocol::Tcp;
    b.destination = Endpoint::any().with_port(PortSpec::Range(80, 90));
    let mut c = rule("c", Action::Block, "em0");
    c.protocol = Protocol::Tcp;
    c.destination = Endpoint::any().with_port(PortSpec::Port(80));
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a, b, c])),
        vec![shadowed("c", "a")]
    );
    // b is not shadowed by a (port 80 does not cover range 80:90), and b does
    // not cover c either (range is wider than single port 80).
}

#[test]
fn shadowed_rule_struct_is_constructible_and_equatable() {
    let s = shadowed("b", "a");
    assert_eq!(s.rule_id.as_str(), "b");
    assert_eq!(s.shadowed_by.as_str(), "a");
    assert_eq!(s.clone(), s);
}

#[test]
fn rdomain_and_rtable_are_part_of_shadow_match() {
    let mut a = FilterRule {
        id: Id::parse("a").unwrap(),
        interface: String::new(),
        rdomain: Some(2),
        quick: true,
        ..FilterRule::default()
    };
    let b = FilterRule {
        id: Id::parse("b").unwrap(),
        interface: String::new(),
        rdomain: Some(2),
        quick: true,
        ..FilterRule::default()
    };
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a.clone(), b])),
        vec![shadowed("b", "a")]
    );

    // Different rdomain does not shadow.
    let other_rdomain = FilterRule {
        id: Id::parse("c").unwrap(),
        interface: String::new(),
        rdomain: Some(3),
        quick: true,
        ..FilterRule::default()
    };
    assert!(find_shadowed_rules(&cfg(vec![a.clone(), other_rdomain])).is_empty());

    // rtable mismatch does not shadow.
    a.rtable = Some(1);
    let mut b_rtable = FilterRule {
        id: Id::parse("b2").unwrap(),
        interface: String::new(),
        rdomain: Some(2),
        rtable: Some(2),
        quick: true,
        ..FilterRule::default()
    };
    assert!(find_shadowed_rules(&cfg(vec![a.clone(), b_rtable.clone()])).is_empty());
    b_rtable.rtable = Some(1);
    assert_eq!(
        find_shadowed_rules(&cfg(vec![a, b_rtable])),
        vec![shadowed("b2", "a")]
    );
}
