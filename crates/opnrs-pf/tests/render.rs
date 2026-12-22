//! Rendering tests: exact pf.conf, filter anchor, NAT anchor and plugin anchor
//! output.

use opnrs_core::{Error, Id};
use opnrs_pf::{
    anchor_name, render_filter_anchor, render_filter_anchor_at, render_nat_anchor, render_pf,
    Action, AddressFamily, AddressSpec, Alias, AliasKind, BlockPolicy, Direction, Endpoint,
    FilterRule, FirewallConfig, NatConfig, OutboundRule, OutboundTarget, PfOptimization,
    PfSettings, PortForward, PortSpec, Protocol, Reassembly, Schedule, StateDefaults, StateMode,
    StatePolicy, Syncookies, TcpFlag, TcpFlags, Weekday, FILTER_ANCHOR_NAME, NAT_ANCHOR_NAME,
    PF_ANCHOR_DIR, PF_CONF_PATH,
};
use std::net::IpAddr;

const HEADER: &str = "# Managed by opnrs - do not edit";

fn rule(action: Action, interface: &str) -> FilterRule {
    FilterRule {
        action,
        interface: interface.into(),
        quick: false,
        ..FilterRule::default()
    }
}

fn cfg_with_rules(rules: Vec<FilterRule>) -> FirewallConfig {
    FirewallConfig {
        rules,
        ..FirewallConfig::default()
    }
}

fn alias(name: &str, kind: AliasKind, content: &[&str]) -> Alias {
    Alias {
        name: name.into(),
        kind,
        content: content.iter().map(|s| s.to_string()).collect(),
        ..Alias::default()
    }
}

fn v4(s: &str) -> IpAddr {
    s.parse().unwrap()
}

// ---------------------------------------------------------------------------
// Constants and plugin anchor names
// ---------------------------------------------------------------------------

#[test]
fn public_constants_are_exact() {
    assert_eq!(PF_CONF_PATH, "etc/pf.conf");
    assert_eq!(PF_ANCHOR_DIR, "etc/opnrs/pf");
    assert_eq!(FILTER_ANCHOR_NAME, "opnrs-filter");
    assert_eq!(NAT_ANCHOR_NAME, "opnrs-nat");
}

#[test]
fn anchor_name_sanitizes_plugin_ids() {
    assert_eq!(anchor_name("my_plugin"), "opnrs-plugin-my-plugin");
    assert_eq!(anchor_name("Foo_Bar"), "opnrs-plugin-foo-bar");
    assert_eq!(anchor_name("abc"), "opnrs-plugin-abc");
    assert_eq!(anchor_name("A__B"), "opnrs-plugin-a--b");
    assert_eq!(anchor_name(""), "opnrs-plugin-");
}

// ---------------------------------------------------------------------------
// pf.conf
// ---------------------------------------------------------------------------

#[test]
fn render_pf_default_config_exact() {
    let rendered = render_pf(&FirewallConfig::default(), &NatConfig::default(), &[]).unwrap();
    let expected = format!(
        "{HEADER}\n\
set skip on lo0\n\
set block-policy drop\n\
set state-policy floating\n\
set optimization normal\n\
set syncookies adaptive\n\
anchor \"opnrs-nat\"\n\
load anchor \"opnrs-nat\" from \"/etc/opnrs/pf/opnrs-nat.anchor\"\n\
anchor \"opnrs-filter\"\n\
load anchor \"opnrs-filter\" from \"/etc/opnrs/pf/opnrs-filter.anchor\"\n"
    );
    assert_eq!(rendered.pf_conf, expected);
    assert_eq!(rendered.filter_anchor, format!("{HEADER}\n"));
    assert_eq!(rendered.nat_anchor, format!("{HEADER}\n"));
    assert!(rendered.plugin_anchors.is_empty());
}

#[test]
fn render_pf_all_settings_in_order() {
    let mut settings = PfSettings {
        enabled: false,
        skip_interfaces: vec!["lo0".into(), "pfsync0".into(), "enc0".into()],
        block_policy: BlockPolicy::Return,
        state_policy: StatePolicy::IfBound,
        optimization: PfOptimization::HighLatency,
        syncookies: Syncookies::Always,
        state_defaults: StateDefaults {
            pflow: true,
            no_sync: true,
        },
        reassemble: Some(Reassembly {
            enabled: true,
            no_df: true,
        }),
        limit_states: Some(100_000),
        limit_src_nodes: Some(5000),
        limit_frags: Some(1000),
        limit_tables: Some(200),
        limit_table_entries: Some(20_000),
        limit_anchors: Some(100),
        limit_pktdelay_pkts: Some(50),
        log_interface: Some("em0".into()),
        ..PfSettings::default()
    };
    settings.timeouts.insert("udp.first".into(), 30);
    settings.timeouts.insert("tcp.first".into(), 120);
    settings.timeouts.insert("tcp.established".into(), 86400);
    let cfg = FirewallConfig {
        settings,
        ..FirewallConfig::default()
    };
    let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    let expected = format!(
        "{HEADER}\n\
set skip on lo0\n\
set skip on pfsync0\n\
set skip on enc0\n\
set block-policy return\n\
set state-policy if-bound\n\
set optimization high-latency\n\
set syncookies always\n\
set state-defaults pflow, no-sync\n\
set reassemble yes no-df\n\
set limit states 100000\n\
set limit src-nodes 5000\n\
set limit frags 1000\n\
set limit tables 200\n\
set limit table-entries 20000\n\
set limit anchors 100\n\
set limit pktdelay-pkts 50\n\
set timeout tcp.established 86400\n\
set timeout tcp.first 120\n\
set timeout udp.first 30\n\
set loginterface em0\n\
anchor \"opnrs-nat\"\n\
load anchor \"opnrs-nat\" from \"/etc/opnrs/pf/opnrs-nat.anchor\"\n\
anchor \"opnrs-filter\"\n\
load anchor \"opnrs-filter\" from \"/etc/opnrs/pf/opnrs-filter.anchor\"\n"
    );
    assert_eq!(rendered.pf_conf, expected);
}

#[test]
fn render_pf_empty_skip_interfaces_omits_skip_lines() {
    let mut cfg = FirewallConfig::default();
    cfg.settings.skip_interfaces.clear();
    cfg.settings.optimization = PfOptimization::Conservative;
    let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    assert!(!rendered.pf_conf.contains("set skip"));
    assert!(rendered.pf_conf.contains("set optimization conservative\n"));
}

#[test]
fn render_pf_all_optimization_modes() {
    for (mode, word) in [
        (PfOptimization::Normal, "normal"),
        (PfOptimization::Conservative, "conservative"),
        (PfOptimization::Aggressive, "aggressive"),
        (PfOptimization::HighLatency, "high-latency"),
    ] {
        let mut cfg = FirewallConfig::default();
        cfg.settings.optimization = mode;
        let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
        assert!(rendered
            .pf_conf
            .contains(&format!("set optimization {word}\n")));
    }
}

#[test]
fn render_pf_alias_tables_exact_and_filtered() {
    let mut disabled = alias("DISABLED", AliasKind::Host, &["192.0.2.99"]);
    disabled.enabled = false;
    let cfg = FirewallConfig {
        aliases: vec![
            alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24", "fd00::/8"]),
            alias("WEB_PORTS", AliasKind::Port, &["80", "443"]),
            alias(
                "BLOCKLIST",
                AliasKind::Url,
                &["https://example.com/list.txt"],
            ),
            alias("GATEWAY", AliasKind::Host, &["192.0.2.1"]),
            disabled,
        ],
        ..FirewallConfig::default()
    };
    let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    let expected_tables = format!(
        "{HEADER}\n\
set skip on lo0\n\
set block-policy drop\n\
set state-policy floating\n\
set optimization normal\n\
set syncookies adaptive\n\
table <LAN_NET> persist {{ 10.0.0.0/24, fd00::/8 }}\n\
table <BLOCKLIST> persist\n\
table <GATEWAY> persist {{ 192.0.2.1 }}\n\
anchor \"opnrs-nat\"\n\
load anchor \"opnrs-nat\" from \"/etc/opnrs/pf/opnrs-nat.anchor\"\n\
anchor \"opnrs-filter\"\n\
load anchor \"opnrs-filter\" from \"/etc/opnrs/pf/opnrs-filter.anchor\"\n"
    );
    assert_eq!(rendered.pf_conf, expected_tables);
    assert!(!rendered.pf_conf.contains("WEB_PORTS"));
    assert!(!rendered.pf_conf.contains("DISABLED"));
}

#[test]
fn render_pf_plugin_anchors_loaded_after_builtin_anchors() {
    let plugins = vec![
        (
            "opnrs-plugin-dhcp".to_string(),
            "pass in on em0\n".to_string(),
        ),
        (
            "opnrs-plugin-captive".to_string(),
            "table <portal> persist { 203.0.113.9 }\n".to_string(),
        ),
    ];
    let rendered = render_pf(&FirewallConfig::default(), &NatConfig::default(), &plugins).unwrap();
    let expected_tail = "\
anchor \"opnrs-nat\"\n\
load anchor \"opnrs-nat\" from \"/etc/opnrs/pf/opnrs-nat.anchor\"\n\
anchor \"opnrs-plugin-dhcp\"\n\
load anchor \"opnrs-plugin-dhcp\" from \"/etc/opnrs/pf/opnrs-plugin-dhcp.anchor\"\n\
anchor \"opnrs-plugin-captive\"\n\
load anchor \"opnrs-plugin-captive\" from \"/etc/opnrs/pf/opnrs-plugin-captive.anchor\"\n\
anchor \"opnrs-filter\"\n\
load anchor \"opnrs-filter\" from \"/etc/opnrs/pf/opnrs-filter.anchor\"\n";
    assert!(
        rendered.pf_conf.ends_with(expected_tail),
        "{}",
        rendered.pf_conf
    );
    assert_eq!(rendered.plugin_anchors.len(), 2);
    assert_eq!(rendered.plugin_anchors[0].0, "opnrs-plugin-dhcp");
    assert_eq!(
        rendered.plugin_anchors[0].1,
        format!("{HEADER}\npass in on em0\n")
    );
    assert_eq!(rendered.plugin_anchors[1].0, "opnrs-plugin-captive");
    assert_eq!(
        rendered.plugin_anchors[1].1,
        format!("{HEADER}\ntable <portal> persist {{ 203.0.113.9 }}\n")
    );
}

#[test]
fn render_pf_plugin_body_normalization() {
    let plugins = vec![
        ("no-newline".to_string(), "pass in on em0".to_string()),
        ("empty".to_string(), String::new()),
        (
            "already-newline".to_string(),
            "pass in on em0\n".to_string(),
        ),
    ];
    let rendered = render_pf(&FirewallConfig::default(), &NatConfig::default(), &plugins).unwrap();
    assert_eq!(
        rendered.plugin_anchors[0].1,
        format!("{HEADER}\npass in on em0\n")
    );
    assert_eq!(rendered.plugin_anchors[1].1, format!("{HEADER}\n"));
    assert_eq!(
        rendered.plugin_anchors[2].1,
        format!("{HEADER}\npass in on em0\n")
    );
}

#[test]
fn render_pf_rejects_invalid_plugin_anchor_names() {
    let long = format!("a{}", "b".repeat(41)); // 42 chars
    let cases = [
        "",
        "Upper",
        "has_underscore",
        "1digit",
        "-leading",
        "has space",
        "dot.name",
        &long,
    ];
    for name in cases {
        let plugins = vec![(name.to_string(), "pass\n".to_string())];
        let err = render_pf(&FirewallConfig::default(), &NatConfig::default(), &plugins)
            .expect_err("invalid plugin anchor name must be rejected");
        assert!(
            matches!(err, Error::InvalidInput(_)),
            "name={name}: {err:?}"
        );
    }
}

#[test]
fn render_pf_rejects_builtin_and_duplicate_plugin_anchor_names() {
    for builtin in [FILTER_ANCHOR_NAME, NAT_ANCHOR_NAME] {
        let plugins = vec![(builtin.to_string(), "pass\n".to_string())];
        let err =
            render_pf(&FirewallConfig::default(), &NatConfig::default(), &plugins).unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)));
    }
    let plugins = vec![
        ("opnrs-plugin-dup".to_string(), "a\n".to_string()),
        ("opnrs-plugin-dup".to_string(), "b\n".to_string()),
    ];
    let err = render_pf(&FirewallConfig::default(), &NatConfig::default(), &plugins).unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));
}

#[test]
fn render_pf_accepts_plugin_name_boundaries() {
    let max = format!("a{}", "b".repeat(40));
    assert_eq!(max.len(), 41);
    let plugins = vec![
        ("a".to_string(), String::new()),
        (max.clone(), String::new()),
        ("opnrs-plugin-my-plugin-1".to_string(), String::new()),
    ];
    let rendered = render_pf(&FirewallConfig::default(), &NatConfig::default(), &plugins).unwrap();
    assert_eq!(rendered.plugin_anchors.len(), 3);
    assert!(rendered.pf_conf.contains(&format!("anchor \"{max}\"\n")));
}

// ---------------------------------------------------------------------------
// Filter rule rendering
// ---------------------------------------------------------------------------

#[test]
fn filter_anchor_empty_is_header_only() {
    assert_eq!(
        render_filter_anchor(&FirewallConfig::default()),
        format!("{HEADER}\n")
    );
}

#[test]
fn filter_anchor_skips_disabled_rules() {
    let mut a = rule(Action::Pass, "em0");
    a.enabled = false;
    let b = rule(Action::Block, "em1");
    let rendered = render_filter_anchor(&cfg_with_rules(vec![a, b]));
    let expected = format!("{HEADER}\nblock in on em1 from any to any\n");
    assert_eq!(rendered, expected);
}

#[test]
fn render_spec_example_rule_exact() {
    let rule = FilterRule {
        action: Action::Pass,
        direction: Direction::In,
        interface: "em0".into(),
        family: AddressFamily::Inet,
        protocol: Protocol::Tcp,
        destination: Endpoint::any().with_port(PortSpec::Port(80)),
        log: true,
        quick: true,
        label: "web".into(),
        ..FilterRule::default()
    };
    let rendered = render_filter_anchor(&cfg_with_rules(vec![rule]));
    let expected = format!(
        "{HEADER}\npass in log quick on em0 inet proto tcp from any to any port 80 keep state label \"web\"\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_directions() {
    let mut r_in = rule(Action::Pass, "em0");
    r_in.direction = Direction::In;
    let mut r_out = rule(Action::Pass, "em0");
    r_out.direction = Direction::Out;
    let mut r_any = rule(Action::Pass, "em0");
    r_any.direction = Direction::Any;
    let rendered = render_filter_anchor(&cfg_with_rules(vec![r_in, r_out, r_any]));
    let expected = format!(
        "{HEADER}\n\
pass in on em0 from any to any keep state\n\
pass out on em0 from any to any keep state\n\
pass on em0 from any to any keep state\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_log_and_quick_order() {
    let mut r1 = rule(Action::Pass, "em0");
    r1.log = true;
    let mut r2 = rule(Action::Pass, "em0");
    r2.quick = true;
    let mut r3 = rule(Action::Pass, "em0");
    r3.log = true;
    r3.quick = true;
    let mut r4 = rule(Action::Pass, "em0");
    r4.log = false;
    r4.quick = false;
    let rendered = render_filter_anchor(&cfg_with_rules(vec![r1, r2, r3, r4]));
    let expected = format!(
        "{HEADER}\n\
pass in log on em0 from any to any keep state\n\
pass in quick on em0 from any to any keep state\n\
pass in log quick on em0 from any to any keep state\n\
pass in on em0 from any to any keep state\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_all_actions() {
    let pass = {
        let mut r = rule(Action::Pass, "em0");
        r.quick = true;
        r
    };
    let block = rule(Action::Block, "em0");
    let reject = rule(Action::Reject, "em0");
    let match_rule = rule(Action::Match, "em0");
    let rendered = render_filter_anchor(&cfg_with_rules(vec![pass, block, reject, match_rule]));
    let expected = format!(
        "{HEADER}\n\
pass in quick on em0 from any to any keep state\n\
block in on em0 from any to any\n\
block return in on em0 from any to any\n\
match in on em0 from any to any\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_pass_state_modes() {
    let states = [
        StateMode::Keep,
        StateMode::Modulate,
        StateMode::Synproxy,
        StateMode::None,
    ];
    let rules = states
        .iter()
        .map(|state| {
            let mut r = rule(Action::Pass, "em0");
            r.state = *state;
            r
        })
        .collect();
    let rendered = render_filter_anchor(&cfg_with_rules(rules));
    let expected = format!(
        "{HEADER}\n\
pass in on em0 from any to any keep state\n\
pass in on em0 from any to any modulate state\n\
pass in on em0 from any to any synproxy state\n\
pass in on em0 from any to any no state\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_families() {
    let mut rules = Vec::new();
    for family in [
        AddressFamily::Inet,
        AddressFamily::Inet6,
        AddressFamily::Any,
    ] {
        let mut r = rule(Action::Pass, "em0");
        r.family = family;
        rules.push(r);
    }
    let rendered = render_filter_anchor(&cfg_with_rules(rules));
    let expected = format!(
        "{HEADER}\n\
pass in on em0 inet from any to any keep state\n\
pass in on em0 inet6 from any to any keep state\n\
pass in on em0 from any to any keep state\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_all_protocols() {
    let protocols = [
        (Protocol::Any, ""),
        (Protocol::Tcp, " proto tcp"),
        (Protocol::Udp, " proto udp"),
        (Protocol::TcpUdp, " proto { tcp udp }"),
        (Protocol::Icmp, " proto icmp"),
        (Protocol::Icmp6, " proto icmp6"),
        (Protocol::Gre, " proto gre"),
        (Protocol::Esp, " proto esp"),
        (Protocol::Ah, " proto ah"),
    ];
    for (protocol, suffix) in protocols {
        let mut r = rule(Action::Pass, "em0");
        r.protocol = protocol;
        let rendered = render_filter_anchor(&cfg_with_rules(vec![r]));
        let expected = format!("{HEADER}\npass in on em0{suffix} from any to any keep state\n");
        assert_eq!(rendered, expected, "protocol={protocol:?}");
    }
}

#[test]
fn render_endpoint_address_variants() {
    let cases = [
        (AddressSpec::Any, "any"),
        (AddressSpec::Host("192.0.2.7".into()), "192.0.2.7"),
        (AddressSpec::Host("2001:db8::7".into()), "2001:db8::7"),
        (AddressSpec::Network("10.0.0.0/24".into()), "10.0.0.0/24"),
        (AddressSpec::Alias("LAN_NET".into()), "<LAN_NET>"),
        (AddressSpec::Interface("em1".into()), "(em1)"),
    ];
    for (spec, expected) in cases {
        let mut r = rule(Action::Pass, "em0");
        r.source = Endpoint::address(spec.clone());
        r.destination = Endpoint::address(spec);
        let rendered = render_filter_anchor(&cfg_with_rules(vec![r]));
        let expected_line =
            format!("{HEADER}\npass in on em0 from {expected} to {expected} keep state\n");
        assert_eq!(rendered, expected_line);
    }
}

#[test]
fn render_negated_endpoints() {
    let mut r = rule(Action::Pass, "em0");
    r.protocol = Protocol::Tcp;
    r.source = Endpoint::address(AddressSpec::Host("192.0.2.1".into())).negate(true);
    r.destination = Endpoint::address(AddressSpec::Alias("LAN_NET".into()))
        .negate(true)
        .with_port(PortSpec::Port(443));
    let rendered = render_filter_anchor(&cfg_with_rules(vec![r]));
    let expected = format!(
        "{HEADER}\npass in on em0 proto tcp from ! 192.0.2.1 to ! <LAN_NET> port 443 keep state\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_negation_applies_to_address_not_port() {
    let mut r = rule(Action::Pass, "em0");
    r.protocol = Protocol::Tcp;
    r.source = Endpoint::address(AddressSpec::Host("192.0.2.1".into()))
        .negate(true)
        .with_port(PortSpec::Port(1024));
    let rendered = render_filter_anchor(&cfg_with_rules(vec![r]));
    let expected = format!(
        "{HEADER}\npass in on em0 proto tcp from ! 192.0.2.1 port 1024 to any keep state\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_ports_literals_and_ranges() {
    let mut r1 = rule(Action::Pass, "em0");
    r1.protocol = Protocol::Tcp;
    r1.source = Endpoint::any().with_port(PortSpec::Port(1024));
    r1.destination = Endpoint::any().with_port(PortSpec::Port(80));

    let mut r2 = rule(Action::Pass, "em0");
    r2.protocol = Protocol::Udp;
    r2.source = Endpoint::any().with_port(PortSpec::Range(1024, 65535));
    r2.destination = Endpoint::any().with_port(PortSpec::Range(8000, 8010));

    let rendered = render_filter_anchor(&cfg_with_rules(vec![r1, r2]));
    let expected = format!(
        "{HEADER}\n\
pass in on em0 proto tcp from any port 1024 to any port 80 keep state\n\
pass in on em0 proto udp from any port 1024:65535 to any port 8000:8010 keep state\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_port_alias_inline_expansion() {
    let mut rule = rule(Action::Pass, "em0");
    rule.protocol = Protocol::Tcp;
    rule.source = Endpoint::any().with_port(PortSpec::Alias("ADMIN_PORTS".into()));
    rule.destination = Endpoint::any().with_port(PortSpec::Alias("WEB_PORTS".into()));
    let cfg = FirewallConfig {
        aliases: vec![
            alias("WEB_PORTS", AliasKind::Port, &["80", "443", "8000:8010"]),
            alias("ADMIN_PORTS", AliasKind::Port, &["22"]),
        ],
        rules: vec![rule],
        ..FirewallConfig::default()
    };
    let rendered = render_filter_anchor(&cfg);
    let expected = format!(
        "{HEADER}\npass in on em0 proto tcp from any port {{ 22 }} to any port {{ 80, 443, 8000:8010 }} keep state\n"
    );
    assert_eq!(rendered, expected);
    // No cross-file/table aliases for ports leak into pf.conf.
    let pf = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    assert!(!pf.pf_conf.contains("WEB_PORTS"));
    assert!(!pf.pf_conf.contains("ADMIN_PORTS"));
}

#[test]
fn render_icmp_type() {
    let mut r = rule(Action::Pass, "em0");
    r.family = AddressFamily::Inet;
    r.protocol = Protocol::Icmp;
    r.icmp_type = Some("echoreq".into());
    let rendered = render_filter_anchor(&cfg_with_rules(vec![r]));
    let expected = format!(
        "{HEADER}\npass in on em0 inet proto icmp from any to any icmp-type echoreq keep state\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_icmp6_type() {
    let mut r = rule(Action::Pass, "em0");
    r.family = AddressFamily::Inet6;
    r.protocol = Protocol::Icmp6;
    r.icmp_type = Some("neighbradv".into());
    let rendered = render_filter_anchor(&cfg_with_rules(vec![r]));
    let expected = format!(
        "{HEADER}\npass in on em0 inet6 proto icmp6 from any to any icmp6-type neighbradv keep state\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_icmp6_type_with_any_family_uses_icmp6_keyword() {
    let mut r = rule(Action::Pass, "em0");
    r.family = AddressFamily::Any;
    r.protocol = Protocol::Icmp6;
    r.icmp_type = Some("echoreq".into());
    let rendered = render_filter_anchor(&cfg_with_rules(vec![r]));
    let expected = format!(
        "{HEADER}\npass in on em0 proto icmp6 from any to any icmp6-type echoreq keep state\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_tcp_flags() {
    let flags = TcpFlags {
        set: vec![TcpFlag::Syn],
        keep: vec![TcpFlag::Syn, TcpFlag::Ack],
    };
    let mut r = rule(Action::Pass, "em0");
    r.protocol = Protocol::Tcp;
    r.tcp_flags = Some(flags);
    let rendered = render_filter_anchor(&cfg_with_rules(vec![r]));
    let expected =
        format!("{HEADER}\npass in on em0 proto tcp from any to any flags S/SA keep state\n");
    assert_eq!(rendered, expected);
}

#[test]
fn render_all_tcp_flag_letters_in_order() {
    let flags = TcpFlags {
        set: vec![
            TcpFlag::Fin,
            TcpFlag::Syn,
            TcpFlag::Rst,
            TcpFlag::Psh,
            TcpFlag::Ack,
            TcpFlag::Urg,
        ],
        keep: vec![TcpFlag::Urg, TcpFlag::Ack],
    };
    let mut r = rule(Action::Pass, "em0");
    r.protocol = Protocol::Tcp;
    r.tcp_flags = Some(flags);
    let rendered = render_filter_anchor(&cfg_with_rules(vec![r]));
    assert!(
        rendered.contains(" flags FSRPAU/UA keep state\n"),
        "{rendered}"
    );
}

#[test]
fn render_label_and_schedule_comment() {
    let mut r = rule(Action::Pass, "em0");
    r.quick = true;
    r.label = "allow web".into();
    r.schedule = Some("work".into());
    let rendered = render_filter_anchor(&cfg_with_rules(vec![r]));
    let expected = format!(
        "{HEADER}\npass in quick on em0 from any to any keep state label \"allow web\" # schedule work\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_full_rule_field_order() {
    let mut r = FilterRule {
        action: Action::Reject,
        direction: Direction::Out,
        interface: "em2".into(),
        family: AddressFamily::Inet,
        protocol: Protocol::Tcp,
        source: Endpoint::address(AddressSpec::Network("10.0.0.0/8".into()))
            .negate(true)
            .with_port(PortSpec::Port(1234)),
        destination: Endpoint::address(AddressSpec::Host("203.0.113.5".into()))
            .with_port(PortSpec::Range(80, 90)),
        icmp_type: None,
        tcp_flags: Some(TcpFlags {
            set: vec![TcpFlag::Syn],
            keep: vec![TcpFlag::Syn, TcpFlag::Ack],
        }),
        state: StateMode::None,
        log: true,
        quick: true,
        label: "deny".into(),
        schedule: Some("work".into()),
        ..FilterRule::default()
    };
    let rendered = render_filter_anchor(&cfg_with_rules(vec![r.clone()]));
    let expected = format!(
        "{HEADER}\nblock return out log quick on em2 inet proto tcp from ! 10.0.0.0/8 port 1234 to 203.0.113.5 port 80:90 flags S/SA label \"deny\" # schedule work\n"
    );
    assert_eq!(rendered, expected);

    // Non-pass rules never emit a state clause, even if the field is defaulted.
    r.action = Action::Match;
    r.state = StateMode::Keep;
    let rendered = render_filter_anchor(&cfg_with_rules(vec![r]));
    assert!(!rendered.contains("keep state"));
}

// ---------------------------------------------------------------------------
// Schedule-aware filter rendering
// ---------------------------------------------------------------------------

fn schedule_cfg() -> FirewallConfig {
    let mut always = rule(Action::Pass, "em0");
    always.label = "always".into();
    let mut scheduled = {
        let mut r = rule(Action::Pass, "em0");
        r.label = "scheduled".into();
        r.schedule = Some("work".into());
        r
    };
    scheduled.quick = true;
    let mut unknown = rule(Action::Pass, "em0");
    unknown.label = "unknown".into();
    unknown.schedule = Some("ghost".into());
    let mut disabled = rule(Action::Pass, "em0");
    disabled.enabled = false;
    disabled.schedule = Some("work".into());
    FirewallConfig {
        rules: vec![always, scheduled, unknown, disabled],
        schedules: vec![Schedule {
            name: "work".into(),
            days: vec![Weekday::Mon, Weekday::Fri],
            start_time: "08:00".into(),
            end_time: "17:00".into(),
            ..Schedule::default()
        }],
        ..FirewallConfig::default()
    }
}

#[test]
fn render_filter_anchor_includes_scheduled_rules_with_comment() {
    let rendered = render_filter_anchor(&schedule_cfg());
    let expected = format!(
        "{HEADER}\n\
pass in on em0 from any to any keep state label \"always\"\n\
pass in quick on em0 from any to any keep state label \"scheduled\" # schedule work\n\
pass in on em0 from any to any keep state label \"unknown\" # schedule ghost\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_filter_anchor_at_includes_unscheduled_and_active() {
    let rendered = render_filter_anchor_at(&schedule_cfg(), Weekday::Mon, 8 * 60);
    let expected = format!(
        "{HEADER}\n\
pass in on em0 from any to any keep state label \"always\"\n\
pass in quick on em0 from any to any keep state label \"scheduled\" # schedule work\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_filter_anchor_at_boundaries() {
    let cfg = schedule_cfg();
    let includes_scheduled = |day: Weekday, minute: u32| {
        render_filter_anchor_at(&cfg, day, minute).contains("label \"scheduled\"")
    };
    assert!(!includes_scheduled(Weekday::Mon, 7 * 60 + 59));
    assert!(includes_scheduled(Weekday::Mon, 8 * 60));
    assert!(includes_scheduled(Weekday::Mon, 16 * 60 + 59));
    assert!(!includes_scheduled(Weekday::Mon, 17 * 60));
    assert!(!includes_scheduled(Weekday::Tue, 12 * 60));
    assert!(includes_scheduled(Weekday::Fri, 9 * 60));
    assert!(!includes_scheduled(Weekday::Fri, 1440));
}

#[test]
fn render_filter_anchor_at_without_schedules_matches_plain_render() {
    let mut cfg = FirewallConfig::default();
    cfg.rules.push(rule(Action::Pass, "em0"));
    cfg.rules.push(rule(Action::Block, "em1"));
    assert_eq!(
        render_filter_anchor_at(&cfg, Weekday::Sun, 0),
        render_filter_anchor(&cfg)
    );
    assert_eq!(
        render_filter_anchor_at(&cfg, Weekday::Sun, 2000),
        render_filter_anchor(&cfg)
    );
}

// ---------------------------------------------------------------------------
// NAT anchor rendering
// ---------------------------------------------------------------------------

#[test]
fn render_nat_anchor_empty_is_header_only() {
    assert_eq!(
        render_nat_anchor(&NatConfig::default()),
        format!("{HEADER}\n")
    );
}

#[test]
fn render_port_forward_line_exact() {
    let mut pf = PortForward {
        enabled: true,
        interface: "em0".into(),
        family: AddressFamily::Inet,
        protocol: Protocol::Tcp,
        destination_port: 8080,
        redirect_target: v4("10.0.0.10"),
        redirect_port: 80,
        ..PortForward::default()
    };
    let expected = format!(
        "{HEADER}\npass in quick on em0 inet proto tcp from any to any port 8080 rdr-to 10.0.0.10 port 80\n"
    );
    assert_eq!(
        render_nat_anchor(&NatConfig {
            port_forwards: vec![pf.clone()],
            outbound: vec![],
            ..NatConfig::default()
        }),
        expected
    );

    // Disabled port forwards are omitted.
    pf.enabled = false;
    assert_eq!(
        render_nat_anchor(&NatConfig {
            port_forwards: vec![pf],
            outbound: vec![],
            ..NatConfig::default()
        }),
        format!("{HEADER}\n")
    );
}

#[test]
fn render_port_forward_variants() {
    let pf = PortForward {
        enabled: true,
        interface: "em1".into(),
        family: AddressFamily::Inet6,
        protocol: Protocol::TcpUdp,
        source: AddressSpec::Network("2001:db8:1::/48".into()),
        destination: AddressSpec::Host("2001:db8::1".into()),
        destination_port: 443,
        redirect_target: "2001:db8::10".parse().unwrap(),
        redirect_port: 8443,
        ..PortForward::default()
    };
    let expected = format!(
        "{HEADER}\npass in quick on em1 inet6 proto {{ tcp udp }} from 2001:db8:1::/48 to 2001:db8::1 port 443 rdr-to 2001:db8::10 port 8443\n"
    );
    assert_eq!(
        render_nat_anchor(&NatConfig {
            port_forwards: vec![pf],
            outbound: vec![],
            ..NatConfig::default()
        }),
        expected
    );
}

#[test]
fn render_port_forward_destination_interface_and_alias() {
    let mk = |dest: AddressSpec, src: AddressSpec| PortForward {
        interface: "em0".into(),
        family: AddressFamily::Inet,
        protocol: Protocol::Udp,
        source: src,
        destination: dest,
        destination_port: 53,
        redirect_target: v4("192.0.2.53"),
        redirect_port: 5353,
        ..PortForward::default()
    };
    let rendered = render_nat_anchor(&NatConfig {
        port_forwards: vec![
            mk(
                AddressSpec::Interface("em1".into()),
                AddressSpec::Alias("LAN_NET".into()),
            ),
            mk(AddressSpec::Alias("WAN_IP".into()), AddressSpec::Any),
        ],
        outbound: vec![],
        ..NatConfig::default()
    });
    let expected = format!(
        "{HEADER}\n\
pass in quick on em0 inet proto udp from <LAN_NET> to (em1) port 53 rdr-to 192.0.2.53 port 5353\n\
pass in quick on em0 inet proto udp from any to <WAN_IP> port 53 rdr-to 192.0.2.53 port 5353\n"
    );
    assert_eq!(rendered, expected);
}

#[test]
fn render_outbound_line_exact() {
    let ob = OutboundRule {
        interface: "em1".into(),
        target: OutboundTarget::InterfaceAddress("em1".into()),
        ..OutboundRule::default()
    };
    let expected = format!("{HEADER}\nmatch out on em1 from any to any nat-to (em1)\n");
    assert_eq!(
        render_nat_anchor(&NatConfig {
            port_forwards: vec![],
            outbound: vec![ob],
            ..NatConfig::default()
        }),
        expected
    );
}

#[test]
fn render_outbound_families_and_protocols() {
    let cases = [
        (AddressFamily::Inet, Protocol::Tcp, " inet proto tcp"),
        (AddressFamily::Inet6, Protocol::Udp, " inet6 proto udp"),
        (AddressFamily::Any, Protocol::TcpUdp, " proto { tcp udp }"),
        (AddressFamily::Inet, Protocol::Any, " inet"),
        (AddressFamily::Any, Protocol::Any, ""),
    ];
    for (family, protocol, expected_suffix) in cases {
        let ob = OutboundRule {
            interface: "em1".into(),
            family,
            protocol,
            target: OutboundTarget::InterfaceAddress("em1".into()),
            ..OutboundRule::default()
        };
        let rendered = render_nat_anchor(&NatConfig {
            port_forwards: vec![],
            outbound: vec![ob],
            ..NatConfig::default()
        });
        let expected =
            format!("{HEADER}\nmatch out on em1{expected_suffix} from any to any nat-to (em1)\n");
        assert_eq!(rendered, expected);
    }
}

#[test]
fn render_outbound_targets_and_static_port() {
    let mut ob_ip = OutboundRule {
        interface: "em1".into(),
        source: Endpoint::address(AddressSpec::Alias("LAN_NET".into()))
            .negate(true)
            .with_port(PortSpec::Range(1024, 65535)),
        destination: Endpoint::address(AddressSpec::Host("198.51.100.1".into()))
            .with_port(PortSpec::Port(443)),
        protocol: Protocol::Tcp,
        family: AddressFamily::Inet,
        target: OutboundTarget::Address(v4("203.0.113.2")),
        static_port: true,
        ..OutboundRule::default()
    };
    let ob_alias = OutboundRule {
        interface: "em1".into(),
        target: OutboundTarget::Alias("WAN_IP".into()),
        ..OutboundRule::default()
    };
    let disabled = OutboundRule {
        enabled: false,
        interface: "em9".into(),
        target: OutboundTarget::Address(v4("203.0.113.9")),
        ..OutboundRule::default()
    };
    let rendered = render_nat_anchor(&NatConfig {
        port_forwards: vec![],
        outbound: vec![ob_ip.clone(), ob_alias.clone(), disabled],
        ..NatConfig::default()
    });
    let expected = format!(
        "{HEADER}\n\
match out on em1 inet proto tcp from ! <LAN_NET> port 1024:65535 to 198.51.100.1 port 443 nat-to 203.0.113.2 static-port\n\
match out on em1 from any to any nat-to <WAN_IP>\n"
    );
    assert_eq!(rendered, expected);

    ob_ip.static_port = false;
    let rendered = render_nat_anchor(&NatConfig {
        port_forwards: vec![],
        outbound: vec![ob_ip, ob_alias],
        ..NatConfig::default()
    });
    assert!(rendered.contains("nat-to 203.0.113.2\n"));
}

#[test]
fn render_nat_anchor_orders_port_forwards_before_outbound() {
    let pf = PortForward {
        interface: "em0".into(),
        destination_port: 80,
        redirect_target: v4("10.0.0.2"),
        redirect_port: 8080,
        ..PortForward::default()
    };
    let ob = OutboundRule {
        interface: "em1".into(),
        target: OutboundTarget::InterfaceAddress("em1".into()),
        ..OutboundRule::default()
    };
    let rendered = render_nat_anchor(&NatConfig {
        port_forwards: vec![pf],
        outbound: vec![ob],
        ..NatConfig::default()
    });
    let expected = format!(
        "{HEADER}\n\
pass in quick on em0 inet proto tcp from any to any port 80 rdr-to 10.0.0.2 port 8080\n\
match out on em1 from any to any nat-to (em1)\n"
    );
    assert_eq!(rendered, expected);
}

// ---------------------------------------------------------------------------
// Full render pipeline and consistency
// ---------------------------------------------------------------------------

#[test]
fn render_pf_full_snapshot() {
    let mut cfg = FirewallConfig::default();
    cfg.settings.skip_interfaces = vec!["lo0".into(), "enc0".into()];
    cfg.settings.limit_states = Some(50_000);
    cfg.settings.timeouts.insert("tcp.established".into(), 3600);
    cfg.settings.log_interface = Some("em0".into());
    cfg.aliases = vec![
        alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24"]),
        alias("WEB_PORTS", AliasKind::Port, &["80", "443"]),
        alias("FEEDS", AliasKind::Url, &["https://example.com/feed"]),
    ];
    cfg.schedules.push(Schedule {
        id: Id::parse("work-sched").unwrap(),
        name: "work".into(),
        days: vec![
            Weekday::Mon,
            Weekday::Tue,
            Weekday::Wed,
            Weekday::Thu,
            Weekday::Fri,
        ],
        start_time: "08:00".into(),
        end_time: "17:00".into(),
        description: String::new(),
    });
    cfg.rules = vec![
        FilterRule {
            id: Id::parse("allow-web").unwrap(),
            action: Action::Pass,
            interface: "em0".into(),
            family: AddressFamily::Inet,
            protocol: Protocol::Tcp,
            source: Endpoint::address(AddressSpec::Alias("LAN_NET".into())),
            destination: Endpoint::any().with_port(PortSpec::Alias("WEB_PORTS".into())),
            log: true,
            label: "web".into(),
            schedule: Some("work".into()),
            ..FilterRule::default()
        },
        FilterRule {
            id: Id::parse("block-all").unwrap(),
            action: Action::Reject,
            direction: Direction::In,
            interface: "em0".into(),
            state: StateMode::None,
            quick: false,
            ..FilterRule::default()
        },
    ];
    let nat = NatConfig {
        port_forwards: vec![PortForward {
            id: Id::parse("pf-web").unwrap(),
            interface: "em1".into(),
            destination_port: 8080,
            redirect_target: v4("10.0.0.80"),
            redirect_port: 80,
            ..PortForward::default()
        }],
        outbound: vec![OutboundRule {
            id: Id::parse("ob-default").unwrap(),
            interface: "em1".into(),
            target: OutboundTarget::InterfaceAddress("em1".into()),
            ..OutboundRule::default()
        }],
        ..NatConfig::default()
    };
    let plugins = vec![(
        "opnrs-plugin-demo".to_string(),
        "pass in on em0\n".to_string(),
    )];
    let rendered = render_pf(&cfg, &nat, &plugins).unwrap();

    let expected_pf_conf = format!(
        "{HEADER}\n\
set skip on lo0\n\
set skip on enc0\n\
set block-policy drop\n\
set state-policy floating\n\
set optimization normal\n\
set syncookies adaptive\n\
set limit states 50000\n\
set timeout tcp.established 3600\n\
set loginterface em0\n\
table <LAN_NET> persist {{ 10.0.0.0/24 }}\n\
table <FEEDS> persist\n\
anchor \"opnrs-nat\"\n\
load anchor \"opnrs-nat\" from \"/etc/opnrs/pf/opnrs-nat.anchor\"\n\
anchor \"opnrs-plugin-demo\"\n\
load anchor \"opnrs-plugin-demo\" from \"/etc/opnrs/pf/opnrs-plugin-demo.anchor\"\n\
anchor \"opnrs-filter\"\n\
load anchor \"opnrs-filter\" from \"/etc/opnrs/pf/opnrs-filter.anchor\"\n"
    );
    assert_eq!(rendered.pf_conf, expected_pf_conf);

    let expected_filter = format!(
        "{HEADER}\n\
pass in log quick on em0 inet proto tcp from <LAN_NET> to any port {{ 80, 443 }} keep state label \"web\" # schedule work\n\
block return in on em0 from any to any\n"
    );
    assert_eq!(rendered.filter_anchor, expected_filter);

    let expected_nat = format!(
        "{HEADER}\n\
pass in quick on em1 inet proto tcp from any to any port 8080 rdr-to 10.0.0.80 port 80\n\
match out on em1 from any to any nat-to (em1)\n"
    );
    assert_eq!(rendered.nat_anchor, expected_nat);

    assert_eq!(
        rendered.plugin_anchors,
        vec![(
            "opnrs-plugin-demo".to_string(),
            format!("{HEADER}\npass in on em0\n")
        )]
    );

    // Standalone helpers agree with render_pf output.
    assert_eq!(rendered.filter_anchor, render_filter_anchor(&cfg));
    assert_eq!(rendered.nat_anchor, render_nat_anchor(&nat));
}

#[test]
fn render_pf_all_anchors_have_header_and_unique_load_paths() {
    let cfg = FirewallConfig::default();
    let nat = NatConfig::default();
    let plugins = vec![("opnrs-plugin-x".to_string(), "pass\n".to_string())];
    let rendered = render_pf(&cfg, &nat, &plugins).unwrap();
    for text in [
        rendered.pf_conf.as_str(),
        rendered.filter_anchor.as_str(),
        rendered.nat_anchor.as_str(),
        rendered.plugin_anchors[0].1.as_str(),
    ] {
        assert!(text.starts_with(&format!("{HEADER}\n")));
        assert!(text.ends_with('\n'));
    }
    for name in [FILTER_ANCHOR_NAME, NAT_ANCHOR_NAME, "opnrs-plugin-x"] {
        let anchor_line = format!("anchor \"{name}\"");
        let load_line = format!("load anchor \"{name}\" from \"/etc/opnrs/pf/{name}.anchor\"");
        assert!(rendered.pf_conf.contains(&anchor_line));
        assert!(rendered.pf_conf.contains(&load_line));
    }
}

#[test]
fn render_handles_invalid_config_without_panicking() {
    let cfg = FirewallConfig {
        settings: PfSettings {
            skip_interfaces: vec!["BAD!".into()],
            ..PfSettings::default()
        },
        aliases: vec![
            Alias {
                name: "EMPTY".into(),
                kind: AliasKind::Host,
                content: vec![],
                ..Alias::default()
            },
            Alias {
                name: "OFF".into(),
                kind: AliasKind::Port,
                content: vec!["80".into()],
                enabled: false,
                ..Alias::default()
            },
        ],
        rules: vec![FilterRule {
            action: Action::Match,
            interface: "BAD IFACE".into(),
            protocol: Protocol::Tcp,
            destination: Endpoint::any().with_port(PortSpec::Alias("OFF".into())),
            state: StateMode::None,
            ..FilterRule::default()
        }],
        ..FirewallConfig::default()
    };
    let nat = NatConfig::default();
    let rendered = render_pf(&cfg, &nat, &[]).unwrap();
    assert!(rendered.pf_conf.contains("table <EMPTY> persist\n"));
    assert!(!rendered.pf_conf.contains("OFF"));
    assert!(rendered
        .filter_anchor
        .contains("match in quick on BAD IFACE proto tcp"));
    let _ = render_filter_anchor_at(&cfg, Weekday::Mon, 0);
}

#[test]
fn render_rdomain_and_rtable_rule_exact() {
    let rule = FilterRule {
        id: opnrs_core::Id::parse("rdomain-rule").unwrap(),
        interface: String::new(),
        rdomain: Some(3),
        rtable: Some(1),
        ..FilterRule::default()
    };
    let cfg = FirewallConfig {
        rules: vec![rule],
        ..FirewallConfig::default()
    };
    let rendered = cfg.validate();
    assert!(rendered.is_valid(), "{:?}", rendered);
    let anchor = opnrs_pf::render_filter_anchor(&cfg);
    assert_eq!(
        anchor,
        format!(
            "{}\npass in quick on rdomain 3 from any to any rtable 1 keep state\n",
            "# Managed by opnrs - do not edit"
        )
    );

    // rdomain 0 and rtable 0 render explicitly, not omitted.
    let rule = FilterRule {
        interface: String::new(),
        rdomain: Some(0),
        rtable: Some(0),
        ..FilterRule::default()
    };
    let cfg = FirewallConfig {
        rules: vec![rule],
        ..FirewallConfig::default()
    };
    assert_eq!(
        opnrs_pf::render_filter_anchor(&cfg),
        format!(
            "{}\npass in quick on rdomain 0 from any to any rtable 0 keep state\n",
            "# Managed by opnrs - do not edit"
        )
    );

    // Existing interface rules are unchanged and rtable is appended after
    // route options but before state.
    let rule = FilterRule {
        interface: "em0".into(),
        rtable: Some(2),
        label: "edge".into(),
        ..FilterRule::default()
    };
    let cfg = FirewallConfig {
        rules: vec![rule],
        ..FirewallConfig::default()
    };
    assert_eq!(
        opnrs_pf::render_filter_anchor(&cfg),
        format!(
            "{}\npass in quick on em0 from any to any rtable 2 keep state label \"edge\"\n",
            "# Managed by opnrs - do not edit"
        )
    );
}

#[test]
fn case_mismatched_alias_reference_renders_mismatched_table_and_fails_validation() {
    let mut r = rule(Action::Pass, "em0");
    r.source = Endpoint::address(AddressSpec::Alias("lan_net".into()));
    let cfg = FirewallConfig {
        aliases: vec![alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24"])],
        rules: vec![r],
        ..FirewallConfig::default()
    };
    // Rendering keeps the reference spelling, so accepting it in validation
    // would point PF at a non-existent table; validation now rejects it.
    let rendered = render_filter_anchor(&cfg);
    assert!(rendered.contains("<lan_net>"), "{rendered}");
    let report = opnrs_pf::validate_firewall(&cfg, &NatConfig::default());
    assert!(report
        .issues()
        .iter()
        .any(|issue| issue.code == "unknown_alias"));
}

#[test]
fn render_pf_with_context_at_uses_explicit_anchor_load_directory() {
    let cfg = FirewallConfig::default();
    let nat = NatConfig::default();
    let ctx = opnrs_pf::RenderContext {
        routes: &std::collections::BTreeMap::new(),
        auto_outbound: &[],
        extra_tables: &[],
    };
    let rendered =
        opnrs_pf::render_pf_with_context_at(&cfg, &nat, &[], &ctx, "/staged/root/etc/opnrs/pf")
            .unwrap();
    assert!(
        rendered.pf_conf.contains(
            "load anchor \"opnrs-filter\" from \"/staged/root/etc/opnrs/pf/opnrs-filter.anchor\""
        ),
        "{}",
        rendered.pf_conf
    );
    assert!(!rendered
        .pf_conf
        .contains("\"/etc/opnrs/pf/opnrs-filter.anchor\""));
}
