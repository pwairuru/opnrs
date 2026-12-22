//! Tests for OpenBSD 8.0 parity features: rule options, traffic shaping
//! limiters, NAT completeness, render context and validation.

use opnrs_core::{Error, Id, Severity, ValidationReport};
use opnrs_pf::{
    render_filter_anchor, render_filter_anchor_at, render_filter_anchor_at_with_context,
    render_filter_anchor_at_with_default_deny, render_nat_anchor, render_pf,
    render_pf_with_context, Action, AddressFamily, AddressSpec, Alias, AliasKind, Endpoint,
    FilterRule, FirewallConfig, NatConfig, Nptv6Rule, OneToOneNat, OutboundNatMode, OutboundRule,
    OutboundTarget, PortForward, PortSpec, Protocol, RateSpec, RenderContext, Schedule,
    SourceLimiter, StateLimiter, StateMode, TrafficShapingConfig, Weekday,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const HEADER: &str = "# Managed by opnrs - do not edit";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn alias(name: &str, kind: AliasKind, content: &[&str]) -> Alias {
    Alias {
        name: name.into(),
        kind,
        content: content.iter().map(|s| s.to_string()).collect(),
        ..Alias::default()
    }
}

fn pass_rule(id: &str) -> FilterRule {
    FilterRule {
        id: Id::parse(id).unwrap(),
        action: Action::Pass,
        interface: "em0".into(),
        protocol: Protocol::Tcp,
        ..FilterRule::default()
    }
}

fn state_limiter(name: &str, id: u8) -> StateLimiter {
    StateLimiter {
        name: name.into(),
        id,
        limit: 100,
        ..StateLimiter::default()
    }
}

fn source_limiter(name: &str, id: u8) -> SourceLimiter {
    SourceLimiter {
        name: name.into(),
        id,
        entries: 1000,
        limit: 50,
        ..SourceLimiter::default()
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

fn context<'a>(
    routes: &'a BTreeMap<String, String>,
    auto_outbound: &'a [OutboundRule],
    extra_tables: &'a [String],
) -> RenderContext<'a> {
    RenderContext {
        routes,
        auto_outbound,
        extra_tables,
    }
}

// ---------------------------------------------------------------------------
// Serde defaults and backward compatibility
// ---------------------------------------------------------------------------

#[test]
fn filter_rule_new_fields_default_when_missing() {
    let rule: FilterRule =
        serde_json::from_str(r#"{"id":"r1","action":"pass","interface":"em0"}"#).unwrap();
    assert!(rule.gateway.is_none());
    assert!(rule.reply_to.is_none());
    assert!(!rule.pflow);
    assert!(rule.delay_ms.is_none());
    assert!(rule.prio.is_none());
    assert!(rule.state_limiter.is_none());
    assert!(rule.source_limiter.is_none());
    let default = FilterRule::default();
    assert_eq!(rule.gateway, default.gateway);
    assert_eq!(rule.pflow, default.pflow);
}

#[test]
fn firewall_config_traffic_shaping_defaults() {
    let cfg: FirewallConfig = serde_json::from_str(r#"{"rules":[{"interface":"em0"}]}"#).unwrap();
    assert!(!cfg.traffic_shaping.enabled);
    assert!(cfg.traffic_shaping.state_limiters.is_empty());
    assert!(cfg.traffic_shaping.source_limiters.is_empty());
    assert_eq!(cfg.traffic_shaping, TrafficShapingConfig::default());
}

#[test]
fn nat_config_new_fields_default_when_missing() {
    let nat: NatConfig = serde_json::from_str(
        r#"{
            "port_forwards": [{"interface":"em0","destination_port":8080,"redirect_target":"10.0.0.10","redirect_port":80}],
            "outbound": [{"interface":"em1","target":{"interface_address":"em1"}}]
        }"#,
    )
    .unwrap();
    assert_eq!(nat.mode, OutboundNatMode::Manual);
    assert!(nat.one_to_one.is_empty());
    assert!(nat.nptv6.is_empty());
    let pf = &nat.port_forwards[0];
    assert!(!pf.nat_reflection);
    assert!(pf.reflection_interfaces.is_empty());
}

#[test]
fn traffic_shaping_serde_roundtrip_and_partial() {
    let cfg: FirewallConfig = toml::from_str(
        r#"
[traffic_shaping]
enabled = true

[[traffic_shaping.state_limiters]]
name = "web"
id = 1
limit = 1000
rate = { count = 10, seconds = 1 }

[[traffic_shaping.source_limiters]]
name = "srcs"
id = 2
entries = 500
limit = 50
inet_mask = 24
inet6_mask = 64
"#,
    )
    .unwrap();
    assert!(cfg.traffic_shaping.enabled);
    assert_eq!(
        cfg.traffic_shaping.state_limiters[0]
            .rate
            .as_ref()
            .unwrap()
            .count,
        10
    );
    assert_eq!(cfg.traffic_shaping.source_limiters[0].entries, 500);
    assert_eq!(cfg.traffic_shaping.source_limiters[0].inet_mask, Some(24));
    assert_eq!(cfg.traffic_shaping.source_limiters[0].inet6_mask, Some(64));
    let json = serde_json::to_string(&cfg).unwrap();
    let back: FirewallConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(cfg, back);
}

#[test]
fn outbound_nat_mode_serde_names_and_default() {
    assert_eq!(OutboundNatMode::default(), OutboundNatMode::Manual);
    for (mode, name) in [
        (OutboundNatMode::Manual, "manual"),
        (OutboundNatMode::Automatic, "automatic"),
        (OutboundNatMode::Hybrid, "hybrid"),
        (OutboundNatMode::Disabled, "disabled"),
    ] {
        assert_eq!(serde_json::to_string(&mode).unwrap(), format!("\"{name}\""));
        let back: OutboundNatMode = serde_json::from_str(&format!("\"{name}\"")).unwrap();
        assert_eq!(back, mode);
        assert_eq!(mode.as_str(), name);
    }
}

#[test]
fn one_to_one_and_nptv6_serde_aliases_and_roundtrip() {
    let one: OneToOneNat = serde_json::from_str(
        r#"{
            "id":"o1",
            "enabled":true,
            "interface":"em0",
            "internal":{"type":"host","value":"10.0.0.5"},
            "external":{"type":"host","value":"203.0.113.5"},
            "description":"one"
        }"#,
    )
    .unwrap();
    assert_eq!(one.source, AddressSpec::Host("10.0.0.5".into()));
    assert_eq!(one.target, AddressSpec::Host("203.0.113.5".into()));
    assert_eq!(one.interface.as_deref(), Some("em0"));

    let npt: Nptv6Rule = serde_json::from_str(
        r#"{
            "id":"n1",
            "source":{"type":"network","value":"2001:db8:1::/64"},
            "target":{"type":"network","value":"2001:db8:2::/64"}
        }"#,
    )
    .unwrap();
    assert_eq!(npt.internal, AddressSpec::Network("2001:db8:1::/64".into()));
    assert_eq!(npt.external, AddressSpec::Network("2001:db8:2::/64".into()));
    assert!(npt.enabled);
    assert!(npt.interface.is_none());

    let nat = NatConfig {
        mode: OutboundNatMode::Hybrid,
        one_to_one: vec![one],
        nptv6: vec![npt],
        ..NatConfig::default()
    };
    let json = serde_json::to_string(&nat).unwrap();
    let back: NatConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(nat, back);
}

// ---------------------------------------------------------------------------
// Filter rule rendering
// ---------------------------------------------------------------------------

#[test]
fn render_filter_rule_gateway_reply_to_and_options_exact() {
    let mut routes = BTreeMap::new();
    routes.insert("WAN_GW".into(), "192.168.100.1".into());
    routes.insert("MULTI_GW".into(), "{ 1.2.3.4, 5.6.7.8 }".into());
    let mut cfg = FirewallConfig::default();
    cfg.traffic_shaping.enabled = true;
    cfg.traffic_shaping
        .state_limiters
        .push(state_limiter("web", 1));
    cfg.traffic_shaping
        .source_limiters
        .push(source_limiter("srcs", 2));
    cfg.rules.push(FilterRule {
        action: Action::Pass,
        direction: opnrs_pf::Direction::In,
        interface: "em0".into(),
        family: AddressFamily::Inet,
        protocol: Protocol::Tcp,
        destination: Endpoint::any().with_port(PortSpec::Port(80)),
        log: true,
        quick: true,
        gateway: Some("WAN_GW".into()),
        pflow: true,
        delay_ms: Some(50),
        prio: Some(3),
        state_limiter: Some("web".into()),
        source_limiter: Some("srcs".into()),
        label: "web".into(),
        ..FilterRule::default()
    });
    let rendered = render_pf_with_context(
        &cfg,
        &NatConfig::default(),
        &[],
        &context(&routes, &[], &[]),
    )
    .unwrap();
    let expected = format!(
        "{HEADER}\nstate limiter \"web\" id 1 limit 100\nsource limiter \"srcs\" id 2 entries 1000 limit 50\npass in log quick on em0 inet proto tcp from any to any port 80 route-to 192.168.100.1 set delay 50 set prio 3 keep state (pflow) state limiter \"web\" source limiter \"srcs\" label \"web\"\n"
    );
    assert_eq!(rendered.filter_anchor, expected);

    // Reply-to uses the same route target string resolution.
    cfg.rules[0].gateway = None;
    cfg.rules[0].reply_to = Some("MULTI_GW".into());
    let rendered = render_pf_with_context(
        &cfg,
        &NatConfig::default(),
        &[],
        &context(&routes, &[], &[]),
    )
    .unwrap();
    assert!(rendered
        .filter_anchor
        .contains(" reply-to { 1.2.3.4, 5.6.7.8 } set delay 50"));
}

#[test]
fn render_unresolved_gateway_is_error_for_full_render_and_omitted_by_helper() {
    let routes = BTreeMap::new();
    let mut cfg = FirewallConfig::default();
    cfg.rules.push(FilterRule {
        gateway: Some("MISSING".into()),
        ..pass_rule("r1")
    });
    let err = render_pf_with_context(
        &cfg,
        &NatConfig::default(),
        &[],
        &context(&routes, &[], &[]),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("unresolved gateway `MISSING`"),
        "{err}"
    );

    cfg.rules[0].gateway = None;
    cfg.rules[0].reply_to = Some("ALSO_MISSING".into());
    let err = render_pf_with_context(
        &cfg,
        &NatConfig::default(),
        &[],
        &context(&routes, &[], &[]),
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("unresolved reply_to `ALSO_MISSING`"),
        "{err}"
    );

    // Standalone infallible helpers still omit unresolved route options.
    cfg.rules[0].gateway = Some("MISSING".into());
    assert_eq!(
        render_filter_anchor(&cfg),
        format!("{HEADER}\npass in quick on em0 proto tcp from any to any keep state\n")
    );
}

#[test]
fn render_pflow_state_options() {
    let mut cfg = FirewallConfig::default();
    let keep = FilterRule {
        pflow: true,
        ..pass_rule("r1")
    };
    let modulate = FilterRule {
        pflow: true,
        state: StateMode::Modulate,
        ..pass_rule("r2")
    };
    let synproxy = FilterRule {
        pflow: true,
        state: StateMode::Synproxy,
        ..pass_rule("r3")
    };
    let stateless = FilterRule {
        pflow: true,
        state: StateMode::None,
        ..pass_rule("r4")
    };
    cfg.rules = vec![keep, modulate, synproxy, stateless];
    let rendered = render_filter_anchor(&cfg);
    assert_eq!(
        rendered,
        format!(
            "{HEADER}\n\
pass in quick on em0 proto tcp from any to any keep state (pflow)\n\
pass in quick on em0 proto tcp from any to any modulate state (pflow)\n\
pass in quick on em0 proto tcp from any to any synproxy state (pflow)\n\
pass in quick on em0 proto tcp from any to any no state\n"
        )
    );
}

#[test]
fn render_limiter_clauses_standalone_and_full_context() {
    let mut cfg = FirewallConfig::default();
    cfg.traffic_shaping
        .state_limiters
        .push(state_limiter("web", 1));
    cfg.traffic_shaping
        .source_limiters
        .push(source_limiter("srcs", 2));
    cfg.rules.push(FilterRule {
        state_limiter: Some("web".into()),
        source_limiter: Some("srcs".into()),
        ..pass_rule("r1")
    });
    let limiter_header = format!(
        "{HEADER}\nstate limiter \"web\" id 1 limit 100\nsource limiter \"srcs\" id 2 entries 1000 limit 50\n"
    );
    let expected_line = format!(
        "{limiter_header}pass in quick on em0 proto tcp from any to any keep state state limiter \"web\" source limiter \"srcs\"\n"
    );
    // Standalone filter helpers render configured rule options verbatim and
    // include the limiter definitions the anchor references.
    assert_eq!(render_filter_anchor(&cfg), expected_line);

    // Full rendering only emits limiter definitions/references when enabled.
    cfg.traffic_shaping.enabled = true;
    let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    assert!(rendered
        .pf_conf
        .contains("state limiter \"web\" id 1 limit 100\n"));
    assert!(rendered
        .pf_conf
        .contains("source limiter \"srcs\" id 2 entries 1000 limit 50\n"));
    assert_eq!(rendered.filter_anchor, expected_line);

    cfg.traffic_shaping.enabled = false;
    let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    assert!(!rendered.pf_conf.contains("state limiter"));
    assert!(!rendered.pf_conf.contains("source limiter"));
    assert!(!rendered.filter_anchor.contains("limiter"));
    assert_eq!(
        rendered.filter_anchor,
        format!("{HEADER}\npass in quick on em0 proto tcp from any to any keep state\n")
    );
}

#[test]
fn render_traffic_shaping_definitions_order_and_variants() {
    let cfg = FirewallConfig {
        aliases: vec![alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24"])],
        traffic_shaping: TrafficShapingConfig {
            enabled: true,
            state_limiters: vec![
                StateLimiter {
                    name: "web".into(),
                    id: 1,
                    limit: 1000,
                    rate: Some(RateSpec {
                        count: 10,
                        seconds: 1,
                    }),
                    description: "web".into(),
                },
                state_limiter("plain", 2),
            ],
            source_limiters: vec![
                SourceLimiter {
                    name: "srcs".into(),
                    id: 3,
                    entries: 1000,
                    limit: 50,
                    rate: Some(RateSpec {
                        count: 5,
                        seconds: 2,
                    }),
                    inet_mask: Some(24),
                    inet6_mask: Some(64),
                    description: String::new(),
                },
                SourceLimiter {
                    name: "v6only".into(),
                    id: 4,
                    entries: 10,
                    limit: 20,
                    rate: None,
                    inet_mask: None,
                    inet6_mask: Some(128),
                    description: String::new(),
                },
            ],
            classes: vec![],
            queues: vec![],
            policies: vec![],
        },
        ..FirewallConfig::default()
    };
    let extra = vec!["EXTRA_TABLE".to_string()];
    let routes = BTreeMap::new();
    let rendered = render_pf_with_context(
        &cfg,
        &NatConfig::default(),
        &[],
        &context(&routes, &[], &extra),
    )
    .unwrap();
    let expected = format!(
        "{HEADER}\n\
set skip on lo0\n\
set block-policy drop\n\
set state-policy floating\n\
set optimization normal\n\
set syncookies adaptive\n\
table <LAN_NET> persist {{ 10.0.0.0/24 }}\n\
table <EXTRA_TABLE> persist\n\
state limiter \"web\" id 1 limit 1000 rate 10/1\n\
state limiter \"plain\" id 2 limit 100\n\
source limiter \"srcs\" id 3 entries 1000 limit 50 rate 5/2 inet mask 24 inet6 mask 64\n\
source limiter \"v6only\" id 4 entries 10 limit 20 inet6 mask 128\n\
anchor \"opnrs-nat\"\n\
load anchor \"opnrs-nat\" from \"/etc/opnrs/pf/opnrs-nat.anchor\"\n\
anchor \"opnrs-filter\"\n\
load anchor \"opnrs-filter\" from \"/etc/opnrs/pf/opnrs-filter.anchor\"\n"
    );
    assert_eq!(rendered.pf_conf, expected);
}

#[test]
fn render_extra_tables_validation() {
    let routes = BTreeMap::new();
    let cfg = FirewallConfig::default();
    let good = vec!["EXTRA".to_string(), "FEED_TABLE".to_string()];
    let rendered = render_pf_with_context(
        &cfg,
        &NatConfig::default(),
        &[],
        &context(&routes, &[], &good),
    )
    .unwrap();
    assert!(rendered.pf_conf.contains("table <EXTRA> persist\n"));
    assert!(rendered.pf_conf.contains("table <FEED_TABLE> persist\n"));

    for bad in ["", "1BAD", "BAD-NAME", "has space", "PASS", "_LEAD"] {
        let tables = vec![bad.to_string()];
        let err = render_pf_with_context(
            &cfg,
            &NatConfig::default(),
            &[],
            &context(&routes, &[], &tables),
        )
        .unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)), "name={bad}: {err:?}");
    }

    for tables in [
        vec!["DUP".to_string(), "DUP".to_string()],
        vec!["DUP".to_string(), "dup".to_string()],
    ] {
        let err = render_pf_with_context(
            &cfg,
            &NatConfig::default(),
            &[],
            &context(&routes, &[], &tables),
        )
        .unwrap_err();
        assert!(matches!(err, Error::InvalidInput(_)));
    }

    let cfg_alias = FirewallConfig {
        aliases: vec![alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24"])],
        ..FirewallConfig::default()
    };
    let tables = vec!["lan_net".to_string()];
    let err = render_pf_with_context(
        &cfg_alias,
        &NatConfig::default(),
        &[],
        &context(&routes, &[], &tables),
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));
}

#[test]
fn render_filter_anchor_at_with_default_deny_spacing_and_schedules() {
    let mut active = pass_rule("active");
    active.label = "always".into();
    let mut scheduled = pass_rule("scheduled");
    scheduled.label = "scheduled".into();
    scheduled.schedule = Some("work".into());
    scheduled.quick = true;
    let cfg = FirewallConfig {
        rules: vec![active, scheduled],
        schedules: vec![Schedule {
            name: "work".into(),
            days: vec![Weekday::Mon],
            start_time: "08:00".into(),
            end_time: "17:00".into(),
            ..Schedule::default()
        }],
        ..FirewallConfig::default()
    };

    let active_out = render_filter_anchor_at_with_default_deny(&cfg, Weekday::Mon, 8 * 60);
    assert_eq!(
        active_out,
        format!(
            "{HEADER}\n\
pass in quick on em0 proto tcp from any to any keep state label \"always\"\n\
pass in quick on em0 proto tcp from any to any keep state label \"scheduled\" # schedule work\n\
\n\
block drop log quick all label \"opnrs-default-deny\"\n"
        )
    );
    assert_eq!(
        active_out,
        format!(
            "{}\nblock drop log quick all label \"opnrs-default-deny\"\n",
            render_filter_anchor_at(&cfg, Weekday::Mon, 8 * 60)
        )
    );

    let inactive_out = render_filter_anchor_at_with_default_deny(&cfg, Weekday::Tue, 8 * 60);
    assert_eq!(
        inactive_out,
        format!(
            "{HEADER}\n\
pass in quick on em0 proto tcp from any to any keep state label \"always\"\n\
\n\
block drop log quick all label \"opnrs-default-deny\"\n"
        )
    );

    let empty =
        render_filter_anchor_at_with_default_deny(&FirewallConfig::default(), Weekday::Mon, 0);
    assert_eq!(
        empty,
        format!("{HEADER}\nblock drop log quick all label \"opnrs-default-deny\"\n")
    );

    // No enabled rules at all (disabled rule present) -> no blank line.
    let mut disabled = pass_rule("disabled");
    disabled.enabled = false;
    let only_disabled = FirewallConfig {
        rules: vec![disabled],
        ..FirewallConfig::default()
    };
    assert_eq!(
        render_filter_anchor_at_with_default_deny(&only_disabled, Weekday::Mon, 0),
        format!("{HEADER}\nblock drop log quick all label \"opnrs-default-deny\"\n")
    );
}

#[test]
fn render_filter_anchor_at_with_context_resolves_routes_for_active_schedules() {
    let mut routes = BTreeMap::new();
    routes.insert("WAN_GW".into(), "192.168.100.1".into());
    routes.insert("MULTI_GW".into(), "{ 1.2.3.4, 5.6.7.8 }".into());
    let ctx = context(&routes, &[], &[]);

    let mut always = pass_rule("always");
    always.gateway = Some("WAN_GW".into());
    always.label = "always".into();

    let mut active = pass_rule("active");
    active.gateway = Some("WAN_GW".into());
    active.reply_to = Some("MULTI_GW".into());
    active.schedule = Some("work".into());
    active.label = "active".into();

    let mut disabled = pass_rule("disabled");
    disabled.enabled = false;
    disabled.gateway = Some("WAN_GW".into());
    disabled.schedule = Some("work".into());

    let cfg = FirewallConfig {
        rules: vec![always, active, disabled],
        schedules: vec![Schedule {
            name: "work".into(),
            days: vec![Weekday::Mon],
            start_time: "08:00".into(),
            end_time: "17:00".into(),
            ..Schedule::default()
        }],
        ..FirewallConfig::default()
    };

    // Monday 09:00: both rules active, disabled skipped, routes resolved.
    let active_out = render_filter_anchor_at_with_context(&cfg, &ctx, Weekday::Mon, 9 * 60);
    assert_eq!(
        active_out,
        format!(
            "{HEADER}\n\
pass in quick on em0 proto tcp from any to any route-to 192.168.100.1 keep state label \"always\"\n\
pass in quick on em0 proto tcp from any to any route-to 192.168.100.1 reply-to {{ 1.2.3.4, 5.6.7.8 }} keep state label \"active\" # schedule work\n\
\n\
block drop log quick all label \"opnrs-default-deny\"\n"
        )
    );

    // Tuesday 09:00: scheduled rule inactive and omitted; unscheduled remains.
    let inactive_out = render_filter_anchor_at_with_context(&cfg, &ctx, Weekday::Tue, 9 * 60);
    assert_eq!(
        inactive_out,
        format!(
            "{HEADER}\n\
pass in quick on em0 proto tcp from any to any route-to 192.168.100.1 keep state label \"always\"\n\
\n\
block drop log quick all label \"opnrs-default-deny\"\n"
        )
    );

    // Monday 17:00: end boundary is exclusive for the scheduled rule.
    let boundary_out = render_filter_anchor_at_with_context(&cfg, &ctx, Weekday::Mon, 17 * 60);
    assert!(!boundary_out.contains("label \"active\""));
    assert!(boundary_out.ends_with("block drop log quick all label \"opnrs-default-deny\"\n"));
}

#[test]
fn render_filter_anchor_at_with_context_omits_unresolved_routes_and_matches_standalone() {
    let empty_routes = BTreeMap::new();
    let empty_ctx = context(&empty_routes, &[], &[]);
    let mut rule = pass_rule("r1");
    rule.gateway = Some("MISSING".into());
    rule.reply_to = Some("ALSO_MISSING".into());
    let cfg = FirewallConfig {
        rules: vec![rule],
        ..FirewallConfig::default()
    };

    let rendered = render_filter_anchor_at_with_context(&cfg, &empty_ctx, Weekday::Mon, 0);
    assert_eq!(
        rendered,
        format!(
            "{HEADER}\n\
pass in quick on em0 proto tcp from any to any keep state\n\
\n\
block drop log quick all label \"opnrs-default-deny\"\n"
        )
    );

    // With no gateway fields and no routes, output matches the standalone helper.
    let mut plain = pass_rule("r2");
    plain.label = "plain".into();
    let plain_cfg = FirewallConfig {
        rules: vec![plain],
        ..FirewallConfig::default()
    };
    assert_eq!(
        render_filter_anchor_at_with_context(&plain_cfg, &empty_ctx, Weekday::Mon, 0),
        render_filter_anchor_at_with_default_deny(&plain_cfg, Weekday::Mon, 0)
    );

    // No enabled rules still gets the default-deny rule without a blank line.
    assert_eq!(
        render_filter_anchor_at_with_context(
            &FirewallConfig::default(),
            &empty_ctx,
            Weekday::Mon,
            0,
        ),
        format!("{HEADER}\nblock drop log quick all label \"opnrs-default-deny\"\n")
    );
}

// ---------------------------------------------------------------------------
// NAT rendering
// ---------------------------------------------------------------------------

#[test]
fn render_port_forward_reflection_exact() {
    let pf = PortForward {
        id: Id::parse("pf1").unwrap(),
        interface: "em1".into(),
        family: AddressFamily::Inet,
        protocol: Protocol::Tcp,
        source: AddressSpec::Network("192.168.1.0/24".into()),
        destination: AddressSpec::Host("203.0.113.5".into()),
        destination_port: 443,
        redirect_target: ip("10.0.0.10"),
        redirect_port: 8443,
        nat_reflection: true,
        reflection_interfaces: vec!["em0".into(), "em2".into()],
        description: String::new(),
        ..PortForward::default()
    };
    let nat = NatConfig {
        port_forwards: vec![pf],
        ..NatConfig::default()
    };
    let expected = format!(
        "{HEADER}\n\
pass in quick on em1 inet proto tcp from 192.168.1.0/24 to 203.0.113.5 port 443 rdr-to 10.0.0.10 port 8443\n\
pass in quick on em0 inet proto tcp from 192.168.1.0/24 to 203.0.113.5 port 443 rdr-to 10.0.0.10 port 8443\n\
pass out quick on em0 inet proto tcp from 192.168.1.0/24 to 10.0.0.10 port 8443 received-on em0 nat-to (em0) keep state\n\
pass in quick on em2 inet proto tcp from 192.168.1.0/24 to 203.0.113.5 port 443 rdr-to 10.0.0.10 port 8443\n\
pass out quick on em2 inet proto tcp from 192.168.1.0/24 to 10.0.0.10 port 8443 received-on em2 nat-to (em2) keep state\n"
    );
    assert_eq!(render_nat_anchor(&nat), expected);

    let mut no_reflection = nat.clone();
    no_reflection.port_forwards[0].nat_reflection = false;
    assert_eq!(
        render_nat_anchor(&no_reflection),
        format!(
            "{HEADER}\npass in quick on em1 inet proto tcp from 192.168.1.0/24 to 203.0.113.5 port 443 rdr-to 10.0.0.10 port 8443\n"
        )
    );
}

#[test]
fn render_one_to_one_and_nptv6_binat_exact() {
    let nat = NatConfig {
        one_to_one: vec![
            OneToOneNat {
                id: Id::parse("o1").unwrap(),
                source: AddressSpec::Host("192.168.1.10".into()),
                target: AddressSpec::Host("203.0.113.10".into()),
                ..OneToOneNat::default()
            },
            OneToOneNat {
                id: Id::parse("o2").unwrap(),
                interface: Some("em0".into()),
                source: AddressSpec::Network("10.0.0.0/24".into()),
                target: AddressSpec::Network("203.0.113.0/24".into()),
                ..OneToOneNat::default()
            },
            OneToOneNat {
                id: Id::parse("off").unwrap(),
                enabled: false,
                source: AddressSpec::Host("10.0.0.99".into()),
                target: AddressSpec::Host("203.0.113.99".into()),
                ..OneToOneNat::default()
            },
        ],
        nptv6: vec![
            Nptv6Rule {
                id: Id::parse("n1").unwrap(),
                internal: AddressSpec::Network("2001:db8:1::/64".into()),
                external: AddressSpec::Network("2001:db8:2::/64".into()),
                ..Nptv6Rule::default()
            },
            Nptv6Rule {
                id: Id::parse("n2").unwrap(),
                interface: Some("em0".into()),
                internal: AddressSpec::Network("2001:db8:3::/48".into()),
                external: AddressSpec::Network("2001:db8:4::/48".into()),
                ..Nptv6Rule::default()
            },
            Nptv6Rule {
                id: Id::parse("noff").unwrap(),
                enabled: false,
                internal: AddressSpec::Network("2001:db8:5::/64".into()),
                external: AddressSpec::Network("2001:db8:6::/64".into()),
                ..Nptv6Rule::default()
            },
        ],
        ..NatConfig::default()
    };
    let expected = format!(
        "{HEADER}\n\
match from 192.168.1.10 to any binat-to 203.0.113.10\n\
match on em0 from 10.0.0.0/24 to any binat-to 203.0.113.0/24\n\
match from 2001:db8:1::/64 to any binat-to 2001:db8:2::/64\n\
match on em0 from 2001:db8:3::/48 to any binat-to 2001:db8:4::/48\n"
    );
    assert_eq!(render_nat_anchor(&nat), expected);
}

#[test]
fn render_outbound_nat_modes() {
    let explicit = OutboundRule {
        id: Id::parse("ob1").unwrap(),
        interface: "em1".into(),
        target: OutboundTarget::InterfaceAddress("em1".into()),
        ..OutboundRule::default()
    };
    let injected = OutboundRule {
        id: Id::parse("auto1").unwrap(),
        interface: "em2".into(),
        target: OutboundTarget::Address(ip("198.51.100.1")),
        ..OutboundRule::default()
    };
    let auto = vec![injected];
    let routes = BTreeMap::new();
    let line_explicit = "match out on em1 from any to any nat-to (em1)\n";
    let line_auto = "match out on em2 from any to any nat-to 198.51.100.1\n";

    for (mode, expect_explicit, expect_auto) in [
        (OutboundNatMode::Manual, true, false),
        (OutboundNatMode::Automatic, false, true),
        (OutboundNatMode::Hybrid, true, true),
        (OutboundNatMode::Disabled, false, false),
    ] {
        let nat = NatConfig {
            mode,
            outbound: vec![explicit.clone()],
            ..NatConfig::default()
        };
        let rendered = render_pf_with_context(
            &FirewallConfig::default(),
            &nat,
            &[],
            &context(&routes, &auto, &[]),
        )
        .unwrap();
        assert_eq!(
            rendered.nat_anchor.contains(line_explicit),
            expect_explicit,
            "mode={mode:?}"
        );
        assert_eq!(
            rendered.nat_anchor.contains(line_auto),
            expect_auto,
            "mode={mode:?}"
        );
        if mode == OutboundNatMode::Hybrid {
            assert_eq!(
                rendered.nat_anchor,
                format!("{HEADER}\n{line_explicit}{line_auto}")
            );
        }
        // Standalone render_nat_anchor has no auto rules.
        let standalone = render_nat_anchor(&nat);
        assert_eq!(
            standalone.contains(line_explicit),
            expect_explicit,
            "standalone mode={mode:?}"
        );
        assert!(!standalone.contains(line_auto));
    }
}

#[test]
fn render_pf_delegates_to_empty_context() {
    let mut cfg = FirewallConfig::default();
    cfg.rules.push(pass_rule("r1"));
    let nat = NatConfig {
        mode: OutboundNatMode::Automatic,
        ..NatConfig::default()
    };
    let rendered = render_pf(&cfg, &nat, &[]).unwrap();
    let routes = BTreeMap::new();
    let with_empty = render_pf_with_context(&cfg, &nat, &[], &context(&routes, &[], &[])).unwrap();
    assert_eq!(rendered, with_empty);

    // render_pf has no route context, so a gateway-rule config fails there.
    let mut with_gateway = cfg;
    with_gateway.rules[0].gateway = Some("WAN".into());
    assert!(render_pf(&with_gateway, &nat, &[]).is_err());
}

// ---------------------------------------------------------------------------
// Validation: filter rule options
// ---------------------------------------------------------------------------

#[test]
fn validate_gateway_and_reply_to_tokens() {
    let too_long = "a".repeat(32);
    for bad in [
        "",
        "bad name",
        "bad;name",
        "1bad",
        "bad-name",
        too_long.as_str(),
    ] {
        let mut cfg = FirewallConfig::default();
        cfg.rules.push(FilterRule {
            gateway: Some(bad.into()),
            ..pass_rule("r1")
        });
        assert_has_issue(&cfg.validate(), "rules[0].gateway", "invalid_gateway_name");

        let mut cfg = FirewallConfig::default();
        cfg.rules.push(FilterRule {
            reply_to: Some(bad.into()),
            ..pass_rule("r2")
        });
        assert_has_issue(
            &cfg.validate(),
            "rules[0].reply_to",
            "invalid_reply_to_name",
        );
    }

    let mut cfg = FirewallConfig::default();
    cfg.rules.push(FilterRule {
        gateway: Some("WAN_GW".into()),
        ..pass_rule("r1")
    });
    assert_valid(&cfg.validate());
    cfg.rules[0].gateway = None;
    cfg.rules[0].reply_to = Some("WAN_GW".into());
    assert_valid(&cfg.validate());

    cfg.rules[0].gateway = Some("WAN_GW".into());
    assert_has_issue(
        &cfg.validate(),
        "rules[0].reply_to",
        "conflicting_gateway_reply_to",
    );
}

#[test]
fn validate_pflow_delay_and_prio() {
    let mut cfg = FirewallConfig::default();
    cfg.rules.push(FilterRule {
        pflow: true,
        delay_ms: Some(65_535),
        prio: Some(7),
        ..pass_rule("r1")
    });
    assert_valid(&cfg.validate());

    cfg.rules[0].delay_ms = Some(0);
    cfg.rules[0].prio = Some(0);
    assert_valid(&cfg.validate());

    cfg.rules[0].delay_ms = Some(65_536);
    cfg.rules[0].prio = Some(8);
    let report = cfg.validate();
    assert_has_issue(&report, "rules[0].delay_ms", "invalid_delay");
    assert_has_issue(&report, "rules[0].prio", "invalid_prio");

    // pflow requires a stateful pass rule.
    let mut cfg = FirewallConfig::default();
    cfg.rules.push(FilterRule {
        pflow: true,
        state: StateMode::None,
        ..pass_rule("r1")
    });
    assert_has_issue(&cfg.validate(), "rules[0].pflow", "pflow_requires_state");

    let mut cfg = FirewallConfig::default();
    cfg.rules.push(FilterRule {
        pflow: true,
        action: Action::Match,
        state: StateMode::None,
        ..pass_rule("r2")
    });
    assert_has_issue(&cfg.validate(), "rules[0].pflow", "pflow_requires_state");

    let mut cfg = FirewallConfig::default();
    cfg.rules.push(FilterRule {
        pflow: true,
        action: Action::Block,
        state: StateMode::None,
        ..pass_rule("r3")
    });
    assert_has_issue(&cfg.validate(), "rules[0].pflow", "pflow_requires_state");
}

#[test]
fn validate_limiter_rule_references() {
    let mut base = FirewallConfig::default();
    base.traffic_shaping
        .state_limiters
        .push(state_limiter("web", 1));
    base.traffic_shaping
        .source_limiters
        .push(source_limiter("srcs", 2));
    base.traffic_shaping.enabled = false;

    let mut cfg = base.clone();
    cfg.rules.push(FilterRule {
        state_limiter: Some("web".into()),
        source_limiter: Some("srcs".into()),
        ..pass_rule("r1")
    });
    // References validate even while traffic shaping is disabled.
    assert_valid(&cfg.validate());

    cfg.rules[0].state_limiter = Some("missing".into());
    cfg.rules[0].source_limiter = Some("alsomissing".into());
    let report = cfg.validate();
    assert_has_issue(&report, "rules[0].state_limiter", "unknown_limiter");
    assert_has_issue(&report, "rules[0].source_limiter", "unknown_limiter");

    cfg.rules[0].state_limiter = Some("srcs".into());
    cfg.rules[0].source_limiter = Some("web".into());
    let report = cfg.validate();
    assert_has_issue(&report, "rules[0].state_limiter", "wrong_limiter_kind");
    assert_has_issue(&report, "rules[0].source_limiter", "wrong_limiter_kind");

    let mut match_cfg = base;
    match_cfg.rules.push(FilterRule {
        action: Action::Match,
        state: StateMode::None,
        state_limiter: Some("web".into()),
        source_limiter: Some("srcs".into()),
        ..pass_rule("r2")
    });
    let report = match_cfg.validate();
    assert_has_issue(&report, "rules[0].state_limiter", "limiter_not_allowed");
    assert_has_issue(&report, "rules[0].source_limiter", "limiter_not_allowed");
}

// ---------------------------------------------------------------------------
// Validation: traffic shaping definitions
// ---------------------------------------------------------------------------

#[test]
fn validate_traffic_shaping_limits_and_masks() {
    let mut cfg = FirewallConfig::default();
    cfg.traffic_shaping.enabled = true;
    cfg.traffic_shaping.state_limiters.push(StateLimiter {
        name: "bad state".into(),
        id: 0,
        limit: 0,
        rate: Some(RateSpec {
            count: 0,
            seconds: 0,
        }),
        description: "x".repeat(257),
    });
    cfg.traffic_shaping.source_limiters.push(SourceLimiter {
        name: "bad-source".into(),
        id: 1,
        entries: 0,
        limit: 0,
        rate: Some(RateSpec {
            count: 1,
            seconds: 0,
        }),
        inet_mask: Some(33),
        inet6_mask: Some(129),
        description: "line\nbreak".into(),
    });
    let report = cfg.validate();
    assert_has_issue(
        &report,
        "traffic_shaping.state_limiters[0].name",
        "invalid_limiter_name",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.state_limiters[0].id",
        "invalid_limiter_id",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.state_limiters[0].limit",
        "invalid_limit",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.state_limiters[0].rate.count",
        "invalid_rate",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.state_limiters[0].rate.seconds",
        "invalid_rate",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.state_limiters[0].description",
        "description_too_long",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.source_limiters[0].entries",
        "invalid_entries",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.source_limiters[0].limit",
        "invalid_limit",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.source_limiters[0].rate.seconds",
        "invalid_rate",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.source_limiters[0].inet_mask",
        "invalid_mask",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.source_limiters[0].inet6_mask",
        "invalid_mask",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.source_limiters[0].description",
        "description_invalid_chars",
    );

    // Boundary values are accepted.
    let mut ok = FirewallConfig::default();
    ok.traffic_shaping.state_limiters.push(StateLimiter {
        name: "dns-server".into(),
        id: 255,
        limit: 1,
        rate: Some(RateSpec {
            count: 1,
            seconds: 1,
        }),
        description: "ok".into(),
    });
    ok.traffic_shaping.source_limiters.push(SourceLimiter {
        name: "srcs".into(),
        id: 1,
        entries: 1,
        limit: 1,
        rate: None,
        inet_mask: Some(32),
        inet6_mask: Some(128),
        description: "ok".into(),
    });
    assert_valid(&ok.validate());

    // Mask zero is invalid.
    ok.traffic_shaping.source_limiters[0].inet_mask = Some(0);
    ok.traffic_shaping.source_limiters[0].inet6_mask = Some(0);
    let report = ok.validate();
    assert_has_issue(
        &report,
        "traffic_shaping.source_limiters[0].inet_mask",
        "invalid_mask",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.source_limiters[0].inet6_mask",
        "invalid_mask",
    );
}

#[test]
fn validate_traffic_shaping_unique_names_and_ids_across_kinds() {
    let mut cfg = FirewallConfig::default();
    cfg.traffic_shaping
        .state_limiters
        .push(state_limiter("dup", 5));
    cfg.traffic_shaping
        .state_limiters
        .push(state_limiter("DUP", 5));
    cfg.traffic_shaping
        .source_limiters
        .push(source_limiter("Dup", 5));
    let report = cfg.validate();
    assert_has_issue(
        &report,
        "traffic_shaping.state_limiters[1].name",
        "duplicate_limiter_name_case_insensitive",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.state_limiters[1].id",
        "duplicate_id",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.source_limiters[0].name",
        "duplicate_limiter_name_case_insensitive",
    );
    assert_has_issue(
        &report,
        "traffic_shaping.source_limiters[0].id",
        "duplicate_id",
    );

    let mut exact = FirewallConfig::default();
    exact
        .traffic_shaping
        .state_limiters
        .push(state_limiter("same", 1));
    exact
        .traffic_shaping
        .state_limiters
        .push(state_limiter("same", 2));
    assert_has_issue(
        &exact.validate(),
        "traffic_shaping.state_limiters[1].name",
        "duplicate_limiter_name",
    );
}

// ---------------------------------------------------------------------------
// Validation: NAT completeness
// ---------------------------------------------------------------------------

#[test]
fn validate_port_forward_reflection_interfaces() {
    let pf = PortForward {
        id: Id::parse("pf1").unwrap(),
        interface: "em0".into(),
        destination_port: 8080,
        redirect_target: Ipv4Addr::new(10, 0, 0, 10).into(),
        redirect_port: 80,
        nat_reflection: true,
        reflection_interfaces: vec!["em1".into(), "BAD".into()],
        ..PortForward::default()
    };
    let nat = NatConfig {
        port_forwards: vec![pf],
        ..NatConfig::default()
    };
    assert_has_issue(
        &nat.validate(),
        "nat.port_forwards[0].reflection_interfaces[1]",
        "invalid_interface",
    );

    let mut good = nat;
    good.port_forwards[0].reflection_interfaces = vec!["em1".into(), "em2".into()];
    assert_valid(&good.validate());
}

#[test]
fn validate_one_to_one_rules() {
    let rule = OneToOneNat {
        id: Id::parse("o1").unwrap(),
        interface: Some("em0".into()),
        source: AddressSpec::Host("192.168.1.10".into()),
        target: AddressSpec::Host("203.0.113.10".into()),
        ..OneToOneNat::default()
    };
    let nat = NatConfig {
        one_to_one: vec![rule],
        ..NatConfig::default()
    };
    assert_valid(&nat.validate());

    let mut bad = nat.clone();
    bad.one_to_one[0].id = Id::parse("o1").unwrap();
    bad.one_to_one.push(OneToOneNat {
        id: Id::parse("o1").unwrap(),
        enabled: true,
        interface: Some("BAD".into()),
        source: AddressSpec::Any,
        target: AddressSpec::Network("203.0.113.0/24".into()),
        description: "x".repeat(257),
    });
    let report = bad.validate();
    assert_has_issue(&report, "nat.one_to_one[1].id", "duplicate_id");
    assert_has_issue(&report, "nat.one_to_one[1].interface", "invalid_interface");
    assert_has_issue(&report, "nat.one_to_one[1].source", "invalid_address");
    assert_has_issue(
        &report,
        "nat.one_to_one[1].description",
        "description_too_long",
    );

    let mut family_bad = nat.clone();
    family_bad.one_to_one[0].target = AddressSpec::Host("2001:db8::10".into());
    // IPv6 host literal is valid host syntax but wrong family.
    let report = family_bad.validate();
    assert_has_issue(
        &report,
        "nat.one_to_one[0].target",
        "address_family_mismatch",
    );

    let mut missing = nat;
    missing.one_to_one[0].source = AddressSpec::Host("not-an-ip".into());
    assert_has_issue(
        &missing.validate(),
        "nat.one_to_one[0].source",
        "invalid_address",
    );
}

#[test]
fn validate_nptv6_rules() {
    let rule = Nptv6Rule {
        id: Id::parse("n1").unwrap(),
        internal: AddressSpec::Network("2001:db8:1::/64".into()),
        external: AddressSpec::Network("2001:db8:2::/64".into()),
        ..Nptv6Rule::default()
    };
    let nat = NatConfig {
        nptv6: vec![rule],
        ..NatConfig::default()
    };
    assert_valid(&nat.validate());

    // Network alias of IPv6 prefixes is accepted.
    let mut cfg = FirewallConfig {
        aliases: vec![alias("V6_NET", AliasKind::Network, &["2001:db8:1::/64"])],
        ..FirewallConfig::default()
    };
    let mut aliased = nat.clone();
    aliased.nptv6[0].internal = AddressSpec::Alias("V6_NET".into());
    assert_valid(&alias_validation(&cfg, &aliased));
    cfg.aliases = vec![alias("V6_NET", AliasKind::Network, &["10.0.0.0/24"])];
    assert_has_issue(
        &alias_validation(&cfg, &aliased),
        "nat.nptv6[0].internal",
        "address_family_mismatch",
    );

    let mut ipv4 = nat.clone();
    ipv4.nptv6[0].external = AddressSpec::Network("203.0.113.0/24".into());
    assert_has_issue(
        &ipv4.validate(),
        "nat.nptv6[0].external",
        "address_family_mismatch",
    );

    let mut host = nat.clone();
    host.nptv6[0].internal = AddressSpec::Host("2001:db8::1".into());
    assert_has_issue(&host.validate(), "nat.nptv6[0].internal", "invalid_address");

    let mut bad = nat.clone();
    bad.nptv6.push(Nptv6Rule {
        id: Id::parse("n1").unwrap(),
        enabled: true,
        interface: Some("BAD".into()),
        internal: AddressSpec::Any,
        external: AddressSpec::Network("2001:db8:2::/64".into()),
        description: "bad\nline".into(),
    });
    let report = bad.validate();
    assert_has_issue(&report, "nat.nptv6[1].id", "duplicate_id");
    assert_has_issue(&report, "nat.nptv6[1].interface", "invalid_interface");
    assert_has_issue(&report, "nat.nptv6[1].internal", "invalid_address");
    assert_has_issue(
        &report,
        "nat.nptv6[1].description",
        "description_invalid_chars",
    );
}

fn alias_validation(cfg: &FirewallConfig, nat: &NatConfig) -> ValidationReport {
    cfg.validate_with_nat(nat)
}

#[test]
fn validate_combined_config_with_all_new_sections() {
    let mut cfg = FirewallConfig {
        aliases: vec![alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24"])],
        ..FirewallConfig::default()
    };
    cfg.traffic_shaping.enabled = true;
    cfg.traffic_shaping
        .state_limiters
        .push(state_limiter("web", 1));
    cfg.traffic_shaping
        .source_limiters
        .push(source_limiter("srcs", 2));
    cfg.rules.push(FilterRule {
        gateway: Some("WAN_GW".into()),
        pflow: true,
        delay_ms: Some(100),
        prio: Some(3),
        state_limiter: Some("web".into()),
        source_limiter: Some("srcs".into()),
        ..pass_rule("r1")
    });
    let nat = NatConfig {
        mode: OutboundNatMode::Hybrid,
        port_forwards: vec![PortForward {
            id: Id::parse("pf1").unwrap(),
            interface: "em1".into(),
            destination_port: 8080,
            redirect_target: Ipv6Addr::UNSPECIFIED.into(),
            redirect_port: 80,
            ..PortForward::default()
        }],
        one_to_one: vec![OneToOneNat {
            id: Id::parse("o1").unwrap(),
            source: AddressSpec::Network("10.0.0.0/24".into()),
            target: AddressSpec::Network("203.0.113.0/24".into()),
            ..OneToOneNat::default()
        }],
        nptv6: vec![Nptv6Rule {
            id: Id::parse("n1").unwrap(),
            internal: AddressSpec::Network("2001:db8:1::/64".into()),
            external: AddressSpec::Network("2001:db8:2::/64".into()),
            ..Nptv6Rule::default()
        }],
        outbound: vec![OutboundRule {
            id: Id::parse("ob1").unwrap(),
            interface: "em1".into(),
            target: OutboundTarget::InterfaceAddress("em1".into()),
            ..OutboundRule::default()
        }],
    };
    let report = cfg.validate_with_nat(&nat);
    assert!(
        report.has_errors(),
        "expected NAT errors for v6 redirect target with inet default family"
    );
    assert_has_issue(
        &report,
        "nat.port_forwards[0].redirect_target",
        "address_family_mismatch",
    );
    // Fix the unrelated NAT error and confirm the rest validates.
    let mut nat_ok = nat;
    nat_ok.port_forwards[0].redirect_target = ip("10.0.0.10");
    assert_valid(&cfg.validate_with_nat(&nat_ok));
}
