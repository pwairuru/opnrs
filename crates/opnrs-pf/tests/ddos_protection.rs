//! Tests for OpenBSD 8.0 DDoS protection settings, rule state options,
//! overload tables and validation constraints.

use opnrs_core::{Error, Id, Severity, ValidationReport};
use opnrs_pf::{
    render_filter_anchor, render_filter_anchor_at, render_filter_anchor_at_with_context, render_pf,
    render_pf_with_context, Action, Alias, AliasKind, FilterRule, FirewallConfig, NatConfig,
    OverloadFlush, PfSettings, Protocol, RateSpec, Reassembly, RenderContext, Schedule,
    SourceTrack, StateDefaults, StateLimiter, StateMode, Syncookies, TrafficShapingConfig, Weekday,
};
use std::collections::BTreeMap;

const HEADER: &str = "# Managed by opnrs - do not edit";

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

fn pass_line(cfg: &FirewallConfig) -> String {
    render_filter_anchor(cfg)
        .lines()
        .find(|line| line.starts_with("pass"))
        .expect("rendered pass rule")
        .to_string()
}

// ---------------------------------------------------------------------------
// Settings rendering
// ---------------------------------------------------------------------------

#[test]
fn render_pf_syncookies_state_defaults_and_reassembly_variants() {
    for (syncookies, word) in [
        (Syncookies::Never, "never"),
        (Syncookies::Adaptive, "adaptive"),
        (Syncookies::Always, "always"),
    ] {
        let mut cfg = FirewallConfig::default();
        cfg.settings.syncookies = syncookies;
        let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
        assert!(rendered
            .pf_conf
            .contains(&format!("set syncookies {word}\n")));
    }

    for (pflow, no_sync, expected) in [
        (false, false, None),
        (true, false, Some("set state-defaults pflow")),
        (false, true, Some("set state-defaults no-sync")),
        (true, true, Some("set state-defaults pflow, no-sync")),
    ] {
        let mut cfg = FirewallConfig::default();
        cfg.settings.state_defaults = StateDefaults { pflow, no_sync };
        let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
        match expected {
            Some(line) => assert!(
                rendered.pf_conf.contains(&format!("{line}\n")),
                "expected {line} in:\n{}",
                rendered.pf_conf
            ),
            None => assert!(!rendered.pf_conf.contains("set state-defaults")),
        }
    }

    let mut cfg = FirewallConfig::default();
    let default_rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    assert!(!default_rendered.pf_conf.contains("set reassemble"));

    for (enabled, no_df, expected) in [
        (true, false, "set reassemble yes"),
        (true, true, "set reassemble yes no-df"),
        (false, false, "set reassemble no"),
        (false, true, "set reassemble no no-df"),
    ] {
        cfg.settings.reassemble = Some(Reassembly { enabled, no_df });
        let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
        assert!(
            rendered.pf_conf.contains(&format!("{expected}\n")),
            "expected {expected} in:\n{}",
            rendered.pf_conf
        );
    }
}

#[test]
fn render_pf_new_limits_are_optional_and_individual() {
    let default_rendered =
        render_pf(&FirewallConfig::default(), &NatConfig::default(), &[]).unwrap();
    assert!(!default_rendered.pf_conf.contains("set limit"));

    type LimitSetter = fn(&mut PfSettings, Option<u32>);
    let cases: [(&str, &str, LimitSetter); 7] = [
        ("limit_states", "states", |s, v| s.limit_states = v),
        ("limit_src_nodes", "src-nodes", |s, v| s.limit_src_nodes = v),
        ("limit_frags", "frags", |s, v| s.limit_frags = v),
        ("limit_tables", "tables", |s, v| s.limit_tables = v),
        ("limit_table_entries", "table-entries", |s, v| {
            s.limit_table_entries = v
        }),
        ("limit_anchors", "anchors", |s, v| s.limit_anchors = v),
        ("limit_pktdelay_pkts", "pktdelay-pkts", |s, v| {
            s.limit_pktdelay_pkts = v
        }),
    ];
    for (field, keyword, set) in cases {
        for value in [1u32, 4242, u32::MAX] {
            let mut cfg = FirewallConfig::default();
            set(&mut cfg.settings, Some(value));
            let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
            let expected = format!("set limit {keyword} {value}\n");
            assert!(
                rendered.pf_conf.contains(&expected),
                "field={field}: expected {expected} in:\n{}",
                rendered.pf_conf
            );
            let limit_lines = rendered
                .pf_conf
                .lines()
                .filter(|line| line.starts_with("set limit "))
                .count();
            assert_eq!(limit_lines, 1, "field={field}: {}", rendered.pf_conf);
        }
    }
}

#[test]
fn render_pf_settings_new_directives_exact_order() {
    let mut cfg = FirewallConfig::default();
    cfg.settings.syncookies = Syncookies::Always;
    cfg.settings.state_defaults = StateDefaults {
        pflow: true,
        no_sync: true,
    };
    cfg.settings.reassemble = Some(Reassembly {
        enabled: false,
        no_df: true,
    });
    cfg.settings.limit_tables = Some(1);
    cfg.settings.limit_table_entries = Some(2);
    cfg.settings.limit_anchors = Some(3);
    cfg.settings.limit_pktdelay_pkts = Some(4);
    let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    let lines: Vec<&str> = rendered.pf_conf.lines().collect();
    let start = lines
        .iter()
        .position(|line| *line == "set optimization normal")
        .expect("optimization line");
    let expected_tail = [
        "set optimization normal",
        "set syncookies always",
        "set state-defaults pflow, no-sync",
        "set reassemble no no-df",
        "set limit tables 1",
        "set limit table-entries 2",
        "set limit anchors 3",
        "set limit pktdelay-pkts 4",
    ];
    assert_eq!(lines[start..start + expected_tail.len()], expected_tail);
}

// ---------------------------------------------------------------------------
// Rule state option rendering
// ---------------------------------------------------------------------------

#[test]
fn render_rule_all_state_options_in_canonical_order() {
    let rule = FilterRule {
        max_src_states: Some(10),
        max_src_nodes: Some(20),
        max_src_conn: Some(3),
        max_src_conn_rate: Some(RateSpec {
            count: 5,
            seconds: 60,
        }),
        source_track: Some(SourceTrack::Rule),
        overload_table: Some("ddos".into()),
        overload_flush: OverloadFlush::Global,
        no_sync: true,
        pflow: true,
        ..base_rule()
    };
    let cfg = cfg_with_rule(rule);
    assert_eq!(
        pass_line(&cfg),
        "pass in quick on em0 proto tcp from any to any keep state (max-src-states 10, max-src-nodes 20, max-src-conn 3, max-src-conn-rate 5/60, source-track rule, overload <ddos> flush global, no-sync, pflow)"
    );
}

#[test]
fn render_rule_state_option_variants() {
    let cases = [
        (
            FilterRule {
                max_src_states: Some(7),
                ..base_rule()
            },
            "max-src-states 7",
        ),
        (
            FilterRule {
                max_src_nodes: Some(8),
                ..base_rule()
            },
            "max-src-nodes 8",
        ),
        (
            FilterRule {
                max_src_conn: Some(9),
                ..base_rule()
            },
            "max-src-conn 9",
        ),
        (
            FilterRule {
                max_src_conn_rate: Some(RateSpec {
                    count: 3,
                    seconds: 30,
                }),
                ..base_rule()
            },
            "max-src-conn-rate 3/30",
        ),
        (
            FilterRule {
                source_track: Some(SourceTrack::Global),
                max_src_states: Some(2),
                ..base_rule()
            },
            "max-src-states 2, source-track global",
        ),
        (
            FilterRule {
                max_src_conn: Some(1),
                overload_table: Some("tbl".into()),
                overload_flush: OverloadFlush::None,
                ..base_rule()
            },
            "max-src-conn 1, overload <tbl>",
        ),
        (
            FilterRule {
                max_src_conn: Some(1),
                overload_table: Some("tbl".into()),
                overload_flush: OverloadFlush::Flush,
                ..base_rule()
            },
            "max-src-conn 1, overload <tbl> flush",
        ),
        (
            FilterRule {
                max_src_conn: Some(1),
                overload_table: Some("tbl".into()),
                overload_flush: OverloadFlush::Global,
                ..base_rule()
            },
            "max-src-conn 1, overload <tbl> flush global",
        ),
        (
            FilterRule {
                no_sync: true,
                ..base_rule()
            },
            "no-sync",
        ),
        (
            FilterRule {
                pflow: true,
                ..base_rule()
            },
            "pflow",
        ),
    ];
    for (rule, expected_options) in cases {
        let cfg = cfg_with_rule(rule);
        let line = pass_line(&cfg);
        assert!(
            line.ends_with(&format!("keep state ({expected_options})")),
            "expected ({expected_options}) in: {line}"
        );
    }
}

#[test]
fn render_rule_state_options_on_all_stateful_modes() {
    for (state, clause) in [
        (StateMode::Keep, "keep state"),
        (StateMode::Modulate, "modulate state"),
        (StateMode::Synproxy, "synproxy state"),
    ] {
        let rule = FilterRule {
            state,
            max_src_conn: Some(2),
            no_sync: true,
            ..base_rule()
        };
        let cfg = cfg_with_rule(rule);
        assert_eq!(
            pass_line(&cfg),
            format!(
                "pass in quick on em0 proto tcp from any to any {clause} (max-src-conn 2, no-sync)"
            )
        );
    }
}

#[test]
fn render_pflow_only_keeps_exact_existing_output() {
    let cfg = cfg_with_rule(FilterRule {
        pflow: true,
        ..base_rule()
    });
    assert_eq!(
        pass_line(&cfg),
        "pass in quick on em0 proto tcp from any to any keep state (pflow)"
    );
}

#[test]
fn render_no_state_options_when_state_is_none_or_action_not_pass() {
    let fields = FilterRule {
        max_src_states: Some(1),
        max_src_nodes: Some(1),
        max_src_conn: Some(1),
        max_src_conn_rate: Some(RateSpec {
            count: 1,
            seconds: 1,
        }),
        source_track: Some(SourceTrack::Rule),
        overload_table: Some("ddos".into()),
        overload_flush: OverloadFlush::Global,
        no_sync: true,
        pflow: true,
        ..base_rule()
    };
    let mut stateless = fields.clone();
    stateless.state = StateMode::None;
    let cfg = cfg_with_rule(stateless);
    let rendered = render_filter_anchor(&cfg);
    let pass = rendered
        .lines()
        .find(|line| line.starts_with("pass"))
        .unwrap();
    assert_eq!(
        pass,
        "pass in quick on em0 proto tcp from any to any no state"
    );
    assert!(rendered.contains("block drop log quick from <ddos>"));

    for action in [Action::Block, Action::Reject, Action::Match] {
        let mut rule = fields.clone();
        rule.action = action;
        rule.state = StateMode::Keep;
        let cfg = cfg_with_rule(rule);
        let rendered = render_filter_anchor(&cfg);
        let rule_line = rendered
            .lines()
            .find(|line| line.starts_with("block") && !line.contains("opnrs-overload"))
            .or_else(|| rendered.lines().find(|line| line.starts_with("match")))
            .expect("rendered action line");
        assert!(!rule_line.contains(" state"), "{rule_line}");
        assert!(!rule_line.contains(" (max-src"), "{rule_line}");
    }
}

// ---------------------------------------------------------------------------
// Overload table persistence and block rule placement
// ---------------------------------------------------------------------------

#[test]
fn render_pf_overload_tables_deduped_in_first_use_order_and_placed_before_shaping() {
    let rules = vec![
        FilterRule {
            id: Id::parse("r1").unwrap(),
            max_src_conn: Some(1),
            overload_table: Some("ddos_b".into()),
            ..base_rule()
        },
        FilterRule {
            id: Id::parse("r2").unwrap(),
            max_src_conn: Some(1),
            overload_table: Some("ddos_a".into()),
            ..base_rule()
        },
        FilterRule {
            id: Id::parse("r3").unwrap(),
            max_src_conn: Some(1),
            overload_table: Some("ddos_b".into()),
            ..base_rule()
        },
        FilterRule {
            id: Id::parse("off").unwrap(),
            enabled: false,
            max_src_conn: Some(1),
            overload_table: Some("ddos_disabled".into()),
            ..base_rule()
        },
    ];
    let cfg = FirewallConfig {
        aliases: vec![alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24"])],
        rules,
        traffic_shaping: TrafficShapingConfig {
            enabled: true,
            state_limiters: vec![StateLimiter {
                name: "web".into(),
                id: 1,
                limit: 100,
                ..StateLimiter::default()
            }],
            ..TrafficShapingConfig::default()
        },
        ..FirewallConfig::default()
    };
    let extra = vec!["EXTRA_TABLE".to_string()];
    let routes = BTreeMap::new();
    let ctx = RenderContext {
        routes: &routes,
        auto_outbound: &[],
        extra_tables: &extra,
    };
    let rendered = render_pf_with_context(&cfg, &NatConfig::default(), &[], &ctx).unwrap();
    let pf_conf = &rendered.pf_conf;
    assert_eq!(pf_conf.matches("table <ddos_b> persist\n").count(), 1);
    assert_eq!(pf_conf.matches("table <ddos_a> persist\n").count(), 1);
    assert!(!pf_conf.contains("ddos_disabled"));

    let pos = |needle: &str| {
        pf_conf
            .find(needle)
            .unwrap_or_else(|| panic!("missing `{needle}` in:\n{pf_conf}"))
    };
    assert!(
        pos("table <LAN_NET> persist") < pos("table <EXTRA_TABLE> persist")
            && pos("table <EXTRA_TABLE> persist") < pos("table <ddos_b> persist")
            && pos("table <ddos_b> persist") < pos("table <ddos_a> persist")
            && pos("table <ddos_a> persist") < pos("state limiter \"web\" id 1 limit 100")
            && pos("state limiter \"web\" id 1 limit 100") < pos("anchor \"opnrs-nat\"")
    );

    assert_eq!(
        rendered
            .filter_anchor
            .matches("block drop log quick from <ddos_b> label \"opnrs-overload-ddos_b\"")
            .count(),
        1
    );
    assert_eq!(
        rendered
            .filter_anchor
            .matches("block drop log quick from <ddos_a> label \"opnrs-overload-ddos_a\"")
            .count(),
        1
    );
    assert!(!rendered.filter_anchor.contains("ddos_disabled"));
}

#[test]
fn render_pf_rejects_invalid_and_colliding_overload_tables() {
    let routes = BTreeMap::new();
    let ctx = RenderContext {
        routes: &routes,
        auto_outbound: &[],
        extra_tables: &[],
    };
    let render_rule = |table: &str| {
        let rule = FilterRule {
            max_src_conn: Some(1),
            overload_table: Some(table.into()),
            ..base_rule()
        };
        let cfg = cfg_with_rule(rule);
        render_pf_with_context(&cfg, &NatConfig::default(), &[], &ctx)
    };

    for bad in [
        "",
        "1bad",
        "bad-name",
        "has space",
        "_lead",
        "PASS",
        "table",
    ] {
        let err = render_rule(bad).expect_err("invalid overload table must fail render");
        assert!(
            matches!(err, Error::InvalidInput(_)),
            "table={bad}: {err:?}"
        );
    }

    for (alias_name, alias_kind, content, table) in [
        ("LAN_NET", AliasKind::Network, "10.0.0.0/24", "LAN_NET"),
        ("LAN_NET", AliasKind::Network, "10.0.0.0/24", "lan_net"),
        ("WEB_PORTS", AliasKind::Port, "80", "web_ports"),
    ] {
        let mut cfg = FirewallConfig {
            aliases: vec![alias(alias_name, alias_kind, &[content])],
            ..FirewallConfig::default()
        };
        cfg.rules.push(FilterRule {
            max_src_conn: Some(1),
            overload_table: Some(table.into()),
            ..base_rule()
        });
        let err = render_pf_with_context(&cfg, &NatConfig::default(), &[], &ctx)
            .expect_err("alias collision must fail render");
        assert!(matches!(err, Error::InvalidInput(_)), "{err:?}");
    }

    let extra = vec!["EXTRA_TABLE".to_string()];
    let ctx_extra = RenderContext {
        routes: &routes,
        auto_outbound: &[],
        extra_tables: &extra,
    };
    for table in ["EXTRA_TABLE", "extra_table"] {
        let cfg = cfg_with_rule(FilterRule {
            max_src_conn: Some(1),
            overload_table: Some(table.into()),
            ..base_rule()
        });
        let err = render_pf_with_context(&cfg, &NatConfig::default(), &[], &ctx_extra)
            .expect_err("extra table collision must fail render");
        assert!(matches!(err, Error::InvalidInput(_)), "{err:?}");
    }

    // Disabled rules are not referenced by pf.conf and never trigger render
    // failures.
    let cfg = FirewallConfig {
        aliases: vec![alias("LAN_NET", AliasKind::Network, &["10.0.0.0/24"])],
        rules: vec![FilterRule {
            enabled: false,
            max_src_conn: Some(1),
            overload_table: Some("bad-name".into()),
            ..base_rule()
        }],
        ..FirewallConfig::default()
    };
    assert!(render_pf_with_context(&cfg, &NatConfig::default(), &[], &ctx).is_ok());
}

#[test]
fn render_filter_anchor_overload_block_placement_and_dedupe() {
    let mut disabled = FilterRule {
        id: Id::parse("off").unwrap(),
        enabled: false,
        max_src_conn: Some(1),
        overload_table: Some("disabled_table".into()),
        label: "off".into(),
        ..base_rule()
    };
    disabled.quick = true;
    let ssh = FilterRule {
        id: Id::parse("ssh").unwrap(),
        label: "ssh".into(),
        ..base_rule()
    };
    let web1 = FilterRule {
        id: Id::parse("web1").unwrap(),
        max_src_conn: Some(2),
        overload_table: Some("ddos".into()),
        overload_flush: OverloadFlush::Global,
        label: "web1".into(),
        ..base_rule()
    };
    let web2 = FilterRule {
        id: Id::parse("web2").unwrap(),
        max_src_conn: Some(2),
        overload_table: Some("ddos".into()),
        label: "web2".into(),
        ..base_rule()
    };
    let other = FilterRule {
        id: Id::parse("other").unwrap(),
        max_src_conn: Some(2),
        overload_table: Some("other".into()),
        overload_flush: OverloadFlush::Flush,
        label: "other".into(),
        ..base_rule()
    };
    let cfg = cfg_with_rules(vec![disabled, ssh, web1, web2, other]);
    let expected = format!(
        "{HEADER}\n\
pass in quick on em0 proto tcp from any to any keep state label \"ssh\"\n\
block drop log quick from <ddos> label \"opnrs-overload-ddos\"\n\
pass in quick on em0 proto tcp from any to any keep state (max-src-conn 2, overload <ddos> flush global) label \"web1\"\n\
pass in quick on em0 proto tcp from any to any keep state (max-src-conn 2, overload <ddos>) label \"web2\"\n\
block drop log quick from <other> label \"opnrs-overload-other\"\n\
pass in quick on em0 proto tcp from any to any keep state (max-src-conn 2, overload <other> flush) label \"other\"\n"
    );
    assert_eq!(render_filter_anchor(&cfg), expected);
}

fn schedule_cfg() -> FirewallConfig {
    let scheduled = FilterRule {
        id: Id::parse("scheduled").unwrap(),
        schedule: Some("work".into()),
        max_src_conn: Some(1),
        overload_table: Some("ddos".into()),
        label: "scheduled".into(),
        ..base_rule()
    };
    let always = FilterRule {
        id: Id::parse("always").unwrap(),
        max_src_conn: Some(1),
        overload_table: Some("ddos".into()),
        label: "always".into(),
        ..base_rule()
    };
    let scheduled_only = FilterRule {
        id: Id::parse("scheduled_only").unwrap(),
        schedule: Some("work".into()),
        max_src_conn: Some(1),
        overload_table: Some("scheduled_only".into()),
        label: "scheduled_only".into(),
        ..base_rule()
    };
    FirewallConfig {
        rules: vec![scheduled, always, scheduled_only],
        schedules: vec![Schedule {
            name: "work".into(),
            days: vec![Weekday::Mon],
            start_time: "08:00".into(),
            end_time: "17:00".into(),
            ..Schedule::default()
        }],
        ..FirewallConfig::default()
    }
}

#[test]
fn render_filter_anchor_overload_blocks_follow_schedule_filtering() {
    let cfg = schedule_cfg();
    let active = render_filter_anchor_at(&cfg, Weekday::Mon, 9 * 60);
    let active_expected = format!(
        "{HEADER}\n\
block drop log quick from <ddos> label \"opnrs-overload-ddos\"\n\
pass in quick on em0 proto tcp from any to any keep state (max-src-conn 1, overload <ddos>) label \"scheduled\" # schedule work\n\
pass in quick on em0 proto tcp from any to any keep state (max-src-conn 1, overload <ddos>) label \"always\"\n\
block drop log quick from <scheduled_only> label \"opnrs-overload-scheduled_only\"\n\
pass in quick on em0 proto tcp from any to any keep state (max-src-conn 1, overload <scheduled_only>) label \"scheduled_only\" # schedule work\n"
    );
    assert_eq!(active, active_expected);

    let inactive = render_filter_anchor_at(&cfg, Weekday::Tue, 9 * 60);
    let inactive_expected = format!(
        "{HEADER}\n\
block drop log quick from <ddos> label \"opnrs-overload-ddos\"\n\
pass in quick on em0 proto tcp from any to any keep state (max-src-conn 1, overload <ddos>) label \"always\"\n"
    );
    assert_eq!(inactive, inactive_expected);
    assert!(!inactive.contains("scheduled_only"));

    // Plain anchor rendering and pf.conf include scheduled rules and their
    // persistent tables; the block still precedes the first included rule
    // referencing each table.
    let plain = render_filter_anchor(&cfg);
    assert!(plain.starts_with(&format!(
        "{HEADER}\nblock drop log quick from <ddos> label \"opnrs-overload-ddos\"\npass in quick on em0 proto tcp from any to any keep state (max-src-conn 1, overload <ddos>) label \"scheduled\""
    )));
    assert_eq!(
        plain
            .matches("block drop log quick from <scheduled_only>")
            .count(),
        1
    );

    let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    let pos = |needle: &str| rendered.pf_conf.find(needle).unwrap();
    assert!(
        pos("table <ddos> persist") < pos("table <scheduled_only> persist")
            && pos("table <scheduled_only> persist") < pos("anchor \"opnrs-nat\"")
    );

    // Context-aware time rendering applies the same filtering.
    let routes = BTreeMap::new();
    let ctx = RenderContext {
        routes: &routes,
        auto_outbound: &[],
        extra_tables: &[],
    };
    let inactive_ctx = render_filter_anchor_at_with_context(&cfg, &ctx, Weekday::Tue, 9 * 60);
    assert!(!inactive_ctx.contains("scheduled_only"));
    assert!(inactive_ctx.contains("label \"always\""));
    assert!(inactive_ctx.contains("block drop log quick from <ddos>"));
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

#[test]
fn valid_ddos_rule_options_pass_validation() {
    let mut cfg = cfg_with_rule(FilterRule {
        max_src_states: Some(10),
        max_src_nodes: Some(20),
        max_src_conn: Some(3),
        max_src_conn_rate: Some(RateSpec {
            count: 5,
            seconds: 60,
        }),
        source_track: Some(SourceTrack::Rule),
        overload_table: Some("ddos_overloaded".into()),
        overload_flush: OverloadFlush::Global,
        no_sync: true,
        pflow: true,
        ..base_rule()
    });
    assert_valid(&cfg.validate());

    for state in [StateMode::Keep, StateMode::Modulate, StateMode::Synproxy] {
        cfg.rules[0].state = state;
        assert_valid(&cfg.validate());
    }

    // Global tracking works with max-src-states alone.
    let global_states = cfg_with_rule(FilterRule {
        source_track: Some(SourceTrack::Global),
        max_src_states: Some(5),
        ..base_rule()
    });
    assert_valid(&global_states.validate());

    // Overload tables accept either max-src-conn or max-src-conn-rate.
    let conn = cfg_with_rule(FilterRule {
        max_src_conn: Some(2),
        overload_table: Some("ddos".into()),
        ..base_rule()
    });
    assert_valid(&conn.validate());
    let rate = cfg_with_rule(FilterRule {
        max_src_conn_rate: Some(RateSpec {
            count: 3,
            seconds: 30,
        }),
        overload_table: Some("ddos".into()),
        overload_flush: OverloadFlush::Flush,
        ..base_rule()
    });
    assert_valid(&rate.validate());

    // Source-track rule is compatible with all connection limits.
    let rule = cfg_with_rule(FilterRule {
        source_track: Some(SourceTrack::Rule),
        max_src_nodes: Some(10),
        max_src_conn: Some(2),
        max_src_conn_rate: Some(RateSpec {
            count: 1,
            seconds: 1,
        }),
        ..base_rule()
    });
    assert_valid(&rule.validate());
}

#[test]
fn rule_state_options_require_stateful_pass_rule() {
    let fields: [(&str, FilterRule); 8] = [
        (
            "max_src_states",
            FilterRule {
                max_src_states: Some(1),
                ..base_rule()
            },
        ),
        (
            "max_src_nodes",
            FilterRule {
                max_src_nodes: Some(1),
                ..base_rule()
            },
        ),
        (
            "max_src_conn",
            FilterRule {
                max_src_conn: Some(1),
                ..base_rule()
            },
        ),
        (
            "max_src_conn_rate",
            FilterRule {
                max_src_conn_rate: Some(RateSpec {
                    count: 1,
                    seconds: 1,
                }),
                ..base_rule()
            },
        ),
        (
            "source_track",
            FilterRule {
                source_track: Some(SourceTrack::Rule),
                ..base_rule()
            },
        ),
        (
            "overload_table",
            FilterRule {
                max_src_conn: Some(1),
                overload_table: Some("ddos".into()),
                ..base_rule()
            },
        ),
        (
            "overload_flush",
            FilterRule {
                max_src_conn: Some(1),
                overload_table: Some("ddos".into()),
                overload_flush: OverloadFlush::Flush,
                ..base_rule()
            },
        ),
        (
            "no_sync",
            FilterRule {
                no_sync: true,
                ..base_rule()
            },
        ),
    ];
    for (field, mut rule) in fields {
        rule.state = StateMode::None;
        let report = cfg_with_rule(rule).validate();
        assert_has_issue(
            &report,
            &format!("rules[0].{field}"),
            "state_option_requires_state",
        );
    }

    for action in [Action::Block, Action::Reject, Action::Match] {
        let report = cfg_with_rule(FilterRule {
            action,
            max_src_states: Some(1),
            no_sync: true,
            ..base_rule()
        })
        .validate();
        assert_has_issue(
            &report,
            "rules[0].max_src_states",
            "state_option_requires_state",
        );
        assert_has_issue(&report, "rules[0].no_sync", "state_option_requires_state");
    }

    let report = cfg_with_rule(FilterRule {
        action: Action::Block,
        state: StateMode::Keep,
        max_src_conn: Some(1),
        ..base_rule()
    })
    .validate();
    assert_has_issue(
        &report,
        "rules[0].max_src_conn",
        "state_option_requires_state",
    );

    // pflow keeps its dedicated error code.
    let report = cfg_with_rule(FilterRule {
        state: StateMode::None,
        pflow: true,
        ..base_rule()
    })
    .validate();
    assert_has_issue(&report, "rules[0].pflow", "pflow_requires_state");
}

#[test]
fn rule_ddos_limits_and_rate_validate_values() {
    for (field, rule) in [
        (
            "max_src_states",
            FilterRule {
                max_src_states: Some(0),
                ..base_rule()
            },
        ),
        (
            "max_src_nodes",
            FilterRule {
                max_src_nodes: Some(0),
                ..base_rule()
            },
        ),
        (
            "max_src_conn",
            FilterRule {
                max_src_conn: Some(0),
                ..base_rule()
            },
        ),
    ] {
        let report = cfg_with_rule(rule).validate();
        assert_has_issue(&report, &format!("rules[0].{field}"), "invalid_limit");
    }

    for (count, seconds) in [(0u32, 1u32), (1, 0), (0, 0)] {
        let report = cfg_with_rule(FilterRule {
            max_src_conn_rate: Some(RateSpec { count, seconds }),
            ..base_rule()
        })
        .validate();
        if count == 0 {
            assert_has_issue(&report, "rules[0].max_src_conn_rate.count", "invalid_rate");
        }
        if seconds == 0 {
            assert_has_issue(
                &report,
                "rules[0].max_src_conn_rate.seconds",
                "invalid_rate",
            );
        }
    }

    let valid = cfg_with_rule(FilterRule {
        max_src_states: Some(1),
        max_src_nodes: Some(1),
        max_src_conn: Some(1),
        max_src_conn_rate: Some(RateSpec {
            count: 1,
            seconds: 1,
        }),
        ..base_rule()
    });
    assert_valid(&valid.validate());
}

#[test]
fn source_track_global_rejects_connection_limits() {
    let incompatible = [
        FilterRule {
            source_track: Some(SourceTrack::Global),
            max_src_conn: Some(2),
            ..base_rule()
        },
        FilterRule {
            source_track: Some(SourceTrack::Global),
            max_src_conn_rate: Some(RateSpec {
                count: 3,
                seconds: 30,
            }),
            ..base_rule()
        },
        FilterRule {
            source_track: Some(SourceTrack::Global),
            max_src_nodes: Some(10),
            ..base_rule()
        },
        FilterRule {
            source_track: Some(SourceTrack::Global),
            max_src_conn: Some(2),
            overload_table: Some("ddos".into()),
            ..base_rule()
        },
    ];
    for rule in incompatible {
        let report = cfg_with_rule(rule).validate();
        assert_has_issue(
            &report,
            "rules[0].source_track",
            "source_track_incompatible",
        );
    }

    // max-src-states is accepted with global source tracking.
    let report = cfg_with_rule(FilterRule {
        source_track: Some(SourceTrack::Global),
        max_src_states: Some(4),
        ..base_rule()
    })
    .validate();
    assert_valid(&report);
}

#[test]
fn overload_table_name_reserved_and_alias_validation() {
    for bad in [
        "",
        "1bad",
        "bad-name",
        "has space",
        "_lead",
        &"a".repeat(32),
    ] {
        let report = cfg_with_rule(FilterRule {
            max_src_conn: Some(1),
            overload_table: Some(bad.into()),
            ..base_rule()
        })
        .validate();
        assert_has_issue(&report, "rules[0].overload_table", "invalid_overload_table");
    }

    for reserved in [
        "pass", "block", "table", "state", "keep", "quick", "log", "proto", "PASS", "Table",
    ] {
        let report = cfg_with_rule(FilterRule {
            max_src_conn: Some(1),
            overload_table: Some(reserved.into()),
            ..base_rule()
        })
        .validate();
        assert_has_issue(
            &report,
            "rules[0].overload_table",
            "reserved_overload_table",
        );
    }

    for (alias_name, kind, content, table) in [
        ("LAN_NET", AliasKind::Network, "10.0.0.0/24", "LAN_NET"),
        ("LAN_NET", AliasKind::Network, "10.0.0.0/24", "lan_net"),
        ("WEB_PORTS", AliasKind::Port, "80", "web_ports"),
    ] {
        let mut cfg = FirewallConfig {
            aliases: vec![alias(alias_name, kind, &[content])],
            ..FirewallConfig::default()
        };
        cfg.rules.push(FilterRule {
            max_src_conn: Some(1),
            overload_table: Some(table.into()),
            ..base_rule()
        });
        assert_has_issue(
            &cfg.validate(),
            "rules[0].overload_table",
            "overload_table_conflicts_alias",
        );
    }

    let mut disabled_alias = alias("OFF", AliasKind::Host, &["192.0.2.1"]);
    disabled_alias.enabled = false;
    let cfg = FirewallConfig {
        aliases: vec![disabled_alias],
        rules: vec![FilterRule {
            max_src_conn: Some(1),
            overload_table: Some("off".into()),
            ..base_rule()
        }],
        ..FirewallConfig::default()
    };
    assert_has_issue(
        &cfg.validate(),
        "rules[0].overload_table",
        "overload_table_conflicts_alias",
    );

    // Disabled rules are still validated.
    let report = cfg_with_rule(FilterRule {
        enabled: false,
        max_src_conn: Some(1),
        overload_table: Some("bad-name".into()),
        ..base_rule()
    })
    .validate();
    assert_has_issue(&report, "rules[0].overload_table", "invalid_overload_table");
}

#[test]
fn overload_table_requires_connection_limit_and_flush_requires_table() {
    for rule in [
        FilterRule {
            overload_table: Some("ddos".into()),
            ..base_rule()
        },
        FilterRule {
            max_src_states: Some(5),
            overload_table: Some("ddos".into()),
            ..base_rule()
        },
        FilterRule {
            max_src_nodes: Some(5),
            overload_table: Some("ddos".into()),
            ..base_rule()
        },
        FilterRule {
            max_src_states: Some(5),
            max_src_nodes: Some(5),
            overload_table: Some("ddos".into()),
            ..base_rule()
        },
    ] {
        let report = cfg_with_rule(rule).validate();
        assert_has_issue(
            &report,
            "rules[0].overload_table",
            "overload_requires_limit",
        );
    }

    for flush in [OverloadFlush::Flush, OverloadFlush::Global] {
        let report = cfg_with_rule(FilterRule {
            overload_flush: flush,
            ..base_rule()
        })
        .validate();
        assert_has_issue(
            &report,
            "rules[0].overload_flush",
            "overload_flush_without_table",
        );
    }

    let report = cfg_with_rule(FilterRule {
        state: StateMode::None,
        overload_flush: OverloadFlush::Flush,
        ..base_rule()
    })
    .validate();
    assert_has_issue(
        &report,
        "rules[0].overload_flush",
        "overload_flush_without_table",
    );
    assert_has_issue(
        &report,
        "rules[0].overload_flush",
        "state_option_requires_state",
    );

    let valid = cfg_with_rule(FilterRule {
        max_src_conn_rate: Some(RateSpec {
            count: 3,
            seconds: 30,
        }),
        overload_table: Some("ddos_overloaded".into()),
        overload_flush: OverloadFlush::Global,
        ..base_rule()
    });
    assert_valid(&valid.validate());
}
