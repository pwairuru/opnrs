//! Native OpenBSD pf bandwidth queue, shaping policy and filter `set queue`
//! tests.

use opnrs_core::Id;
use opnrs_core::ValidationReport;
use opnrs_pf::model::{ShapingPolicy, ShapingScope, TrafficQueue};
use opnrs_pf::{
    render_filter_anchor, render_filter_anchor_at, render_pf, validate_firewall, Action,
    FilterRule, FirewallConfig, NatConfig, StateLimiter, StateMode, TrafficShapingConfig, Weekday,
};

fn root_queue(name: &str, interface: &str, bandwidth_kbit: u32, default: bool) -> TrafficQueue {
    TrafficQueue {
        name: name.into(),
        interface: interface.into(),
        bandwidth_kbit,
        default,
        ..TrafficQueue::default()
    }
}

fn child_queue(name: &str, parent: &str, bandwidth_kbit: u32) -> TrafficQueue {
    TrafficQueue {
        name: name.into(),
        parent: Some(parent.into()),
        bandwidth_kbit,
        ..TrafficQueue::default()
    }
}

fn shaping_config(queues: Vec<TrafficQueue>, policies: Vec<ShapingPolicy>) -> FirewallConfig {
    FirewallConfig {
        traffic_shaping: TrafficShapingConfig {
            enabled: true,
            queues,
            policies,
            ..TrafficShapingConfig::default()
        },
        ..FirewallConfig::default()
    }
}

fn base_policy(name: &str) -> ShapingPolicy {
    ShapingPolicy {
        name: name.into(),
        enabled: true,
        scope: ShapingScope::Overall,
        interface: "em0".into(),
        parent: Some("rootq".into()),
        bandwidth_kbit: 10_000,
        ..ShapingPolicy::default()
    }
}

fn has_issue(report: &ValidationReport, path: &str, code: &str) -> bool {
    report
        .issues()
        .iter()
        .any(|issue| issue.path == path && issue.code == code)
}

fn has_code(report: &ValidationReport, code: &str) -> bool {
    report.issues().iter().any(|issue| issue.code == code)
}

fn validate(cfg: &FirewallConfig) -> ValidationReport {
    validate_firewall(cfg, &NatConfig::default())
}

/// A valid queue tree with a non-default root and a leaf default queue.
fn valid_tree_queues() -> Vec<TrafficQueue> {
    vec![
        root_queue("rootq", "em0", 100_000, false),
        TrafficQueue {
            name: "std".into(),
            parent: Some("rootq".into()),
            bandwidth_kbit: 20_000,
            default: true,
            ..TrafficQueue::default()
        },
    ]
}

#[test]
fn queue_and_policy_defaults_and_serde() {
    let queue = TrafficQueue::default();
    assert_eq!(queue.name, "");
    assert_eq!(queue.interface, "");
    assert_eq!(queue.parent, None);
    assert_eq!(queue.bandwidth_kbit, 0);
    assert_eq!(queue.min_kbit, None);
    assert_eq!(queue.max_kbit, None);
    assert_eq!(queue.burst_kbit, None);
    assert_eq!(queue.burst_ms, None);
    assert_eq!(queue.flows, None);
    assert_eq!(queue.qlimit, None);
    assert!(!queue.default);
    assert_eq!(queue.description, "");

    let policy = ShapingPolicy::default();
    assert_eq!(policy.name, "");
    assert!(policy.enabled);
    assert_eq!(policy.scope, ShapingScope::Overall);
    assert_eq!(policy.target, "");
    assert!(policy.sources.is_empty());
    assert_eq!(policy.interface, "");
    assert_eq!(policy.parent, None);
    assert_eq!(policy.bandwidth_kbit, 0);
    assert_eq!(policy.priority, None);
    assert_eq!(policy.delay_ms, None);

    let cfg = FirewallConfig::default();
    assert!(cfg.traffic_shaping.queues.is_empty());
    assert!(cfg.traffic_shaping.policies.is_empty());
    assert!(FilterRule::default().queue.is_none());

    for (scope, name) in [
        (ShapingScope::Overall, "overall"),
        (ShapingScope::Group, "group"),
        (ShapingScope::User, "user"),
        (ShapingScope::Device, "device"),
    ] {
        assert_eq!(
            serde_json::to_string(&scope).unwrap(),
            format!("\"{name}\"")
        );
        let back: ShapingScope = serde_json::from_str(&format!("\"{name}\"")).unwrap();
        assert_eq!(back, scope);
        assert_eq!(scope.as_str(), name);
    }

    let cfg: FirewallConfig = serde_json::from_str(
        r#"{
            "traffic_shaping": {
                "enabled": true,
                "queues": [
                    {"name":"rootq","interface":"em0","bandwidth_kbit":100000,"default":true}
                ],
                "policies": [
                    {
                        "name":"alice",
                        "scope":"user",
                        "target":"Alice",
                        "sources":["192.168.100.140"],
                        "interface":"em0",
                        "parent":"rootq",
                        "bandwidth_kbit":10000
                    }
                ]
            }
        }"#,
    )
    .unwrap();
    assert!(cfg.traffic_shaping.enabled);
    assert_eq!(cfg.traffic_shaping.queues[0].name, "rootq");
    assert!(cfg.traffic_shaping.queues[0].default);
    assert_eq!(cfg.traffic_shaping.policies[0].name, "alice");
    assert!(cfg.traffic_shaping.policies[0].enabled);
    assert_eq!(cfg.traffic_shaping.policies[0].scope, ShapingScope::User);
    assert_eq!(cfg.traffic_shaping.policies[0].target, "Alice");
    assert_eq!(cfg.traffic_shaping.policies[0].queue_name(), "pol_alice");

    let json = serde_json::to_string(&cfg).unwrap();
    let back: FirewallConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(cfg, back);

    let rule = FilterRule {
        queue: Some("rootq".into()),
        ..FilterRule::default()
    };
    let value = serde_json::to_value(&rule).unwrap();
    assert_eq!(value["queue"], "rootq");
    let default_value = serde_json::to_value(FilterRule::default()).unwrap();
    assert!(default_value.get("queue").is_none());
}

#[test]
fn render_queue_hierarchy_options_and_ordering() {
    let mut child = child_queue("user_alice", "rootq", 10_000);
    child.min_kbit = Some(5_000);
    child.max_kbit = Some(20_000);
    child.burst_kbit = Some(1_000);
    child.burst_ms = Some(100);
    child.flows = Some(100);
    child.qlimit = Some(500);
    child.default = true;
    child.description = "Alice".into();

    let mut cfg = shaping_config(
        vec![child, root_queue("rootq", "em0", 100_000, false)],
        vec![],
    );
    cfg.traffic_shaping.queues[1].max_kbit = Some(100_000);
    cfg.traffic_shaping.state_limiters.push(StateLimiter {
        name: "dns".into(),
        id: 1,
        limit: 100,
        rate: None,
        description: String::new(),
    });
    let report = validate(&cfg);
    assert!(report.is_valid(), "{:?}", report.issues());

    let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    let root_line = "queue rootq on em0 bandwidth 100000K max 100000K";
    let child_line = "queue user_alice parent rootq bandwidth 10000K min 5000K max 20000K burst 1000K for 100ms flows 100 qlimit 500 default";
    assert!(rendered.pf_conf.contains(root_line), "{}", rendered.pf_conf);
    assert!(
        rendered.pf_conf.contains(child_line),
        "{}",
        rendered.pf_conf
    );
    let root_pos = rendered.pf_conf.find(root_line).unwrap();
    let child_pos = rendered.pf_conf.find(child_line).unwrap();
    let limiter_pos = rendered
        .pf_conf
        .find("state limiter \"dns\" id 1 limit 100")
        .unwrap();
    assert!(root_pos < child_pos, "{}", rendered.pf_conf);
    assert!(child_pos < limiter_pos, "{}", rendered.pf_conf);
    // pfctl rejects queue definitions inside anchor files; only the main
    // pf.conf carries queue definitions.
    assert!(!rendered.filter_anchor.contains("queue rootq on em0"));
    assert!(!rendered.filter_anchor.contains("queue user_alice parent"));

    // Root without max/default options renders only bandwidth.
    let mut root = root_queue("rootq", "em0", 25_000, false);
    root.default = false;
    root.min_kbit = None;
    root.max_kbit = None;
    let cfg = shaping_config(
        vec![
            root,
            TrafficQueue {
                name: "std".into(),
                parent: Some("rootq".into()),
                bandwidth_kbit: 1_000,
                default: true,
                ..TrafficQueue::default()
            },
        ],
        vec![],
    );
    let report = validate(&cfg);
    assert!(report.is_valid(), "{:?}", report.issues());
    let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    assert!(rendered
        .pf_conf
        .contains("queue rootq on em0 bandwidth 25000K\n"));
    assert!(rendered
        .pf_conf
        .contains("queue std parent rootq bandwidth 1000K default\n"));
}

#[test]
fn render_policy_generated_queues_and_match_rules() {
    let mut all_lan = ShapingPolicy {
        name: "all_lan".into(),
        enabled: true,
        scope: ShapingScope::Overall,
        target: "LAN".into(),
        sources: vec![],
        interface: "em0".into(),
        parent: Some("rootq".into()),
        bandwidth_kbit: 50_000,
        min_kbit: Some(10_000),
        max_kbit: Some(80_000),
        burst_kbit: Some(2_000),
        burst_ms: Some(50),
        priority: Some(4),
        delay_ms: Some(10),
        description: "aggregate".into(),
    };
    all_lan.target = "LAN".into();
    let alice = ShapingPolicy {
        name: "alice".into(),
        enabled: true,
        scope: ShapingScope::User,
        target: "Alice".into(),
        sources: vec!["192.168.100.140".into(), "2001:db8::/64".into()],
        interface: "em0".into(),
        parent: Some("pol_all_lan".into()),
        bandwidth_kbit: 10_000,
        max_kbit: Some(20_000),
        ..ShapingPolicy::default()
    };
    let disabled = ShapingPolicy {
        name: "disabled".into(),
        enabled: false,
        scope: ShapingScope::Device,
        target: "ignored".into(),
        sources: vec!["10.0.0.5".into()],
        interface: "em0".into(),
        parent: None,
        bandwidth_kbit: 1_000,
        ..ShapingPolicy::default()
    };
    let mut cfg = shaping_config(valid_tree_queues(), vec![all_lan, alice, disabled]);
    cfg.rules.push(FilterRule {
        id: Id::parse("r1").unwrap(),
        action: Action::Pass,
        interface: "em0".into(),
        queue: Some("pol_alice".into()),
        ..FilterRule::default()
    });

    let report = validate(&cfg);
    assert!(report.is_valid(), "{:?}", report.issues());

    let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    let root_line = "queue rootq on em0 bandwidth 100000K";
    let std_line = "queue std parent rootq bandwidth 20000K default";
    let group_line = "queue pol_all_lan parent rootq bandwidth 50000K min 10000K max 80000K burst 2000K for 50ms";
    let user_line = "queue pol_alice parent pol_all_lan bandwidth 10000K max 20000K";
    assert!(rendered.pf_conf.contains(root_line), "{}", rendered.pf_conf);
    assert!(rendered.pf_conf.contains(std_line), "{}", rendered.pf_conf);
    assert!(
        rendered.pf_conf.contains(group_line),
        "{}",
        rendered.pf_conf
    );
    assert!(rendered.pf_conf.contains(user_line), "{}", rendered.pf_conf);
    assert!(!rendered.pf_conf.contains("pol_disabled"));
    assert!(rendered.pf_conf.find(root_line).unwrap() < rendered.pf_conf.find(group_line).unwrap());
    assert!(rendered.pf_conf.find(group_line).unwrap() < rendered.pf_conf.find(user_line).unwrap());
    assert!(!rendered.filter_anchor.contains("queue rootq on em0"));

    let pass_line = rendered
        .filter_anchor
        .lines()
        .find(|line| line.starts_with("pass"))
        .unwrap();
    assert!(pass_line.contains("set queue pol_alice"), "{pass_line}");
    assert!(!pass_line.contains("set prio"), "{pass_line}");
    assert!(!pass_line.contains("set delay"), "{pass_line}");

    let group_match = "match out on em0 from any to any set queue pol_all_lan";
    let v4_match = "match out on em0 inet from 192.168.100.140 to any set queue pol_alice";
    let v6_match = "match out on em0 inet6 from 2001:db8::/64 to any set queue pol_alice";
    assert!(
        rendered.filter_anchor.contains(group_match),
        "{}",
        rendered.filter_anchor
    );
    assert!(
        rendered.filter_anchor.contains(v4_match),
        "{}",
        rendered.filter_anchor
    );
    assert!(
        rendered.filter_anchor.contains(v6_match),
        "{}",
        rendered.filter_anchor
    );
    assert!(!rendered.filter_anchor.contains("pol_disabled"));
    assert!(
        rendered.filter_anchor.find("pass").unwrap()
            < rendered.filter_anchor.find(group_match).unwrap()
    );

    // Full rendering with shaping disabled omits queues, match rules and rule
    // queue assignments.
    cfg.traffic_shaping.enabled = false;
    let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    assert!(!rendered.pf_conf.contains("queue "));
    assert!(!rendered.filter_anchor.contains("set queue"));
    assert!(!rendered.filter_anchor.contains("match out"));
    let pass_line = rendered
        .filter_anchor
        .lines()
        .find(|line| line.starts_with("pass"))
        .unwrap();
    assert!(!pass_line.contains("set queue"));

    // Standalone filter helpers render configured options verbatim.
    let standalone = render_filter_anchor(&cfg);
    assert!(!standalone.contains(root_line));
    assert!(standalone.contains(group_match));
    assert!(standalone.contains("set queue pol_alice"));
    let filtered = render_filter_anchor_at(&cfg, Weekday::Mon, 0);
    assert!(!filtered.contains("match out"));

    cfg.traffic_shaping.enabled = true;
    let filtered = render_filter_anchor_at(&cfg, Weekday::Mon, 0);
    assert!(filtered.contains(group_match));
}

#[test]
fn validate_queue_structure_and_options() {
    let base = shaping_config(vec![root_queue("rootq", "em0", 100_000, true)], vec![]);
    assert!(validate(&base).is_valid());

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].default = false;
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues",
        "missing_default_queue"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].default = false;
    cfg.traffic_shaping.queues.push(TrafficQueue {
        name: "child_a".into(),
        parent: Some("rootq".into()),
        bandwidth_kbit: 1_000,
        default: true,
        ..TrafficQueue::default()
    });
    cfg.traffic_shaping.queues.push(TrafficQueue {
        name: "child_b".into(),
        parent: Some("rootq".into()),
        bandwidth_kbit: 1_000,
        default: true,
        ..TrafficQueue::default()
    });
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[2].default",
        "duplicate_default_queue"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping
        .queues
        .push(root_queue("root2", "em0", 10_000, false));
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[1].interface",
        "duplicate_root_queue"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping
        .queues
        .push(child_queue("child", "rootq", 10_000));
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[0].default",
        "default_queue_not_leaf"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping
        .queues
        .push(root_queue("rootq", "em0", 10_000, false));
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[1].name",
        "duplicate_queue_name"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping
        .queues
        .push(root_queue("ROOTQ", "em0", 10_000, false));
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[1].name",
        "duplicate_queue_name_case_insensitive"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].name = "bad name".into();
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[0].name",
        "invalid_queue_name"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].name = "queue".into();
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[0].name",
        "reserved_queue_name"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].interface = "EM0".into();
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[0].interface",
        "invalid_interface"
    ));

    let mut cfg = base.clone();
    let mut child = child_queue("child", "rootq", 10_000);
    child.interface = "em0".into();
    cfg.traffic_shaping.queues.push(child);
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[1].interface",
        "child_queue_interface"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping
        .queues
        .push(child_queue("orphan", "missing", 10_000));
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[1].parent",
        "unknown_queue_parent"
    ));

    let mut cfg = base.clone();
    let mut self_child = child_queue("selfq", "selfq", 10_000);
    self_child.interface.clear();
    cfg.traffic_shaping.queues.push(self_child);
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[1].parent",
        "queue_parent_self"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping
        .queues
        .push(child_queue("qa", "qb", 10_000));
    cfg.traffic_shaping
        .queues
        .push(child_queue("qb", "qa", 10_000));
    let report = validate(&cfg);
    assert!(has_code(&report, "queue_parent_cycle"));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].bandwidth_kbit = 0;
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[0].bandwidth_kbit",
        "invalid_bandwidth"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].min_kbit = Some(100_001);
    let report = validate(&cfg);
    assert!(has_code(&report, "invalid_bandwidth_range"));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].max_kbit = Some(50_000);
    let report = validate(&cfg);
    assert!(has_code(&report, "invalid_bandwidth_range"));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].min_kbit = Some(90);
    cfg.traffic_shaping.queues[0].max_kbit = Some(80);
    let report = validate(&cfg);
    assert!(has_code(&report, "invalid_bandwidth_range"));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].burst_kbit = Some(1_000);
    let report = validate(&cfg);
    assert!(has_code(&report, "invalid_burst"));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].burst_ms = Some(100);
    let report = validate(&cfg);
    assert!(has_code(&report, "invalid_burst"));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].burst_kbit = Some(1_000);
    cfg.traffic_shaping.queues[0].burst_ms = Some(0);
    let report = validate(&cfg);
    assert!(has_code(&report, "invalid_burst"));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].burst_kbit = Some(1_000);
    cfg.traffic_shaping.queues[0].burst_ms = Some(60_001);
    let report = validate(&cfg);
    assert!(has_code(&report, "invalid_burst"));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].burst_kbit = Some(0);
    cfg.traffic_shaping.queues[0].burst_ms = Some(100);
    let report = validate(&cfg);
    assert!(has_code(&report, "invalid_burst"));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].flows = Some(0);
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[0].flows",
        "invalid_flows"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].flows = Some(65_536);
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[0].flows",
        "invalid_flows"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].qlimit = Some(0);
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[0].qlimit",
        "invalid_qlimit"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.queues[0].qlimit = Some(1_000_001);
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues[0].qlimit",
        "invalid_qlimit"
    ));
}

#[test]
fn validate_policy_fields_references_and_defaults() {
    let base = shaping_config(valid_tree_queues(), vec![base_policy("alice")]);
    assert!(validate(&base).is_valid(), "{:?}", validate(&base).issues());

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].scope = ShapingScope::User;
    cfg.traffic_shaping.policies[0].sources.clear();
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].sources",
        "empty_shaping_sources"
    ));

    for bad_source in ["not-an-ip", "192.168.100.0/33", "aa:bb:cc:dd:ee:ff"] {
        let mut cfg = base.clone();
        cfg.traffic_shaping.policies[0].sources = vec![bad_source.into()];
        let report = validate(&cfg);
        assert!(
            has_issue(
                &report,
                "traffic_shaping.policies[0].sources[0]",
                "invalid_shaping_source"
            ),
            "source={bad_source}: {:?}",
            report.issues()
        );
    }

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].bandwidth_kbit = 0;
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].bandwidth_kbit",
        "invalid_bandwidth"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].priority = Some(8);
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].priority",
        "invalid_prio"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].delay_ms = Some(65_536);
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].delay_ms",
        "invalid_delay"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].name = "bad name".into();
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].name",
        "invalid_shaping_policy_name"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].name = "a".repeat(28);
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].name",
        "invalid_shaping_policy_name"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies.push(base_policy("alice"));
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[1].name",
        "duplicate_shaping_policy_name"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies.push(base_policy("ALICE"));
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[1].name",
        "duplicate_shaping_policy_name_case_insensitive"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping
        .queues
        .push(root_queue("pol_alice", "em0", 5_000, false));
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].name",
        "queue_name_collision"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].parent = Some("missing".into());
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].parent",
        "unknown_queue_parent"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].parent = Some("pol_alice".into());
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].parent",
        "queue_parent_self"
    ));

    let mut cfg = base.clone();
    let mut policy_b = base_policy("bob");
    policy_b.parent = Some("pol_alice".into());
    cfg.traffic_shaping.policies[0].parent = Some("pol_bob".into());
    cfg.traffic_shaping.policies.push(policy_b);
    let report = validate(&cfg);
    assert!(has_code(&report, "queue_parent_cycle"));

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].interface = "em1".into();
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].interface",
        "queue_interface_mismatch"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].interface = "EM0".into();
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].interface",
        "invalid_interface"
    ));

    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].burst_kbit = Some(1_000);
    let report = validate(&cfg);
    assert!(has_code(&report, "invalid_burst"));

    // A policy-only root queue on an interface still needs a default queue.
    let mut cfg = shaping_config(vec![], vec![base_policy("alice")]);
    cfg.traffic_shaping.policies[0].parent = None;
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.queues",
        "missing_default_queue"
    ));

    // A policy root queue conflicts with an existing explicit root queue.
    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].parent = None;
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].interface",
        "duplicate_root_queue"
    ));

    // An enabled policy cannot use a disabled policy's generated queue.
    let mut cfg = shaping_config(valid_tree_queues(), vec![base_policy("alice")]);
    let mut disabled = base_policy("bob");
    disabled.enabled = false;
    cfg.traffic_shaping.policies[0].parent = Some("pol_bob".into());
    cfg.traffic_shaping.policies.push(disabled);
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].parent",
        "unknown_queue_parent"
    ));

    // Disabled policy fields are still validated.
    let mut cfg = base.clone();
    cfg.traffic_shaping.policies[0].enabled = false;
    cfg.traffic_shaping.policies[0].bandwidth_kbit = 0;
    let report = validate(&cfg);
    assert!(has_issue(
        &report,
        "traffic_shaping.policies[0].bandwidth_kbit",
        "invalid_bandwidth"
    ));
}

#[test]
fn validate_filter_rule_queue_references_and_render_match_rules() {
    let mut cfg = shaping_config(valid_tree_queues(), vec![base_policy("alice")]);
    cfg.rules.push(FilterRule {
        id: Id::parse("r1").unwrap(),
        action: Action::Match,
        interface: "em0".into(),
        state: StateMode::None,
        queue: Some("rootq".into()),
        ..FilterRule::default()
    });
    cfg.rules.push(FilterRule {
        id: Id::parse("r2").unwrap(),
        action: Action::Pass,
        interface: "em0".into(),
        queue: Some("pol_alice".into()),
        ..FilterRule::default()
    });
    let report = validate(&cfg);
    assert!(report.is_valid(), "{:?}", report.issues());
    let rendered = render_pf(&cfg, &NatConfig::default(), &[]).unwrap();
    let lines: Vec<&str> = rendered.filter_anchor.lines().collect();
    assert!(lines
        .iter()
        .any(|line| line.starts_with("match in quick on em0") && line.contains("set queue rootq")));
    assert!(lines.iter().any(
        |line| line.starts_with("pass in quick on em0") && line.contains("set queue pol_alice")
    ));
    assert!(lines
        .iter()
        .any(|line| line.starts_with("match out on em0") && line.contains("set queue pol_alice")));

    let mut bad = cfg.clone();
    bad.rules[1].queue = Some("missing".into());
    let report = validate(&bad);
    assert!(has_issue(&report, "rules[1].queue", "unknown_queue"));

    let mut bad = cfg.clone();
    bad.rules[1].queue = Some("bad queue".into());
    let report = validate(&bad);
    assert!(has_issue(&report, "rules[1].queue", "invalid_queue_name"));

    let mut bad = cfg.clone();
    bad.traffic_shaping.policies[0].enabled = false;
    let report = validate(&bad);
    assert!(has_issue(&report, "rules[1].queue", "unknown_queue"));

    // Rule queue references are validated even when shaping is globally disabled.
    let mut disabled = cfg.clone();
    disabled.traffic_shaping.enabled = false;
    disabled.rules[1].queue = Some("missing".into());
    let report = validate(&disabled);
    assert!(has_issue(&report, "rules[1].queue", "unknown_queue"));
}
