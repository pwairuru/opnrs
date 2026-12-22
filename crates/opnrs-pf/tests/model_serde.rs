//! Model defaults, builders and serde representation tests.

use opnrs_core::Id;
use opnrs_pf::{
    Action, AddressFamily, AddressSpec, Alias, AliasKind, BlockPolicy, Direction, Endpoint,
    FilterRule, FirewallConfig, NatConfig, OutboundRule, OutboundTarget, OverloadFlush,
    PfOptimization, PfSettings, PortForward, PortSpec, Protocol, RateSpec, Reassembly, Schedule,
    SourceTrack, StateDefaults, StateMode, StatePolicy, Syncookies, TcpFlag, TcpFlags, Weekday,
};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn firewall_config_defaults() {
    let cfg = FirewallConfig::default();
    assert!(cfg.settings.enabled);
    assert_eq!(cfg.settings.skip_interfaces, vec!["lo0".to_string()]);
    assert_eq!(cfg.settings.block_policy, BlockPolicy::Drop);
    assert_eq!(cfg.settings.state_policy, StatePolicy::Floating);
    assert_eq!(cfg.settings.optimization, PfOptimization::Normal);
    assert_eq!(cfg.settings.syncookies, Syncookies::Adaptive);
    assert_eq!(cfg.settings.state_defaults, StateDefaults::default());
    assert!(cfg.settings.reassemble.is_none());
    assert!(cfg.settings.limit_states.is_none());
    assert!(cfg.settings.limit_src_nodes.is_none());
    assert!(cfg.settings.limit_frags.is_none());
    assert!(cfg.settings.limit_tables.is_none());
    assert!(cfg.settings.limit_table_entries.is_none());
    assert!(cfg.settings.limit_anchors.is_none());
    assert!(cfg.settings.limit_pktdelay_pkts.is_none());
    assert!(cfg.settings.log_interface.is_none());
    assert!(cfg.settings.timeouts.is_empty());
    assert!(cfg.rules.is_empty());
    assert!(cfg.aliases.is_empty());
    assert!(cfg.schedules.is_empty());
}

#[test]
fn filter_rule_defaults() {
    let rule = FilterRule::default();
    assert!(rule.enabled);
    assert_eq!(rule.action, Action::Pass);
    assert_eq!(rule.direction, Direction::In);
    assert_eq!(rule.family, AddressFamily::Any);
    assert_eq!(rule.protocol, Protocol::Any);
    assert_eq!(rule.source, Endpoint::any());
    assert_eq!(rule.destination, Endpoint::any());
    assert!(rule.icmp_type.is_none());
    assert!(rule.tcp_flags.is_none());
    assert_eq!(rule.state, StateMode::Keep);
    assert!(!rule.log);
    assert!(rule.quick);
    assert_eq!(rule.label, "");
    assert!(rule.schedule.is_none());
    assert_eq!(rule.description, "");
    assert!(rule.max_src_states.is_none());
    assert!(rule.max_src_nodes.is_none());
    assert!(rule.max_src_conn.is_none());
    assert!(rule.max_src_conn_rate.is_none());
    assert!(rule.source_track.is_none());
    assert!(rule.overload_table.is_none());
    assert_eq!(rule.overload_flush, OverloadFlush::None);
    assert!(!rule.no_sync);
}

#[test]
fn port_forward_defaults() {
    let pf = PortForward::default();
    assert!(pf.enabled);
    assert_eq!(pf.family, AddressFamily::Inet);
    assert_eq!(pf.protocol, Protocol::Tcp);
    assert_eq!(pf.source, AddressSpec::Any);
    assert_eq!(pf.destination, AddressSpec::Any);
}

#[test]
fn alias_and_schedule_defaults() {
    let alias = Alias::default();
    assert!(alias.enabled);
    assert_eq!(alias.kind, AliasKind::Host);
    assert!(alias.content.is_empty());

    let schedule = Schedule::default();
    assert!(schedule.days.is_empty());
    assert_eq!(schedule.start_time, "");
    assert_eq!(schedule.end_time, "");
}

#[test]
fn partial_toml_firewall_config_uses_defaults() {
    let text = r#"
[settings]
limit_states = 5000

[[rules]]
action = "pass"
interface = "em0"

[[rules]]
action = "block"
interface = "em1"
enabled = false
direction = "out"
"#;
    let cfg: FirewallConfig = toml::from_str(text).expect("partial toml");
    assert!(cfg.settings.enabled);
    assert_eq!(cfg.settings.skip_interfaces, vec!["lo0".to_string()]);
    assert_eq!(cfg.settings.limit_states, Some(5000));
    assert_eq!(cfg.rules.len(), 2);
    assert!(cfg.rules[0].enabled);
    assert!(cfg.rules[0].quick);
    assert_eq!(cfg.rules[0].direction, Direction::In);
    assert_eq!(cfg.rules[0].state, StateMode::Keep);
    assert!(!cfg.rules[1].enabled);
    assert_eq!(cfg.rules[1].direction, Direction::Out);
    assert!(cfg.aliases.is_empty());
}

#[test]
fn partial_json_nat_config_uses_defaults() {
    let text = r#"{
        "port_forwards": [
            {
                "interface": "em0",
                "destination_port": 8080,
                "redirect_target": "10.0.0.10",
                "redirect_port": 80
            }
        ],
        "outbound": [
            {
                "interface": "em1",
                "target": {"interface_address": "em1"}
            }
        ]
    }"#;
    let nat: NatConfig = serde_json::from_str(text).expect("partial json");
    assert_eq!(nat.port_forwards.len(), 1);
    let pf = &nat.port_forwards[0];
    assert!(pf.enabled);
    assert_eq!(pf.family, AddressFamily::Inet);
    assert_eq!(pf.protocol, Protocol::Tcp);
    let ob = &nat.outbound[0];
    assert!(ob.enabled);
    assert_eq!(ob.family, AddressFamily::Any);
    assert_eq!(ob.protocol, Protocol::Any);
    assert_eq!(ob.source, Endpoint::any());
    assert_eq!(ob.target, OutboundTarget::InterfaceAddress("em1".into()));
}

#[test]
fn settings_partial_deserialization_keeps_non_default_values() {
    let text = r#"
enabled = false
skip_interfaces = []
block_policy = "return"
state_policy = "if_bound"
optimization = "high_latency"
"#;
    let s: PfSettings = toml::from_str(text).expect("settings toml");
    assert!(!s.enabled);
    assert!(s.skip_interfaces.is_empty());
    assert_eq!(s.block_policy, BlockPolicy::Return);
    assert_eq!(s.state_policy, StatePolicy::IfBound);
    assert_eq!(s.optimization, PfOptimization::HighLatency);
    assert!(s.timeouts.is_empty());
}

#[test]
fn full_config_json_roundtrip() {
    let mut cfg = FirewallConfig::default();
    cfg.settings.timeouts.insert("tcp.established".into(), 3600);
    cfg.settings.log_interface = Some("em0".into());
    let mut flags = TcpFlags::default();
    flags.set.push(TcpFlag::Syn);
    flags.keep.push(TcpFlag::Syn);
    flags.keep.push(TcpFlag::Ack);
    cfg.rules.push(FilterRule {
        id: Id::parse("rule-1").unwrap(),
        action: Action::Pass,
        interface: "em0".into(),
        protocol: Protocol::Tcp,
        destination: Endpoint::any().with_port(PortSpec::Port(80)),
        tcp_flags: Some(flags),
        label: "web".into(),
        ..FilterRule::default()
    });
    cfg.aliases.push(Alias {
        id: Id::parse("alias-1").unwrap(),
        name: "LAN_NET".into(),
        kind: AliasKind::Network,
        content: vec!["10.0.0.0/24".into()],
        description: "LAN".into(),
        enabled: true,
    });
    cfg.schedules.push(Schedule {
        id: Id::parse("sched-1").unwrap(),
        name: "work".into(),
        days: vec![Weekday::Mon, Weekday::Fri],
        start_time: "08:00".into(),
        end_time: "17:30".into(),
        description: "work hours".into(),
    });

    let json = serde_json::to_string(&cfg).unwrap();
    let back: FirewallConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(cfg, back);
}

#[test]
fn full_config_toml_roundtrip() {
    let mut cfg = FirewallConfig::default();
    cfg.aliases.push(Alias {
        id: Id::parse("a1").unwrap(),
        name: "WEB_PORTS".into(),
        kind: AliasKind::Port,
        content: vec!["80".into(), "443".into(), "8000:8010".into()],
        description: String::new(),
        enabled: true,
    });
    cfg.rules.push(FilterRule {
        id: Id::parse("r1").unwrap(),
        action: Action::Reject,
        direction: Direction::In,
        interface: "em0".into(),
        family: AddressFamily::Inet,
        protocol: Protocol::Tcp,
        source: Endpoint::any(),
        destination: Endpoint::address(AddressSpec::Network("10.0.0.0/24".into()))
            .with_port(PortSpec::Alias("WEB_PORTS".into())),
        state: StateMode::None,
        ..FilterRule::default()
    });
    let text = toml::to_string(&cfg).unwrap();
    let back: FirewallConfig = toml::from_str(&text).unwrap();
    assert_eq!(cfg, back);
}

#[test]
fn action_serde_names() {
    let cases = [
        (Action::Pass, "pass"),
        (Action::Block, "block"),
        (Action::Reject, "reject"),
        (Action::Match, "match"),
    ];
    for (value, name) in cases {
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            format!("\"{name}\"")
        );
        let back: Action = serde_json::from_str(&format!("\"{name}\"")).unwrap();
        assert_eq!(back, value);
    }
}

#[test]
fn direction_serde_names_and_default() {
    assert_eq!(Direction::default(), Direction::In);
    assert_eq!(serde_json::to_string(&Direction::In).unwrap(), "\"in\"");
    assert_eq!(serde_json::to_string(&Direction::Out).unwrap(), "\"out\"");
    assert_eq!(serde_json::to_string(&Direction::Any).unwrap(), "\"any\"");
    assert_eq!(
        serde_json::from_str::<Direction>("\"out\"").unwrap(),
        Direction::Out
    );
}

#[test]
fn family_serde_names_and_default() {
    assert_eq!(AddressFamily::default(), AddressFamily::Any);
    for (value, name) in [
        (AddressFamily::Inet, "inet"),
        (AddressFamily::Inet6, "inet6"),
        (AddressFamily::Any, "any"),
    ] {
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            format!("\"{name}\"")
        );
        assert_eq!(
            serde_json::from_str::<AddressFamily>(&format!("\"{name}\"")).unwrap(),
            value
        );
    }
}

#[test]
fn protocol_serde_names_and_default() {
    assert_eq!(Protocol::default(), Protocol::Any);
    for (value, name) in [
        (Protocol::Any, "any"),
        (Protocol::Tcp, "tcp"),
        (Protocol::Udp, "udp"),
        (Protocol::TcpUdp, "tcp_udp"),
        (Protocol::Icmp, "icmp"),
        (Protocol::Icmp6, "icmp6"),
        (Protocol::Gre, "gre"),
        (Protocol::Esp, "esp"),
        (Protocol::Ah, "ah"),
    ] {
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            format!("\"{name}\"")
        );
        assert_eq!(
            serde_json::from_str::<Protocol>(&format!("\"{name}\"")).unwrap(),
            value
        );
    }
}

#[test]
fn state_mode_serde_and_render_names() {
    assert_eq!(StateMode::default(), StateMode::Keep);
    for (value, name, rendered) in [
        (StateMode::Keep, "keep", "keep state"),
        (StateMode::Modulate, "modulate", "modulate state"),
        (StateMode::Synproxy, "synproxy", "synproxy state"),
        (StateMode::None, "none", "no state"),
    ] {
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            format!("\"{name}\"")
        );
        assert_eq!(value.render(), rendered);
    }
}

#[test]
fn policy_and_optimization_serde_names() {
    assert_eq!(BlockPolicy::default(), BlockPolicy::Drop);
    assert_eq!(StatePolicy::default(), StatePolicy::Floating);
    assert_eq!(PfOptimization::default(), PfOptimization::Normal);
    assert_eq!(
        serde_json::to_string(&BlockPolicy::Return).unwrap(),
        "\"return\""
    );
    assert_eq!(
        serde_json::to_string(&StatePolicy::IfBound).unwrap(),
        "\"if_bound\""
    );
    assert_eq!(
        serde_json::to_string(&PfOptimization::Conservative).unwrap(),
        "\"conservative\""
    );
    assert_eq!(
        serde_json::to_string(&PfOptimization::Aggressive).unwrap(),
        "\"aggressive\""
    );
    assert_eq!(
        serde_json::to_string(&PfOptimization::HighLatency).unwrap(),
        "\"high_latency\""
    );
}

#[test]
fn weekday_serde_and_helpers() {
    let all = [
        (Weekday::Mon, "mon", 0u32),
        (Weekday::Tue, "tue", 1),
        (Weekday::Wed, "wed", 2),
        (Weekday::Thu, "thu", 3),
        (Weekday::Fri, "fri", 4),
        (Weekday::Sat, "sat", 5),
        (Weekday::Sun, "sun", 6),
    ];
    for (day, name, idx) in all {
        assert_eq!(serde_json::to_string(&day).unwrap(), format!("\"{name}\""));
        assert_eq!(Weekday::from_index(idx as usize), Some(day));
        assert_eq!(day.num_days_from_monday(), idx);
    }
    assert_eq!(Weekday::from_index(7), None);
}

#[test]
fn alias_kind_serde_names() {
    for (value, name) in [
        (AliasKind::Host, "host"),
        (AliasKind::Network, "network"),
        (AliasKind::Port, "port"),
        (AliasKind::Url, "url"),
    ] {
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            format!("\"{name}\"")
        );
    }
}

#[test]
fn tcp_flags_serde_and_default() {
    let flags: TcpFlags = serde_json::from_str(r#"{"set":["syn"],"keep":["syn","ack"]}"#).unwrap();
    assert_eq!(flags.set, vec![TcpFlag::Syn]);
    assert_eq!(flags.keep, vec![TcpFlag::Syn, TcpFlag::Ack]);
    let empty: TcpFlags = serde_json::from_str("{}").unwrap();
    assert_eq!(empty, TcpFlags::default());
    for (flag, letter) in [
        (TcpFlag::Fin, "fin"),
        (TcpFlag::Syn, "syn"),
        (TcpFlag::Rst, "rst"),
        (TcpFlag::Psh, "psh"),
        (TcpFlag::Ack, "ack"),
        (TcpFlag::Urg, "urg"),
    ] {
        assert_eq!(
            serde_json::to_string(&flag).unwrap(),
            format!("\"{letter}\"")
        );
    }
}

#[test]
fn address_spec_serde_shapes() {
    let cases = [
        (AddressSpec::Any, r#"{"type":"any"}"#),
        (
            AddressSpec::Host("1.2.3.4".into()),
            r#"{"type":"host","value":"1.2.3.4"}"#,
        ),
        (
            AddressSpec::Network("10.0.0.0/24".into()),
            r#"{"type":"network","value":"10.0.0.0/24"}"#,
        ),
        (
            AddressSpec::Alias("LAN_NET".into()),
            r#"{"type":"alias","value":"LAN_NET"}"#,
        ),
        (
            AddressSpec::Interface("em0".into()),
            r#"{"type":"interface","value":"em0"}"#,
        ),
    ];
    for (value, json) in cases {
        assert_eq!(serde_json::to_string(&value).unwrap(), json);
        let back: AddressSpec = serde_json::from_str(json).unwrap();
        assert_eq!(back, value);
    }
    assert_eq!(AddressSpec::default(), AddressSpec::Any);
}

#[test]
fn port_spec_serde_shapes() {
    let cases = [
        (PortSpec::Any, r#"{"type":"any"}"#),
        (PortSpec::Port(80), r#"{"type":"port","value":80}"#),
        (
            PortSpec::Range(8000, 8010),
            r#"{"type":"range","value":[8000,8010]}"#,
        ),
        (
            PortSpec::Alias("WEB_PORTS".into()),
            r#"{"type":"alias","value":"WEB_PORTS"}"#,
        ),
    ];
    for (value, json) in cases {
        assert_eq!(serde_json::to_string(&value).unwrap(), json);
        let back: PortSpec = serde_json::from_str(json).unwrap();
        assert_eq!(back, value);
    }
    assert_eq!(PortSpec::default(), PortSpec::Any);
}

#[test]
fn endpoint_defaults_and_builders() {
    let e = Endpoint::default();
    assert_eq!(e, Endpoint::any());
    assert!(!e.negate);
    assert_eq!(e.address, AddressSpec::Any);
    assert_eq!(e.port, PortSpec::Any);

    let e = Endpoint::address(AddressSpec::Host("192.0.2.1".into()))
        .negate(true)
        .with_port(PortSpec::Port(443));
    assert!(e.negate);
    assert_eq!(e.address, AddressSpec::Host("192.0.2.1".into()));
    assert_eq!(e.port, PortSpec::Port(443));
}

#[test]
fn outbound_target_serde_shapes() {
    let cases = [
        (
            OutboundTarget::InterfaceAddress("em1".into()),
            r#"{"interface_address":"em1"}"#,
        ),
        (
            OutboundTarget::Address(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            r#"{"address":"203.0.113.2"}"#,
        ),
        (
            OutboundTarget::Alias("WAN_IP".into()),
            r#"{"alias":"WAN_IP"}"#,
        ),
    ];
    for (value, json) in cases {
        assert_eq!(serde_json::to_string(&value).unwrap(), json);
        let back: OutboundTarget = serde_json::from_str(json).unwrap();
        assert_eq!(back, value);
    }
}

#[test]
fn outbound_rule_defaults() {
    let rule = OutboundRule::default();
    assert!(rule.enabled);
    assert_eq!(rule.family, AddressFamily::Any);
    assert_eq!(rule.protocol, Protocol::Any);
    assert_eq!(rule.source, Endpoint::any());
    assert_eq!(rule.destination, Endpoint::any());
    assert!(!rule.static_port);
}

#[test]
fn rule_with_nested_inline_tables_deserializes_from_toml() {
    let text = r#"
[[rules]]
id = "web"
action = "pass"
interface = "em0"
family = "inet"
protocol = "tcp"
log = true
state = "keep"
label = "web"
tcp_flags = { set = ["syn"], keep = ["syn", "ack"] }

[rules.source]
negate = true
address = { type = "network", value = "192.168.1.0/24" }
port = { type = "range", value = [1024, 65535] }

[rules.destination]
address = { type = "alias", value = "LAN_NET" }
port = { type = "alias", value = "WEB_PORTS" }

[[aliases]]
name = "LAN_NET"
kind = "network"
content = ["10.0.0.0/24"]

[[aliases]]
name = "WEB_PORTS"
kind = "port"
content = ["80", "443"]

[[port_forwards]]
interface = "em0"
source = { type = "interface", value = "em1" }
destination = { type = "alias", value = "LAN_NET" }
destination_port = 8080
redirect_target = "10.0.0.10"
redirect_port = 80
"#;
    let doc: ConfigDoc = toml::from_str(text).expect("nested inline tables");
    let rule = &doc.rules[0];
    assert!(rule.source.negate);
    assert_eq!(rule.source.port, PortSpec::Range(1024, 65535));
    assert_eq!(rule.destination.port, PortSpec::Alias("WEB_PORTS".into()));
    assert_eq!(rule.tcp_flags.as_ref().unwrap().keep.len(), 2);
    let pf = &doc.port_forwards[0];
    assert_eq!(pf.source, AddressSpec::Interface("em1".into()));
    assert_eq!(pf.destination, AddressSpec::Alias("LAN_NET".into()));
    assert_eq!(pf.family, AddressFamily::Inet);
    assert_eq!(pf.protocol, Protocol::Tcp);
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
struct ConfigDoc {
    rules: Vec<FilterRule>,
    aliases: Vec<Alias>,
    port_forwards: Vec<PortForward>,
}

#[test]
fn unknown_enum_value_is_deserialization_error() {
    let r: Result<Action, _> = serde_json::from_str("\"allow\"");
    assert!(r.is_err());
    let r: Result<AddressSpec, _> = serde_json::from_str(r#"{"type":"bogus"}"#);
    assert!(r.is_err());
    let r: Result<PortSpec, _> = serde_json::from_str(r#"{"type":"port","value":70000}"#);
    assert!(r.is_err());
}

#[test]
fn syncookies_default_render_as_str_and_serde() {
    assert_eq!(Syncookies::default(), Syncookies::Adaptive);
    for (value, name) in [
        (Syncookies::Never, "never"),
        (Syncookies::Adaptive, "adaptive"),
        (Syncookies::Always, "always"),
    ] {
        assert_eq!(value.render(), name);
        assert_eq!(value.as_str(), name);
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            format!("\"{name}\"")
        );
        assert_eq!(
            serde_json::from_str::<Syncookies>(&format!("\"{name}\"")).unwrap(),
            value
        );
    }
}

#[test]
fn overload_flush_default_render_as_str_and_serde() {
    assert_eq!(OverloadFlush::default(), OverloadFlush::None);
    for (value, suffix, name) in [
        (OverloadFlush::None, "", "none"),
        (OverloadFlush::Flush, "flush", "flush"),
        (OverloadFlush::Global, "flush global", "global"),
    ] {
        assert_eq!(value.render(), suffix);
        assert_eq!(value.as_str(), name);
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            format!("\"{name}\"")
        );
        assert_eq!(
            serde_json::from_str::<OverloadFlush>(&format!("\"{name}\"")).unwrap(),
            value
        );
    }
}

#[test]
fn source_track_default_render_as_str_and_serde() {
    assert_eq!(SourceTrack::default(), SourceTrack::Rule);
    for (value, name) in [(SourceTrack::Rule, "rule"), (SourceTrack::Global, "global")] {
        assert_eq!(value.render(), name);
        assert_eq!(value.as_str(), name);
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            format!("\"{name}\"")
        );
        assert_eq!(
            serde_json::from_str::<SourceTrack>(&format!("\"{name}\"")).unwrap(),
            value
        );
    }
}

#[test]
fn state_defaults_default_render_and_serde() {
    let default = StateDefaults::default();
    assert!(!default.pflow);
    assert!(!default.no_sync);
    assert!(default.is_empty());
    assert_eq!(default.render(), "");
    assert_eq!(default.as_str(), "");

    for (pflow, no_sync, expected) in [
        (false, false, ""),
        (true, false, "pflow"),
        (false, true, "no-sync"),
        (true, true, "pflow, no-sync"),
    ] {
        let defaults = StateDefaults { pflow, no_sync };
        assert_eq!(defaults.render(), expected);
        assert_eq!(defaults.as_str(), expected);
        assert_eq!(defaults.is_empty(), expected.is_empty());
    }

    let parsed: StateDefaults = serde_json::from_str(r#"{"no_sync":true}"#).unwrap();
    assert!(!parsed.pflow);
    assert!(parsed.no_sync);
    let empty: StateDefaults = serde_json::from_str("{}").unwrap();
    assert_eq!(empty, StateDefaults::default());
    let both = StateDefaults {
        pflow: true,
        no_sync: true,
    };
    let json = serde_json::to_string(&both).unwrap();
    assert_eq!(json, r#"{"pflow":true,"no_sync":true}"#);
    assert_eq!(serde_json::from_str::<StateDefaults>(&json).unwrap(), both);
}

#[test]
fn reassembly_default_render_and_serde() {
    let default = Reassembly::default();
    assert!(default.enabled);
    assert!(!default.no_df);
    assert_eq!(default.render(), "yes");
    assert_eq!(default.as_str(), "yes");

    for (enabled, no_df, expected) in [
        (true, false, "yes"),
        (true, true, "yes no-df"),
        (false, false, "no"),
        (false, true, "no no-df"),
    ] {
        let reassembly = Reassembly { enabled, no_df };
        assert_eq!(reassembly.render(), expected);
        assert_eq!(reassembly.as_str(), expected);
        let json = serde_json::to_string(&reassembly).unwrap();
        assert_eq!(
            serde_json::from_str::<Reassembly>(&json).unwrap(),
            reassembly
        );
    }

    let only_disabled: Reassembly = serde_json::from_str(r#"{"enabled":false}"#).unwrap();
    assert!(!only_disabled.enabled);
    assert!(!only_disabled.no_df);
    let only_no_df: Reassembly = serde_json::from_str(r#"{"no_df":true}"#).unwrap();
    assert!(only_no_df.enabled);
    assert!(only_no_df.no_df);
    let empty: Reassembly = serde_json::from_str("{}").unwrap();
    assert_eq!(empty, Reassembly::default());
}

#[test]
fn settings_ddos_fields_partial_defaults_and_roundtrip() {
    let old: PfSettings = toml::from_str("limit_states = 5000").unwrap();
    assert_eq!(old.syncookies, Syncookies::Adaptive);
    assert_eq!(old.state_defaults, StateDefaults::default());
    assert!(old.reassemble.is_none());
    assert!(old.limit_tables.is_none());
    assert!(old.limit_table_entries.is_none());
    assert!(old.limit_anchors.is_none());
    assert!(old.limit_pktdelay_pkts.is_none());

    let text = r#"
syncookies = "never"
state_defaults = { pflow = true, no_sync = true }
reassemble = { enabled = false, no_df = true }
limit_tables = 10
limit_table_entries = 20
limit_anchors = 30
limit_pktdelay_pkts = 40
"#;
    let settings: PfSettings = toml::from_str(text).unwrap();
    assert_eq!(settings.syncookies, Syncookies::Never);
    assert_eq!(
        settings.state_defaults,
        StateDefaults {
            pflow: true,
            no_sync: true
        }
    );
    assert_eq!(
        settings.reassemble,
        Some(Reassembly {
            enabled: false,
            no_df: true
        })
    );
    assert_eq!(settings.limit_tables, Some(10));
    assert_eq!(settings.limit_table_entries, Some(20));
    assert_eq!(settings.limit_anchors, Some(30));
    assert_eq!(settings.limit_pktdelay_pkts, Some(40));

    let json = serde_json::to_string(&settings).unwrap();
    assert!(json.contains("\"syncookies\":\"never\""), "{json}");
    assert!(
        json.contains("\"state_defaults\":{\"pflow\":true,\"no_sync\":true}"),
        "{json}"
    );
    assert!(
        json.contains("\"reassemble\":{\"enabled\":false,\"no_df\":true}"),
        "{json}"
    );
    let back: PfSettings = serde_json::from_str(&json).unwrap();
    assert_eq!(back, settings);
}

#[test]
fn filter_rule_ddos_fields_default_when_missing_and_roundtrip() {
    let old: FilterRule =
        serde_json::from_str(r#"{"id":"r1","action":"pass","interface":"em0"}"#).unwrap();
    assert!(old.max_src_states.is_none());
    assert!(old.max_src_nodes.is_none());
    assert!(old.max_src_conn.is_none());
    assert!(old.max_src_conn_rate.is_none());
    assert!(old.source_track.is_none());
    assert!(old.overload_table.is_none());
    assert_eq!(old.overload_flush, OverloadFlush::None);
    assert!(!old.no_sync);

    let rule = FilterRule {
        id: Id::parse("r1").unwrap(),
        action: Action::Pass,
        interface: "em0".into(),
        max_src_states: Some(10),
        max_src_nodes: Some(100),
        max_src_conn: Some(2),
        max_src_conn_rate: Some(RateSpec {
            count: 3,
            seconds: 30,
        }),
        source_track: Some(SourceTrack::Global),
        overload_table: Some("ddos_overloaded".into()),
        overload_flush: OverloadFlush::Global,
        no_sync: true,
        ..FilterRule::default()
    };
    let json = serde_json::to_string(&rule).unwrap();
    for fragment in [
        "\"max_src_states\":10",
        "\"max_src_nodes\":100",
        "\"max_src_conn\":2",
        "\"max_src_conn_rate\":{\"count\":3,\"seconds\":30}",
        "\"source_track\":\"global\"",
        "\"overload_table\":\"ddos_overloaded\"",
        "\"overload_flush\":\"global\"",
        "\"no_sync\":true",
    ] {
        assert!(json.contains(fragment), "missing {fragment}: {json}");
    }
    let back: FilterRule = serde_json::from_str(&json).unwrap();
    assert_eq!(back, rule);

    let toml_rule: FilterRule = toml::from_str(
        r#"
id = "r2"
interface = "em0"
max_src_conn = 5
max_src_conn_rate = { count = 3, seconds = 30 }
overload_table = "ddos_overloaded"
overload_flush = "flush"
"#,
    )
    .unwrap();
    assert_eq!(toml_rule.max_src_conn, Some(5));
    assert_eq!(
        toml_rule.max_src_conn_rate,
        Some(RateSpec {
            count: 3,
            seconds: 30
        })
    );
    assert_eq!(toml_rule.overload_flush, OverloadFlush::Flush);
    assert!(toml_rule.source_track.is_none());
    assert!(!toml_rule.no_sync);
}
