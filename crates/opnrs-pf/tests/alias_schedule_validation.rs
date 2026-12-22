//! Validation tests for settings, aliases and schedules.

use opnrs_core::{Id, Severity, ValidationReport};
use opnrs_pf::{
    Alias, AliasKind, BlockPolicy, FilterRule, FirewallConfig, PfOptimization, PfSettings,
    Schedule, StatePolicy, Weekday,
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

fn schedule(name: &str, days: Vec<Weekday>, start: &str, end: &str) -> Schedule {
    Schedule {
        id: Id::default(),
        name: name.to_string(),
        days,
        start_time: start.to_string(),
        end_time: end.to_string(),
        description: String::new(),
    }
}

fn cfg_with_aliases(aliases: Vec<Alias>) -> FirewallConfig {
    FirewallConfig {
        aliases,
        ..FirewallConfig::default()
    }
}

fn cfg_with_schedules(schedules: Vec<Schedule>) -> FirewallConfig {
    FirewallConfig {
        schedules,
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

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

#[test]
fn default_settings_are_valid() {
    assert_valid(&FirewallConfig::default().validate());
}

#[test]
fn empty_skip_interfaces_is_valid() {
    let mut cfg = FirewallConfig::default();
    config_settings(&mut cfg).skip_interfaces.clear();
    assert_valid(&cfg.validate());
}

fn config_settings(cfg: &mut FirewallConfig) -> &mut PfSettings {
    &mut cfg.settings
}

#[test]
fn invalid_skip_interfaces_are_reported() {
    for bad in [
        "",
        "EM0",
        "0em",
        "em-0",
        "em0.1",
        "em0 ",
        "abcdefghijklmnop",
        "em0;",
    ] {
        let mut cfg = FirewallConfig::default();
        cfg.settings.skip_interfaces = vec![bad.to_string()];
        let report = cfg.validate();
        assert_has_issue(&report, "settings.skip_interfaces[0]", "invalid_interface");
    }
}

#[test]
fn valid_interface_names_boundary_cases() {
    for good in [
        "e",
        "em0",
        "em_0",
        "abcdefghijklmno",
        "vio0",
        "pppoe0",
        "wg0",
        "bridge0",
    ] {
        let mut cfg = FirewallConfig::default();
        cfg.settings.skip_interfaces = vec![good.to_string()];
        cfg.settings.log_interface = Some(good.to_string());
        assert_valid(&cfg.validate());
    }
}

#[test]
fn skip_interfaces_second_invalid_entry_has_indexed_path() {
    let mut cfg = FirewallConfig::default();
    cfg.settings.skip_interfaces = vec!["lo0".into(), "BAD".into()];
    let report = cfg.validate();
    assert_has_issue(&report, "settings.skip_interfaces[1]", "invalid_interface");
}

#[test]
fn zero_limits_are_rejected_with_field_paths() {
    let mut cfg = FirewallConfig::default();
    cfg.settings.limit_states = Some(0);
    cfg.settings.limit_src_nodes = Some(0);
    cfg.settings.limit_frags = Some(0);
    cfg.settings.limit_tables = Some(0);
    cfg.settings.limit_table_entries = Some(0);
    cfg.settings.limit_anchors = Some(0);
    cfg.settings.limit_pktdelay_pkts = Some(0);
    let report = cfg.validate();
    assert_has_issue(&report, "settings.limit_states", "invalid_limit");
    assert_has_issue(&report, "settings.limit_src_nodes", "invalid_limit");
    assert_has_issue(&report, "settings.limit_frags", "invalid_limit");
    assert_has_issue(&report, "settings.limit_tables", "invalid_limit");
    assert_has_issue(&report, "settings.limit_table_entries", "invalid_limit");
    assert_has_issue(&report, "settings.limit_anchors", "invalid_limit");
    assert_has_issue(&report, "settings.limit_pktdelay_pkts", "invalid_limit");
}

#[test]
fn positive_limits_are_valid() {
    let mut cfg = FirewallConfig::default();
    cfg.settings.limit_states = Some(1);
    cfg.settings.limit_src_nodes = Some(100_000);
    cfg.settings.limit_frags = Some(u32::MAX);
    cfg.settings.limit_tables = Some(100);
    cfg.settings.limit_table_entries = Some(200_000);
    cfg.settings.limit_anchors = Some(50);
    cfg.settings.limit_pktdelay_pkts = Some(500);
    assert_valid(&cfg.validate());
}

#[test]
fn invalid_log_interface_is_rejected() {
    for bad in ["", "EM0", "em-0", "9em"] {
        let mut cfg = FirewallConfig::default();
        cfg.settings.log_interface = Some(bad.to_string());
        let report = cfg.validate();
        assert_has_issue(&report, "settings.log_interface", "invalid_interface");
    }
}

#[test]
fn all_allowed_timeout_keys_are_valid() {
    let keys = [
        "tcp.first",
        "tcp.opening",
        "tcp.established",
        "tcp.closing",
        "tcp.finwait",
        "tcp.closed",
        "udp.first",
        "udp.single",
        "udp.multiple",
        "icmp.first",
        "icmp.error",
        "other.first",
        "other.single",
        "other.multiple",
        "frag",
        "interval",
        "src.track",
    ];
    let mut cfg = FirewallConfig::default();
    for key in keys {
        cfg.settings.timeouts.insert(key.to_string(), 600);
    }
    assert_valid(&cfg.validate());
}

#[test]
fn unknown_timeout_key_is_rejected_with_dotted_path() {
    let mut cfg = FirewallConfig::default();
    cfg.settings.timeouts.insert("tcp.bogus".into(), 60);
    cfg.settings.timeouts.insert("udp.established".into(), 60);
    let report = cfg.validate();
    assert_has_issue(
        &report,
        "settings.timeouts.tcp.bogus",
        "invalid_timeout_key",
    );
    assert_has_issue(
        &report,
        "settings.timeouts.udp.established",
        "invalid_timeout_key",
    );
}

#[test]
fn timeout_values_must_be_in_range() {
    let mut cfg = FirewallConfig::default();
    cfg.settings.timeouts.insert("tcp.first".into(), 0);
    cfg.settings
        .timeouts
        .insert("tcp.established".into(), 86_401);
    let report = cfg.validate();
    assert_has_issue(
        &report,
        "settings.timeouts.tcp.first",
        "invalid_timeout_value",
    );
    assert_has_issue(
        &report,
        "settings.timeouts.tcp.established",
        "invalid_timeout_value",
    );
}

#[test]
fn timeout_value_boundaries_are_valid() {
    let mut cfg = FirewallConfig::default();
    cfg.settings.timeouts.insert("tcp.first".into(), 1);
    cfg.settings
        .timeouts
        .insert("tcp.established".into(), 86_400);
    assert_valid(&cfg.validate());
}

#[test]
fn settings_enabled_false_and_non_default_policies_are_valid() {
    let mut cfg = FirewallConfig::default();
    cfg.settings.enabled = false;
    cfg.settings.block_policy = BlockPolicy::Return;
    cfg.settings.state_policy = StatePolicy::IfBound;
    cfg.settings.optimization = PfOptimization::Aggressive;
    assert_valid(&cfg.validate());
}

// ---------------------------------------------------------------------------
// Aliases
// ---------------------------------------------------------------------------

#[test]
fn valid_host_alias_entries() {
    let cfg = cfg_with_aliases(vec![alias(
        "SERVERS",
        AliasKind::Host,
        &[
            "192.0.2.1",
            "2001:db8::1",
            "localhost",
            "example.com",
            "a-b.example.co.uk",
            "xn--bcher-kva.example",
            "web01",
        ],
    )]);
    assert_valid(&cfg.validate());
}

#[test]
fn invalid_host_alias_entries() {
    let long_label = "a".repeat(64);
    let long_name = vec!["abcdefghij".to_string(); 26].join(".");
    let cases = [
        String::new(),
        "999.999.999.999".to_string(),
        "-bad.example".to_string(),
        "bad-.example".to_string(),
        "a..b".to_string(),
        "example.com.".to_string(),
        long_label,
        long_name,
        "bad host".to_string(),
        "host_name".to_string(),
        "1.2.3.4 ".to_string(),
        "exa mple.com".to_string(),
        "example.com\n".to_string(),
        "münchen.example".to_string(),
        ".".to_string(),
        "*".to_string(),
    ];
    for bad in cases {
        let cfg = cfg_with_aliases(vec![alias("H", AliasKind::Host, &[&bad])]);
        let report = cfg.validate();
        assert_has_issue(&report, "aliases[0].content[0]", "invalid_alias_entry");
    }
}

#[test]
fn valid_network_alias_entries() {
    let cfg = cfg_with_aliases(vec![alias(
        "NETS",
        AliasKind::Network,
        &[
            "10.0.0.0/8",
            "192.168.1.0/24",
            "2001:db8::/32",
            "0.0.0.0/0",
            "::/0",
        ],
    )]);
    assert_valid(&cfg.validate());
}

#[test]
fn invalid_network_alias_entries() {
    let cases = [
        "10.0.0.1",
        "10.0.0.0/33",
        "256.0.0.0/8",
        "10.0.0.0/-1",
        "::/129",
        "abc/24",
        "10.0.0.0/24/8",
        "10.0.0.0 /24",
        "",
    ];
    for bad in cases {
        let cfg = cfg_with_aliases(vec![alias("N", AliasKind::Network, &[bad])]);
        let report = cfg.validate();
        assert_has_issue(&report, "aliases[0].content[0]", "invalid_alias_entry");
    }
}

#[test]
fn valid_port_alias_entries() {
    let cfg = cfg_with_aliases(vec![alias(
        "PORTS",
        AliasKind::Port,
        &["1", "80", "443", "65535", "8000:8010", "80:80", "1:65535"],
    )]);
    assert_valid(&cfg.validate());
}

#[test]
fn invalid_port_alias_entries() {
    let cases = [
        "0",
        "65536",
        "80:70",
        "0:10",
        "10:0",
        ":80",
        "80:",
        "80:90:100",
        "abc",
        "-1",
        "80 ",
        "80,443",
        "+80",
        "",
        "65535:65536",
        "1:2:3",
    ];
    for bad in cases {
        let cfg = cfg_with_aliases(vec![alias("P", AliasKind::Port, &[bad])]);
        let report = cfg.validate();
        assert_has_issue(&report, "aliases[0].content[0]", "invalid_alias_entry");
    }
}

#[test]
fn valid_url_alias_entries() {
    let cfg = cfg_with_aliases(vec![alias(
        "URLS",
        AliasKind::Url,
        &[
            "http://example.com/list.txt",
            "https://example.com:8443/path?q=1&x=2#frag",
            "https://example.org/a_b-c~d/e%20f",
        ],
    )]);
    assert_valid(&cfg.validate());
}

#[test]
fn invalid_url_alias_entries() {
    let too_long = format!("https://example.com/{}", "a".repeat(512));
    let cases = [
        "ftp://example.com/x".to_string(),
        "http://".to_string(),
        "https://".to_string(),
        "http://example.com/a b".to_string(),
        "http://example.com/\"x".to_string(),
        "http://example.com/'x'".to_string(),
        "http://example.com/<x>".to_string(),
        "http://example.com/\u{1}".to_string(),
        "http://example.com/\n".to_string(),
        "example.com/list".to_string(),
        too_long,
    ];
    for bad in cases {
        let cfg = cfg_with_aliases(vec![alias("U", AliasKind::Url, &[&bad])]);
        let report = cfg.validate();
        assert_has_issue(&report, "aliases[0].content[0]", "invalid_alias_entry");
    }
}

#[test]
fn url_alias_max_length_boundary() {
    let prefix = "https://example.com/";
    let exact = format!("{prefix}{}", "a".repeat(512 - prefix.len()));
    assert_eq!(exact.len(), 512);
    let cfg = cfg_with_aliases(vec![alias("U", AliasKind::Url, &[&exact])]);
    assert_valid(&cfg.validate());
}

#[test]
fn alias_name_boundaries_and_charset() {
    let one = "A";
    let max = format!("A{}", "b0_".repeat(10)); // 31 chars
    assert_eq!(max.len(), 31);
    let cfg = cfg_with_aliases(vec![
        alias(one, AliasKind::Host, &["192.0.2.1"]),
        alias(&max, AliasKind::Host, &["192.0.2.2"]),
    ]);
    assert_valid(&cfg.validate());

    let too_long = format!("A{}", "b".repeat(31)); // 32 chars
    for bad in ["", "1abc", "_abc", "a-bc", "a bc", &too_long, "ünicode"] {
        let cfg = cfg_with_aliases(vec![alias(bad, AliasKind::Host, &["192.0.2.1"])]);
        let report = cfg.validate();
        assert_has_issue(&report, "aliases[0].name", "invalid_alias_name");
    }
}

#[test]
fn alias_reserved_words_are_rejected() {
    let reserved = [
        "all",
        "any",
        "pass",
        "block",
        "match",
        "in",
        "out",
        "on",
        "proto",
        "from",
        "to",
        "port",
        "flags",
        "state",
        "keep",
        "quick",
        "log",
        "no-route",
        "self",
        "urpf-failed",
        "route",
        "rtable",
        "label",
        "nat",
        "rdr",
        "binat",
        "anchor",
        "table",
        // case-insensitive and (allowed chars only) extra keywords
        "Pass",
        "ANY",
        "Table",
        "in",
        "OUT",
        "tcp",
        "udp",
        "icmp",
        "set",
        "load",
        "scrub",
    ];
    for word in reserved {
        let cfg = cfg_with_aliases(vec![alias(word, AliasKind::Host, &["192.0.2.1"])]);
        let report = cfg.validate();
        if word.contains('-') {
            // no-route/urpf-failed fail the name regex before reserved check
            assert_has_issue(&report, "aliases[0].name", "invalid_alias_name");
        } else {
            assert_has_issue(&report, "aliases[0].name", "reserved_alias_name");
        }
    }
}

#[test]
fn alias_non_reserved_lookalikes_are_valid() {
    let cfg = cfg_with_aliases(vec![
        alias("passwd", AliasKind::Host, &["192.0.2.1"]),
        alias("anyone", AliasKind::Host, &["192.0.2.2"]),
        alias("tables", AliasKind::Host, &["192.0.2.3"]),
        alias("nat_rule", AliasKind::Host, &["192.0.2.4"]),
    ]);
    assert_valid(&cfg.validate());
}

#[test]
fn exact_duplicate_alias_name_is_rejected() {
    let cfg = cfg_with_aliases(vec![
        alias("DUP", AliasKind::Host, &["192.0.2.1"]),
        alias("DUP", AliasKind::Host, &["192.0.2.2"]),
    ]);
    let report = cfg.validate();
    assert_has_issue(&report, "aliases[1].name", "duplicate_alias_name");
}

#[test]
fn case_insensitive_duplicate_alias_name_is_rejected() {
    let cfg = cfg_with_aliases(vec![
        alias("Web", AliasKind::Host, &["192.0.2.1"]),
        alias("web", AliasKind::Host, &["192.0.2.2"]),
    ]);
    let report = cfg.validate();
    assert_has_issue(
        &report,
        "aliases[1].name",
        "duplicate_alias_name_case_insensitive",
    );
}

#[test]
fn enabled_alias_with_empty_content_is_rejected() {
    for kind in [
        AliasKind::Host,
        AliasKind::Network,
        AliasKind::Port,
        AliasKind::Url,
    ] {
        let cfg = cfg_with_aliases(vec![alias("EMPTY", kind, &[])]);
        let report = cfg.validate();
        assert_has_issue(&report, "aliases[0].content", "empty_alias_content");
    }
}

#[test]
fn disabled_alias_with_empty_content_is_allowed() {
    let mut a = alias("OFF", AliasKind::Host, &[]);
    a.enabled = false;
    let cfg = cfg_with_aliases(vec![a]);
    assert_valid(&cfg.validate());
}

#[test]
fn disabled_alias_with_bad_entry_is_still_rejected() {
    let mut a = alias("OFF", AliasKind::Host, &["not an ip"]);
    a.enabled = false;
    let cfg = cfg_with_aliases(vec![a]);
    assert_has_issue(
        &cfg.validate(),
        "aliases[0].content[0]",
        "invalid_alias_entry",
    );
}

#[test]
fn alias_description_constraints() {
    let mut a = alias("OK", AliasKind::Host, &["192.0.2.1"]);
    a.description = "x".repeat(257);
    let cfg = cfg_with_aliases(vec![a]);
    assert_has_issue(
        &cfg.validate(),
        "aliases[0].description",
        "description_too_long",
    );

    let mut b = alias("OK", AliasKind::Host, &["192.0.2.1"]);
    b.description = "line1\nline2".into();
    let cfg = cfg_with_aliases(vec![b]);
    assert_has_issue(
        &cfg.validate(),
        "aliases[0].description",
        "description_invalid_chars",
    );
}

#[test]
fn mixed_valid_alias_kinds_validate_together() {
    let cfg = cfg_with_aliases(vec![
        alias("LAN_NET", AliasKind::Network, &["10.10.0.0/16"]),
        alias("WEB_PORTS", AliasKind::Port, &["80", "443", "8000:8010"]),
        alias("BLOCKLIST", AliasKind::Url, &["https://example.com/bl.txt"]),
        alias("GATEWAY", AliasKind::Host, &["10.10.0.1"]),
    ]);
    assert_valid(&cfg.validate());
}

// ---------------------------------------------------------------------------
// Schedules
// ---------------------------------------------------------------------------

#[test]
fn valid_schedule_passes() {
    let cfg = cfg_with_schedules(vec![schedule(
        "work_hours",
        vec![Weekday::Mon, Weekday::Tue, Weekday::Fri],
        "08:00",
        "17:30",
    )]);
    assert_valid(&cfg.validate());
}

#[test]
fn schedule_name_boundaries_and_charset() {
    let max = format!("A{}", "b".repeat(31)); // 32 chars
    let cfg = cfg_with_schedules(vec![
        schedule("A", vec![Weekday::Mon], "00:00", "01:00"),
        schedule(&max, vec![Weekday::Sun], "23:00", "23:59"),
    ]);
    assert_valid(&cfg.validate());

    let too_long = format!("A{}", "b".repeat(32)); // 33 chars
    for bad in ["", "1day", "work-hours", "work hours", &too_long, "_day"] {
        let cfg = cfg_with_schedules(vec![schedule(bad, vec![Weekday::Mon], "08:00", "09:00")]);
        let report = cfg.validate();
        assert_has_issue(&report, "schedules[0].name", "invalid_schedule_name");
    }
}

#[test]
fn schedule_days_must_not_be_empty() {
    let cfg = cfg_with_schedules(vec![schedule("s", vec![], "08:00", "09:00")]);
    assert_has_issue(&cfg.validate(), "schedules[0].days", "empty_schedule_days");
}

#[test]
fn schedule_days_must_be_unique() {
    let cfg = cfg_with_schedules(vec![schedule(
        "s",
        vec![Weekday::Mon, Weekday::Wed, Weekday::Mon],
        "08:00",
        "09:00",
    )]);
    assert_has_issue(
        &cfg.validate(),
        "schedules[0].days",
        "duplicate_schedule_day",
    );
}

#[test]
fn schedule_invalid_time_formats() {
    for bad in [
        "8:00", "24:00", "23:60", "0800", "08:0", "ab:cd", "", "08-00", "08:00:00", " 8:00",
    ] {
        let cfg = cfg_with_schedules(vec![schedule("s", vec![Weekday::Mon], bad, "17:00")]);
        assert_has_issue(&cfg.validate(), "schedules[0].start_time", "invalid_time");
    }
    for bad in ["9:00", "24:00", "12:60", "noon"] {
        let cfg = cfg_with_schedules(vec![schedule("s", vec![Weekday::Mon], "08:00", bad)]);
        assert_has_issue(&cfg.validate(), "schedules[0].end_time", "invalid_time");
    }
}

#[test]
fn schedule_start_must_be_before_end() {
    let cfg = cfg_with_schedules(vec![schedule("same", vec![Weekday::Mon], "08:00", "08:00")]);
    assert_has_issue(
        &cfg.validate(),
        "schedules[0].start_time",
        "invalid_time_range",
    );

    let cfg = cfg_with_schedules(vec![schedule(
        "overnight",
        vec![Weekday::Mon],
        "22:00",
        "06:00",
    )]);
    assert_has_issue(
        &cfg.validate(),
        "schedules[0].start_time",
        "invalid_time_range",
    );
}

#[test]
fn schedule_boundary_times_are_valid() {
    let cfg = cfg_with_schedules(vec![
        schedule("morning", vec![Weekday::Mon], "00:00", "00:01"),
        schedule("night", vec![Weekday::Tue], "23:58", "23:59"),
        schedule("all_minutes", vec![Weekday::Sun], "00:00", "23:59"),
    ]);
    assert_valid(&cfg.validate());
}

#[test]
fn duplicate_schedule_names_and_ids_are_rejected() {
    let mut a = schedule("work", vec![Weekday::Mon], "08:00", "17:00");
    a.id = Id::parse("sched-1").unwrap();
    let mut b = schedule("work", vec![Weekday::Tue], "09:00", "18:00");
    b.id = Id::parse("sched-1").unwrap();
    let cfg = cfg_with_schedules(vec![a, b]);
    let report = cfg.validate();
    assert_has_issue(&report, "schedules[1].name", "duplicate_schedule_name");
    assert_has_issue(&report, "schedules[1].id", "duplicate_id");
}

#[test]
fn schedule_description_constraints() {
    let mut s = schedule("work", vec![Weekday::Mon], "08:00", "17:00");
    s.description = "y".repeat(257);
    let cfg = cfg_with_schedules(vec![s]);
    assert_has_issue(
        &cfg.validate(),
        "schedules[0].description",
        "description_too_long",
    );

    let mut s = schedule("work", vec![Weekday::Mon], "08:00", "17:00");
    s.description = "tab\there".into();
    let cfg = cfg_with_schedules(vec![s]);
    assert_has_issue(
        &cfg.validate(),
        "schedules[0].description",
        "description_invalid_chars",
    );
}

#[test]
fn schedule_is_active_boundaries() {
    let s = schedule("work", vec![Weekday::Mon, Weekday::Wed], "08:30", "17:00");
    let eight_thirty = 8 * 60 + 30;
    let five_pm = 17 * 60;
    assert!(!s.is_active(Weekday::Mon, eight_thirty - 1));
    assert!(s.is_active(Weekday::Mon, eight_thirty));
    assert!(s.is_active(Weekday::Mon, eight_thirty + 1));
    assert!(s.is_active(Weekday::Mon, five_pm - 1));
    assert!(!s.is_active(Weekday::Mon, five_pm));
    assert!(!s.is_active(Weekday::Tue, eight_thirty));
    assert!(s.is_active(Weekday::Wed, 12 * 60));
    assert!(!s.is_active(Weekday::Thu, 12 * 60));
    assert!(!s.is_active(Weekday::Mon, 1439));
    assert!(!s.is_active(Weekday::Mon, 1440));
    assert!(!s.is_active(Weekday::Mon, u32::MAX));
}

#[test]
fn schedule_is_active_invalid_definition_is_false() {
    let bad_time = schedule("bad", vec![Weekday::Mon], "99:99", "17:00");
    assert!(!bad_time.is_active(Weekday::Mon, 12 * 60));
    let empty = schedule("empty", vec![], "08:00", "17:00");
    assert!(!empty.is_active(Weekday::Mon, 12 * 60));
}

#[test]
fn schedule_is_active_midnight_boundary() {
    let s = schedule("all_day", vec![Weekday::Sun], "00:00", "23:59");
    assert!(s.is_active(Weekday::Sun, 0));
    assert!(s.is_active(Weekday::Sun, 1438));
    assert!(!s.is_active(Weekday::Sun, 1439));
}

#[test]
fn validation_report_combines_alias_schedule_and_rule_issues() {
    let cfg = FirewallConfig {
        aliases: vec![alias("1bad", AliasKind::Host, &["192.0.2.1"])],
        schedules: vec![schedule("s", vec![Weekday::Mon], "12:00", "08:00")],
        rules: vec![FilterRule {
            interface: "BAD IFACE".into(),
            ..FilterRule::default()
        }],
        ..FirewallConfig::default()
    };
    let report = cfg.validate();
    assert_has_issue(&report, "aliases[0].name", "invalid_alias_name");
    assert_has_issue(&report, "schedules[0].start_time", "invalid_time_range");
    assert_has_issue(&report, "rules[0].interface", "invalid_interface");
    assert!(report.error_count() >= 3);
}
