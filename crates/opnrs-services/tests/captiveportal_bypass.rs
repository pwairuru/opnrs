use opnrs_core::{Id, Severity};
use opnrs_services::captiveportal::{
    bypass_entry_active, render_captive_portal_anchor, render_captive_portal_anchor_at, BypassKind,
    CaptivePortalConfig, PortalBypassEntry, CAPTIVE_BYPASS_TABLE, CAPTIVE_TABLE,
};

fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}

fn entry(id_s: &str, kind: BypassKind, value: &str) -> PortalBypassEntry {
    PortalBypassEntry {
        id: id(id_s),
        kind,
        value: value.to_string(),
        description: String::new(),
        enabled: true,
        expires_at: None,
        bandwidth_kbit: None,
    }
}

fn base_config() -> CaptivePortalConfig {
    CaptivePortalConfig {
        enabled: true,
        interfaces: vec!["em0".to_string()],
        portal_port: 8088,
        ..CaptivePortalConfig::default()
    }
}

fn config_with(entry: PortalBypassEntry) -> CaptivePortalConfig {
    let mut cfg = base_config();
    cfg.bypass_entries = vec![entry];
    cfg
}

fn error_codes(cfg: &CaptivePortalConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|issue| issue.severity == Severity::Error)
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect()
}

fn has_error(cfg: &CaptivePortalConfig, path: &str, code: &str) -> bool {
    error_codes(cfg)
        .iter()
        .any(|(issue_path, issue_code)| issue_path == path && issue_code == code)
}

#[test]
fn empty_bypass_entries_keep_anchor_unchanged() {
    assert_eq!(CAPTIVE_BYPASS_TABLE, "opnrs_cp_bypass");

    let empty = CaptivePortalConfig::default();
    assert_eq!(
        render_captive_portal_anchor(&empty),
        "# Managed by opnrs - do not edit\n"
    );

    let cfg = base_config();
    let expected = "\
# Managed by opnrs - do not edit
pass in quick on em0 proto { tcp udp } from any to any port 53
pass in quick on em0 proto udp from any to any port { 67 68 }
pass in quick on em0 proto tcp from any to any port 8088
pass in quick on em0 proto tcp from any to any port 80 rdr-to (em0) port 8088
pass in quick on em0 from <opnrs_cp_authed> to any keep state
block in quick on em0 all label \"opnrs-captive-portal\"
";
    assert_eq!(render_captive_portal_anchor(&cfg), expected);
    assert_eq!(render_captive_portal_anchor_at(&cfg, None), expected);
    assert!(!expected.contains(CAPTIVE_BYPASS_TABLE));
    assert!(cfg.bypass_entries.is_empty());
}

#[test]
fn bypass_rules_render_before_portal_redirect_for_each_interface() {
    let mut cfg = base_config();
    cfg.interfaces = vec!["em0".to_string(), "em1".to_string()];
    cfg.allowed_hosts = vec!["192.0.2.10".to_string()];
    cfg.bypass_entries = vec![
        entry("b1", BypassKind::Mac, "AA:BB:CC:DD:EE:01"),
        entry("b2", BypassKind::Mac, "aa-bb-cc-dd-ee-02"),
        entry("b3", BypassKind::Ipv4, "192.168.10.5"),
        entry("b4", BypassKind::Ipv6, "2001:0db8::0001"),
        entry("b5", BypassKind::Subnet, "10.20.0.0/24"),
        entry("b6", BypassKind::Subnet, "2001:db8:abcd::1/64"),
    ];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    let out = render_captive_portal_anchor_at(&cfg, Some(1_000));
    let rdr_index = out.find("rdr-to").unwrap();
    for needle in [
        "pass in quick on em0 from <opnrs_cp_bypass> to any keep state",
        "pass in quick on em0 inet from 192.168.10.5 to any keep state",
        "pass in quick on em0 inet6 from 2001:db8::1 to any keep state",
        "pass in quick on em0 inet from 10.20.0.0/24 to any keep state",
        "pass in quick on em0 inet6 from 2001:db8:abcd::/64 to any keep state",
    ] {
        let index = out
            .find(needle)
            .unwrap_or_else(|| panic!("missing {needle:?} in:\n{out}"));
        assert!(index < rdr_index, "{needle:?} must precede rdr-to:\n{out}");
    }

    // Two MAC entries share one table pass rule per interface.
    assert_eq!(
        out.matches("from <opnrs_cp_bypass> to any keep state")
            .count(),
        cfg.interfaces.len()
    );
    assert!(!out.contains("AA:BB:CC:DD:EE:01"));
    assert!(!out.contains("aa-bb-cc-dd-ee-02"));

    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "# Managed by opnrs - do not edit");
    assert_eq!(
        lines[1],
        "pass in quick on em0 from <opnrs_cp_bypass> to any keep state"
    );
    assert_eq!(
        lines[2],
        "pass in quick on em0 inet from 192.168.10.5 to any keep state"
    );
    assert_eq!(
        lines[3],
        "pass in quick on em0 inet6 from 2001:db8::1 to any keep state"
    );
    assert_eq!(
        lines[4],
        "pass in quick on em0 inet from 10.20.0.0/24 to any keep state"
    );
    assert_eq!(
        lines[5],
        "pass in quick on em0 inet6 from 2001:db8:abcd::/64 to any keep state"
    );
    assert_eq!(
        lines[6],
        "pass in quick on em0 proto { tcp udp } from any to any port 53"
    );

    let em1_bypass = out
        .find("pass in quick on em1 from <opnrs_cp_bypass> to any keep state")
        .unwrap();
    let em1_dns = out
        .find("pass in quick on em1 proto { tcp udp } from any to any port 53")
        .unwrap();
    let em1_rdr = out
        .find("pass in quick on em1 proto tcp from any to any port 80 rdr-to (em1)")
        .unwrap();
    assert!(em1_bypass < em1_dns);
    assert!(em1_dns < em1_rdr);
    assert!(out.contains(&format!(
        "pass in quick on em1 from <{CAPTIVE_TABLE}> to any keep state"
    )));
}

#[test]
fn disabled_and_expired_bypass_entries_are_skipped() {
    let now = 1_000_000u64;
    let mut cfg = base_config();
    cfg.bypass_entries = vec![
        entry("b1", BypassKind::Ipv4, "192.0.2.1"),
        entry("b2", BypassKind::Ipv4, "192.0.2.2"),
        entry("b3", BypassKind::Ipv4, "192.0.2.3"),
        entry("b4", BypassKind::Ipv4, "192.0.2.4"),
        entry("b5", BypassKind::Ipv4, "192.0.2.5"),
    ];
    cfg.bypass_entries[1].enabled = false;
    cfg.bypass_entries[2].expires_at = Some(now);
    cfg.bypass_entries[3].expires_at = Some(now + 1);
    cfg.bypass_entries[4].expires_at = Some(now - 1);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    assert!(bypass_entry_active(&cfg.bypass_entries[0], now));
    assert!(!bypass_entry_active(&cfg.bypass_entries[1], now));
    assert!(!bypass_entry_active(&cfg.bypass_entries[2], now));
    assert!(bypass_entry_active(&cfg.bypass_entries[3], now));
    assert!(!bypass_entry_active(&cfg.bypass_entries[4], now));

    let out = render_captive_portal_anchor_at(&cfg, Some(now));
    assert!(out.contains("pass in quick on em0 inet from 192.0.2.1 to any keep state"));
    assert!(!out.contains("192.0.2.2"));
    assert!(!out.contains("192.0.2.3"));
    assert!(out.contains("pass in quick on em0 inet from 192.0.2.4 to any keep state"));
    assert!(!out.contains("192.0.2.5"));

    // None ignores expiry timestamps but still skips disabled entries.
    let out = render_captive_portal_anchor_at(&cfg, None);
    assert!(out.contains("192.0.2.1"));
    assert!(!out.contains("192.0.2.2"));
    assert!(out.contains("192.0.2.3"));
    assert!(out.contains("192.0.2.4"));
    assert!(out.contains("192.0.2.5"));

    let mut mac = base_config();
    mac.bypass_entries = vec![entry("m1", BypassKind::Mac, "02:00:00:00:00:01")];
    mac.bypass_entries[0].enabled = false;
    assert!(!render_captive_portal_anchor_at(&mac, None).contains(CAPTIVE_BYPASS_TABLE));
    mac.bypass_entries[0].enabled = true;
    mac.bypass_entries[0].expires_at = Some(now);
    assert!(!render_captive_portal_anchor_at(&mac, Some(now)).contains(CAPTIVE_BYPASS_TABLE));
    assert!(render_captive_portal_anchor_at(&mac, None).contains(CAPTIVE_BYPASS_TABLE));
}

#[test]
fn bypass_value_validation_rejects_bad_entries() {
    for good in [
        "AA:BB:CC:DD:EE:01",
        "aa-bb-cc-dd-ee-02",
        "02:00:00:00:00:03",
    ] {
        let cfg = config_with(entry("b1", BypassKind::Mac, good));
        assert!(
            cfg.validate().is_valid(),
            "expected valid MAC {good}: {:?}",
            cfg.validate()
        );
    }
    for bad in [
        "",
        "not-a-mac",
        "aa:bb:cc:dd:ee",
        "aa:bb:cc:dd:ee:ff:00",
        "aa:bb-cc:dd:ee:ff",
        "01:00:5e:00:00:01",
        "ff:ff:ff:ff:ff:ff",
        "00:00:00:00:00:00",
    ] {
        let cfg = config_with(entry("b1", BypassKind::Mac, bad));
        assert!(
            has_error(&cfg, "bypass_entries[0].value", "invalid_bypass_value"),
            "expected invalid_bypass_value for MAC {bad:?}: {:?}",
            error_codes(&cfg)
        );
    }

    for good in ["192.168.1.10", "127.0.0.1", "10.0.0.1"] {
        let cfg = config_with(entry("b1", BypassKind::Ipv4, good));
        assert!(cfg.validate().is_valid(), "expected valid IPv4 {good}");
    }
    for bad in [
        "",
        "not-an-ip",
        "192.168.1.1/24",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "2001:db8::1",
    ] {
        let cfg = config_with(entry("b1", BypassKind::Ipv4, bad));
        assert!(
            has_error(&cfg, "bypass_entries[0].value", "invalid_bypass_value"),
            "expected invalid_bypass_value for IPv4 {bad:?}: {:?}",
            error_codes(&cfg)
        );
    }

    for good in ["2001:db8::1", "fe80::1"] {
        let cfg = config_with(entry("b1", BypassKind::Ipv6, good));
        assert!(cfg.validate().is_valid(), "expected valid IPv6 {good}");
    }
    for bad in ["", "not-an-ip", "::", "ff02::1", "192.168.1.10"] {
        let cfg = config_with(entry("b1", BypassKind::Ipv6, bad));
        assert!(
            has_error(&cfg, "bypass_entries[0].value", "invalid_bypass_value"),
            "expected invalid_bypass_value for IPv6 {bad:?}: {:?}",
            error_codes(&cfg)
        );
    }

    for good in ["192.168.1.0/24", "10.0.0.1/8", "2001:db8::/64"] {
        let cfg = config_with(entry("b1", BypassKind::Subnet, good));
        assert!(cfg.validate().is_valid(), "expected valid subnet {good}");
    }
    for bad in [
        "",
        "192.168.1.1",
        "10.0.0.0/33",
        "10.0.0.0/255.255.255.0",
        "0.0.0.0/0",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::/0",
        "ff00::/8",
    ] {
        let cfg = config_with(entry("b1", BypassKind::Subnet, bad));
        assert!(
            has_error(&cfg, "bypass_entries[0].value", "invalid_bypass_value"),
            "expected invalid_bypass_value for subnet {bad:?}: {:?}",
            error_codes(&cfg)
        );
    }
}

#[test]
fn bypass_duplicates_use_normalized_values() {
    let mut cfg = base_config();
    cfg.bypass_entries = vec![
        entry("b1", BypassKind::Mac, "AA:BB:CC:DD:EE:01"),
        entry("b2", BypassKind::Mac, "aa-bb-cc-dd-ee-01"),
    ];
    assert!(has_error(
        &cfg,
        "bypass_entries[1].value",
        "duplicate_bypass_entry"
    ));

    let mut cfg = base_config();
    cfg.bypass_entries = vec![
        entry("b1", BypassKind::Ipv4, "192.168.1.5"),
        entry("b2", BypassKind::Ipv4, "192.168.1.5"),
    ];
    assert!(has_error(
        &cfg,
        "bypass_entries[1].value",
        "duplicate_bypass_entry"
    ));

    let mut cfg = base_config();
    cfg.bypass_entries = vec![
        entry("b1", BypassKind::Ipv6, "2001:0db8::1"),
        entry("b2", BypassKind::Ipv6, "2001:db8::1"),
    ];
    assert!(has_error(
        &cfg,
        "bypass_entries[1].value",
        "duplicate_bypass_entry"
    ));

    let mut cfg = base_config();
    cfg.bypass_entries = vec![
        entry("b1", BypassKind::Subnet, "10.0.0.0/24"),
        entry("b2", BypassKind::Subnet, "10.0.0.1/24"),
    ];
    assert!(has_error(
        &cfg,
        "bypass_entries[1].value",
        "duplicate_bypass_entry"
    ));

    // The same text in different kinds is not a duplicate.
    let mut cfg = base_config();
    cfg.bypass_entries = vec![
        entry("b1", BypassKind::Ipv4, "192.0.2.1"),
        entry("b2", BypassKind::Subnet, "192.0.2.1/32"),
    ];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());
}

#[test]
fn bypass_metadata_id_and_size_validation() {
    let mut cfg = config_with(entry("b1", BypassKind::Ipv4, "192.0.2.1"));
    cfg.bypass_entries[0].description = "x".repeat(129);
    assert!(has_error(
        &cfg,
        "bypass_entries[0].description",
        "invalid_description"
    ));
    cfg.bypass_entries[0].description = "laptop".to_string();
    assert!(cfg.validate().is_valid());

    for bad in [0u32, 10_000_001] {
        let mut cfg = config_with(entry("b1", BypassKind::Ipv4, "192.0.2.1"));
        cfg.bypass_entries[0].bandwidth_kbit = Some(bad);
        assert!(
            has_error(
                &cfg,
                "bypass_entries[0].bandwidth_kbit",
                "invalid_bandwidth"
            ),
            "expected invalid_bandwidth for {bad}: {:?}",
            error_codes(&cfg)
        );
    }
    for good in [1u32, 10_000_000] {
        let mut cfg = config_with(entry("b1", BypassKind::Ipv4, "192.0.2.1"));
        cfg.bypass_entries[0].bandwidth_kbit = Some(good);
        assert!(cfg.validate().is_valid(), "expected valid bandwidth {good}");
    }

    let mut cfg = config_with(entry("b1", BypassKind::Ipv4, "192.0.2.1"));
    cfg.bypass_entries[0].expires_at = Some(0);
    assert!(has_error(
        &cfg,
        "bypass_entries[0].expires_at",
        "invalid_expiry"
    ));
    // Past timestamps are still valid configuration; they simply render inactive.
    cfg.bypass_entries[0].expires_at = Some(1);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    let mut cfg = base_config();
    cfg.bypass_entries = vec![
        entry("same", BypassKind::Ipv4, "192.0.2.1"),
        entry("same", BypassKind::Ipv4, "192.0.2.2"),
    ];
    assert!(has_error(&cfg, "bypass_entries[1].id", "duplicate_id"));

    let mut cfg = base_config();
    for i in 0..1024u32 {
        let mut item = entry(
            &format!("b{i}"),
            BypassKind::Ipv4,
            &std::net::Ipv4Addr::from(0x0a00_0000u32 + i).to_string(),
        );
        item.bandwidth_kbit = Some(1000);
        cfg.bypass_entries.push(item);
    }
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());
    cfg.bypass_entries
        .push(entry("b1024", BypassKind::Ipv4, "10.0.4.0"));
    assert!(has_error(&cfg, "bypass_entries", "too_many_bypass_entries"));
}

#[test]
fn bypass_entries_serde_roundtrip_and_kind_helpers() {
    assert_eq!(BypassKind::Mac.as_str(), "mac");
    assert_eq!(BypassKind::Ipv4.as_str(), "ipv4");
    assert_eq!(BypassKind::Ipv6.as_str(), "ipv6");
    assert_eq!(BypassKind::Subnet.as_str(), "subnet");
    assert_eq!(BypassKind::parse("MAC"), Some(BypassKind::Mac));
    assert_eq!(BypassKind::parse(" ipv4 "), Some(BypassKind::Ipv4));
    assert_eq!(BypassKind::parse("IPv6"), Some(BypassKind::Ipv6));
    assert_eq!(BypassKind::parse("subnet"), Some(BypassKind::Subnet));
    assert_eq!(BypassKind::parse("hostname"), None);
    assert_eq!(
        serde_json::to_string(&BypassKind::Ipv4).unwrap(),
        "\"ipv4\""
    );

    let parsed: CaptivePortalConfig = toml::from_str(
        r#"
[[bypass_entries]]
kind = "mac"
value = "aa:bb:cc:dd:ee:01"
"#,
    )
    .unwrap();
    assert_eq!(parsed.bypass_entries.len(), 1);
    let item = &parsed.bypass_entries[0];
    assert_eq!(item.kind, BypassKind::Mac);
    assert_eq!(item.description, "");
    assert!(item.enabled);
    assert_eq!(item.expires_at, None);
    assert_eq!(item.bandwidth_kbit, None);
    assert!(Id::parse(item.id.as_str()).is_ok());
    assert!(
        parsed.validate().is_valid(),
        "{:?}",
        parsed.validate().issues()
    );

    let mut cfg = base_config();
    cfg.bypass_entries = vec![
        PortalBypassEntry {
            id: id("b1"),
            kind: BypassKind::Mac,
            value: "AA:BB:CC:DD:EE:01".to_string(),
            description: "office laptop".to_string(),
            enabled: true,
            expires_at: Some(1_900_000_000),
            bandwidth_kbit: Some(2048),
        },
        PortalBypassEntry {
            id: id("b2"),
            kind: BypassKind::Ipv4,
            value: "192.168.10.5".to_string(),
            description: "printer".to_string(),
            enabled: true,
            expires_at: None,
            bandwidth_kbit: Some(512),
        },
        PortalBypassEntry {
            id: id("b3"),
            kind: BypassKind::Ipv6,
            value: "2001:db8::1".to_string(),
            description: "nas".to_string(),
            enabled: false,
            expires_at: Some(2_000_000_000),
            bandwidth_kbit: None,
        },
        PortalBypassEntry {
            id: id("b4"),
            kind: BypassKind::Subnet,
            value: "10.20.0.0/24".to_string(),
            description: "trusted vlan".to_string(),
            enabled: true,
            expires_at: Some(2_000_000_000),
            bandwidth_kbit: None,
        },
    ];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    let toml_text = toml::to_string(&cfg).unwrap();
    let back: CaptivePortalConfig = toml::from_str(&toml_text).unwrap();
    assert_eq!(back, cfg);
    assert_eq!(back.bypass_entries[0].bandwidth_kbit, Some(2048));
    assert_eq!(back.bypass_entries[0].expires_at, Some(1_900_000_000));

    let json = serde_json::to_string(&cfg).unwrap();
    assert!(json.contains("\"kind\":\"mac\""));
    assert!(json.contains("\"bandwidth_kbit\":2048"));
    let back: CaptivePortalConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);

    // bandwidth_kbit is advisory metadata and is not emitted as PF syntax.
    let out = render_captive_portal_anchor_at(&cfg, Some(1_000_000_000));
    assert!(out.contains("pass in quick on em0 from <opnrs_cp_bypass> to any keep state"));
    assert!(out.contains("pass in quick on em0 inet from 192.168.10.5 to any keep state"));
    assert!(out.contains("pass in quick on em0 inet from 10.20.0.0/24 to any keep state"));
    assert!(!out.contains("2001:db8::1"));
    assert!(!out.contains("2048"));
    assert!(!out.contains("512"));
    assert!(!out.contains("bandwidth"));
}
