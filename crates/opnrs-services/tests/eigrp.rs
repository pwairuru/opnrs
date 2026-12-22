use opnrs_core::Severity;
use opnrs_services::eigrp::{render_eigrpd_conf, EigrpConfig};
use std::net::Ipv4Addr;

fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn valid_config() -> EigrpConfig {
    EigrpConfig {
        enabled: true,
        router_id: Some(v4("10.0.0.1")),
        ipv4_asn: Some(65001),
        ipv4_interfaces: vec!["em0".to_string()],
        ipv4_redistribute_connected: true,
        ipv6_asn: Some(65001),
        ipv6_interfaces: vec!["em0".to_string()],
        ipv6_redistribute_connected: false,
        rdomain: None,
    }
}

fn ipv4_only() -> EigrpConfig {
    EigrpConfig {
        enabled: true,
        router_id: Some(v4("10.0.0.1")),
        ipv4_asn: Some(65001),
        ipv4_interfaces: vec!["em0".to_string()],
        ipv4_redistribute_connected: false,
        ipv6_asn: None,
        ipv6_interfaces: vec![],
        ipv6_redistribute_connected: false,
        rdomain: None,
    }
}

fn codes(cfg: &EigrpConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &EigrpConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: EigrpConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert_eq!(cfg.router_id, None);
    assert_eq!(cfg.ipv4_asn, None);
    assert!(cfg.ipv4_interfaces.is_empty());
    assert!(!cfg.ipv4_redistribute_connected);
    assert_eq!(cfg.ipv6_asn, None);
    assert!(cfg.ipv6_interfaces.is_empty());
    assert!(!cfg.ipv6_redistribute_connected);
    assert_eq!(cfg, EigrpConfig::default());
    assert!(cfg.validate().is_valid());
    assert!(cfg.validate().issues().is_empty());

    let cfg: EigrpConfig = toml::from_str(
        r#"
enabled = true
router_id = "10.0.0.1"
ipv4_asn = 65001
ipv4_interfaces = ["em0"]
"#,
    )
    .unwrap();
    assert!(!cfg.ipv4_redistribute_connected);
    assert_eq!(cfg.ipv6_asn, None);
    assert!(cfg.ipv6_interfaces.is_empty());
    assert!(!cfg.ipv6_redistribute_connected);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn toml_and_json_roundtrip() {
    let cfg = valid_config();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let text = toml::to_string(&cfg).unwrap();
    let back: EigrpConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: EigrpConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn valid_config_is_clean() {
    let report = valid_config().validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report.issues().is_empty());
}

#[test]
fn router_id_rules() {
    let mut cfg = ipv4_only();
    cfg.router_id = None;
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
    cfg.router_id = Some(Ipv4Addr::LOCALHOST);
    assert!(cfg.validate().is_valid());

    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let mut cfg = ipv4_only();
        cfg.router_id = Some(v4(bad));
        assert!(
            has(&cfg, "router_id", "invalid_router_id"),
            "expected invalid_router_id for {bad}"
        );
        cfg.enabled = false;
        assert!(has(&cfg, "router_id", "invalid_router_id"));
    }
}

#[test]
fn asn_bounds() {
    let mut cfg = ipv4_only();
    cfg.ipv4_asn = Some(1);
    assert!(cfg.validate().is_valid());
    cfg.ipv4_asn = Some(65535);
    assert!(cfg.validate().is_valid());

    for bad in [0, 65536, u32::MAX] {
        let mut cfg = ipv4_only();
        cfg.ipv4_asn = Some(bad);
        assert!(
            has(&cfg, "ipv4_asn", "invalid_asn"),
            "expected invalid IPv4 ASN {bad}"
        );
        cfg.enabled = false;
        assert!(has(&cfg, "ipv4_asn", "invalid_asn"));
    }

    let mut cfg = ipv4_only();
    cfg.ipv6_asn = Some(0);
    cfg.ipv6_interfaces = vec!["em0".to_string()];
    assert!(has(&cfg, "ipv6_asn", "invalid_asn"));
    cfg.ipv6_asn = Some(65536);
    assert!(has(&cfg, "ipv6_asn", "invalid_asn"));
    cfg.ipv6_asn = Some(65535);
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn asn_interface_consistency() {
    let mut cfg = ipv4_only();
    cfg.ipv4_interfaces.clear();
    assert!(has(&cfg, "ipv4_interfaces", "interfaces_required"));

    let mut cfg = ipv4_only();
    cfg.ipv4_asn = None;
    assert!(has(&cfg, "ipv4_asn", "asn_required"));

    let mut cfg = ipv4_only();
    cfg.ipv6_asn = Some(65002);
    assert!(has(&cfg, "ipv6_interfaces", "interfaces_required"));
    cfg.ipv6_interfaces = vec!["em1".to_string()];
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    let mut cfg = ipv4_only();
    cfg.ipv6_interfaces = vec!["em1".to_string()];
    assert!(has(&cfg, "ipv6_asn", "asn_required"));

    // Structural errors still reported when disabled.
    let mut cfg = ipv4_only();
    cfg.enabled = false;
    cfg.ipv6_interfaces = vec!["em1".to_string()];
    assert!(has(&cfg, "ipv6_asn", "asn_required"));
}

#[test]
fn enabled_requires_complete_address_family() {
    let mut cfg = EigrpConfig {
        enabled: true,
        ..EigrpConfig::default()
    };
    assert!(has(&cfg, "address_families", "address_family_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());

    // ASN alone or interfaces alone are not complete.
    let cfg = EigrpConfig {
        enabled: true,
        ipv4_asn: Some(65001),
        ..EigrpConfig::default()
    };
    assert!(has(&cfg, "ipv4_interfaces", "interfaces_required"));
    assert!(has(&cfg, "address_families", "address_family_required"));

    let cfg = EigrpConfig {
        enabled: true,
        ipv6_interfaces: vec!["em0".to_string()],
        ..EigrpConfig::default()
    };
    assert!(has(&cfg, "ipv6_asn", "asn_required"));
    assert!(has(&cfg, "address_families", "address_family_required"));

    // Either family alone is sufficient.
    let cfg = ipv4_only();
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    let cfg = EigrpConfig {
        enabled: true,
        ipv6_asn: Some(65001),
        ipv6_interfaces: vec!["em0".to_string()],
        ..EigrpConfig::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn interface_names_and_uniqueness() {
    for bad in [
        "",
        "EM0",
        "em-0",
        "em0.10",
        "0em",
        "a234567890123456",
        "em0\n}",
    ] {
        let mut cfg = valid_config();
        cfg.ipv4_interfaces[0] = bad.to_string();
        assert!(
            has(&cfg, "ipv4_interfaces[0]", "invalid_ifname"),
            "expected invalid IPv4 ifname for {bad:?}"
        );
        let mut cfg = valid_config();
        cfg.ipv6_interfaces[0] = bad.to_string();
        assert!(
            has(&cfg, "ipv6_interfaces[0]", "invalid_ifname"),
            "expected invalid IPv6 ifname for {bad:?}"
        );
    }

    let mut cfg = valid_config();
    cfg.ipv4_interfaces.push("em0".to_string());
    assert!(has(&cfg, "ipv4_interfaces[1]", "duplicate_interface"));

    let mut cfg = valid_config();
    cfg.ipv6_interfaces.push("em0".to_string());
    assert!(has(&cfg, "ipv6_interfaces[1]", "duplicate_interface"));

    // Same interface name in both families is allowed.
    let mut cfg = valid_config();
    cfg.ipv4_interfaces = vec!["em0".to_string()];
    cfg.ipv6_interfaces = vec!["em0".to_string()];
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    // Structural checks still run when disabled.
    let mut cfg = valid_config();
    cfg.enabled = false;
    cfg.ipv4_interfaces.push("BAD IF".to_string());
    assert!(has(&cfg, "ipv4_interfaces[1]", "invalid_ifname"));
}

#[test]
fn has_family_helpers() {
    let cfg = EigrpConfig::default();
    assert!(!cfg.has_ipv4());
    assert!(!cfg.has_ipv6());

    let cfg = EigrpConfig {
        ipv4_asn: Some(65001),
        ..EigrpConfig::default()
    };
    assert!(!cfg.has_ipv4());
    assert!(!cfg.has_ipv6());

    let cfg = EigrpConfig {
        ipv4_interfaces: vec!["em0".to_string()],
        ipv6_asn: Some(65001),
        ..EigrpConfig::default()
    };
    assert!(!cfg.has_ipv4());
    assert!(!cfg.has_ipv6());

    let cfg = ipv4_only();
    assert!(cfg.has_ipv4());
    assert!(!cfg.has_ipv6());

    let cfg = valid_config();
    assert!(cfg.has_ipv4());
    assert!(cfg.has_ipv6());

    let cfg = EigrpConfig {
        ipv6_asn: Some(65001),
        ipv6_interfaces: vec!["em0".to_string()],
        ..EigrpConfig::default()
    };
    assert!(!cfg.has_ipv4());
    assert!(cfg.has_ipv6());
}

#[test]
fn render_sample_exact() {
    let cfg = valid_config();
    let expected = "\
# Managed by opnrs - do not edit
router-id 10.0.0.1
address-family ipv4 {
    autonomous-system 65001 {
        interface em0
        redistribute connected
    }
}
address-family ipv6 {
    autonomous-system 65001 {
        interface em0
    }
}
";
    assert_eq!(cfg.render_eigrpd_conf(), expected);
    assert_eq!(render_eigrpd_conf(&cfg), expected);
}

#[test]
fn render_flags_families_and_router_id_optional() {
    let cfg = ipv4_only();
    let expected = "\
# Managed by opnrs - do not edit
router-id 10.0.0.1
address-family ipv4 {
    autonomous-system 65001 {
        interface em0
    }
}
";
    assert_eq!(render_eigrpd_conf(&cfg), expected);

    let cfg = EigrpConfig {
        enabled: true,
        router_id: None,
        ipv4_asn: None,
        ipv4_interfaces: vec![],
        ipv4_redistribute_connected: false,
        ipv6_asn: Some(65002),
        ipv6_interfaces: vec!["em1".to_string(), "em2".to_string()],
        ipv6_redistribute_connected: true,
        rdomain: None,
    };
    let expected = "\
# Managed by opnrs - do not edit
address-family ipv6 {
    autonomous-system 65002 {
        interface em1
        interface em2
        redistribute connected
    }
}
";
    assert_eq!(render_eigrpd_conf(&cfg), expected);

    let cfg = EigrpConfig {
        enabled: true,
        router_id: None,
        ipv4_asn: Some(65001),
        ipv4_interfaces: vec![],
        ipv4_redistribute_connected: true,
        ipv6_asn: Some(65002),
        ipv6_interfaces: vec![],
        ipv6_redistribute_connected: true,
        rdomain: None,
    };
    let expected = "\
# Managed by opnrs - do not edit
address-family ipv4 {
    autonomous-system 65001 {
        redistribute connected
    }
}
address-family ipv6 {
    autonomous-system 65002 {
        redistribute connected
    }
}
";
    assert_eq!(render_eigrpd_conf(&cfg), expected);
}

#[test]
fn render_empty_and_invalid_configs() {
    assert_eq!(
        render_eigrpd_conf(&EigrpConfig::default()),
        "# Managed by opnrs - do not edit\n"
    );

    // Interfaces without ASN do not emit an address-family block.
    let cfg = EigrpConfig {
        ipv4_interfaces: vec!["em0".to_string()],
        ..EigrpConfig::default()
    };
    assert!(!cfg.validate().is_valid());
    assert_eq!(
        render_eigrpd_conf(&cfg),
        "# Managed by opnrs - do not edit\n"
    );

    let cfg = EigrpConfig {
        enabled: false,
        router_id: Some(Ipv4Addr::UNSPECIFIED),
        ipv4_asn: Some(0),
        ipv4_interfaces: vec!["bad if\n}".to_string()],
        ipv4_redistribute_connected: true,
        ipv6_asn: Some(65536),
        ipv6_interfaces: vec![],
        ipv6_redistribute_connected: false,
        rdomain: None,
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render_eigrpd_conf();
    assert!(out.contains("router-id 0.0.0.0\n"));
    assert!(out.contains("address-family ipv4 {\n    autonomous-system 0 {\n"));
    assert!(out.contains("        interface bad if\n}\n"));
    assert!(out.contains("        redistribute connected\n"));
    assert!(out.contains("address-family ipv6 {\n    autonomous-system 65536 {\n    }\n}\n"));
}

#[test]
fn injection_attempts_are_rejected() {
    let mut cfg = valid_config();
    cfg.ipv4_interfaces = vec!["em0\n}\nrouter-id 1.2.3.4".to_string()];
    assert!(has(&cfg, "ipv4_interfaces[0]", "invalid_ifname"));
    cfg.ipv4_interfaces = vec!["em0;".to_string()];
    assert!(has(&cfg, "ipv4_interfaces[0]", "invalid_ifname"));
    cfg.ipv6_interfaces = vec!["em0 {}".to_string()];
    assert!(has(&cfg, "ipv6_interfaces[0]", "invalid_ifname"));
    cfg.ipv6_interfaces = vec!["`whoami`".to_string()];
    assert!(has(&cfg, "ipv6_interfaces[0]", "invalid_ifname"));
}

#[test]
fn eigrp_rdomain_render_validation_and_serde() {
    let cfg: EigrpConfig = toml::from_str("enabled = false\nrdomain = 6\n").unwrap();
    assert_eq!(cfg.rdomain, Some(6));
    assert_eq!(EigrpConfig::default().rdomain, None);
    assert!(serde_json::from_str::<EigrpConfig>(r#"{"rdomain":256}"#).is_err());

    let mut cfg = valid_config();
    cfg.rdomain = Some(0);
    assert!(cfg.validate().is_valid());
    let out = cfg.render_eigrpd_conf();
    assert!(out.contains(
        "# Managed by opnrs - do not edit\nrouter-id 10.0.0.1\nrdomain 0\naddress-family ipv4 {\n"
    ));
    assert_eq!(render_eigrpd_conf(&cfg), out);

    // rdomain 255 is accepted and rendered explicitly.
    cfg.rdomain = Some(255);
    assert!(cfg.render_eigrpd_conf().contains("\nrdomain 255\n"));
}
