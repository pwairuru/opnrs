use opnrs_core::Severity;
use opnrs_services::dvmrp::{render_dvmrpd_conf, DvmrpConfig, DvmrpInterface};

fn iface(name: &str) -> DvmrpInterface {
    DvmrpInterface {
        name: name.to_string(),
        passive: false,
        metric: None,
        igmp_version: None,
    }
}

fn valid_config() -> DvmrpConfig {
    DvmrpConfig {
        enabled: true,
        mfc_update: true,
        robustness: Some(4),
        interfaces: vec![
            DvmrpInterface {
                name: "em0".to_string(),
                passive: true,
                metric: Some(2),
                igmp_version: Some(2),
            },
            iface("em1"),
        ],
    }
}

fn codes(cfg: &DvmrpConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &DvmrpConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn dvmrp_defaults_and_partial_toml() {
    let cfg: DvmrpConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert!(cfg.mfc_update);
    assert_eq!(cfg.robustness, None);
    assert!(cfg.interfaces.is_empty());
    assert_eq!(cfg, DvmrpConfig::default());
    assert!(cfg.validate().is_valid());

    let cfg: DvmrpConfig = toml::from_str(
        r#"
enabled = true
[[interfaces]]
name = "em0"
"#,
    )
    .unwrap();
    assert!(cfg.mfc_update);
    let iface = &cfg.interfaces[0];
    assert!(!iface.passive);
    assert_eq!(iface.metric, None);
    assert_eq!(iface.igmp_version, None);
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn dvmrp_toml_and_json_roundtrip() {
    let cfg = valid_config();
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    let text = toml::to_string(&cfg).unwrap();
    let back: DvmrpConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);

    let json = serde_json::to_string(&cfg).unwrap();
    let back: DvmrpConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn dvmrp_valid_config_is_clean() {
    let cfg = valid_config();
    let report = cfg.validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report.issues().is_empty());
}

#[test]
fn dvmrp_interface_names_and_injection_rejected() {
    for bad in [
        "",
        "EM0",
        "em-0",
        "em0.1",
        "0em",
        "em0\n}",
        "em0;reboot",
        "em0 x",
        "interface em1 {",
        "a234567890123456",
    ] {
        let mut cfg = valid_config();
        cfg.interfaces[0].name = bad.to_string();
        assert!(
            has(&cfg, "interfaces[0].name", "invalid_ifname"),
            "expected invalid_ifname for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.interfaces[0].name = "vio0".to_string();
    assert!(cfg.validate().is_valid());
}

#[test]
fn dvmrp_duplicate_interfaces_rejected() {
    let mut cfg = valid_config();
    cfg.interfaces.push(iface("em0"));
    assert!(has(&cfg, "interfaces[2].name", "duplicate_interface"));
}

#[test]
fn dvmrp_metric_bounds() {
    let mut cfg = valid_config();
    cfg.interfaces[0].metric = Some(0);
    assert!(has(&cfg, "interfaces[0].metric", "invalid_metric"));
    cfg.interfaces[0].metric = Some(1);
    assert!(cfg.validate().is_valid());
    cfg.interfaces[0].metric = Some(31);
    assert!(cfg.validate().is_valid());
    cfg.interfaces[0].metric = Some(32);
    assert!(has(&cfg, "interfaces[0].metric", "invalid_metric"));
}

#[test]
fn dvmrp_igmp_version_rules() {
    let mut cfg = valid_config();
    cfg.interfaces[0].igmp_version = Some(1);
    assert!(cfg.validate().is_valid());
    cfg.interfaces[0].igmp_version = Some(2);
    assert!(cfg.validate().is_valid());
    for bad in [0, 3, 255] {
        cfg.interfaces[0].igmp_version = Some(bad);
        assert!(
            has(&cfg, "interfaces[0].igmp_version", "invalid_igmp_version"),
            "expected invalid_igmp_version for {bad}"
        );
    }
    cfg.interfaces[0].igmp_version = None;
    assert!(cfg.validate().is_valid());
}

#[test]
fn dvmrp_robustness_bounds() {
    let mut cfg = valid_config();
    cfg.robustness = Some(0);
    assert!(has(&cfg, "robustness", "invalid_robustness"));
    cfg.robustness = Some(1);
    assert!(cfg.validate().is_valid());
    cfg.robustness = Some(4);
    assert!(cfg.validate().is_valid());
    cfg.robustness = Some(5);
    assert!(has(&cfg, "robustness", "invalid_robustness"));
    cfg.robustness = None;
    assert!(cfg.validate().is_valid());
}

#[test]
fn dvmrp_enabled_requires_interfaces() {
    let mut cfg = valid_config();
    cfg.interfaces.clear();
    assert!(has(&cfg, "interfaces", "interfaces_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());

    // Structural validation still runs when disabled.
    cfg.interfaces = vec![DvmrpInterface {
        name: "BAD IF".to_string(),
        passive: false,
        metric: Some(0),
        igmp_version: Some(9),
    }];
    cfg.robustness = Some(9);
    assert!(has(&cfg, "interfaces[0].name", "invalid_ifname"));
    assert!(has(&cfg, "interfaces[0].metric", "invalid_metric"));
    assert!(has(
        &cfg,
        "interfaces[0].igmp_version",
        "invalid_igmp_version"
    ));
    assert!(has(&cfg, "robustness", "invalid_robustness"));
}

#[test]
fn dvmrp_render_rich_exact() {
    let cfg = valid_config();
    let expected = "\
# Managed by opnrs - do not edit
group {
    robustness 4
    interface em0 {
        passive
        metric 2
        igmp-version 2
    }
    interface em1 {
    }
}
";
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_dvmrpd_conf(), expected);
    assert_eq!(render_dvmrpd_conf(&cfg), expected);
}

#[test]
fn dvmrp_render_toggles_and_empty() {
    let empty = DvmrpConfig::default();
    let expected = "\
# Managed by opnrs - do not edit
group {
}
";
    assert_eq!(empty.render(), expected);
    assert_eq!(render_dvmrpd_conf(&empty), expected);

    let cfg = DvmrpConfig {
        enabled: false,
        mfc_update: false,
        robustness: None,
        interfaces: vec![],
    };
    assert!(cfg
        .validate()
        .errors()
        .any(|e| e.path == "mfc_update" && e.code == "unsupported_mfc_update"));
    let expected = "\
# Managed by opnrs - do not edit
group {
}
";
    assert_eq!(cfg.render_dvmrpd_conf(), expected);

    let mut cfg = valid_config();
    cfg.interfaces[0].passive = false;
    cfg.interfaces[0].metric = None;
    cfg.interfaces[0].igmp_version = Some(1);
    let out = cfg.render_dvmrpd_conf();
    assert!(!out.contains("passive"));
    assert!(!out.contains("metric"));
    assert!(out.contains("    interface em0 {\n        igmp-version 1\n    }\n"));
}

#[test]
fn dvmrp_render_never_panics_on_invalid_config() {
    let cfg = DvmrpConfig {
        enabled: true,
        mfc_update: true,
        robustness: Some(9),
        interfaces: vec![DvmrpInterface {
            name: "em0\ninterface em1".to_string(),
            passive: false,
            metric: Some(0),
            igmp_version: Some(0),
        }],
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render_dvmrpd_conf();
    assert!(out.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(out.contains("robustness 9\n"));
    assert!(out.contains("metric 0\n"));
}
