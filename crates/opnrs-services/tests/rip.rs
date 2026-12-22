use opnrs_core::Severity;
use opnrs_services::rip::{
    render_ripd_conf, render_route6d_flags, RipConfig, RipFamily, RipInterface,
};

fn iface(name: &str, family: RipFamily) -> RipInterface {
    RipInterface {
        name: name.to_string(),
        family,
        cost: None,
    }
}

fn valid_config() -> RipConfig {
    RipConfig {
        enabled: true,
        interfaces: vec![
            RipInterface {
                name: "em0".to_string(),
                family: RipFamily::Inet,
                cost: Some(2),
            },
            iface("em1", RipFamily::Inet),
            iface("em2", RipFamily::Inet6),
        ],
        fib_update: true,
        redistribute_connected: true,
        split_horizon: true,
        ipv6_ignore_interfaces: vec!["em3".to_string()],
        ipv6_advertise_statics: true,
        ipv6_log_updates: false,
        rdomain: None,
    }
}

fn codes(cfg: &RipConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &RipConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn rip_defaults_and_partial_toml() {
    let cfg: RipConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert!(cfg.interfaces.is_empty());
    assert!(cfg.fib_update);
    assert!(cfg.redistribute_connected);
    assert!(cfg.split_horizon);
    assert!(cfg.ipv6_ignore_interfaces.is_empty());
    assert!(cfg.ipv6_advertise_statics);
    assert!(!cfg.ipv6_log_updates);
    assert_eq!(cfg, RipConfig::default());
    assert!(cfg.validate().is_valid());

    let cfg: RipConfig = toml::from_str(
        r#"
enabled = true
[[interfaces]]
name = "em0"
"#,
    )
    .unwrap();
    assert_eq!(cfg.interfaces[0].family, RipFamily::Inet);
    assert_eq!(cfg.interfaces[0].cost, None);
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    let cfg: RipConfig = toml::from_str(
        r#"
[[interfaces]]
name = "em0"
family = "inet6"
"#,
    )
    .unwrap();
    assert_eq!(cfg.interfaces[0].family, RipFamily::Inet6);
    assert!(cfg.validate().is_valid());
}

#[test]
fn rip_toml_and_json_roundtrip() {
    let cfg = valid_config();
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    let text = toml::to_string(&cfg).unwrap();
    assert!(text.contains("family = \"inet\""));
    assert!(text.contains("family = \"inet6\""));
    let back: RipConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);

    let json = serde_json::to_string(&cfg).unwrap();
    assert!(json.contains("\"family\":\"inet6\""));
    let back: RipConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn rip_valid_config_is_clean() {
    let cfg = valid_config();
    let report = cfg.validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report.issues().is_empty());
}

#[test]
fn rip_interface_names_and_injection_rejected() {
    for bad in [
        "",
        "EM0",
        "em-0",
        "em0.1",
        "0em",
        "em0\n}",
        "em0;reboot",
        "em0 x",
        "em0{",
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
    cfg.interfaces[0].name = "a23456789012345".to_string();
    assert!(cfg.validate().is_valid());
}

#[test]
fn rip_interface_uniqueness_is_per_family() {
    let mut cfg = valid_config();
    cfg.interfaces.push(iface("em0", RipFamily::Inet));
    assert!(has(&cfg, "interfaces[3].name", "duplicate_interface"));

    let mut cfg = valid_config();
    cfg.interfaces.push(iface("em2", RipFamily::Inet6));
    assert!(has(&cfg, "interfaces[3].name", "duplicate_interface"));

    // Same interface name for IPv4 and IPv6 is allowed.
    let mut cfg = valid_config();
    cfg.interfaces = vec![
        iface("em0", RipFamily::Inet),
        iface("em0", RipFamily::Inet6),
    ];
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn rip_cost_rules() {
    let mut cfg = valid_config();
    cfg.interfaces[0].cost = Some(0);
    assert!(has(&cfg, "interfaces[0].cost", "invalid_cost"));
    cfg.interfaces[0].cost = Some(1);
    assert!(cfg.validate().is_valid());
    cfg.interfaces[0].cost = Some(16);
    assert!(cfg.validate().is_valid());
    cfg.interfaces[0].cost = Some(17);
    assert!(has(&cfg, "interfaces[0].cost", "invalid_cost"));

    // Cost is only valid on inet (ripd) interfaces.
    let mut cfg = valid_config();
    cfg.interfaces[2].cost = Some(2);
    assert!(has(&cfg, "interfaces[2].cost", "cost_not_allowed"));
    cfg.interfaces[2].cost = Some(0);
    assert!(has(&cfg, "interfaces[2].cost", "cost_not_allowed"));
    cfg.interfaces[2].cost = None;
    assert!(cfg.validate().is_valid());
}

#[test]
fn rip_ipv6_ignore_interfaces_validation() {
    for bad in ["", "EM0", "em-0", "em0,em1", "em0\nx", "bad if"] {
        let mut cfg = valid_config();
        cfg.ipv6_ignore_interfaces = vec![bad.to_string()];
        assert!(
            has(&cfg, "ipv6_ignore_interfaces[0]", "invalid_ifname"),
            "expected invalid_ifname for {bad:?}"
        );
    }

    let mut cfg = valid_config();
    cfg.ipv6_ignore_interfaces = vec!["em3".to_string(), "em3".to_string()];
    assert!(has(
        &cfg,
        "ipv6_ignore_interfaces[1]",
        "duplicate_ignore_interface"
    ));

    cfg.ipv6_ignore_interfaces = vec!["em3".to_string(), "em4".to_string()];
    assert!(cfg.validate().is_valid());
}

#[test]
fn rip_enabled_requires_interfaces_but_disabled_allows_empty() {
    let mut cfg = valid_config();
    cfg.interfaces.clear();
    assert!(has(&cfg, "interfaces", "interfaces_required"));

    cfg.enabled = false;
    assert!(cfg.validate().is_valid());

    // Structural validation still runs when disabled.
    cfg.interfaces = vec![RipInterface {
        name: "BAD IF".to_string(),
        family: RipFamily::Inet,
        cost: Some(99),
    }];
    assert!(has(&cfg, "interfaces[0].name", "invalid_ifname"));
    assert!(has(&cfg, "interfaces[0].cost", "invalid_cost"));
}

#[test]
fn rip_has_family_helpers() {
    let mut cfg = RipConfig::default();
    assert!(!cfg.has_ipv4());
    assert!(!cfg.has_ipv6());

    cfg.interfaces = vec![iface("em0", RipFamily::Inet)];
    assert!(cfg.has_ipv4());
    assert!(!cfg.has_ipv6());

    cfg.interfaces = vec![iface("em1", RipFamily::Inet6)];
    assert!(!cfg.has_ipv4());
    assert!(cfg.has_ipv6());

    cfg.interfaces.push(iface("em0", RipFamily::Inet));
    assert!(cfg.has_ipv4());
    assert!(cfg.has_ipv6());
}

#[test]
fn rip_render_ripd_conf_exact_and_family_separation() {
    let mut cfg = valid_config();
    cfg.interfaces.push(iface("em9", RipFamily::Inet6));
    let expected = "\
# Managed by opnrs - do not edit
fib-update yes
redistribute connected
split-horizon poisoned
interface em0 {
    cost 2
}
interface em1 {
}
";
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_ripd_conf(), expected);
    assert_eq!(render_ripd_conf(&cfg), expected);
    assert!(!cfg.render_ripd_conf().contains("em2"));
    assert!(!cfg.render_ripd_conf().contains("em9"));
}

#[test]
fn rip_render_ripd_toggles_and_empty() {
    let expected_default = "\
# Managed by opnrs - do not edit
fib-update yes
redistribute connected
split-horizon poisoned
";
    assert_eq!(RipConfig::default().render_ripd_conf(), expected_default);

    let cfg = RipConfig {
        enabled: false,
        interfaces: vec![],
        fib_update: false,
        redistribute_connected: false,
        split_horizon: false,
        ipv6_ignore_interfaces: vec![],
        ipv6_advertise_statics: false,
        ipv6_log_updates: false,
        rdomain: None,
    };
    let expected = "\
# Managed by opnrs - do not edit
fib-update no
split-horizon none
";
    assert_eq!(cfg.render_ripd_conf(), expected);
    assert_eq!(render_ripd_conf(&cfg), expected);
}

#[test]
fn rip_route6d_flags_exact_combinations() {
    let cfg = valid_config();
    let flags = vec!["-N".to_string(), "em3".to_string(), "-s".to_string()];
    assert_eq!(cfg.render_route6d_flags(), flags);
    assert_eq!(render_route6d_flags(&cfg), flags);

    let default = RipConfig::default();
    assert_eq!(default.render_route6d_flags(), vec!["-s".to_string()]);

    let cfg = RipConfig {
        ipv6_ignore_interfaces: vec!["em1".to_string(), "em2".to_string()],
        ipv6_advertise_statics: true,
        ipv6_log_updates: true,
        ..RipConfig::default()
    };
    assert_eq!(
        cfg.render_route6d_flags(),
        vec![
            "-N".to_string(),
            "em1,em2".to_string(),
            "-s".to_string(),
            "-u".to_string()
        ]
    );

    let cfg = RipConfig {
        ipv6_advertise_statics: false,
        ipv6_log_updates: true,
        ..RipConfig::default()
    };
    assert_eq!(cfg.render_route6d_flags(), vec!["-u".to_string()]);

    let cfg = RipConfig {
        ipv6_advertise_statics: false,
        ipv6_log_updates: false,
        ..RipConfig::default()
    };
    assert!(cfg.render_route6d_flags().is_empty());

    let cfg = RipConfig {
        ipv6_ignore_interfaces: vec!["em1".to_string(), "em2".to_string()],
        ipv6_advertise_statics: false,
        ipv6_log_updates: false,
        ..RipConfig::default()
    };
    assert_eq!(
        cfg.render_route6d_flags(),
        vec!["-N".to_string(), "em1,em2".to_string()]
    );
}

#[test]
fn rip_render_never_panics_on_invalid_config() {
    let cfg = RipConfig {
        enabled: true,
        interfaces: vec![RipInterface {
            name: "em0\ninterface em1".to_string(),
            family: RipFamily::Inet,
            cost: Some(0),
        }],
        ..RipConfig::default()
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render_ripd_conf();
    assert!(out.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(out.contains("cost 0\n"));
}

#[test]
fn rip_rdomain_render_validation_and_serde() {
    let cfg: RipConfig = toml::from_str("enabled = false\nrdomain = 5\n").unwrap();
    assert_eq!(cfg.rdomain, Some(5));
    assert_eq!(RipConfig::default().rdomain, None);
    assert!(serde_json::from_str::<RipConfig>(r#"{"rdomain":256}"#).is_err());

    let mut cfg = valid_config();
    cfg.rdomain = Some(0);
    assert!(cfg.validate().is_valid());
    let out = cfg.render_ripd_conf();
    assert!(out.contains(
        "# Managed by opnrs - do not edit\nfib-update yes\nrdomain 0\nredistribute connected\n"
    ));
    assert_eq!(render_ripd_conf(&cfg), out);

    // rdomain does not change route6d flags (route6d has no native keyword).
    let flags_with = cfg.render_route6d_flags();
    cfg.rdomain = None;
    assert_eq!(flags_with, cfg.render_route6d_flags());
}
