use opnrs_core::Severity;
use opnrs_services::mrouted::{
    render_mrouted_conf, MroutedConfig, MroutedInterface, MroutedTunnel,
};
use std::net::Ipv4Addr;

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn iface(name: &str) -> MroutedInterface {
    MroutedInterface {
        name: name.to_string(),
        metric: None,
        threshold: None,
    }
}

fn tunnel(local: &str, remote: &str) -> MroutedTunnel {
    MroutedTunnel {
        local: ip(local),
        remote: ip(remote),
        metric: None,
        threshold: None,
    }
}

fn valid_config() -> MroutedConfig {
    MroutedConfig {
        enabled: true,
        cache_lifetime: Some(3600),
        pruning: true,
        interfaces: vec![
            MroutedInterface {
                name: "em0".to_string(),
                metric: Some(1),
                threshold: Some(1),
            },
            iface("em1"),
        ],
        tunnels: vec![MroutedTunnel {
            local: ip("192.0.2.1"),
            remote: ip("192.0.2.2"),
            metric: Some(1),
            threshold: Some(1),
        }],
    }
}

fn codes(cfg: &MroutedConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &MroutedConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn mrouted_defaults_and_partial_toml() {
    let cfg: MroutedConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert_eq!(cfg.cache_lifetime, None);
    assert!(cfg.pruning);
    assert!(cfg.interfaces.is_empty());
    assert!(cfg.tunnels.is_empty());
    assert_eq!(cfg, MroutedConfig::default());
    assert!(cfg.validate().is_valid());

    let cfg: MroutedConfig = toml::from_str(
        r#"
enabled = true
cache_lifetime = 3600
[[interfaces]]
name = "em0"
[[interfaces]]
name = "em1"
"#,
    )
    .unwrap();
    assert!(cfg.pruning);
    assert_eq!(cfg.cache_lifetime, Some(3600));
    assert_eq!(cfg.interfaces[0].metric, None);
    assert_eq!(cfg.interfaces[0].threshold, None);
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    let cfg: MroutedConfig = toml::from_str(
        r#"
enabled = true
[[interfaces]]
name = "em0"
[[tunnels]]
local = "192.0.2.1"
remote = "192.0.2.2"
"#,
    )
    .unwrap();
    assert_eq!(cfg.tunnels[0].local, ip("192.0.2.1"));
    assert_eq!(cfg.tunnels[0].metric, None);
    assert_eq!(cfg.tunnels[0].threshold, None);
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn mrouted_toml_and_json_roundtrip() {
    let cfg = valid_config();
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    let text = toml::to_string(&cfg).unwrap();
    let back: MroutedConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);

    let json = serde_json::to_string(&cfg).unwrap();
    let back: MroutedConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn mrouted_valid_config_is_clean() {
    let cfg = valid_config();
    let report = cfg.validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report.issues().is_empty());
}

#[test]
fn mrouted_interface_names_and_injection_rejected() {
    for bad in [
        "",
        "EM0",
        "em-0",
        "em0.1",
        "0em",
        "em0\nphyint em1",
        "em0;reboot",
        "em0 metric 1",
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
    cfg.interfaces.push(iface("em0"));
    assert!(has(&cfg, "interfaces[2].name", "duplicate_interface"));
}

#[test]
fn mrouted_metric_and_threshold_bounds() {
    for bad in [0, 32, 255] {
        let mut cfg = valid_config();
        cfg.interfaces[0].metric = Some(bad);
        assert!(
            has(&cfg, "interfaces[0].metric", "invalid_metric"),
            "expected invalid_metric for {bad}"
        );

        let mut cfg = valid_config();
        cfg.interfaces[0].threshold = Some(bad);
        assert!(
            has(&cfg, "interfaces[0].threshold", "invalid_threshold"),
            "expected invalid_threshold for {bad}"
        );

        let mut cfg = valid_config();
        cfg.tunnels[0].metric = Some(bad);
        assert!(
            has(&cfg, "tunnels[0].metric", "invalid_metric"),
            "expected invalid_metric for tunnel {bad}"
        );

        let mut cfg = valid_config();
        cfg.tunnels[0].threshold = Some(bad);
        assert!(
            has(&cfg, "tunnels[0].threshold", "invalid_threshold"),
            "expected invalid_threshold for tunnel {bad}"
        );
    }

    let mut cfg = valid_config();
    cfg.interfaces[0].metric = Some(1);
    cfg.interfaces[0].threshold = Some(1);
    cfg.tunnels[0].metric = Some(31);
    cfg.tunnels[0].threshold = Some(31);
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.interfaces[0].metric = Some(31);
    cfg.interfaces[0].threshold = Some(31);
    assert!(cfg.validate().is_valid());
}

#[test]
fn mrouted_cache_lifetime_bounds() {
    let mut cfg = valid_config();
    cfg.cache_lifetime = Some(299);
    assert!(has(&cfg, "cache_lifetime", "invalid_cache_lifetime"));
    cfg.cache_lifetime = Some(300);
    assert!(cfg.validate().is_valid());
    cfg.cache_lifetime = Some(86400);
    assert!(cfg.validate().is_valid());
    cfg.cache_lifetime = Some(86401);
    assert!(has(&cfg, "cache_lifetime", "invalid_cache_lifetime"));
    cfg.cache_lifetime = None;
    assert!(cfg.validate().is_valid());
}

#[test]
fn mrouted_tunnel_address_validation() {
    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let mut cfg = valid_config();
        cfg.tunnels[0].local = ip(bad);
        assert!(
            has(&cfg, "tunnels[0].local", "invalid_tunnel_local"),
            "expected invalid_tunnel_local for {bad}"
        );

        let mut cfg = valid_config();
        cfg.tunnels[0].remote = ip(bad);
        assert!(
            has(&cfg, "tunnels[0].remote", "invalid_tunnel_remote"),
            "expected invalid_tunnel_remote for {bad}"
        );
    }

    for good in ["192.0.2.1", "10.0.0.1", "127.0.0.1", "198.51.100.7"] {
        let mut cfg = valid_config();
        cfg.tunnels[0].local = ip(good);
        cfg.tunnels[0].remote = ip("203.0.113.9");
        if good != "203.0.113.9" {
            assert!(
                cfg.validate().is_valid(),
                "expected valid tunnel local {good}: {:?}",
                codes(&cfg)
            );
        }
    }

    let mut cfg = valid_config();
    cfg.tunnels[0].remote = cfg.tunnels[0].local;
    assert!(has(&cfg, "tunnels[0].remote", "tunnel_endpoints_equal"));

    let mut cfg = valid_config();
    cfg.tunnels.push(tunnel("192.0.2.1", "192.0.2.2"));
    assert!(has(&cfg, "tunnels[1]", "duplicate_tunnel"));

    let mut cfg = valid_config();
    cfg.tunnels.push(tunnel("192.0.2.3", "192.0.2.4"));
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn mrouted_enabled_requires_two_vifs() {
    let mut cfg = MroutedConfig {
        enabled: true,
        ..MroutedConfig::default()
    };
    assert!(has(&cfg, "interfaces", "insufficient_vifs"));

    cfg.interfaces = vec![iface("em0")];
    assert!(has(&cfg, "interfaces", "insufficient_vifs"));

    cfg.enabled = false;
    assert!(cfg.validate().is_valid());

    cfg.enabled = true;
    cfg.interfaces = vec![iface("em0"), iface("em1")];
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    cfg.interfaces = vec![iface("em0")];
    cfg.tunnels = vec![tunnel("192.0.2.1", "192.0.2.2")];
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    cfg.interfaces.clear();
    cfg.tunnels.push(tunnel("192.0.2.3", "192.0.2.4"));
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    // Structural validation still runs when disabled.
    cfg.enabled = false;
    cfg.interfaces = vec![MroutedInterface {
        name: "BAD IF".to_string(),
        metric: Some(0),
        threshold: Some(0),
    }];
    assert!(has(&cfg, "interfaces[0].name", "invalid_ifname"));
    assert!(has(&cfg, "interfaces[0].metric", "invalid_metric"));
    assert!(has(&cfg, "interfaces[0].threshold", "invalid_threshold"));
}

#[test]
fn mrouted_render_rich_exact() {
    let mut cfg = valid_config();
    cfg.tunnels.push(tunnel("192.0.2.3", "192.0.2.4"));
    let expected = "\
# Managed by opnrs - do not edit
cache_lifetime 3600
pruning on
phyint em0 metric 1 threshold 1
phyint em1
tunnel 192.0.2.1 192.0.2.2 metric 1 threshold 1
tunnel 192.0.2.3 192.0.2.4
";
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_mrouted_conf(), expected);
    assert_eq!(render_mrouted_conf(&cfg), expected);
}

#[test]
fn mrouted_render_toggles_and_empty() {
    let empty = MroutedConfig::default();
    let expected = "\
# Managed by opnrs - do not edit
pruning on
";
    assert_eq!(empty.render(), expected);
    assert_eq!(render_mrouted_conf(&empty), expected);

    let cfg = MroutedConfig {
        enabled: false,
        cache_lifetime: None,
        pruning: false,
        interfaces: vec![],
        tunnels: vec![],
    };
    let expected = "\
# Managed by opnrs - do not edit
pruning off
";
    assert_eq!(cfg.render_mrouted_conf(), expected);

    let mut cfg = valid_config();
    cfg.cache_lifetime = None;
    cfg.interfaces[0].metric = None;
    cfg.interfaces[0].threshold = Some(5);
    cfg.tunnels[0].metric = None;
    cfg.tunnels[0].threshold = None;
    let out = cfg.render_mrouted_conf();
    assert!(!out.contains("cache_lifetime"));
    assert!(out.contains("phyint em0 threshold 5\n"));
    assert!(out.contains("tunnel 192.0.2.1 192.0.2.2\n"));
}

#[test]
fn mrouted_render_phyints_precede_tunnels() {
    let cfg = MroutedConfig {
        enabled: true,
        cache_lifetime: Some(600),
        pruning: true,
        interfaces: vec![iface("em0"), iface("em1")],
        tunnels: vec![tunnel("192.0.2.1", "192.0.2.2")],
    };
    let out = cfg.render_mrouted_conf();
    let phy = out.find("phyint em0").unwrap();
    let tun = out.find("tunnel 192.0.2.1").unwrap();
    assert!(phy < tun);
    assert!(out.contains("cache_lifetime 600\npruning on\nphyint em0\nphyint em1\n"));
}

#[test]
fn mrouted_render_never_panics_on_invalid_config() {
    let cfg = MroutedConfig {
        enabled: true,
        cache_lifetime: Some(1),
        pruning: false,
        interfaces: vec![MroutedInterface {
            name: "em0\nphyint em1".to_string(),
            metric: Some(0),
            threshold: Some(0),
        }],
        tunnels: vec![MroutedTunnel {
            local: Ipv4Addr::UNSPECIFIED,
            remote: Ipv4Addr::BROADCAST,
            metric: Some(99),
            threshold: Some(99),
        }],
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render_mrouted_conf();
    assert!(out.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(out.contains("cache_lifetime 1\n"));
    assert!(out.contains("metric 99"));
}
