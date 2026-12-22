use ipnet::Ipv6Net;
use opnrs_core::Severity;
use opnrs_services::rad::{render_rad_conf, RadConfig, RadInterface, RadPrefix};
use std::net::Ipv6Addr;

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn net(s: &str) -> Ipv6Net {
    s.parse().unwrap()
}

fn prefix(s: &str) -> RadPrefix {
    RadPrefix {
        prefix: net(s),
        autonomous: true,
        on_link: true,
        preferred_lifetime: 2700,
        valid_lifetime: 3600,
    }
}

fn valid_interface(name: &str) -> RadInterface {
    RadInterface {
        interface: name.to_string(),
        prefixes: vec![prefix("2001:db8::/64")],
        rdnss: vec![v6("2001:db8::53")],
        dnssl: vec!["example.lan".to_string()],
        router_lifetime: 1800,
        managed: false,
        other: false,
        auto_prefix: false,
    }
}

fn valid_config() -> RadConfig {
    RadConfig {
        enabled: true,
        interfaces: vec![valid_interface("em0")],
    }
}

fn codes(cfg: &RadConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &RadConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: RadConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert!(cfg.interfaces.is_empty());
    assert_eq!(cfg, RadConfig::default());
    assert!(cfg.validate().is_valid());

    let cfg: RadConfig = toml::from_str(
        r#"
enabled = true
[[interfaces]]
interface = "em0"
auto_prefix = true
"#,
    )
    .unwrap();
    let iface = &cfg.interfaces[0];
    assert_eq!(iface.router_lifetime, 1800);
    assert!(!iface.managed);
    assert!(!iface.other);
    assert!(iface.auto_prefix);
    assert!(iface.prefixes.is_empty());
    assert!(iface.rdnss.is_empty());
    assert!(iface.dnssl.is_empty());
    assert!(cfg.validate().is_valid());

    let cfg: RadConfig = toml::from_str(
        r#"
[[interfaces]]
interface = "em0"
[[interfaces.prefixes]]
prefix = "2001:db8:1::/64"
"#,
    )
    .unwrap();
    let p = &cfg.interfaces[0].prefixes[0];
    assert!(p.autonomous);
    assert!(p.on_link);
    assert_eq!(p.preferred_lifetime, 2700);
    assert_eq!(p.valid_lifetime, 3600);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn toml_and_json_roundtrip() {
    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: RadConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: RadConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn valid_config_is_clean() {
    let report = valid_config().validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report.issues().is_empty());
}

#[test]
fn interface_names_and_uniqueness() {
    let mut cfg = valid_config();
    cfg.interfaces[0].interface = "EM0".to_string();
    assert!(has(&cfg, "interfaces[0].interface", "invalid_ifname"));

    let mut cfg = valid_config();
    let mut second = valid_interface("em0");
    second.prefixes = vec![prefix("2001:db8:2::/64")];
    cfg.interfaces.push(second);
    assert!(has(&cfg, "interfaces[1].interface", "duplicate_interface"));
}

#[test]
fn router_lifetime_bounds() {
    let mut cfg = valid_config();
    cfg.interfaces[0].router_lifetime = 9000;
    assert!(cfg.validate().is_valid());
    cfg.interfaces[0].router_lifetime = 9001;
    assert!(has(
        &cfg,
        "interfaces[0].router_lifetime",
        "invalid_router_lifetime"
    ));
}

#[test]
fn prefix_required_unless_auto_prefix() {
    let mut cfg = valid_config();
    cfg.interfaces[0].prefixes.clear();
    assert!(has(&cfg, "interfaces[0].prefixes", "prefix_required"));
    cfg.interfaces[0].auto_prefix = true;
    assert!(cfg.validate().is_valid());
}

#[test]
fn prefix_validity_and_uniqueness() {
    let mut cfg = valid_config();
    cfg.interfaces[0].prefixes = vec![prefix("::/0")];
    assert!(has(
        &cfg,
        "interfaces[0].prefixes[0].prefix",
        "invalid_prefix"
    ));

    cfg.interfaces[0].prefixes = vec![prefix("ff02::/64")];
    assert!(has(
        &cfg,
        "interfaces[0].prefixes[0].prefix",
        "invalid_prefix"
    ));

    cfg.interfaces[0].prefixes = vec![prefix("2001:db8::/128")];
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.interfaces[0].prefixes.push(prefix("2001:db8::/64"));
    assert!(has(
        &cfg,
        "interfaces[0].prefixes[1].prefix",
        "duplicate_prefix"
    ));

    // Same prefix on another interface is fine.
    let mut cfg = valid_config();
    let mut second = valid_interface("em1");
    second.prefixes = vec![prefix("2001:db8::/64")];
    second.rdnss.clear();
    second.dnssl.clear();
    cfg.interfaces.push(second);
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn prefix_lifetimes() {
    let mut cfg = valid_config();
    cfg.interfaces[0].prefixes[0].preferred_lifetime = 3601;
    cfg.interfaces[0].prefixes[0].valid_lifetime = 3600;
    assert!(has(
        &cfg,
        "interfaces[0].prefixes[0].preferred_lifetime",
        "invalid_lifetime"
    ));

    let mut cfg = valid_config();
    cfg.interfaces[0].prefixes[0].preferred_lifetime = 3600;
    cfg.interfaces[0].prefixes[0].valid_lifetime = 3600;
    assert!(cfg.validate().is_valid());

    cfg.interfaces[0].prefixes[0].preferred_lifetime = 0;
    cfg.interfaces[0].prefixes[0].valid_lifetime = 0;
    assert!(cfg.validate().is_valid());
}

#[test]
fn rdnss_validation() {
    let mut cfg = valid_config();
    cfg.interfaces[0].rdnss = vec![v6("::")];
    assert!(has(&cfg, "interfaces[0].rdnss[0]", "invalid_ipv6"));

    cfg.interfaces[0].rdnss = vec![v6("ff02::1")];
    assert!(has(&cfg, "interfaces[0].rdnss[0]", "invalid_ipv6"));

    cfg.interfaces[0].rdnss = vec![v6("2001:db8::53"), v6("2001:db8::53")];
    assert!(has(&cfg, "interfaces[0].rdnss[1]", "duplicate_rdnss"));

    cfg.interfaces[0].rdnss = vec![v6("fe80::1"), v6("2001:db8::53")];
    assert!(cfg.validate().is_valid());

    cfg.interfaces[0].rdnss.clear();
    assert!(cfg.validate().is_valid());
}

#[test]
fn dnssl_validation() {
    let mut cfg = valid_config();
    for bad in ["", "bad..lan", "-x.lan", "x.lan.", "x y"] {
        cfg.interfaces[0].dnssl = vec![bad.to_string()];
        assert!(
            has(&cfg, "interfaces[0].dnssl[0]", "invalid_domain"),
            "expected invalid_domain for {bad:?}"
        );
    }
    cfg.interfaces[0].dnssl = vec!["Example.LAN".to_string(), "example.lan".to_string()];
    assert!(has(&cfg, "interfaces[0].dnssl[1]", "duplicate_domain"));
    cfg.interfaces[0].dnssl = vec!["example.lan".to_string(), "corp.example".to_string()];
    assert!(cfg.validate().is_valid());
    cfg.interfaces[0].dnssl.clear();
    assert!(cfg.validate().is_valid());
}

#[test]
fn enabled_requires_interfaces() {
    let mut cfg = valid_config();
    cfg.interfaces.clear();
    cfg.enabled = true;
    assert!(has(&cfg, "interfaces", "interfaces_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());
}

#[test]
fn render_rich_config_exact() {
    let cfg = valid_config();
    let expected = "\
# Managed by opnrs - do not edit
interface em0 {
    no auto prefix
    prefix 2001:db8::/64 {
        autonomous address-configuration yes
        on-link yes
        preferred lifetime 2700
        valid lifetime 3600
    }
    router lifetime 1800
    managed address configuration no
    other configuration no
    dns {
        nameserver 2001:db8::53
        search example.lan
    }
}
";
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_rad_conf(), expected);
    assert_eq!(render_rad_conf(&cfg), expected);
}

#[test]
fn render_flags_and_multiple_interfaces() {
    let mut cfg = valid_config();
    cfg.interfaces[0].auto_prefix = true;
    cfg.interfaces[0].managed = true;
    cfg.interfaces[0].other = true;
    cfg.interfaces[0].prefixes[0].autonomous = false;
    cfg.interfaces[0].prefixes[0].on_link = false;
    cfg.interfaces[0].rdnss = vec![v6("2001:db8::53"), v6("2001:db8::54")];
    cfg.interfaces[0].dnssl = vec!["a.lan".to_string(), "b.lan".to_string()];
    let mut second = RadInterface {
        interface: "em1".to_string(),
        prefixes: vec![],
        rdnss: vec![],
        dnssl: vec![],
        router_lifetime: 0,
        managed: false,
        other: true,
        auto_prefix: true,
    };
    second.prefixes.clear();
    cfg.interfaces.push(second);

    let rendered = cfg.render();
    assert!(rendered.contains("interface em0 {\n    prefix 2001:db8::/64 {\n"));
    assert!(!rendered.contains("no auto prefix"));
    assert!(rendered.contains("        autonomous address-configuration no\n        on-link no\n"));
    assert!(
        rendered.contains("    managed address configuration yes\n    other configuration yes\n")
    );
    assert!(rendered.contains(
        "    dns {\n        nameserver 2001:db8::53\n        nameserver 2001:db8::54\n        search a.lan\n        search b.lan\n    }\n"
    ));
    assert!(rendered
        .contains("interface em1 {\n    router lifetime 0\n    managed address configuration no\n    other configuration yes\n}\n"));
    assert!(rendered.contains("}\n\ninterface em1 {"));

    let empty = RadConfig::default().render();
    assert_eq!(empty, "# Managed by opnrs - do not edit\n");
}

#[test]
fn render_empty_dns_block_omitted() {
    let mut cfg = valid_config();
    cfg.interfaces[0].rdnss.clear();
    cfg.interfaces[0].dnssl.clear();
    let rendered = cfg.render();
    assert!(!rendered.contains("dns {"));
}

#[test]
fn render_never_panics_on_weird_values() {
    let cfg = RadConfig {
        enabled: false,
        interfaces: vec![RadInterface {
            interface: "bad if".to_string(),
            prefixes: vec![RadPrefix {
                prefix: "::/0".parse().unwrap(),
                autonomous: false,
                on_link: false,
                preferred_lifetime: 10,
                valid_lifetime: 5,
            }],
            rdnss: vec![Ipv6Addr::UNSPECIFIED],
            dnssl: vec!["bad domain".to_string()],
            router_lifetime: 65535,
            managed: true,
            other: true,
            auto_prefix: false,
        }],
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render();
    assert!(out.contains("prefix ::/0 {"));
    assert!(out.contains("preferred lifetime 10"));
}
