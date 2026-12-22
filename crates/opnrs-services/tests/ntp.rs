use opnrs_core::Severity;
use opnrs_services::ntp::{render_ntpd_conf, NtpConfig};

fn codes(cfg: &NtpConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &NtpConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

fn valid_config() -> NtpConfig {
    NtpConfig {
        enabled: true,
        servers: vec![
            "0.pool.ntp.org".to_string(),
            "1.pool.ntp.org".to_string(),
            "162.159.200.1".to_string(),
        ],
        listen: vec!["*".to_string(), "em0".to_string()],
        constraints: vec![
            "https://www.google.com/".to_string(),
            "https://9.9.9.9".to_string(),
        ],
    }
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: NtpConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert!(cfg.servers.is_empty());
    assert!(cfg.listen.is_empty());
    assert!(cfg.constraints.is_empty());
    assert_eq!(cfg, NtpConfig::default());
    assert!(cfg.validate().is_valid());

    let cfg: NtpConfig = toml::from_str(
        r#"
enabled = true
servers = ["0.pool.ntp.org"]
"#,
    )
    .unwrap();
    assert!(cfg.listen.is_empty());
    assert!(cfg.constraints.is_empty());
    assert!(cfg.validate().is_valid());
}

#[test]
fn toml_and_json_roundtrip() {
    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: NtpConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: NtpConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn server_validation() {
    for good in [
        "0.pool.ntp.org",
        "time-a.example.com",
        "192.0.2.1",
        "2001:db8::123",
        "localhost",
    ] {
        let cfg = NtpConfig {
            enabled: true,
            servers: vec![good.to_string()],
            listen: vec![],
            constraints: vec![],
        };
        assert!(
            cfg.validate().is_valid(),
            "expected valid server {good:?}: {:?}",
            codes(&cfg)
        );
    }

    for bad in [
        "",
        "pool ntp org",
        "bad..host",
        "-bad.example",
        "bad-.example",
        "host\tname",
        "host\nname",
        "host/name",
        "host:123",
        "x".repeat(254).as_str(),
        "a_b.example",
    ] {
        let cfg = NtpConfig {
            enabled: true,
            servers: vec![bad.to_string()],
            listen: vec![],
            constraints: vec![],
        };
        assert!(
            has(&cfg, "servers[0]", "invalid_server"),
            "expected invalid_server for {bad:?}"
        );
    }
}

#[test]
fn server_uniqueness() {
    let mut cfg = valid_config();
    cfg.servers.push("0.pool.ntp.org".to_string());
    assert!(has(&cfg, "servers[3]", "duplicate_server"));

    let mut cfg = valid_config();
    cfg.servers.push("0.POOL.NTP.ORG".to_string());
    assert!(has(&cfg, "servers[3]", "duplicate_server"));

    let mut cfg = valid_config();
    cfg.servers = vec!["2001:db8::1".to_string(), "2001:0db8::1".to_string()];
    assert!(has(&cfg, "servers[1]", "duplicate_server"));

    let mut cfg = valid_config();
    cfg.servers = vec!["192.0.2.1".to_string(), "192.0.2.2".to_string()];
    assert!(cfg.validate().is_valid());
}

#[test]
fn listen_validation() {
    for good in [
        "*",
        "em0",
        "vio0",
        "192.0.2.1",
        "2001:db8::1",
        "a23456789012345",
    ] {
        let cfg = NtpConfig {
            enabled: true,
            servers: vec!["0.pool.ntp.org".to_string()],
            listen: vec![good.to_string()],
            constraints: vec![],
        };
        assert!(cfg.validate().is_valid(), "expected valid listen {good:?}");
    }
    for bad in [
        "",
        "**",
        "EM0",
        "em-0",
        "em0.1",
        "pool.ntp.org",
        "bad if",
        "a234567890123456",
    ] {
        let cfg = NtpConfig {
            enabled: true,
            servers: vec!["0.pool.ntp.org".to_string()],
            listen: vec![bad.to_string()],
            constraints: vec![],
        };
        assert!(
            has(&cfg, "listen[0]", "invalid_listen"),
            "expected invalid_listen for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.listen.push("*".to_string());
    assert!(has(&cfg, "listen[2]", "duplicate_listen"));
}

#[test]
fn constraint_validation() {
    for good in [
        "https://www.google.com/",
        "https://9.9.9.9",
        "https://time.example.org/path?x=1#frag",
        "https://[2620:fe::9]/",
        "https://[2620:fe::9]:8443/path",
        "https://example.com:443/",
    ] {
        let cfg = NtpConfig {
            enabled: true,
            servers: vec!["0.pool.ntp.org".to_string()],
            listen: vec![],
            constraints: vec![good.to_string()],
        };
        assert!(
            cfg.validate().is_valid(),
            "expected valid constraint {good:?}: {:?}",
            codes(&cfg)
        );
    }
    for bad in [
        "",
        "http://www.google.com/",
        "https://",
        "https:///path",
        "www.google.com",
        "https://exa mple.com/",
        "https://exa\"mple.com/",
        "https://exa'mple.com/",
        "https://example.com/pa th",
        "https://example.com/\u{07}",
        "https://-bad.com/",
        "https://example.com:0/",
        "https://example.com:99999/",
        "https://[not-ipv6]/",
        "https://example.com\\path",
    ] {
        let cfg = NtpConfig {
            enabled: true,
            servers: vec!["0.pool.ntp.org".to_string()],
            listen: vec![],
            constraints: vec![bad.to_string()],
        };
        assert!(
            has(&cfg, "constraints[0]", "invalid_constraint"),
            "expected invalid_constraint for {bad:?}"
        );
    }
}

#[test]
fn constraint_uniqueness_and_enabled_requirements() {
    let mut cfg = valid_config();
    cfg.constraints.push("https://www.google.com/".to_string());
    assert!(has(&cfg, "constraints[2]", "duplicate_constraint"));

    let mut cfg = valid_config();
    cfg.servers.clear();
    assert!(has(&cfg, "servers", "servers_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());
}

#[test]
fn render_rich_config_exact() {
    let cfg = valid_config();
    let expected = "\
# Managed by opnrs - do not edit
servers 0.pool.ntp.org
servers 1.pool.ntp.org
servers 162.159.200.1
listen on *
listen on em0
constraint from \"https://www.google.com/\"
constraint from \"https://9.9.9.9\"
";
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_ntpd_conf(), expected);
    assert_eq!(render_ntpd_conf(&cfg), expected);
}

#[test]
fn render_empty_and_disabled() {
    let empty = NtpConfig::default();
    assert_eq!(empty.render(), "# Managed by opnrs - do not edit\n");

    let cfg = NtpConfig {
        enabled: false,
        servers: vec!["192.0.2.1".to_string()],
        listen: vec![],
        constraints: vec![],
    };
    assert_eq!(
        cfg.render(),
        "# Managed by opnrs - do not edit\nservers 192.0.2.1\n"
    );
}

#[test]
fn render_never_panics_on_weird_values() {
    let cfg = NtpConfig {
        enabled: true,
        servers: vec!["bad server".to_string()],
        listen: vec!["***".to_string()],
        constraints: vec!["https://bad\"quote".to_string()],
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render();
    assert!(out.contains("servers bad server\n"));
    assert!(out.contains("listen on ***\n"));
    assert!(out.contains("constraint from \"https://bad\\\"quote\"\n"));
}
