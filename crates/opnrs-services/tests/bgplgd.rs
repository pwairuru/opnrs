use opnrs_core::Severity;
use opnrs_services::bgplgd::{render_bgplgd_flags, BgplgdConfig};

fn codes(cfg: &BgplgdConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &BgplgdConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

fn valid_config() -> BgplgdConfig {
    BgplgdConfig {
        enabled: true,
        socket: Some("/var/www/run/bgplgd.sock".to_string()),
        bgpd_socket: Some("/var/run/bgpd.rsock".to_string()),
        bgpctl_path: Some("/usr/sbin/bgpctl".to_string()),
        user: Some("www".to_string()),
        foreground: false,
    }
}

#[test]
fn defaults_and_partial_toml() {
    let cfg = BgplgdConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.socket, None);
    assert_eq!(cfg.bgpd_socket, None);
    assert_eq!(cfg.bgpctl_path, None);
    assert_eq!(cfg.user, None);
    assert!(!cfg.foreground);
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg.validate().warning_count(), 0);
    assert!(render_bgplgd_flags(&cfg).is_empty());
    assert!(cfg.render_bgplgd_flags().is_empty());
    assert_eq!(cfg, toml::from_str::<BgplgdConfig>("").unwrap());

    let parsed: BgplgdConfig = toml::from_str(
        r#"
enabled = true
user = "_bgplgd"
foreground = true
"#,
    )
    .unwrap();
    assert!(parsed.enabled);
    assert_eq!(parsed.socket, None);
    assert_eq!(parsed.bgpd_socket, None);
    assert_eq!(parsed.bgpctl_path, None);
    assert_eq!(parsed.user.as_deref(), Some("_bgplgd"));
    assert!(parsed.foreground);
    assert!(parsed.validate().is_valid());
}

#[test]
fn toml_and_json_roundtrip() {
    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: BgplgdConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: BgplgdConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn render_flags_all_options_exact() {
    let cfg = valid_config();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let expected = vec![
        "-s".to_string(),
        "/var/www/run/bgplgd.sock".to_string(),
        "-S".to_string(),
        "/var/run/bgpd.rsock".to_string(),
        "-p".to_string(),
        "/usr/sbin/bgpctl".to_string(),
        "-U".to_string(),
        "www".to_string(),
    ];
    assert_eq!(render_bgplgd_flags(&cfg), expected);
    assert_eq!(cfg.render_bgplgd_flags(), expected);

    let foreground = BgplgdConfig {
        foreground: true,
        ..BgplgdConfig::default()
    };
    assert_eq!(render_bgplgd_flags(&foreground), vec!["-d".to_string()]);

    let user_only = BgplgdConfig {
        user: Some("_bgplgd".to_string()),
        ..BgplgdConfig::default()
    };
    assert_eq!(
        render_bgplgd_flags(&user_only),
        vec!["-U".to_string(), "_bgplgd".to_string()]
    );

    let socket_only = BgplgdConfig {
        socket: Some("/run/bgplgd.sock".to_string()),
        ..BgplgdConfig::default()
    };
    assert_eq!(
        render_bgplgd_flags(&socket_only),
        vec!["-s".to_string(), "/run/bgplgd.sock".to_string()]
    );

    let bgpd_only = BgplgdConfig {
        bgpd_socket: Some("/var/run/bgpd.rsock".to_string()),
        ..BgplgdConfig::default()
    };
    assert_eq!(
        render_bgplgd_flags(&bgpd_only),
        vec!["-S".to_string(), "/var/run/bgpd.rsock".to_string()]
    );

    let path_only = BgplgdConfig {
        bgpctl_path: Some("/usr/sbin/bgpctl".to_string()),
        ..BgplgdConfig::default()
    };
    assert_eq!(
        render_bgplgd_flags(&path_only),
        vec!["-p".to_string(), "/usr/sbin/bgpctl".to_string()]
    );
}

#[test]
fn validation_paths() {
    let good = valid_config();
    assert!(good.validate().is_valid());

    for path in [
        "/var/www/run/bgplgd.sock",
        "/run/bgplgd.sock",
        "/tmp/bgplgd-example.sock",
    ] {
        let cfg = BgplgdConfig {
            socket: Some(path.to_string()),
            ..valid_config()
        };
        assert!(cfg.validate().is_valid(), "expected valid socket {path}");
    }
    for bad in [
        "",
        "relative.sock",
        "/",
        "/var/www/../bgplgd.sock",
        "/var/www/run/bgplgd.sock/",
        "/var/www/bad socket",
        "/var/www/bad\nsocket",
    ] {
        let cfg = BgplgdConfig {
            socket: Some(bad.to_string()),
            ..valid_config()
        };
        assert!(
            has(&cfg, "socket", "invalid_socket"),
            "expected invalid socket {bad:?}"
        );
    }

    for path in ["/var/run/bgpd.rsock", "/run/bgpd.sock", "/tmp/bgpd.sock"] {
        let cfg = BgplgdConfig {
            bgpd_socket: Some(path.to_string()),
            ..valid_config()
        };
        assert!(
            cfg.validate().is_valid(),
            "expected valid bgpd socket {path}"
        );
    }
    for bad in [
        "",
        "relative.sock",
        "/",
        "/var/run/../bgpd.rsock",
        "/var/run/bgpd.rsock/",
        "/var/run/bad socket",
    ] {
        let cfg = BgplgdConfig {
            bgpd_socket: Some(bad.to_string()),
            ..valid_config()
        };
        assert!(
            has(&cfg, "bgpd_socket", "invalid_bgpd_socket"),
            "expected invalid bgpd socket {bad:?}"
        );
    }

    for path in ["/usr/sbin/bgpctl", "/usr/local/bin/bgpctl", "/bin/bgpctl"] {
        let cfg = BgplgdConfig {
            bgpctl_path: Some(path.to_string()),
            ..valid_config()
        };
        assert!(
            cfg.validate().is_valid(),
            "expected valid bgpctl path {path}"
        );
    }
    for bad in [
        "",
        "bgpctl",
        "/",
        "/usr/sbin/../bgpctl",
        "/usr/sbin/bgpctl/",
        "/usr/sbin/bgp ctl",
        "/usr/sbin/bgpctl\n",
    ] {
        let cfg = BgplgdConfig {
            bgpctl_path: Some(bad.to_string()),
            ..valid_config()
        };
        assert!(
            has(&cfg, "bgpctl_path", "invalid_bgpctl_path"),
            "expected invalid bgpctl path {bad:?}"
        );
    }
}

#[test]
fn validation_user() {
    for good in ["www", "_bgplgd", "bgplgd-user_1", "a"] {
        let cfg = BgplgdConfig {
            user: Some(good.to_string()),
            ..BgplgdConfig::default()
        };
        assert!(cfg.validate().is_valid(), "expected valid user {good:?}");
    }
    for bad in [
        "",
        "WWW",
        "-user",
        "1user",
        "user name",
        "user;rm",
        "user.name",
        "user/name",
        "user\nname",
        "a234567890123456789012345678901234", // 33 chars
    ] {
        let cfg = BgplgdConfig {
            user: Some(bad.to_string()),
            ..BgplgdConfig::default()
        };
        assert!(
            has(&cfg, "user", "invalid_user"),
            "expected invalid user {bad:?}"
        );
    }
    let cfg = BgplgdConfig {
        user: Some("a".repeat(32)),
        ..BgplgdConfig::default()
    };
    assert!(cfg.validate().is_valid());
}

#[test]
fn validation_runs_while_disabled_and_accepts_defaults_when_enabled() {
    let cfg = BgplgdConfig {
        enabled: false,
        socket: Some("relative.sock".to_string()),
        bgpd_socket: Some("relative.sock".to_string()),
        bgpctl_path: Some("relative".to_string()),
        user: Some("BAD".to_string()),
        foreground: false,
    };
    assert!(has(&cfg, "socket", "invalid_socket"));
    assert!(has(&cfg, "bgpd_socket", "invalid_bgpd_socket"));
    assert!(has(&cfg, "bgpctl_path", "invalid_bgpctl_path"));
    assert!(has(&cfg, "user", "invalid_user"));

    let cfg = BgplgdConfig {
        enabled: true,
        ..BgplgdConfig::default()
    };
    assert!(cfg.validate().is_valid());
}
