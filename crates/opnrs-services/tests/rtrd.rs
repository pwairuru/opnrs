use opnrs_core::Severity;
use opnrs_services::rtrd::{render_rtrd_flags, RtrdConfig};
use std::net::IpAddr;

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

fn codes(cfg: &RtrdConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &RtrdConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg = RtrdConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.bind_address, ip("0.0.0.0"));
    assert_eq!(cfg.max_version, 2);
    assert_eq!(cfg.port, 323);
    assert_eq!(cfg.socket.as_deref(), Some("/var/run/rtrd.sock"));
    assert!(!cfg.verbose);
    assert!(!cfg.foreground);
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg.validate().warning_count(), 0);

    let empty: RtrdConfig = toml::from_str("").unwrap();
    assert_eq!(empty, cfg);

    let parsed: RtrdConfig = toml::from_str(
        r#"
enabled = true
bind_address = "127.0.0.1"
max_version = 1
"#,
    )
    .unwrap();
    assert!(parsed.enabled);
    assert_eq!(parsed.bind_address, ip("127.0.0.1"));
    assert_eq!(parsed.max_version, 1);
    assert_eq!(parsed.port, 323);
    assert_eq!(parsed.socket.as_deref(), Some("/var/run/rtrd.sock"));
    assert!(!parsed.verbose);
    assert!(!parsed.foreground);
    assert!(parsed.validate().is_valid());

    let parsed: RtrdConfig = toml::from_str(
        r#"
max_version = 0
port = 2323
socket = "/tmp/rtrd.sock"
verbose = true
foreground = true
"#,
    )
    .unwrap();
    assert_eq!(parsed.max_version, 0);
    assert_eq!(parsed.port, 2323);
    assert_eq!(parsed.socket.as_deref(), Some("/tmp/rtrd.sock"));
    assert!(parsed.verbose);
    assert!(parsed.foreground);
    assert!(parsed.validate().is_valid());

    let cleared: RtrdConfig = serde_json::from_str(r#"{"socket": null}"#).unwrap();
    assert_eq!(cleared.socket, None);
    assert!(cleared.validate().is_valid());
}

#[test]
fn toml_and_json_roundtrip() {
    let cfg = RtrdConfig {
        enabled: true,
        bind_address: ip("2001:db8::1"),
        max_version: 1,
        port: 3323,
        socket: Some("/tmp/rtrd.sock".to_string()),
        verbose: true,
        foreground: true,
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let text = toml::to_string(&cfg).unwrap();
    let back: RtrdConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: RtrdConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn render_flags_default_and_all_options() {
    let default = RtrdConfig::default();
    let expected_default = vec![
        "-b".to_string(),
        "0.0.0.0".to_string(),
        "-m".to_string(),
        "2".to_string(),
        "-p".to_string(),
        "323".to_string(),
        "-s".to_string(),
        "/var/run/rtrd.sock".to_string(),
    ];
    assert_eq!(render_rtrd_flags(&default), expected_default);
    assert_eq!(default.render_rtrd_flags(), expected_default);

    let cfg = RtrdConfig {
        bind_address: ip("127.0.0.1"),
        max_version: 1,
        port: 3323,
        socket: Some("/tmp/rtrd.sock".to_string()),
        verbose: true,
        foreground: true,
        ..RtrdConfig::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert_eq!(
        render_rtrd_flags(&cfg),
        vec![
            "-b".to_string(),
            "127.0.0.1".to_string(),
            "-m".to_string(),
            "1".to_string(),
            "-p".to_string(),
            "3323".to_string(),
            "-s".to_string(),
            "/tmp/rtrd.sock".to_string(),
            "-v".to_string(),
            "-f".to_string(),
        ]
    );

    let no_socket = RtrdConfig {
        max_version: 0,
        socket: None,
        ..RtrdConfig::default()
    };
    assert!(no_socket.validate().is_valid());
    assert_eq!(
        render_rtrd_flags(&no_socket),
        vec![
            "-b".to_string(),
            "0.0.0.0".to_string(),
            "-m".to_string(),
            "0".to_string(),
            "-p".to_string(),
            "323".to_string(),
        ]
    );

    let foreground_only = RtrdConfig {
        foreground: true,
        ..RtrdConfig::default()
    };
    assert_eq!(render_rtrd_flags(&foreground_only).last().unwrap(), "-f");
}

#[test]
fn validation_bind_address() {
    for good in ["0.0.0.0", "::", "127.0.0.1", "192.0.2.1", "2001:db8::1"] {
        let cfg = RtrdConfig {
            bind_address: ip(good),
            ..RtrdConfig::default()
        };
        assert!(
            cfg.validate().is_valid(),
            "expected valid bind address {good}"
        );
    }
    for bad in ["224.0.0.1", "255.255.255.255", "ff02::1", "ff00::1"] {
        let cfg = RtrdConfig {
            bind_address: ip(bad),
            ..RtrdConfig::default()
        };
        assert!(
            has(&cfg, "bind_address", "invalid_bind_address"),
            "expected invalid bind address {bad}"
        );
    }
}

#[test]
fn validation_max_version_port_socket() {
    for good in [0u8, 1, 2] {
        let cfg = RtrdConfig {
            max_version: good,
            ..RtrdConfig::default()
        };
        assert!(
            cfg.validate().is_valid(),
            "expected valid max_version {good}"
        );
    }
    for bad in [3u8, 4, 255] {
        let cfg = RtrdConfig {
            max_version: bad,
            ..RtrdConfig::default()
        };
        assert!(has(&cfg, "max_version", "invalid_max_version"));
    }

    let cfg = RtrdConfig {
        port: 0,
        ..RtrdConfig::default()
    };
    assert!(has(&cfg, "port", "invalid_port"));
    let cfg = RtrdConfig {
        port: 1,
        ..RtrdConfig::default()
    };
    assert!(cfg.validate().is_valid());

    for good in ["/var/run/rtrd.sock", "/tmp/rtrd.sock", "/run/rtr.sock"] {
        let cfg = RtrdConfig {
            socket: Some(good.to_string()),
            ..RtrdConfig::default()
        };
        assert!(cfg.validate().is_valid(), "expected valid socket {good}");
    }
    for bad in [
        "",
        "relative.sock",
        "/",
        "/var/run/../rtrd.sock",
        "/var/run/rtrd.sock/",
        "/var/run/bad socket",
        "/var/run/bad\nsocket",
    ] {
        let cfg = RtrdConfig {
            socket: Some(bad.to_string()),
            ..RtrdConfig::default()
        };
        assert!(
            has(&cfg, "socket", "invalid_socket"),
            "expected invalid socket {bad:?}"
        );
    }
}

#[test]
fn validation_runs_while_disabled() {
    let cfg = RtrdConfig {
        enabled: false,
        bind_address: ip("ff02::1"),
        max_version: 3,
        port: 0,
        socket: Some("relative.sock".to_string()),
        ..RtrdConfig::default()
    };
    assert!(has(&cfg, "bind_address", "invalid_bind_address"));
    assert!(has(&cfg, "max_version", "invalid_max_version"));
    assert!(has(&cfg, "port", "invalid_port"));
    assert!(has(&cfg, "socket", "invalid_socket"));
}
