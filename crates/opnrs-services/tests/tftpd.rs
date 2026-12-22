use opnrs_core::Severity;
use opnrs_services::tftpd::{render_tftpd_flags, TftpdConfig};
use std::net::IpAddr;

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

fn codes(cfg: &TftpdConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &TftpdConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg = TftpdConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.directory, "/tftpboot");
    assert_eq!(cfg.listen_address, None);
    assert_eq!(cfg.port, None);
    assert!(!cfg.ipv4_only);
    assert!(!cfg.ipv6_only);
    assert!(!cfg.create_files);
    assert!(!cfg.write);
    assert!(!cfg.ip_subdirs);
    assert_eq!(cfg.rewrite_socket, None);
    assert!(!cfg.verbose);
    assert!(!cfg.foreground);
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg.validate().warning_count(), 0);
    assert_eq!(render_tftpd_flags(&cfg), vec!["/tftpboot".to_string()]);
    assert_eq!(cfg.render_tftpd_flags(), vec!["/tftpboot".to_string()]);

    let parsed: TftpdConfig = toml::from_str(
        r#"
enabled = true
port = 6969
verbose = true
"#,
    )
    .unwrap();
    assert!(parsed.enabled);
    assert_eq!(parsed.directory, "/tftpboot");
    assert_eq!(parsed.port, Some(6969));
    assert!(parsed.verbose);
    assert!(!parsed.foreground);
    assert!(parsed.validate().is_valid());

    let empty: TftpdConfig = toml::from_str("").unwrap();
    assert_eq!(empty, TftpdConfig::default());
}

#[test]
fn toml_and_json_roundtrip() {
    let cfg = TftpdConfig {
        enabled: true,
        directory: "/srv/tftp".to_string(),
        listen_address: Some(ip("192.0.2.10")),
        port: Some(6969),
        ipv4_only: true,
        ipv6_only: false,
        create_files: true,
        write: true,
        ip_subdirs: false,
        rewrite_socket: Some("/var/run/tftpd.sock".to_string()),
        verbose: true,
        foreground: true,
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let text = toml::to_string(&cfg).unwrap();
    let back: TftpdConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: TftpdConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn render_flags_all_options_exact() {
    let cfg = TftpdConfig {
        enabled: true,
        directory: "/srv/tftp".to_string(),
        listen_address: Some(ip("192.0.2.10")),
        port: Some(6969),
        ipv4_only: true,
        ipv6_only: false,
        create_files: false,
        write: true,
        ip_subdirs: true,
        rewrite_socket: None,
        verbose: true,
        foreground: true,
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let expected = vec![
        "-4".to_string(),
        "-d".to_string(),
        "-i".to_string(),
        "-l".to_string(),
        "192.0.2.10".to_string(),
        "-p".to_string(),
        "6969".to_string(),
        "-v".to_string(),
        "-w".to_string(),
        "/srv/tftp".to_string(),
    ];
    assert_eq!(render_tftpd_flags(&cfg), expected);
    assert_eq!(cfg.render_tftpd_flags(), expected);

    let create = TftpdConfig {
        directory: "/tftpboot".to_string(),
        ipv6_only: true,
        create_files: true,
        write: true,
        rewrite_socket: Some("/var/run/tftpd.sock".to_string()),
        ..TftpdConfig::default()
    };
    assert!(create.validate().is_valid(), "{:?}", create.validate());
    assert_eq!(
        render_tftpd_flags(&create),
        vec![
            "-6".to_string(),
            "-c".to_string(),
            "-r".to_string(),
            "/var/run/tftpd.sock".to_string(),
            "/tftpboot".to_string(),
        ]
    );
    assert!(!render_tftpd_flags(&create).contains(&"-w".to_string()));

    let write_only = TftpdConfig {
        write: true,
        ..TftpdConfig::default()
    };
    assert!(write_only.validate().is_valid());
    assert_eq!(
        render_tftpd_flags(&write_only),
        vec!["-w".to_string(), "/tftpboot".to_string()]
    );

    let foreground_only = TftpdConfig {
        foreground: true,
        ..TftpdConfig::default()
    };
    assert_eq!(
        render_tftpd_flags(&foreground_only),
        vec!["-d".to_string(), "/tftpboot".to_string()]
    );
}

#[test]
fn validation_directory_and_port() {
    for good in ["/tftpboot", "/srv/tftp", "/var/tftp", "/data"] {
        let mut cfg = TftpdConfig {
            enabled: true,
            directory: good.to_string(),
            ..TftpdConfig::default()
        };
        assert!(cfg.validate().is_valid(), "expected valid directory {good}");
        cfg.port = Some(1);
        assert!(cfg.validate().is_valid());
        cfg.port = Some(65535);
        assert!(cfg.validate().is_valid());
    }
    for bad in [
        "",
        "relative",
        "/",
        "/tftpboot/",
        "/etc/../tftpboot",
        "/bad path",
        "/bad\npath",
    ] {
        let cfg = TftpdConfig {
            directory: bad.to_string(),
            ..TftpdConfig::default()
        };
        assert!(
            has(&cfg, "directory", "invalid_directory"),
            "expected invalid directory {bad:?}"
        );
    }

    let cfg = TftpdConfig {
        port: Some(240),
        ..TftpdConfig::default()
    };
    assert!(cfg.validate().is_valid());
    let cfg = TftpdConfig {
        port: Some(0),
        ..TftpdConfig::default()
    };
    assert!(has(&cfg, "port", "invalid_port"));
}

#[test]
fn validation_conflicting_options() {
    let cfg = TftpdConfig {
        ipv4_only: true,
        ipv6_only: true,
        ..TftpdConfig::default()
    };
    assert!(has(&cfg, "ipv6_only", "conflicting_address_family"));

    for (ipv4_only, ipv6_only) in [(true, false), (false, true), (false, false)] {
        let cfg = TftpdConfig {
            ipv4_only,
            ipv6_only,
            ..TftpdConfig::default()
        };
        assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
    }

    let cfg = TftpdConfig {
        ip_subdirs: true,
        rewrite_socket: Some("/var/run/tftpd.sock".to_string()),
        ..TftpdConfig::default()
    };
    assert!(has(&cfg, "rewrite_socket", "conflicting_ip_subdirs"));

    let cfg = TftpdConfig {
        ip_subdirs: true,
        ..TftpdConfig::default()
    };
    assert!(cfg.validate().is_valid());
    let cfg = TftpdConfig {
        rewrite_socket: Some("/var/run/tftpd.sock".to_string()),
        ..TftpdConfig::default()
    };
    assert!(cfg.validate().is_valid());

    let cfg = TftpdConfig {
        ip_subdirs: true,
        rewrite_socket: Some("relative.sock".to_string()),
        ..TftpdConfig::default()
    };
    assert!(has(&cfg, "rewrite_socket", "conflicting_ip_subdirs"));
    assert!(has(&cfg, "rewrite_socket", "invalid_rewrite_socket"));
}

#[test]
fn validation_listen_address_and_rewrite_socket() {
    for good in ["0.0.0.0", "::", "192.0.2.1", "127.0.0.1", "2001:db8::1"] {
        let cfg = TftpdConfig {
            listen_address: Some(ip(good)),
            ..TftpdConfig::default()
        };
        assert!(
            cfg.validate().is_valid(),
            "expected valid listen address {good}"
        );
    }
    for bad in ["224.0.0.1", "255.255.255.255", "ff02::1", "ff00::1"] {
        let cfg = TftpdConfig {
            listen_address: Some(ip(bad)),
            ..TftpdConfig::default()
        };
        assert!(
            has(&cfg, "listen_address", "invalid_listen_address"),
            "expected invalid listen address {bad}"
        );
    }

    let cfg = TftpdConfig {
        ipv4_only: true,
        listen_address: Some(ip("2001:db8::1")),
        ..TftpdConfig::default()
    };
    assert!(has(&cfg, "listen_address", "address_family_mismatch"));

    let cfg = TftpdConfig {
        ipv6_only: true,
        listen_address: Some(ip("192.0.2.1")),
        ..TftpdConfig::default()
    };
    assert!(has(&cfg, "listen_address", "address_family_mismatch"));

    let cfg = TftpdConfig {
        ipv4_only: true,
        listen_address: Some(ip("192.0.2.1")),
        ..TftpdConfig::default()
    };
    assert!(cfg.validate().is_valid());
    let cfg = TftpdConfig {
        ipv6_only: true,
        listen_address: Some(ip("2001:db8::1")),
        ..TftpdConfig::default()
    };
    assert!(cfg.validate().is_valid());

    for good in [
        "/var/run/tftpd.sock",
        "/run/tftp.sock",
        "/tmp/tftpd-example.sock",
    ] {
        let cfg = TftpdConfig {
            rewrite_socket: Some(good.to_string()),
            ..TftpdConfig::default()
        };
        assert!(cfg.validate().is_valid(), "expected valid socket {good}");
    }
    for bad in [
        "",
        "relative.sock",
        "/",
        "/var/run/../tftp.sock",
        "/var/run/tftp.sock/",
        "/var/run/bad socket",
        "/var/run/bad\nsocket",
    ] {
        let cfg = TftpdConfig {
            rewrite_socket: Some(bad.to_string()),
            ..TftpdConfig::default()
        };
        assert!(
            has(&cfg, "rewrite_socket", "invalid_rewrite_socket"),
            "expected invalid rewrite socket {bad:?}"
        );
    }
}

#[test]
fn validation_runs_while_disabled_and_create_without_write_is_valid() {
    let cfg = TftpdConfig {
        enabled: false,
        directory: "relative".to_string(),
        port: Some(0),
        ..TftpdConfig::default()
    };
    assert!(has(&cfg, "directory", "invalid_directory"));
    assert!(has(&cfg, "port", "invalid_port"));

    let cfg = TftpdConfig {
        enabled: true,
        create_files: true,
        write: false,
        ..TftpdConfig::default()
    };
    assert!(cfg.validate().is_valid());
    assert_eq!(
        render_tftpd_flags(&cfg),
        vec!["-c".to_string(), "/tftpboot".to_string()]
    );
}
