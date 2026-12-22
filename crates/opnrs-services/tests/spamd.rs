#![allow(clippy::field_reassign_with_default)]

use opnrs_services::spamd::{
    preserve_spamd_secrets, redact_spamd, render_spamd_allowed_domains, render_spamd_anchor,
    render_spamd_conf, render_spamd_flags, render_spamd_key, render_spamd_setup_flags,
    render_spamlogd_flags, SpamdConfig, SpamdErrorCode, SpamdList, SpamdListCapability,
    SpamdListMethod, SpamdMode, REDACTED, SPAMD_BLACK_TABLE, SPAMD_WHITE_TABLE,
};

fn valid_config() -> SpamdConfig {
    SpamdConfig {
        enabled: true,
        lists: vec![
            SpamdList {
                name: "blocklist".to_string(),
                capability: SpamdListCapability::Black,
                message: Some("Your address %A is blocked".to_string()),
                message_file: None,
                method: SpamdListMethod::Http,
                source: "lists.example.test/block.txt".to_string(),
            },
            SpamdList {
                name: "allowlist".to_string(),
                capability: SpamdListCapability::White,
                message: Some("Your address %A is allowed".to_string()),
                message_file: None,
                method: SpamdListMethod::File,
                source: "/etc/mail/allow.txt".to_string(),
            },
        ],
        all_order: vec!["blocklist".to_string(), "allowlist".to_string()],
        allowed_domains: vec!["@example.com".to_string(), "example.org".to_string()],
        sync_targets: vec!["em0:2".to_string(), "192.0.2.10".to_string()],
        sync_listen: Some("em1".to_string()),
        sync_key: Some("super-secret-sync-key".to_string()),
        pf_interfaces: vec!["em0".to_string()],
        ..Default::default()
    }
}

fn assert_error(cfg: &SpamdConfig, path: &str, code: &str) {
    let report = cfg.validate();
    let errors: Vec<(String, String)> = report
        .errors()
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect();
    assert!(
        errors
            .iter()
            .any(|(issue_path, issue_code)| issue_path == path && issue_code == code),
        "expected ({path}, {code}), got {errors:?}"
    );
}

#[test]
fn defaults_and_empty_renderers() {
    let cfg = SpamdConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.mode, SpamdMode::Greylist);
    assert_eq!(cfg.error_code, SpamdErrorCode::Code450);
    assert_eq!(cfg.error_code.as_u16(), 450);
    assert_eq!(SpamdErrorCode::Code550.as_u16(), 550);
    assert_eq!(cfg.max_connections, 800);
    assert_eq!(cfg.max_black, None);
    assert_eq!(
        cfg.bind_address,
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(cfg.port, 8025);
    assert_eq!(cfg.banner_hostname, None);
    assert_eq!(cfg.banner_version, None);
    assert_eq!(cfg.tls_cert, None);
    assert_eq!(cfg.tls_key, None);
    assert_eq!(cfg.passtime_minutes, 25);
    assert_eq!(cfg.greyexp_hours, 4);
    assert_eq!(cfg.whiteexp_hours, 864);
    assert_eq!(cfg.grey_stutter_seconds, 10);
    assert_eq!(cfg.char_delay_seconds, 1);
    assert_eq!(cfg.receive_window, None);
    assert!(!cfg.debug);
    assert!(!cfg.verbose);
    assert_eq!(cfg.low_priority_mx, None);
    assert_eq!(cfg.sync_listen, None);
    assert!(cfg.sync_targets.is_empty());
    assert_eq!(cfg.sync_key, None);
    assert!(cfg.allowed_domains.is_empty());
    assert!(cfg.lists.is_empty());
    assert!(cfg.all_order.is_empty());
    assert!(cfg.pf_interfaces.is_empty());
    assert_eq!(cfg.pf_smtp_port, 25);
    assert!(cfg.spamlogd_enabled);
    assert!(!cfg.spamlogd_debug);
    assert!(!cfg.spamlogd_inbound_only);
    assert_eq!(cfg.spamlogd_interface, None);
    assert_eq!(cfg.spamlogd_pflog_interface, "pflog0");
    assert_eq!(cfg.spamlogd_whiteexp, None);
    assert!(cfg.spamlogd_sync_targets.is_empty());
    assert!(cfg.validate().is_valid());

    assert!(cfg.render_spamd_flags().is_empty());
    assert!(cfg.render_spamlogd_flags().is_empty());
    assert!(cfg.render_spamd_setup_flags().is_empty());
    assert_eq!(cfg.render_spamd_anchor(), "");
    assert_eq!(cfg.render_spamd_allowed_domains(), "");
    assert_eq!(cfg.render_spamd_key(), None);
    assert_eq!(
        cfg.render_spamd_conf(),
        "# Managed by opnrs - do not edit\nall:\n"
    );
    assert_eq!(SPAMD_WHITE_TABLE, "spamd-white");
    assert_eq!(SPAMD_BLACK_TABLE, "spamd");
}

#[test]
fn partial_toml_defaults_and_error_code_forms() {
    let cfg: SpamdConfig = toml::from_str(
        r#"
enabled = true
mode = "blacklist_only"
error_code = 550
port = 8026
sync_key = "secret"
spamlogd_enabled = false
spamlogd_whiteexp = 100

[[lists]]
name = "block"
capability = "black"
message = "Blocked"
method = "https"
source = "example.test/list.txt"

[[lists]]
name = "allow"
capability = "white"
source = "/etc/mail/allow.txt"
"#,
    )
    .unwrap();
    assert!(cfg.enabled);
    assert_eq!(cfg.mode, SpamdMode::BlacklistOnly);
    assert_eq!(cfg.error_code, SpamdErrorCode::Code550);
    assert_eq!(cfg.port, 8026);
    assert_eq!(cfg.max_connections, 800);
    assert_eq!(
        cfg.bind_address,
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(cfg.passtime_minutes, 25);
    assert_eq!(cfg.greyexp_hours, 4);
    assert_eq!(cfg.whiteexp_hours, 864);
    assert_eq!(cfg.grey_stutter_seconds, 10);
    assert_eq!(cfg.char_delay_seconds, 1);
    assert_eq!(cfg.pf_smtp_port, 25);
    assert_eq!(cfg.spamlogd_pflog_interface, "pflog0");
    assert!(!cfg.spamlogd_enabled);
    assert_eq!(cfg.spamlogd_whiteexp, Some(100));
    assert_eq!(cfg.lists.len(), 2);
    assert_eq!(cfg.lists[0].method, SpamdListMethod::Https);
    assert_eq!(cfg.lists[0].message.as_deref(), Some("Blocked"));
    assert_eq!(cfg.lists[1].method, SpamdListMethod::File);
    assert_eq!(cfg.lists[1].message, None);
    assert!(cfg.all_order.is_empty());
    assert!(cfg.validate().is_valid());

    let from_string: SpamdConfig = toml::from_str("error_code = \"450\"\n").unwrap();
    assert_eq!(from_string.error_code, SpamdErrorCode::Code450);
    let alias: SpamdConfig = toml::from_str("mode = \"BlacklistOnly\"\n").unwrap();
    assert_eq!(alias.mode, SpamdMode::BlacklistOnly);
    let bad_code = toml::from_str::<SpamdConfig>("error_code = 451\n");
    assert!(bad_code.is_err());
    let bad_string = toml::from_str::<SpamdConfig>("error_code = \"451\"\n");
    assert!(bad_string.is_err());
}

#[test]
fn serde_roundtrip_all_fields_and_methods() {
    let mut cfg = valid_config();
    cfg.mode = SpamdMode::BlacklistOnly;
    cfg.error_code = SpamdErrorCode::Code550;
    cfg.max_connections = 900;
    cfg.max_black = Some(600);
    cfg.bind_address = "192.0.2.1".parse().unwrap();
    cfg.port = 8026;
    cfg.banner_hostname = Some("mail.example.test".to_string());
    cfg.banner_version = Some("OpenBSD-spamd-8.0".to_string());
    cfg.tls_cert = Some("/etc/ssl/spamd.crt".to_string());
    cfg.tls_key = Some("/etc/ssl/private/spamd.key".to_string());
    cfg.passtime_minutes = 30;
    cfg.greyexp_hours = 6;
    cfg.whiteexp_hours = 1000;
    cfg.grey_stutter_seconds = 20;
    cfg.char_delay_seconds = 2;
    cfg.receive_window = Some(65535);
    cfg.debug = true;
    cfg.verbose = true;
    cfg.low_priority_mx = Some("192.0.2.25".parse().unwrap());
    cfg.pf_interfaces = vec!["em0".to_string(), "em1".to_string()];
    cfg.pf_smtp_port = 2525;
    cfg.spamlogd_debug = true;
    cfg.spamlogd_inbound_only = true;
    cfg.spamlogd_interface = Some("em0".to_string());
    cfg.spamlogd_pflog_interface = "pflog1".to_string();
    cfg.spamlogd_whiteexp = Some(2160);
    cfg.spamlogd_sync_targets = vec!["em1".to_string(), "192.0.2.11".to_string()];
    cfg.lists = vec![
        SpamdList {
            name: "http-list".to_string(),
            capability: SpamdListCapability::White,
            message: None,
            message_file: None,
            method: SpamdListMethod::Http,
            source: "lists.example.test/http.txt".to_string(),
        },
        SpamdList {
            name: "https-list".to_string(),
            capability: SpamdListCapability::White,
            message: Some("Blocked".to_string()),
            message_file: None,
            method: SpamdListMethod::Https,
            source: "lists.example.test/https.txt".to_string(),
        },
        SpamdList {
            name: "ftp-list".to_string(),
            capability: SpamdListCapability::White,
            message: None,
            message_file: Some("/etc/mail/message.txt".to_string()),
            method: SpamdListMethod::Ftp,
            source: "ftp.example.test/ftp.txt".to_string(),
        },
        SpamdList {
            name: "file-list".to_string(),
            capability: SpamdListCapability::White,
            message: None,
            message_file: None,
            method: SpamdListMethod::File,
            source: "/etc/mail/list.txt".to_string(),
        },
        SpamdList {
            name: "exec-list".to_string(),
            capability: SpamdListCapability::White,
            message: None,
            message_file: None,
            method: SpamdListMethod::Exec,
            source: "/usr/local/bin/fetch-list --flag value".to_string(),
        },
    ];
    cfg.all_order = vec![
        "http-list".to_string(),
        "https-list".to_string(),
        "ftp-list".to_string(),
        "file-list".to_string(),
        "exec-list".to_string(),
    ];
    assert!(cfg.validate().is_valid());

    let toml_text = toml::to_string(&cfg).unwrap();
    let back: SpamdConfig = toml::from_str(&toml_text).unwrap();
    assert_eq!(back, cfg);

    let json_text = serde_json::to_string(&cfg).unwrap();
    let json_back: SpamdConfig = serde_json::from_str(&json_text).unwrap();
    assert_eq!(json_back, cfg);
}

#[test]
fn validation_rejects_scalar_ranges_and_addresses() {
    let base = SpamdConfig::default();

    let mut cfg = base.clone();
    cfg.max_connections = 0;
    assert_error(&cfg, "max_connections", "invalid_max_connections");

    let mut cfg = base.clone();
    cfg.max_connections = 200;
    assert_error(&cfg, "max_connections", "invalid_max_connections");

    let mut cfg = base.clone();
    cfg.max_black = Some(801);
    assert_error(&cfg, "max_black", "max_black_exceeds_max_connections");

    let mut cfg = base.clone();
    cfg.max_black = Some(800);
    assert!(cfg.validate().is_valid());

    let mut cfg = base.clone();
    cfg.bind_address = "0.0.0.0".parse().unwrap();
    assert_error(&cfg, "bind_address", "invalid_bind_address");

    let mut cfg = base.clone();
    cfg.bind_address = "ff02::1".parse().unwrap();
    assert_error(&cfg, "bind_address", "invalid_bind_address");

    let mut cfg = base.clone();
    cfg.port = 0;
    assert_error(&cfg, "port", "invalid_port");

    let mut cfg = base.clone();
    cfg.banner_hostname = Some("bad host".to_string());
    assert_error(&cfg, "banner_hostname", "invalid_banner_hostname");

    let mut cfg = base.clone();
    cfg.banner_hostname = Some("mail.example.test".to_string());
    assert!(cfg.validate().is_valid());

    let mut cfg = base.clone();
    cfg.banner_version = Some(String::new());
    assert_error(&cfg, "banner_version", "invalid_banner_version");

    let mut cfg = base.clone();
    cfg.banner_version = Some("bad\nbanner".to_string());
    assert_error(&cfg, "banner_version", "invalid_banner_version");

    let mut cfg = base.clone();
    cfg.banner_version = Some("bad banner".to_string());
    assert_error(&cfg, "banner_version", "invalid_banner_version");

    let mut cfg = base.clone();
    cfg.banner_version = Some("OpenBSD-spamd-8.0".to_string());
    assert!(cfg.validate().is_valid());

    let mut cfg = base.clone();
    cfg.passtime_minutes = 0;
    assert_error(&cfg, "passtime_minutes", "invalid_passtime");

    let mut cfg = base.clone();
    cfg.greyexp_hours = 0;
    assert_error(&cfg, "greyexp_hours", "invalid_greyexp");

    let mut cfg = base.clone();
    cfg.whiteexp_hours = 0;
    assert_error(&cfg, "whiteexp_hours", "invalid_whiteexp");

    let mut cfg = base.clone();
    cfg.grey_stutter_seconds = 91;
    assert_error(&cfg, "grey_stutter_seconds", "invalid_grey_stutter");

    let mut cfg = base.clone();
    cfg.grey_stutter_seconds = 0;
    assert!(cfg.validate().is_valid());

    let mut cfg = base.clone();
    cfg.grey_stutter_seconds = 90;
    assert!(cfg.validate().is_valid());

    let mut cfg = base.clone();
    cfg.char_delay_seconds = 11;
    assert_error(&cfg, "char_delay_seconds", "invalid_char_delay");

    let mut cfg = base.clone();
    cfg.char_delay_seconds = 0;
    assert!(cfg.validate().is_valid());

    let mut cfg = base.clone();
    cfg.char_delay_seconds = 10;
    assert!(cfg.validate().is_valid());

    let mut cfg = base.clone();
    cfg.receive_window = Some(0);
    assert_error(&cfg, "receive_window", "invalid_receive_window");

    let mut cfg = base.clone();
    cfg.receive_window = Some(i32::MAX as u32 + 1);
    assert_error(&cfg, "receive_window", "invalid_receive_window");

    let mut cfg = base.clone();
    cfg.receive_window = Some(i32::MAX as u32);
    assert!(cfg.validate().is_valid());

    let mut cfg = base.clone();
    cfg.low_priority_mx = Some("2001:db8::1".parse().unwrap());
    assert_error(&cfg, "low_priority_mx", "invalid_low_priority_mx");

    let mut cfg = base.clone();
    cfg.low_priority_mx = Some("224.0.0.1".parse().unwrap());
    assert_error(&cfg, "low_priority_mx", "invalid_low_priority_mx");

    let mut cfg = base.clone();
    cfg.low_priority_mx = Some("0.0.0.0".parse().unwrap());
    assert_error(&cfg, "low_priority_mx", "invalid_low_priority_mx");

    let mut cfg = base;
    cfg.low_priority_mx = Some("192.0.2.25".parse().unwrap());
    assert!(cfg.validate().is_valid());
}

#[test]
fn validation_checks_tls_pair_and_paths() {
    let base = SpamdConfig::default();

    let mut cfg = base.clone();
    cfg.tls_cert = Some("/etc/ssl/spamd.crt".to_string());
    assert_error(&cfg, "tls_key", "tls_pair_required");

    let mut cfg = base.clone();
    cfg.tls_key = Some("/etc/ssl/private/spamd.key".to_string());
    assert_error(&cfg, "tls_cert", "tls_pair_required");

    let mut cfg = base.clone();
    cfg.tls_cert = Some("relative.crt".to_string());
    cfg.tls_key = Some("/etc/ssl/private/spamd.key".to_string());
    assert_error(&cfg, "tls_cert", "invalid_path");

    let mut cfg = base.clone();
    cfg.tls_cert = Some("/etc/ssl/spamd.crt".to_string());
    cfg.tls_key = Some("/etc/../private/spamd.key".to_string());
    assert_error(&cfg, "tls_key", "invalid_path");

    let mut cfg = base;
    cfg.tls_cert = Some("/etc/ssl/spamd.crt".to_string());
    cfg.tls_key = Some("/etc/ssl/private/spamd.key".to_string());
    assert!(cfg.validate().is_valid());
}

#[test]
fn validation_checks_sync_targets_and_allowed_domains() {
    let base = SpamdConfig::default();

    for target in ["em0", "em0:1", "em0:255", "192.0.2.10", "mx.example.test"] {
        let mut cfg = base.clone();
        cfg.sync_targets = vec![target.to_string()];
        assert!(
            cfg.validate().is_valid(),
            "expected valid sync target {target}"
        );
    }
    for target in [
        "",
        "bad host",
        "em0:0",
        "em0:256",
        "em0:abc",
        "2001:db8::1",
        "0.0.0.0",
        "224.0.0.1",
    ] {
        let mut cfg = base.clone();
        cfg.sync_targets = vec![target.to_string()];
        assert_error(&cfg, "sync_targets[0]", "invalid_sync_target");
    }

    let mut cfg = base.clone();
    cfg.sync_listen = Some("Em0".to_string());
    assert_error(&cfg, "sync_listen", "invalid_interface");

    let mut cfg = base.clone();
    cfg.sync_listen = Some("em0".to_string());
    assert!(cfg.validate().is_valid());

    let mut cfg = base.clone();
    cfg.allowed_domains = vec![
        "@example.com".to_string(),
        "example.org".to_string(),
        "mail.example.test".to_string(),
    ];
    assert!(cfg.validate().is_valid());

    for domain in [
        "",
        "@",
        ".example.com",
        "example.org.",
        "a..b",
        "bad domain",
        "http://example.com",
    ] {
        let mut cfg = base.clone();
        cfg.allowed_domains = vec![domain.to_string()];
        assert_error(&cfg, "allowed_domains[0]", "invalid_domain");
    }
}

fn black_list() -> SpamdList {
    SpamdList {
        name: "block".to_string(),
        capability: SpamdListCapability::Black,
        message: Some("Blocked".to_string()),
        message_file: None,
        method: SpamdListMethod::File,
        source: "/etc/mail/list.txt".to_string(),
    }
}

fn white_list() -> SpamdList {
    SpamdList {
        name: "allow".to_string(),
        capability: SpamdListCapability::White,
        message: None,
        message_file: None,
        method: SpamdListMethod::File,
        source: "/etc/mail/allow.txt".to_string(),
    }
}

#[test]
fn validation_checks_lists_and_all_order() {
    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![black_list()];
    cfg.all_order = vec!["block".to_string()];
    assert!(cfg.validate().is_valid());

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![SpamdList {
        name: "all".to_string(),
        ..black_list()
    }];
    assert_error(&cfg, "lists[0].name", "reserved_name");

    for bad_name in ["bad name", "has:colon", "", "1bad/name"] {
        let mut cfg = SpamdConfig::default();
        cfg.lists = vec![SpamdList {
            name: bad_name.to_string(),
            ..black_list()
        }];
        assert_error(&cfg, "lists[0].name", "invalid_name");
    }

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![black_list(), black_list()];
    cfg.all_order = vec!["block".to_string()];
    assert_error(&cfg, "lists[1].name", "duplicate_name");

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![SpamdList {
        message: None,
        ..black_list()
    }];
    assert_error(&cfg, "lists[0].message", "message_required");

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![SpamdList {
        message: Some(String::new()),
        ..black_list()
    }];
    assert_error(&cfg, "lists[0].message", "invalid_message");

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![SpamdList {
        message: Some("bad\rcontrol".to_string()),
        ..black_list()
    }];
    assert_error(&cfg, "lists[0].message", "invalid_message");

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![SpamdList {
        message: Some("line one\nline two".to_string()),
        ..black_list()
    }];
    assert!(cfg.validate().is_valid());

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![SpamdList {
        message: Some("x".repeat(2049)),
        ..black_list()
    }];
    assert_error(&cfg, "lists[0].message", "invalid_message");

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![SpamdList {
        message_file: Some("/etc/mail/message.txt".to_string()),
        ..black_list()
    }];
    assert_error(&cfg, "lists[0].message", "message_conflict");

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![SpamdList {
        message: None,
        message_file: Some("relative/message.txt".to_string()),
        ..black_list()
    }];
    assert_error(&cfg, "lists[0].message_file", "invalid_message_file");

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![white_list()];
    cfg.all_order = vec!["allow".to_string()];
    assert!(cfg.validate().is_valid());

    for source in ["", "   ", "relative/list.txt"] {
        let mut cfg = SpamdConfig::default();
        cfg.lists = vec![SpamdList {
            source: source.to_string(),
            ..black_list()
        }];
        if source.trim().is_empty() {
            assert_error(&cfg, "lists[0].source", "source_required");
        } else {
            assert_error(&cfg, "lists[0].source", "invalid_source");
        }
    }

    for method_source in [
        (SpamdListMethod::Http, "http://lists.example.test/list.txt"),
        (SpamdListMethod::Http, "bad host/list.txt"),
        (
            SpamdListMethod::Https,
            "https://lists.example.test/list.txt",
        ),
        (SpamdListMethod::Ftp, "ftp://ftp.example.test/list.txt"),
        (SpamdListMethod::File, "/etc/../list.txt"),
        (SpamdListMethod::Exec, "fetch-list --flag"),
        (SpamdListMethod::Exec, "/usr/local/bin/fetch \"arg\""),
        (SpamdListMethod::Exec, "/usr/local/bin/fetch\narg"),
    ] {
        let mut cfg = SpamdConfig::default();
        cfg.lists = vec![SpamdList {
            method: method_source.0,
            source: method_source.1.to_string(),
            ..black_list()
        }];
        assert_error(&cfg, "lists[0].source", "invalid_source");
    }

    for method_source in [
        (SpamdListMethod::Http, "lists.example.test/http.txt"),
        (SpamdListMethod::Https, "lists.example.test:8443/https.txt"),
        (SpamdListMethod::Ftp, "ftp.example.test/ftp.txt"),
        (SpamdListMethod::File, "/etc/mail/list.txt"),
        (
            SpamdListMethod::Exec,
            "/usr/local/bin/fetch-list --flag value",
        ),
    ] {
        let mut cfg = SpamdConfig::default();
        cfg.lists = vec![SpamdList {
            method: method_source.0,
            source: method_source.1.to_string(),
            ..black_list()
        }];
        assert!(
            cfg.validate().is_valid(),
            "expected valid {method_source:?}"
        );
    }

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![black_list(), white_list()];
    cfg.all_order = vec!["missing".to_string()];
    assert_error(&cfg, "all_order[0]", "unknown_list");

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![black_list(), white_list()];
    cfg.all_order = vec!["block".to_string()];
    assert!(cfg.validate().is_valid());

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![black_list(), white_list()];
    cfg.all_order = vec!["block".to_string(), "allow".to_string()];
    assert!(cfg.validate().is_valid());

    let mut cfg = SpamdConfig::default();
    let mut second_black = black_list();
    second_black.name = "block2".to_string();
    cfg.lists = vec![black_list(), white_list(), second_black];
    cfg.all_order = vec![
        "block".to_string(),
        "allow".to_string(),
        "block2".to_string(),
        "allow".to_string(),
    ];
    assert!(cfg.validate().is_valid());

    let mut cfg = SpamdConfig::default();
    cfg.lists = vec![black_list()];
    cfg.all_order = vec!["block".to_string(), "block".to_string()];
    assert_error(&cfg, "all_order[1]", "duplicate_list_in_all");
}

#[test]
fn validation_checks_pf_anchor_and_spamlogd_fields() {
    let base = SpamdConfig::default();

    let mut cfg = base.clone();
    cfg.pf_interfaces = vec!["em0".to_string(), "em1".to_string()];
    cfg.pf_smtp_port = 2525;
    assert!(cfg.validate().is_valid());

    let mut cfg = base.clone();
    cfg.pf_interfaces = vec!["Em0".to_string()];
    assert_error(&cfg, "pf_interfaces[0]", "invalid_interface");

    let mut cfg = base.clone();
    cfg.pf_interfaces = vec!["em0".to_string(), "em0".to_string()];
    assert_error(&cfg, "pf_interfaces[1]", "duplicate_interface");

    let mut cfg = base.clone();
    cfg.pf_smtp_port = 0;
    assert_error(&cfg, "pf_smtp_port", "invalid_port");

    let mut cfg = base.clone();
    cfg.spamlogd_interface = Some("Em0".to_string());
    assert_error(&cfg, "spamlogd_interface", "invalid_interface");

    let mut cfg = base.clone();
    cfg.spamlogd_interface = Some("em0".to_string());
    assert!(cfg.validate().is_valid());

    let mut cfg = base.clone();
    cfg.spamlogd_pflog_interface = String::new();
    assert_error(&cfg, "spamlogd_pflog_interface", "invalid_interface");

    let mut cfg = base.clone();
    cfg.spamlogd_pflog_interface = "pf log".to_string();
    assert_error(&cfg, "spamlogd_pflog_interface", "invalid_interface");

    let mut cfg = base.clone();
    cfg.spamlogd_pflog_interface = "pflog1".to_string();
    assert!(cfg.validate().is_valid());

    for hours in [0u16, 2161] {
        let mut cfg = base.clone();
        cfg.spamlogd_whiteexp = Some(hours);
        assert_error(&cfg, "spamlogd_whiteexp", "invalid_whiteexp");
    }
    for hours in [1u16, 2160] {
        let mut cfg = base.clone();
        cfg.spamlogd_whiteexp = Some(hours);
        assert!(cfg.validate().is_valid());
    }

    let mut cfg = base.clone();
    cfg.spamlogd_sync_targets = vec!["em0:0".to_string()];
    assert_error(&cfg, "spamlogd_sync_targets[0]", "invalid_sync_target");

    let mut cfg = base;
    cfg.spamlogd_sync_targets = vec!["em1:2".to_string(), "198.51.100.5".to_string()];
    assert!(cfg.validate().is_valid());
}

#[test]
fn render_spamd_conf_exact_syntax_and_escaping() {
    let cfg = SpamdConfig {
        lists: vec![
            SpamdList {
                name: "blocklist".to_string(),
                capability: SpamdListCapability::Black,
                message: Some(
                    "Your address %A is \"blocked\" by C:\\lists\nSecond line".to_string(),
                ),
                message_file: None,
                method: SpamdListMethod::Https,
                source: "lists.example.test/block.txt".to_string(),
            },
            SpamdList {
                name: "allowlist".to_string(),
                capability: SpamdListCapability::White,
                message: None,
                message_file: Some("/etc/mail/allow-message.txt".to_string()),
                method: SpamdListMethod::File,
                source: "/etc/mail/allow.txt".to_string(),
            },
            SpamdList {
                name: "quiet-white".to_string(),
                capability: SpamdListCapability::White,
                message: None,
                message_file: None,
                method: SpamdListMethod::Ftp,
                source: "ftp.example.test/white.txt".to_string(),
            },
        ],
        all_order: vec![
            "blocklist".to_string(),
            "allowlist".to_string(),
            "quiet-white".to_string(),
        ],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid());
    let expected = r##"# Managed by opnrs - do not edit
all:\
	:blocklist:allowlist:quiet-white:

blocklist:\
	:black:\
	:msg="Your address %A is \"blocked\" by C:\\lists\nSecond line":\
	:method=https:\
	:file=lists.example.test/block.txt:

allowlist:\
	:white:\
	:msg=/etc/mail/allow-message.txt:\
	:method=file:\
	:file=/etc/mail/allow.txt:

quiet-white:\
	:white:\
	:method=ftp:\
	:file=ftp.example.test/white.txt:
"##;
    assert_eq!(render_spamd_conf(&cfg), expected);
    assert_eq!(cfg.render_spamd_conf(), expected);
    assert_eq!(cfg.render(), expected);
}

#[test]
fn render_spamd_conf_methods_and_colon_escape() {
    let cfg = SpamdConfig {
        lists: vec![
            SpamdList {
                name: "http".to_string(),
                capability: SpamdListCapability::White,
                message: None,
                message_file: None,
                method: SpamdListMethod::Http,
                source: "lists.example.test/http.txt".to_string(),
            },
            SpamdList {
                name: "https".to_string(),
                capability: SpamdListCapability::White,
                message: None,
                message_file: None,
                method: SpamdListMethod::Https,
                source: "lists.example.test:8443/https.txt".to_string(),
            },
            SpamdList {
                name: "ftp".to_string(),
                capability: SpamdListCapability::White,
                message: None,
                message_file: None,
                method: SpamdListMethod::Ftp,
                source: "ftp.example.test/ftp.txt".to_string(),
            },
            SpamdList {
                name: "file".to_string(),
                capability: SpamdListCapability::White,
                message: None,
                message_file: None,
                method: SpamdListMethod::File,
                source: "/etc/mail/file.txt".to_string(),
            },
            SpamdList {
                name: "exec".to_string(),
                capability: SpamdListCapability::White,
                message: None,
                message_file: None,
                method: SpamdListMethod::Exec,
                source: "/usr/local/bin/fetch --flag value".to_string(),
            },
        ],
        all_order: vec![
            "http".to_string(),
            "https".to_string(),
            "ftp".to_string(),
            "file".to_string(),
            "exec".to_string(),
        ],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid());
    let rendered = render_spamd_conf(&cfg);
    for expected in [
        "\t:method=http:\\\n\t:file=lists.example.test/http.txt:\n",
        "\t:method=https:\\\n\t:file=lists.example.test\\C8443/https.txt:\n",
        "\t:method=ftp:\\\n\t:file=ftp.example.test/ftp.txt:\n",
        "\t:method=file:\\\n\t:file=/etc/mail/file.txt:\n",
        "\t:method=exec:\\\n\t:file=/usr/local/bin/fetch --flag value:\n",
    ] {
        assert!(
            rendered.contains(expected),
            "missing {expected:?} in:\n{rendered}"
        );
    }
}

#[test]
fn render_spamd_allowed_domains_and_key() {
    let mut cfg = SpamdConfig::default();
    assert_eq!(render_spamd_allowed_domains(&cfg), "");
    cfg.allowed_domains = vec!["@example.com".to_string(), "example.org".to_string()];
    assert_eq!(
        render_spamd_allowed_domains(&cfg),
        "# Managed by opnrs - do not edit\n@example.com\nexample.org\n"
    );
    assert_eq!(
        cfg.render_spamd_allowed_domains(),
        "# Managed by opnrs - do not edit\n@example.com\nexample.org\n"
    );

    assert_eq!(render_spamd_key(&cfg), None);
    cfg.sync_key = Some("raw key bytes\nwith newline".to_string());
    assert_eq!(
        render_spamd_key(&cfg),
        Some("raw key bytes\nwith newline".to_string())
    );
    assert_eq!(
        cfg.render_spamd_key(),
        Some("raw key bytes\nwith newline".to_string())
    );
}

#[test]
fn render_spamd_anchor_greylist_and_blacklist_modes() {
    let cfg = SpamdConfig {
        pf_interfaces: vec!["em0".to_string(), "em1".to_string()],
        pf_smtp_port: 2525,
        bind_address: "192.0.2.1".parse().unwrap(),
        port: 8026,
        ..Default::default()
    };
    assert!(cfg.validate().is_valid());
    let greylist_expected = "# Managed by opnrs - do not edit\n\
table <spamd-white> persist\n\
pass in on em0 proto tcp to any port 2525 divert-to 192.0.2.1 port 8026\n\
pass in on em0 proto tcp from <spamd-white> to any port 2525\n\
pass out log on em0 proto tcp to any port 2525\n\
pass in on em1 proto tcp to any port 2525 divert-to 192.0.2.1 port 8026\n\
pass in on em1 proto tcp from <spamd-white> to any port 2525\n\
pass out log on em1 proto tcp to any port 2525\n";
    assert_eq!(cfg.render_spamd_anchor(), greylist_expected);

    let mut blacklist = cfg.clone();
    blacklist.mode = SpamdMode::BlacklistOnly;
    let blacklist_expected = "# Managed by opnrs - do not edit\n\
table <spamd> persist\n\
pass in on em0 inet proto tcp from <spamd> to any port 2525 divert-to 192.0.2.1 port 8026\n\
pass out log on em0 proto tcp to any port 2525\n\
pass in on em1 inet proto tcp from <spamd> to any port 2525 divert-to 192.0.2.1 port 8026\n\
pass out log on em1 proto tcp to any port 2525\n";
    assert_eq!(blacklist.render_spamd_anchor(), blacklist_expected);

    let mute = SpamdConfig::default();
    assert_eq!(render_spamd_anchor(&mute), "");
}

#[test]
fn render_spamd_flags_covers_every_flag_and_default_omission() {
    let mut defaults = SpamdConfig::default();
    defaults.error_code = SpamdErrorCode::Code450;
    assert!(defaults.render_spamd_flags().is_empty());

    let cfg = SpamdConfig {
        mode: SpamdMode::BlacklistOnly,
        error_code: SpamdErrorCode::Code550,
        max_black: Some(100),
        tls_cert: Some("/etc/ssl/spamd.crt".to_string()),
        tls_key: Some("/etc/ssl/private/spamd.key".to_string()),
        max_connections: 900,
        debug: true,
        passtime_minutes: 30,
        greyexp_hours: 5,
        whiteexp_hours: 1000,
        banner_hostname: Some("mail.example.test".to_string()),
        banner_version: Some("OpenBSD-spamd-8.0".to_string()),
        bind_address: "192.0.2.10".parse().unwrap(),
        low_priority_mx: Some("192.0.2.25".parse().unwrap()),
        port: 8026,
        grey_stutter_seconds: 20,
        char_delay_seconds: 2,
        receive_window: Some(65535),
        verbose: true,
        sync_targets: vec!["em0:2".to_string(), "192.0.2.5".to_string()],
        sync_listen: Some("em1".to_string()),
        sync_key: Some("s3cret-key-value".to_string()),
        ..Default::default()
    };
    assert!(cfg.validate().is_valid());
    let expected = vec![
        "-b",
        "-5",
        "-B",
        "100",
        "-C",
        "/etc/ssl/spamd.crt",
        "-c",
        "900",
        "-d",
        "-G",
        "30:5:1000",
        "-h",
        "mail.example.test",
        "-K",
        "/etc/ssl/private/spamd.key",
        "-l",
        "192.0.2.10",
        "-M",
        "192.0.2.25",
        "-n",
        "OpenBSD-spamd-8.0",
        "-p",
        "8026",
        "-S",
        "20",
        "-s",
        "2",
        "-w",
        "65535",
        "-v",
        "-Y",
        "em0:2",
        "-Y",
        "192.0.2.5",
        "-y",
        "em1",
    ];
    let rendered = cfg.render_spamd_flags();
    assert_eq!(rendered, expected);
    assert_eq!(render_spamd_flags(&cfg), expected);
    assert!(!rendered.iter().any(|arg| arg.contains("s3cret-key-value")));
    assert!(!render_spamd_conf(&cfg).contains("s3cret-key-value"));
    assert!(!format!("{cfg:?}").contains("s3cret-key-value"));

    // -G emits all three values when any one is non-default.
    let mut cfg = SpamdConfig::default();
    cfg.passtime_minutes = 30;
    assert_eq!(cfg.render_spamd_flags(), ["-G", "30:4:864"]);
    let mut cfg = SpamdConfig::default();
    cfg.greyexp_hours = 8;
    assert_eq!(cfg.render_spamd_flags(), ["-G", "25:8:864"]);
    let mut cfg = SpamdConfig::default();
    cfg.whiteexp_hours = 900;
    assert_eq!(cfg.render_spamd_flags(), ["-G", "25:4:900"]);

    let mut black_only = SpamdConfig::default();
    black_only.mode = SpamdMode::BlacklistOnly;
    assert_eq!(black_only.render_spamd_flags(), ["-b"]);
}

#[test]
fn render_spamlogd_and_spamd_setup_flags() {
    let mut cfg = SpamdConfig::default();
    assert!(render_spamlogd_flags(&cfg).is_empty());
    assert!(render_spamd_setup_flags(&cfg).is_empty());

    cfg.mode = SpamdMode::BlacklistOnly;
    assert_eq!(render_spamd_setup_flags(&cfg), ["-b"]);
    assert_eq!(cfg.render_spamd_setup_flags(), ["-b"]);

    let mut cfg = SpamdConfig::default();
    cfg.spamlogd_pflog_interface = "pflog0".to_string();
    assert!(cfg.render_spamlogd_flags().is_empty());

    let cfg = SpamdConfig {
        spamlogd_enabled: true,
        spamlogd_debug: true,
        spamlogd_inbound_only: true,
        spamlogd_interface: Some("em0".to_string()),
        spamlogd_pflog_interface: "pflog1".to_string(),
        spamlogd_whiteexp: Some(2160),
        spamlogd_sync_targets: vec!["em1".to_string(), "192.0.2.5".to_string()],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid());
    let expected = vec![
        "-D",
        "-I",
        "-i",
        "em0",
        "-l",
        "pflog1",
        "-W",
        "2160",
        "-Y",
        "em1",
        "-Y",
        "192.0.2.5",
    ];
    assert_eq!(cfg.render_spamlogd_flags(), expected);
    assert_eq!(render_spamlogd_flags(&cfg), expected);
}

#[test]
fn redaction_preserves_sync_key_and_never_leaks_secret() {
    let original = valid_config();
    assert_eq!(original.sync_key.as_deref(), Some("super-secret-sync-key"));
    let debug = format!("{original:?}");
    assert!(!debug.contains("super-secret-sync-key"));
    assert!(debug.contains("<redacted>"));

    let mut redacted = original.clone();
    redact_spamd(&mut redacted);
    assert_eq!(redacted.sync_key.as_deref(), Some("[redacted]"));
    assert_eq!(redacted.sync_key.as_deref(), Some(REDACTED));
    assert_eq!(REDACTED, "[redacted]");
    assert!(!format!("{redacted:?}").contains("super-secret-sync-key"));

    preserve_spamd_secrets(&mut redacted, &original).unwrap();
    assert_eq!(redacted, original);

    let mut via_method = original.clone();
    via_method.redact_secrets();
    assert_eq!(via_method.sync_key.as_deref(), Some(REDACTED));
    via_method.preserve_secrets(&original).unwrap();
    assert_eq!(via_method, original);

    let mut empty = SpamdConfig::default();
    empty.sync_key = Some(String::new());
    redact_spamd(&mut empty);
    assert_eq!(empty.sync_key.as_deref(), Some(""));

    let mut none = SpamdConfig::default();
    redact_spamd(&mut none);
    assert_eq!(none.sync_key, None);

    let mut fresh = SpamdConfig::default();
    fresh.sync_key = Some(REDACTED.to_string());
    let err = preserve_spamd_secrets(&mut fresh, &SpamdConfig::default()).unwrap_err();
    assert!(err.contains(REDACTED));
    assert_eq!(fresh.sync_key.as_deref(), Some(REDACTED));

    let stored_placeholder = SpamdConfig {
        sync_key: Some(REDACTED.to_string()),
        ..Default::default()
    };
    let mut incoming = SpamdConfig {
        sync_key: Some(REDACTED.to_string()),
        ..Default::default()
    };
    assert!(preserve_spamd_secrets(&mut incoming, &stored_placeholder).is_err());
}
