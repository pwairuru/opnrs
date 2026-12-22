use opnrs_core::Severity;
use opnrs_services::syslog::{render_syslog_conf, SyslogConfig, SyslogProtocol, SyslogServer};

fn valid_config() -> SyslogConfig {
    SyslogConfig {
        enabled: true,
        include_default: true,
        remote_servers: vec![
            SyslogServer {
                host: "log.example.test".to_string(),
                port: None,
                protocol: SyslogProtocol::Udp,
                facility: Some("auth,authpriv".to_string()),
                filter: "*.info".to_string(),
            },
            SyslogServer {
                host: "192.0.2.20".to_string(),
                port: Some(5140),
                protocol: SyslogProtocol::Udp,
                facility: None,
                filter: "*.*".to_string(),
            },
            SyslogServer {
                host: "2001:db8::20".to_string(),
                port: Some(6514),
                protocol: SyslogProtocol::Tcp,
                facility: Some("local0".to_string()),
                filter: "*.notice".to_string(),
            },
        ],
    }
}

fn codes(cfg: &SyslogConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|issue| issue.severity == Severity::Error)
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect()
}

fn has(cfg: &SyslogConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_partial_toml_and_roundtrip() {
    let cfg = SyslogConfig::default();
    assert!(!cfg.enabled);
    assert!(cfg.include_default);
    assert!(cfg.remote_servers.is_empty());
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg, toml::from_str::<SyslogConfig>("").unwrap());

    let parsed: SyslogConfig = toml::from_str(
        r#"
enabled = true
[[remote_servers]]
host = "log.example.test"
"#,
    )
    .unwrap();
    assert_eq!(parsed.remote_servers[0].port, None);
    assert_eq!(parsed.remote_servers[0].protocol, SyslogProtocol::Udp);
    assert_eq!(parsed.remote_servers[0].facility, None);
    assert_eq!(parsed.remote_servers[0].filter, "*.*");
    assert!(parsed.validate().is_valid());

    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: SyslogConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: SyslogConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);

    assert_eq!(
        serde_json::to_string(&SyslogProtocol::Udp).unwrap(),
        "\"udp\""
    );
    assert_eq!(
        serde_json::to_string(&SyslogProtocol::Tcp).unwrap(),
        "\"tcp\""
    );
}

#[test]
fn host_port_and_protocol_validation() {
    for bad in [
        "",
        "bad host",
        "log.example.test.",
        "-bad.example",
        "0.0.0.0",
        "224.0.0.1",
        "ff02::1",
        "log.example.test\n",
    ] {
        let mut cfg = valid_config();
        cfg.remote_servers[0].host = bad.to_string();
        assert!(
            has(&cfg, "remote_servers[0].host", "invalid_host"),
            "expected invalid_host for {bad:?}"
        );
    }
    for good in [
        "log.example.test",
        "127.0.0.1",
        "192.0.2.20",
        "2001:db8::20",
    ] {
        let mut cfg = valid_config();
        cfg.remote_servers[0].host = good.to_string();
        assert!(cfg.validate().is_valid(), "expected valid host {good}");
    }

    let mut cfg = valid_config();
    cfg.remote_servers[1].port = Some(0);
    assert!(has(&cfg, "remote_servers[1].port", "invalid_port"));

    let mut cfg = valid_config();
    cfg.remote_servers[2].port = None;
    assert!(has(&cfg, "remote_servers[2].port", "tcp_port_required"));
    cfg.remote_servers[2].port = Some(6514);
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.remote_servers[0].protocol = SyslogProtocol::Tcp;
    assert!(has(&cfg, "remote_servers[0].port", "tcp_port_required"));
    cfg.remote_servers[0].port = Some(514);
    assert!(cfg.validate().is_valid());
}

#[test]
fn facility_and_filter_validation() {
    for good in [
        "kern",
        "user",
        "mail",
        "daemon",
        "auth",
        "authpriv",
        "syslog",
        "lpr",
        "news",
        "uucp",
        "cron",
        "ftp",
        "ntp",
        "security",
        "console",
        "local0",
        "local7",
        "auth,authpriv",
        "kern,local0,mail",
        "*",
    ] {
        let mut cfg = valid_config();
        cfg.remote_servers[0].facility = Some(good.to_string());
        assert!(cfg.validate().is_valid(), "expected valid facility {good}");
    }
    for bad in [
        "",
        "bogus",
        "auth,",
        ",auth",
        "auth,,mail",
        "local8",
        "local",
        "auth priv",
        "auth;mail",
        "auth\n",
    ] {
        let mut cfg = valid_config();
        cfg.remote_servers[0].facility = Some(bad.to_string());
        assert!(
            has(&cfg, "remote_servers[0].facility", "invalid_facility"),
            "expected invalid_facility for {bad:?}"
        );
    }

    for good in [
        "*.*",
        "auth.info",
        "*.notice;auth,authpriv.none",
        "kern.debug",
    ] {
        let mut cfg = valid_config();
        cfg.remote_servers[1].filter = good.to_string();
        assert!(cfg.validate().is_valid(), "expected valid filter {good}");
    }
    for bad in [
        "",
        "bad filter",
        "auth.info\n",
        "@host",
        "auth.info\"",
        "x".repeat(129).as_str(),
    ] {
        let mut cfg = valid_config();
        cfg.remote_servers[1].filter = bad.to_string();
        assert!(
            has(&cfg, "remote_servers[1].filter", "invalid_filter"),
            "expected invalid_filter for {bad:?}"
        );
    }
}

#[test]
fn render_exact_defaults_and_remote() {
    let cfg = valid_config();
    let expected = "\
# Managed by opnrs - do not edit
*.notice;auth,authpriv,cron,ftp,kern,lpr,mail,user.none\t/var/log/messages
kern.debug;syslog,user.info\t\t\t\t/var/log/messages
auth.info\t\t\t\t\t\t/var/log/authlog
authpriv.debug\t\t\t\t\t\t/var/log/secure
cron.info\t\t\t\t\t\t/var/cron/log
daemon.info\t\t\t\t\t\t/var/log/daemon
ftp.info\t\t\t\t\t\t/var/log/xferlog
lpr.debug\t\t\t\t\t\t/var/log/lpd-errs
mail.info\t\t\t\t\t\t/var/log/maillog
auth,authpriv.info @log.example.test
*.* @192.0.2.20:5140
local0.notice @tcp://[2001:db8::20]:6514
";
    assert_eq!(render_syslog_conf(&cfg), expected);
    assert_eq!(cfg.render(), expected);
}

#[test]
fn render_without_defaults_udp_ipv6_and_tcp_ipv4() {
    let cfg = SyslogConfig {
        enabled: false,
        include_default: false,
        remote_servers: vec![
            SyslogServer {
                host: "2001:db8::30".to_string(),
                port: None,
                protocol: SyslogProtocol::Udp,
                facility: None,
                filter: "*.err".to_string(),
            },
            SyslogServer {
                host: "2001:db8::31".to_string(),
                port: Some(5140),
                protocol: SyslogProtocol::Udp,
                facility: None,
                filter: "*.err".to_string(),
            },
            SyslogServer {
                host: "log.example.test".to_string(),
                port: Some(5140),
                protocol: SyslogProtocol::Tcp,
                facility: Some("auth".to_string()),
                filter: "*.*".to_string(),
            },
        ],
    };
    let out = render_syslog_conf(&cfg);
    assert!(out.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(!out.contains("/var/log/messages"));
    assert!(out.contains("*.err @[2001:db8::30]\n"));
    assert!(out.contains("*.err @[2001:db8::31]:5140\n"));
    assert!(out.contains("auth.* @tcp://log.example.test:5140\n"));
    assert!(!out.contains("@@"));
}

#[test]
fn render_custom_filter_incorporates_facility() {
    let cfg = SyslogConfig {
        enabled: true,
        include_default: false,
        remote_servers: vec![
            SyslogServer {
                host: "log.example.test".to_string(),
                port: None,
                protocol: SyslogProtocol::Udp,
                facility: Some("local0".to_string()),
                filter: "auth.info".to_string(),
            },
            SyslogServer {
                host: "log.example.test".to_string(),
                port: None,
                protocol: SyslogProtocol::Udp,
                facility: Some("local1".to_string()),
                filter: "kern.debug;auth,authpriv.none".to_string(),
            },
        ],
    };
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
    let out = render_syslog_conf(&cfg);
    assert!(out.contains("local0.info @log.example.test\n"));
    assert!(out.contains("local1.debug;local1.none @log.example.test\n"));
    assert!(!out.contains("auth.info @log.example.test"));
    assert!(!out.contains("kern.debug @log.example.test"));
}

#[test]
fn render_default_only_and_empty() {
    let cfg = SyslogConfig::default();
    let out = render_syslog_conf(&cfg);
    assert!(out.contains("mail.info\t\t\t\t\t\t/var/log/maillog\n"));
    assert!(out.contains("/var/log/authlog"));
    assert!(!out.contains('@'));

    let no_default = SyslogConfig {
        enabled: true,
        include_default: false,
        remote_servers: vec![],
    };
    assert_eq!(
        render_syslog_conf(&no_default),
        "# Managed by opnrs - do not edit\n"
    );
}
