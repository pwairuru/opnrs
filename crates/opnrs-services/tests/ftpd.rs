use opnrs_core::Severity;
use opnrs_services::ftpd::{render_ftpd_anchor, render_ftpd_flags, render_inetd_entry, FtpdConfig};

fn errors(cfg: &FtpdConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|issue| issue.severity == Severity::Error)
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect()
}

fn has_error(cfg: &FtpdConfig, path: &str, code: &str) -> bool {
    errors(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_deserialization() {
    let cfg = FtpdConfig::default();
    assert!(!cfg.enabled);
    assert!(cfg.standalone);
    assert_eq!(cfg.min_uid, 1000);
    assert_eq!(cfg.max_timeout_secs, 7200);
    assert_eq!(cfg.idle_timeout_secs, 900);
    assert_eq!(cfg.anonymous_root, "/var/ftp");
    assert!(!cfg.confirm_anonymous);
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg.validate().warning_count(), 0);
    assert_eq!(render_ftpd_flags(&cfg), vec!["-D".to_string()]);
    assert_eq!(cfg.render_ftpd_flags(), vec!["-D".to_string()]);
    assert_eq!(
        render_inetd_entry(&cfg),
        "ftp stream tcp nowait root /usr/libexec/ftpd ftpd\n"
    );

    let parsed: FtpdConfig = toml::from_str(
        r#"
enabled = true
no_anonymous = true
log_sessions = 1
"#,
    )
    .unwrap();
    assert!(parsed.enabled);
    assert!(parsed.no_anonymous);
    assert!(parsed.standalone);
    assert_eq!(parsed.min_uid, 1000);
    assert!(parsed.validate().is_valid());
    let empty: FtpdConfig = toml::from_str("").unwrap();
    assert_eq!(empty, FtpdConfig::default());
}

#[test]
fn toml_and_json_roundtrip() {
    let cfg = FtpdConfig {
        enabled: true,
        standalone: false,
        ipv4_only: false,
        ipv6_only: false,
        anonymous_only: false,
        no_anonymous: true,
        confirm_anonymous: false,
        debug: true,
        log_sessions: 2,
        multihomed: true,
        min_uid: 2000,
        permit_port: false,
        log_anonymous_downloads: true,
        max_timeout_secs: 3600,
        idle_timeout_secs: 600,
        log_utmp: true,
        no_wtmp: false,
        umask: Some(0o27),
        anonymous_root: "/srv/ftp".into(),
        passive_port_first: Some(50000),
        passive_port_last: Some(50100),
        allowed_networks: vec!["192.168.100.0/24".into(), "2001:db8::/32".into()],
        description: "Legacy FTP".into(),
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let text = toml::to_string(&cfg).unwrap();
    let back: FtpdConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: FtpdConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn flag_order_and_inetd_entry() {
    let cfg = FtpdConfig {
        enabled: true,
        standalone: true,
        ipv4_only: true,
        ipv6_only: false,
        anonymous_only: true,
        no_anonymous: false,
        confirm_anonymous: true,
        debug: true,
        log_sessions: 2,
        multihomed: true,
        min_uid: 2000,
        permit_port: true,
        log_anonymous_downloads: true,
        max_timeout_secs: 3600,
        idle_timeout_secs: 300,
        log_utmp: true,
        no_wtmp: false,
        umask: Some(0o22),
        anonymous_root: "/var/ftp".into(),
        passive_port_first: Some(50000),
        passive_port_last: Some(50100),
        allowed_networks: vec!["192.168.100.0/24".into()],
        description: String::new(),
    };
    let report = cfg.validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report
        .warnings()
        .any(|issue| issue.path == "permit_port" && issue.code == "permit_port_security_warning"));
    assert_eq!(
        render_ftpd_flags(&cfg),
        vec![
            "-4", "-A", "-D", "-d", "-l", "-l", "-M", "-m", "2000", "-P", "-S", "-T", "3600", "-t",
            "300", "-U", "-u", "22"
        ]
    );
    assert_eq!(cfg.render_ftpd_flags(), render_ftpd_flags(&cfg));
    let entry = render_inetd_entry(&cfg);
    assert!(!entry.contains(" -D"));
    assert!(entry.starts_with("ftp stream tcp nowait root /usr/libexec/ftpd ftpd -4 -A -d"));
    assert!(entry.ends_with('\n'));

    let mut v6 = cfg.clone();
    v6.ipv4_only = false;
    v6.ipv6_only = true;
    let entry = render_inetd_entry(&v6);
    assert!(entry.starts_with("ftp stream tcp6 nowait root /usr/libexec/ftpd ftpd -6"));
}

#[test]
fn validation_conflicts_and_limits() {
    let base = FtpdConfig::default();

    let mut cfg = base.clone();
    cfg.enabled = true;
    assert!(has_error(
        &cfg,
        "confirm_anonymous",
        "anonymous_confirmation_required"
    ));
    cfg.confirm_anonymous = true;
    cfg.ipv4_only = true;
    cfg.ipv6_only = true;
    assert!(has_error(&cfg, "ipv6_only", "conflicting_address_family"));
    cfg = base.clone();
    cfg.enabled = true;
    cfg.no_anonymous = true;
    cfg.log_utmp = true;
    cfg.no_wtmp = true;
    assert!(has_error(&cfg, "no_wtmp", "conflicting_session_logging"));
    cfg = base.clone();
    cfg.anonymous_only = true;
    cfg.no_anonymous = true;
    assert!(has_error(
        &cfg,
        "anonymous_only",
        "conflicting_anonymous_mode"
    ));
    cfg = base.clone();
    cfg.log_sessions = 3;
    assert!(has_error(&cfg, "log_sessions", "invalid_log_sessions"));
    cfg = base.clone();
    cfg.umask = Some(0o1000);
    assert!(has_error(&cfg, "umask", "invalid_umask"));
    cfg = base.clone();
    cfg.max_timeout_secs = 0;
    assert!(has_error(&cfg, "max_timeout_secs", "invalid_timeout"));
    cfg = base.clone();
    cfg.idle_timeout_secs = 0;
    assert!(has_error(&cfg, "idle_timeout_secs", "invalid_timeout"));
    cfg = base.clone();
    cfg.max_timeout_secs = 100;
    cfg.idle_timeout_secs = 200;
    assert!(has_error(&cfg, "max_timeout_secs", "invalid_timeout_order"));
    cfg = base.clone();
    cfg.passive_port_first = Some(50000);
    assert!(has_error(
        &cfg,
        "passive_port_last",
        "passive_port_range_incomplete"
    ));
    cfg = base.clone();
    cfg.passive_port_last = Some(50000);
    assert!(has_error(
        &cfg,
        "passive_port_first",
        "passive_port_range_incomplete"
    ));
    cfg = base.clone();
    cfg.passive_port_first = Some(50100);
    cfg.passive_port_last = Some(50000);
    assert!(has_error(
        &cfg,
        "passive_port_first",
        "invalid_passive_port_range"
    ));
    cfg = base.clone();
    cfg.passive_port_first = Some(21);
    cfg.passive_port_last = Some(50000);
    assert!(has_error(
        &cfg,
        "passive_port_first",
        "reserved_passive_port"
    ));
    cfg = base.clone();
    cfg.anonymous_root = "relative/ftp".into();
    assert!(has_error(&cfg, "anonymous_root", "invalid_anonymous_root"));
    cfg = base.clone();
    cfg.description = "bad\nvalue".into();
    assert!(has_error(&cfg, "description", "invalid_description"));
    cfg = base.clone();
    cfg.allowed_networks = vec!["not-a-cidr".into()];
    assert!(has_error(&cfg, "allowed_networks[0]", "invalid_network"));
    cfg = base.clone();
    cfg.ipv4_only = true;
    cfg.allowed_networks = vec!["2001:db8::/32".into()];
    assert!(has_error(
        &cfg,
        "allowed_networks[0]",
        "address_family_mismatch"
    ));
    cfg = base.clone();
    cfg.min_uid = 999;
    let report = cfg.validate();
    assert!(report.is_valid());
    assert!(report
        .warnings()
        .any(|issue| issue.path == "min_uid" && issue.code == "min_uid_below_default"));
}

#[test]
fn anchor_rules_for_control_and_passive_ports() {
    let empty = render_ftpd_anchor(&FtpdConfig::default());
    assert_eq!(empty, "# Managed by opnrs - do not edit\n");

    let cfg = FtpdConfig {
        enabled: true,
        anonymous_root: "/var/ftp".into(),
        allowed_networks: vec!["192.168.100.0/24".into(), "2001:db8:1::/48".into()],
        passive_port_first: Some(50000),
        passive_port_last: Some(50100),
        ..FtpdConfig::default()
    };
    let anchor = render_ftpd_anchor(&cfg);
    assert_eq!(
        anchor,
        "# Managed by opnrs - do not edit\n\
pass in quick inet proto tcp from 192.168.100.0/24 to any port 21 keep state\n\
pass in quick inet proto tcp from 192.168.100.0/24 to any port 50000:50100 keep state\n\
pass in quick inet6 proto tcp from 2001:db8:1::/48 to any port 21 keep state\n\
pass in quick inet6 proto tcp from 2001:db8:1::/48 to any port 50000:50100 keep state\n"
    );

    let no_passive = FtpdConfig {
        passive_port_first: None,
        passive_port_last: None,
        ..cfg
    };
    let anchor = render_ftpd_anchor(&no_passive);
    assert_eq!(anchor.lines().filter(|l| l.starts_with("pass ")).count(), 2);
}
