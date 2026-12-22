use opnrs_core::{Id, Severity};
use opnrs_services::monitor::{
    AlertMetric, AlertRule, AlertSeverity, MonitorConfig, SmtpConfig, WebhookTarget,
};

fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}

fn webhook(id_s: &str, name: &str) -> WebhookTarget {
    WebhookTarget {
        id: id(id_s),
        name: name.to_string(),
        url: "https://hooks.example.test/alert".to_string(),
        enabled: true,
    }
}

fn rule(id_s: &str, name: &str, metric: AlertMetric) -> AlertRule {
    AlertRule {
        id: id(id_s),
        name: name.to_string(),
        metric,
        threshold: 100.0,
        duration_secs: 60,
        severity: AlertSeverity::Warning,
        webhooks: vec!["wh1".to_string()],
        emails: vec!["ops@example.test".to_string()],
        enabled: true,
        description: String::new(),
    }
}

fn valid_config() -> MonitorConfig {
    MonitorConfig {
        enabled: true,
        sample_interval_secs: 5,
        retention_days: 7,
        prometheus_enabled: true,
        prometheus_public: false,
        prometheus_token: Some("prom-token-2026".to_string()),
        alert_rules: vec![rule("r1", "High state count", AlertMetric::PfStatesHigh)],
        webhooks: vec![webhook("wh1", "ops")],
        smtp: Some(SmtpConfig {
            host: "smtp.example.test".to_string(),
            port: 587,
            username: Some("monitor".to_string()),
            password: Some("smtp-secret".to_string()),
            from: "monitor@example.test".to_string(),
            to: vec!["ops@example.test".to_string()],
        }),
    }
}

fn codes(cfg: &MonitorConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|issue| issue.severity == Severity::Error)
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect()
}

fn has(cfg: &MonitorConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_partial_toml_and_roundtrip() {
    let cfg = MonitorConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.sample_interval_secs, 5);
    assert_eq!(cfg.retention_days, 7);
    assert!(!cfg.prometheus_enabled);
    assert!(!cfg.prometheus_public);
    assert_eq!(cfg.prometheus_token, None);
    assert!(cfg.alert_rules.is_empty());
    assert!(cfg.webhooks.is_empty());
    assert_eq!(cfg.smtp, None);
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg, toml::from_str::<MonitorConfig>("").unwrap());

    let parsed: MonitorConfig = toml::from_str(
        r#"
[[webhooks]]
id = "wh1"
name = "ops"
url = "https://hooks.example.test/alert"

[[alert_rules]]
id = "r1"
name = "states"
metric = "pf_states_high"
threshold = 50000.0
"#,
    )
    .unwrap();
    assert!(parsed.webhooks[0].enabled);
    assert_eq!(parsed.alert_rules[0].duration_secs, 60);
    assert_eq!(parsed.alert_rules[0].severity, AlertSeverity::Info);
    assert!(parsed.alert_rules[0].webhooks.is_empty());
    assert!(parsed.alert_rules[0].emails.is_empty());
    assert!(parsed.alert_rules[0].enabled);
    assert_eq!(parsed.alert_rules[0].description, "");
    assert!(parsed.validate().is_valid());

    let parsed: MonitorConfig = toml::from_str(
        r#"
[smtp]
host = "smtp.example.test"
from = "monitor@example.test"
to = ["ops@example.test"]
"#,
    )
    .unwrap();
    assert_eq!(parsed.smtp.unwrap().port, 25);

    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: MonitorConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: MonitorConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn enum_serde_names() {
    for (metric, text) in [
        (AlertMetric::PfStatesHigh, "\"pf_states_high\""),
        (AlertMetric::Load1High, "\"load1_high\""),
        (
            AlertMetric::DiskUsagePercentHigh,
            "\"disk_usage_percent_high\"",
        ),
        (AlertMetric::InterfaceDown, "\"interface_down\""),
        (AlertMetric::ServiceDown, "\"service_down\""),
        (AlertMetric::ConfigDirty, "\"config_dirty\""),
    ] {
        assert_eq!(serde_json::to_string(&metric).unwrap(), text);
        assert_eq!(serde_json::from_str::<AlertMetric>(text).unwrap(), metric);
        assert!(!metric.as_str().is_empty());
    }
    for (severity, text) in [
        (AlertSeverity::Info, "\"info\""),
        (AlertSeverity::Warning, "\"warning\""),
        (AlertSeverity::Critical, "\"critical\""),
    ] {
        assert_eq!(serde_json::to_string(&severity).unwrap(), text);
        assert_eq!(
            serde_json::from_str::<AlertSeverity>(text).unwrap(),
            severity
        );
        assert_eq!(severity.as_str(), &text[1..text.len() - 1]);
    }
    assert_eq!(
        serde_json::from_str::<AlertMetric>("\"PfStatesHigh\"").unwrap(),
        AlertMetric::PfStatesHigh
    );
    assert_eq!(
        serde_json::from_str::<AlertSeverity>("\"Critical\"").unwrap(),
        AlertSeverity::Critical
    );
}

#[test]
fn interval_retention_and_token_validation() {
    for bad in [0u32, 3601, u32::MAX] {
        let mut cfg = valid_config();
        cfg.sample_interval_secs = bad;
        assert!(has(&cfg, "sample_interval_secs", "invalid_sample_interval"));
    }
    for good in [1u32, 5, 3600] {
        let mut cfg = valid_config();
        cfg.sample_interval_secs = good;
        assert!(cfg.validate().is_valid());
    }
    for bad in [0u32, 366, u32::MAX] {
        let mut cfg = valid_config();
        cfg.retention_days = bad;
        assert!(has(&cfg, "retention_days", "invalid_retention_days"));
    }
    for good in [1u32, 7, 365] {
        let mut cfg = valid_config();
        cfg.retention_days = good;
        assert!(cfg.validate().is_valid());
    }
    for bad in [
        "",
        "has space",
        "line\nbreak",
        "quote\"token",
        &"x".repeat(257),
    ] {
        let mut cfg = valid_config();
        cfg.prometheus_token = Some(bad.to_string());
        assert!(has(&cfg, "prometheus_token", "invalid_token"));
    }
    let mut cfg = valid_config();
    cfg.prometheus_token = None;
    assert!(cfg.validate().is_valid());
}

#[test]
fn webhook_validation() {
    let mut cfg = valid_config();
    cfg.webhooks.push(webhook("wh1", "other"));
    assert!(has(&cfg, "webhooks[1].id", "duplicate_id"));

    let mut cfg = valid_config();
    cfg.webhooks.push(webhook("wh2", "OPS"));
    assert!(has(&cfg, "webhooks[1].name", "duplicate_name"));

    for bad in ["", "x".repeat(129).as_str(), "bad\nname"] {
        let mut cfg = valid_config();
        cfg.webhooks[0].name = bad.to_string();
        assert!(has(&cfg, "webhooks[0].name", "invalid_name"));
    }
    for bad in [
        "",
        "ftp://hooks.example.test/alert",
        "hooks.example.test/alert",
        "https://hooks.example.test/bad path",
        "https://hooks.example.test/\r\nX: y",
    ] {
        let mut cfg = valid_config();
        cfg.webhooks[0].url = bad.to_string();
        assert!(has(&cfg, "webhooks[0].url", "invalid_url"));
    }
}

#[test]
fn alert_rule_validation() {
    let mut cfg = valid_config();
    cfg.alert_rules
        .push(rule("r1", "Other", AlertMetric::Load1High));
    assert!(has(&cfg, "alert_rules[1].id", "duplicate_id"));

    let mut cfg = valid_config();
    cfg.alert_rules
        .push(rule("r2", "high state count", AlertMetric::Load1High));
    assert!(has(&cfg, "alert_rules[1].name", "duplicate_name"));

    for bad in ["", "x".repeat(129).as_str(), "bad\nname"] {
        let mut cfg = valid_config();
        cfg.alert_rules[0].name = bad.to_string();
        assert!(has(&cfg, "alert_rules[0].name", "invalid_name"));
    }
    for bad in [-1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut cfg = valid_config();
        cfg.alert_rules[0].threshold = bad;
        assert!(
            has(&cfg, "alert_rules[0].threshold", "invalid_threshold"),
            "expected invalid_threshold for {bad}"
        );
    }
    for good in [0.0, 0.5, 100.0] {
        let mut cfg = valid_config();
        cfg.alert_rules[0].threshold = good;
        assert!(cfg.validate().is_valid());
    }
    for bad in [0u32, 86_401] {
        let mut cfg = valid_config();
        cfg.alert_rules[0].duration_secs = bad;
        assert!(has(
            &cfg,
            "alert_rules[0].duration_secs",
            "invalid_duration"
        ));
    }
    let mut cfg = valid_config();
    cfg.alert_rules[0].duration_secs = 86_400;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.alert_rules[0].webhooks = vec!["missing".to_string()];
    assert!(has(&cfg, "alert_rules[0].webhooks[0]", "unknown_webhook"));
    // Name references are accepted in addition to ids.
    cfg.alert_rules[0].webhooks = vec!["ops".to_string()];
    assert!(cfg.validate().is_valid());
    cfg.alert_rules[0].webhooks = vec!["wh1".to_string(), "wh1".to_string()];
    assert!(has(&cfg, "alert_rules[0].webhooks[1]", "duplicate_webhook"));

    for bad in [
        "",
        "not-an-email",
        "@example.test",
        "ops@",
        "ops@@example.test",
        "ops@bad domain",
        "ops@-bad.test",
        "bad ops@example.test",
        "ops@example.test\r\n",
    ] {
        let mut cfg = valid_config();
        cfg.alert_rules[0].emails = vec![bad.to_string()];
        assert!(
            has(&cfg, "alert_rules[0].emails[0]", "invalid_email"),
            "expected invalid_email for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.alert_rules[0].emails = vec![
        "ops@example.test".to_string(),
        "oncall@sub.example.test".to_string(),
    ];
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.alert_rules[0].description = "x".repeat(129);
    assert!(has(
        &cfg,
        "alert_rules[0].description",
        "invalid_description"
    ));
}

#[test]
fn smtp_validation() {
    for bad in [
        "",
        "bad host",
        "smtp.example.test.",
        "0.0.0.0",
        "224.0.0.1",
        "smtp\n",
    ] {
        let mut cfg = valid_config();
        cfg.smtp.as_mut().unwrap().host = bad.to_string();
        assert!(
            has(&cfg, "smtp.host", "invalid_smtp_host"),
            "expected invalid_smtp_host for {bad:?}"
        );
    }
    for good in [
        "smtp.example.test",
        "127.0.0.1",
        "192.0.2.25",
        "2001:db8::25",
    ] {
        let mut cfg = valid_config();
        cfg.smtp.as_mut().unwrap().host = good.to_string();
        assert!(cfg.validate().is_valid(), "expected valid smtp host {good}");
    }

    let mut cfg = valid_config();
    cfg.smtp.as_mut().unwrap().port = 0;
    assert!(has(&cfg, "smtp.port", "invalid_smtp_port"));

    for bad in ["", "bad user", "user\n"] {
        let mut cfg = valid_config();
        cfg.smtp.as_mut().unwrap().username = Some(bad.to_string());
        assert!(has(&cfg, "smtp.username", "invalid_smtp_username"));
    }
    for bad in ["", "line\nbreak", &"x".repeat(257)] {
        let mut cfg = valid_config();
        cfg.smtp.as_mut().unwrap().password = Some(bad.to_string());
        assert!(has(&cfg, "smtp.password", "invalid_smtp_password"));
    }
    for bad in [
        "",
        "not-an-email",
        "from@",
        "@example.test",
        "from@bad domain",
    ] {
        let mut cfg = valid_config();
        cfg.smtp.as_mut().unwrap().from = bad.to_string();
        assert!(has(&cfg, "smtp.from", "invalid_from"));
    }
    let mut cfg = valid_config();
    cfg.smtp.as_mut().unwrap().to.clear();
    assert!(has(&cfg, "smtp.to", "recipients_required"));
    let mut cfg = valid_config();
    cfg.smtp.as_mut().unwrap().to = vec!["ok@example.test".to_string(), "bad".to_string()];
    assert!(has(&cfg, "smtp.to[1]", "invalid_to"));

    let mut cfg = valid_config();
    cfg.smtp = None;
    assert!(cfg.validate().is_valid());
}

#[test]
fn debug_redacts_prometheus_token_and_smtp_password() {
    let mut cfg = valid_config();
    cfg.webhooks[0].url = "https://hooks.example.test/secret-token".into();
    let rendered = format!("{cfg:?}");
    assert!(!rendered.contains("prom-token-2026"));
    assert!(!rendered.contains("smtp-secret"));
    assert!(!rendered.contains("secret-token"));
    assert!(rendered.contains("<redacted>"));
    let smtp = format!("{:?}", cfg.smtp.as_ref().unwrap());
    assert!(!smtp.contains("smtp-secret"));
    assert!(smtp.contains("<redacted>"));
}
