use opnrs_services::suricata::{
    render_suricata_yaml, SuricataConfig, SuricataMode, SURICATA_DEFAULT_RULE_PATH,
};

fn codes(cfg: &SuricataConfig) -> Vec<(String, String)> {
    cfg.validate()
        .errors()
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect()
}

fn has(cfg: &SuricataConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn default_paths_are_managed_and_valid() {
    assert!(SURICATA_DEFAULT_RULE_PATH.starts_with("/var/db/opnrs/"));
    let cfg = SuricataConfig {
        enabled: true,
        interfaces: vec!["em1".into()],
        ..SuricataConfig::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let yaml = render_suricata_yaml(&cfg);
    assert!(yaml.contains("default-rule-path: /var/db/opnrs/suricata/rules"));
    assert!(yaml.contains("filename: /var/log/opnrs/suricata/eve.json"));
}

#[test]
fn rule_and_eve_paths_must_be_under_managed_directories() {
    for bad in [
        "/etc/passwd",
        "/etc/ssh/authorized_keys",
        "/tmp/eve.json",
        "/var/log/opnrs-evil/eve.json",
        "/var/db/opnrs/../evil",
        "relative/path",
    ] {
        let cfg = SuricataConfig {
            eve_path: bad.to_string(),
            ..SuricataConfig::default()
        };
        assert!(
            has(&cfg, "eve_path", "invalid_path"),
            "expected invalid eve_path for {bad:?}"
        );
        let cfg = SuricataConfig {
            default_rule_path: bad.to_string(),
            ..SuricataConfig::default()
        };
        assert!(
            has(&cfg, "default_rule_path", "invalid_path"),
            "expected invalid default_rule_path for {bad:?}"
        );
    }

    for bad in [
        "/etc/opnrs/config.toml",
        "/etc/opnrs/unbound.conf",
        "/var/db/opnrs/backups/apply.journal.json",
        "/var/log/opnrs/opnrsd.log",
    ] {
        let cfg = SuricataConfig {
            eve_path: bad.to_string(),
            default_rule_path: bad.to_string(),
            ..SuricataConfig::default()
        };
        assert!(
            cfg.validate()
                .errors()
                .any(|i| i.path == "eve_path" && i.code == "invalid_path"),
            "expected invalid eve_path for {bad:?}"
        );
        assert!(
            cfg.validate()
                .errors()
                .any(|i| i.path == "default_rule_path" && i.code == "invalid_path"),
            "expected invalid default_rule_path for {bad:?}"
        );
    }

    for good in [
        "/var/log/opnrs/suricata/eve.json",
        "/var/db/opnrs/suricata/rules",
        "/var/db/suricata/rules",
        "/etc/opnrs/suricata/rules",
    ] {
        let cfg = SuricataConfig {
            enabled: true,
            interfaces: vec!["em1".into()],
            mode: SuricataMode::Ids,
            eve_path: good.to_string(),
            default_rule_path: good.to_string(),
            ..SuricataConfig::default()
        };
        assert!(
            cfg.validate().is_valid(),
            "expected valid managed path {good}: {:?}",
            codes(&cfg)
        );
    }
}
