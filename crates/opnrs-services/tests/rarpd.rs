use opnrs_core::Severity;
use opnrs_services::rarpd::{
    boot_filename_path, hex_boot_filename, render_ethers, render_hosts_block, render_rarpd_flags,
    RarpEntry, RarpdConfig, HOSTS_BLOCK_BEGIN, HOSTS_BLOCK_END, MAX_RARPD_ENTRIES,
};

fn entry(mac: &str, hostname: &str, ip: &str) -> RarpEntry {
    RarpEntry {
        mac: mac.into(),
        hostname: hostname.into(),
        ip: ip.parse().unwrap(),
        description: String::new(),
    }
}

fn errors(cfg: &RarpdConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|issue| issue.severity == Severity::Error)
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect()
}

fn has_error(cfg: &RarpdConfig, path: &str, code: &str) -> bool {
    errors(cfg).iter().any(|(p, c)| p == path && c == code)
}

fn valid_config() -> RarpdConfig {
    RarpdConfig {
        enabled: true,
        all_interfaces: false,
        interfaces: vec!["em0".into()],
        log_requests: true,
        check_tftp: true,
        debug: true,
        foreground: true,
        entries: vec![
            RarpEntry {
                mac: "AA:BB:CC:DD:EE:FF".into(),
                hostname: "diskless1.example".into(),
                ip: "192.168.100.140".parse().unwrap(),
                description: "first client".into(),
            },
            RarpEntry {
                mac: "00-11-22-33-44-55".into(),
                hostname: "diskless2".into(),
                ip: "192.168.100.141".parse().unwrap(),
                description: String::new(),
            },
        ],
        description: "Legacy diskless".into(),
    }
}

#[test]
fn defaults_partial_toml_and_serde_roundtrip() {
    let cfg = RarpdConfig::default();
    assert!(!cfg.enabled);
    assert!(!cfg.all_interfaces);
    assert!(cfg.interfaces.is_empty());
    assert!(cfg.entries.is_empty());
    assert!(cfg.validate().is_valid());
    assert!(render_rarpd_flags(&cfg).is_empty());
    assert_eq!(render_ethers(&cfg), "# Managed by opnrs - do not edit\n");
    assert_eq!(
        render_hosts_block(&cfg),
        format!("{HOSTS_BLOCK_BEGIN}\n# Managed by opnrs - do not edit\n{HOSTS_BLOCK_END}\n")
    );

    let parsed: RarpdConfig = toml::from_str(
        r#"
enabled = true
all_interfaces = true
[[entries]]
mac = "aa:bb:cc:dd:ee:ff"
hostname = "boot1"
ip = "192.168.100.140"
description = "legacy"
"#,
    )
    .unwrap();
    assert!(parsed.enabled);
    assert!(parsed.all_interfaces);
    assert_eq!(parsed.entries.len(), 1);
    assert_eq!(parsed.entries[0].description, "legacy");
    assert!(parsed.validate().is_valid(), "{:?}", parsed.validate());
    let empty: RarpdConfig = toml::from_str("").unwrap();
    assert_eq!(empty, RarpdConfig::default());

    let cfg = valid_config();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let text = toml::to_string(&cfg).unwrap();
    let back: RarpdConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: RarpdConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn flags_ethers_hosts_and_hex_boot_filename() {
    let cfg = valid_config();
    assert_eq!(
        cfg.render_rarpd_flags(),
        vec!["-d", "-f", "-l", "-t", "em0"]
    );
    assert_eq!(
        render_rarpd_flags(&cfg),
        vec!["-d", "-f", "-l", "-t", "em0"]
    );
    assert_eq!(
        render_ethers(&cfg),
        "# Managed by opnrs - do not edit\naa:bb:cc:dd:ee:ff\tdiskless1.example\n00:11:22:33:44:55\tdiskless2\n"
    );
    assert_eq!(
        render_hosts_block(&cfg),
        format!(
            "{HOSTS_BLOCK_BEGIN}\n# Managed by opnrs - do not edit\n192.168.100.140\tdiskless1.example\n192.168.100.141\tdiskless2\n{HOSTS_BLOCK_END}\n"
        )
    );
    let all = RarpdConfig {
        all_interfaces: true,
        interfaces: vec![],
        ..cfg.clone()
    };
    assert_eq!(render_rarpd_flags(&all), vec!["-a", "-d", "-f", "-l", "-t"]);
    assert_eq!(
        hex_boot_filename("192.168.100.140".parse().unwrap()),
        "C0A8648C"
    );
    assert_eq!(hex_boot_filename("0.0.0.0".parse().unwrap()), "00000000");
    assert_eq!(
        boot_filename_path("192.168.100.140".parse().unwrap()),
        "/tftpboot/C0A8648C"
    );
}

#[test]
fn validation_rules_for_entries() {
    let mut cfg = valid_config();
    cfg.entries = vec![entry("not-a-mac", "host1", "192.168.100.140")];
    assert!(has_error(&cfg, "entries[0].mac", "invalid_mac"));

    cfg.entries = vec![entry("00:00:00:00:00:00", "host1", "192.168.100.140")];
    assert!(has_error(&cfg, "entries[0].mac", "zero_mac"));

    cfg.entries = vec![entry("ff:ff:ff:ff:ff:ff", "host1", "192.168.100.140")];
    assert!(has_error(&cfg, "entries[0].mac", "broadcast_mac"));

    cfg.entries = vec![entry("01:00:5e:00:00:01", "host1", "192.168.100.140")];
    assert!(has_error(&cfg, "entries[0].mac", "multicast_mac"));

    cfg.entries = vec![entry("aa:bb:cc:dd:ee:ff", "bad_host", "192.168.100.140")];
    assert!(has_error(&cfg, "entries[0].hostname", "invalid_hostname"));

    cfg.entries = vec![entry("aa:bb:cc:dd:ee:ff", "host1", "224.0.0.1")];
    assert!(has_error(&cfg, "entries[0].ip", "invalid_ip"));

    cfg.entries = vec![entry("aa:bb:cc:dd:ee:ff", "host1", "127.0.0.1")];
    assert!(has_error(&cfg, "entries[0].ip", "invalid_ip"));

    cfg.entries = vec![
        entry("aa:bb:cc:dd:ee:ff", "host1", "192.168.100.140"),
        entry("AA-BB-CC-DD-EE-FF", "HOST1", "192.168.100.140"),
    ];
    assert!(has_error(&cfg, "entries[1].mac", "duplicate_mac"));
    assert!(has_error(&cfg, "entries[1].hostname", "duplicate_hostname"));
    assert!(has_error(&cfg, "entries[1].ip", "duplicate_ip"));

    cfg.entries = vec![RarpEntry {
        mac: "aa:bb:cc:dd:ee:ff".into(),
        hostname: "host1".into(),
        ip: "192.168.100.140".parse().unwrap(),
        description: "bad\ndescription".into(),
    }];
    assert!(has_error(
        &cfg,
        "entries[0].description",
        "invalid_description"
    ));

    cfg = valid_config();
    cfg.entries = (0..=MAX_RARPD_ENTRIES)
        .map(|i| {
            entry(
                &format!("02:00:00:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff),
                &format!("host{i}"),
                "192.168.100.140",
            )
        })
        .collect();
    assert!(has_error(&cfg, "entries", "too_many_entries"));
}

#[test]
fn validation_rules_for_interfaces_and_enabled_state() {
    let mut cfg = valid_config();
    cfg.enabled = true;
    cfg.entries.clear();
    assert!(has_error(&cfg, "entries", "entries_required"));

    cfg = valid_config();
    cfg.interfaces.clear();
    assert!(has_error(&cfg, "interfaces", "interfaces_required"));

    cfg = valid_config();
    cfg.all_interfaces = true;
    assert!(has_error(&cfg, "interfaces", "all_interfaces_conflict"));

    cfg = valid_config();
    cfg.all_interfaces = true;
    cfg.interfaces.clear();
    assert!(cfg.validate().is_valid());

    cfg = valid_config();
    cfg.interfaces = vec!["Em0".into()];
    assert!(has_error(&cfg, "interfaces[0]", "invalid_interface"));

    cfg = valid_config();
    cfg.interfaces = vec!["em0".into(), "em0".into()];
    assert!(has_error(&cfg, "interfaces[1]", "duplicate_interface"));

    cfg = valid_config();
    cfg.description = "bad\ndescription".into();
    assert!(has_error(&cfg, "description", "invalid_description"));

    // Disabled with empty entries and interfaces is valid; invalid entries are
    // still rejected.
    let mut disabled = RarpdConfig::default();
    assert!(disabled.validate().is_valid());
    disabled.entries = vec![entry("not-a-mac", "host1", "192.168.100.140")];
    assert!(!disabled.validate().is_valid());
}
