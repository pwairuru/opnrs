use opnrs_core::{CommandSpec, Id, Severity};
use opnrs_services::ha::{
    ha_sysctl_entries, render_carp_hostname, render_carp_runtime_commands, render_pfsync_hostname,
    render_pfsync_runtime_commands, CarpInterface, HaConfig, HaConfigSync, PfsyncConfig,
};

fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}

fn carp(
    id_s: &str,
    device: &str,
    parent: &str,
    address: &str,
    prefix_len: u8,
    vhid: u8,
) -> CarpInterface {
    CarpInterface {
        id: id(id_s),
        device: device.to_string(),
        parent: parent.to_string(),
        address: address.parse().unwrap(),
        prefix_len,
        vhid,
        advbase: 1,
        advskew: 0,
        pass: None,
        description: String::new(),
        enabled: true,
    }
}

fn valid_config() -> HaConfig {
    let mut v4 = carp("c1", "carp0", "em0", "10.0.0.1", 24, 1);
    v4.pass = Some("carp-secret-2026".to_string());
    v4.description = "LAN VIP".to_string();
    let mut v6 = carp("c2", "carp1", "em1", "2001:db8::1", 64, 2);
    v6.advbase = 2;
    v6.advskew = 100;
    HaConfig {
        enabled: true,
        pfsync: PfsyncConfig {
            enabled: true,
            device: "pfsync0".to_string(),
            syncdev: Some("em2".to_string()),
            syncpeer: Some("192.0.2.2".parse().unwrap()),
            defer: true,
            maxupd: Some(5),
            description: "pfsync link".to_string(),
        },
        config_sync: HaConfigSync {
            enabled: true,
            peer_url: "https://peer.example.test:8443/api/v1/config".to_string(),
            peer_token: Some("peer-token-2026!".to_string()),
            auto_push: true,
            verify_tls: true,
            timeout_secs: 10,
        },
        carp: vec![v4, v6],
        preempt: true,
    }
}

fn codes(cfg: &HaConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|issue| issue.severity == Severity::Error)
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect()
}

fn has(cfg: &HaConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg = HaConfig::default();
    assert!(!cfg.enabled);
    assert!(!cfg.pfsync.enabled);
    assert_eq!(cfg.pfsync.device, "pfsync0");
    assert_eq!(cfg.pfsync.syncdev, None);
    assert_eq!(cfg.pfsync.syncpeer, None);
    assert!(!cfg.pfsync.defer);
    assert_eq!(cfg.pfsync.maxupd, None);
    assert_eq!(cfg.pfsync.description, "");
    assert!(!cfg.config_sync.enabled);
    assert_eq!(cfg.config_sync.peer_url, "");
    assert_eq!(cfg.config_sync.peer_token, None);
    assert!(!cfg.config_sync.auto_push);
    assert!(cfg.config_sync.verify_tls);
    assert_eq!(cfg.config_sync.timeout_secs, 10);
    assert!(cfg.carp.is_empty());
    assert!(cfg.preempt);
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg, toml::from_str::<HaConfig>("").unwrap());

    let parsed: HaConfig = toml::from_str(
        r#"
enabled = true
[[carp]]
id = "c1"
device = "carp0"
parent = "em0"
address = "10.0.0.1"
prefix_len = 24
vhid = 1
"#,
    )
    .unwrap();
    assert_eq!(parsed.carp[0].advbase, 1);
    assert_eq!(parsed.carp[0].advskew, 0);
    assert_eq!(parsed.carp[0].pass, None);
    assert_eq!(parsed.carp[0].description, "");
    assert!(parsed.carp[0].enabled);
}

#[test]
fn valid_config_is_clean_and_roundtrips() {
    let cfg = valid_config();
    let report = cfg.validate();
    assert!(report.is_valid(), "{report:?}");
    assert_eq!(report.issues().len(), 0);

    let text = toml::to_string(&cfg).unwrap();
    let back: HaConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: HaConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);

    let cfg: HaConfig = toml::from_str(
        r#"
enabled = true
[[carp]]
id = "c1"
device = "carp0"
parent = "em0"
address = "10.0.0.1"
prefix_len = 24
vhid = 1
pass = "secret-long-enough"
"#,
    )
    .unwrap();
    // A minimal partial document gets default pfsync/config_sync.
    assert_eq!(cfg.pfsync.device, "pfsync0");
    assert_eq!(cfg.config_sync.timeout_secs, 10);
    assert_eq!(cfg.carp[0].advbase, 1);
    assert!(cfg.validate().is_valid());
}

#[test]
fn ha_requires_a_component_when_enabled() {
    let mut cfg = HaConfig {
        enabled: true,
        ..Default::default()
    };
    assert!(has(&cfg, "enabled", "components_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    for entry in &mut cfg.carp {
        entry.enabled = false;
    }
    cfg.pfsync.enabled = false;
    cfg.config_sync.enabled = false;
    assert!(has(&cfg, "enabled", "components_required"));

    // Disabling individual entries still validates their structure.
    cfg.pfsync.device = "bad".to_string();
    assert!(has(&cfg, "pfsync.device", "invalid_device"));
}

#[test]
fn pfsync_validation() {
    for bad in ["", "pfsync", "PFSYNC0", "pfsync0x", "pfsync-1", "em0"] {
        let mut cfg = valid_config();
        cfg.pfsync.device = bad.to_string();
        assert!(
            has(&cfg, "pfsync.device", "invalid_device"),
            "expected invalid_device for {bad:?}"
        );
    }
    for good in ["pfsync0", "pfsync1", "pfsync12"] {
        let mut cfg = valid_config();
        cfg.pfsync.device = good.to_string();
        assert!(cfg.validate().is_valid());
    }

    let mut cfg = valid_config();
    cfg.pfsync.syncdev = Some("BAD IF".to_string());
    assert!(has(&cfg, "pfsync.syncdev", "invalid_ifname"));
    cfg.pfsync.syncdev = Some("em0.10".to_string());
    assert!(has(&cfg, "pfsync.syncdev", "invalid_ifname"));
    cfg.pfsync.syncdev = Some("vio1".to_string());
    assert!(cfg.validate().is_valid());

    for bad in ["0.0.0.0", "224.0.0.1", "ff02::1", "255.255.255.255"] {
        let mut cfg = valid_config();
        cfg.pfsync.syncpeer = Some(bad.parse().unwrap());
        assert!(
            has(&cfg, "pfsync.syncpeer", "invalid_syncpeer"),
            "expected invalid_syncpeer for {bad}"
        );
    }
    for good in ["192.0.2.2", "2001:db8::2", "127.0.0.1"] {
        let mut cfg = valid_config();
        cfg.pfsync.syncpeer = Some(good.parse().unwrap());
        assert!(cfg.validate().is_valid());
    }

    let mut cfg = valid_config();
    cfg.pfsync.maxupd = Some(0);
    assert!(cfg.validate().is_valid());
    cfg.pfsync.maxupd = Some(255);
    assert!(cfg.validate().is_valid());
    cfg.pfsync.description = "bad\ndescription".to_string();
    assert!(has(&cfg, "pfsync.description", "invalid_description"));
}

#[test]
fn config_sync_validation() {
    let mut cfg = valid_config();
    cfg.config_sync.peer_url = "ftp://peer.example.test".to_string();
    assert!(has(&cfg, "config_sync.peer_url", "invalid_url"));
    cfg.config_sync.peer_url = "https://peer.example.test".to_string();
    cfg.config_sync.peer_token = None;
    assert!(has(&cfg, "config_sync.peer_token", "token_required"));
    cfg.config_sync.peer_token = Some(String::new());
    assert!(has(&cfg, "config_sync.peer_token", "token_required"));
    assert!(has(&cfg, "config_sync.peer_token", "invalid_token"));
    cfg.config_sync.peer_token = Some("has space".to_string());
    assert!(has(&cfg, "config_sync.peer_token", "invalid_token"));
    cfg.config_sync.peer_token = Some("quote\"token".to_string());
    assert!(has(&cfg, "config_sync.peer_token", "invalid_token"));
    cfg.config_sync.peer_token = Some("line\ntoken".to_string());
    assert!(has(&cfg, "config_sync.peer_token", "invalid_token"));
    cfg.config_sync.peer_token = Some("short-token".to_string());
    assert!(has(&cfg, "config_sync.peer_token", "invalid_token"));
    cfg.config_sync.peer_token = Some("ok-token-2026-valid".to_string());
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.config_sync.timeout_secs = 0;
    assert!(has(&cfg, "config_sync.timeout_secs", "invalid_timeout"));
    cfg.config_sync.timeout_secs = 1;
    assert!(cfg.validate().is_valid());

    // Invalid URL/token values are still checked while disabled.
    let mut cfg = valid_config();
    cfg.config_sync.enabled = false;
    cfg.config_sync.peer_url = "not a url".to_string();
    cfg.config_sync.peer_token = Some("bad token".to_string());
    assert!(has(&cfg, "config_sync.peer_url", "invalid_url"));
    assert!(has(&cfg, "config_sync.peer_token", "invalid_token"));
}

#[test]
fn carp_validation_rules() {
    let mut cfg = valid_config();
    cfg.carp[0].device = "carp".to_string();
    assert!(has(&cfg, "carp[0].device", "invalid_device"));
    cfg.carp[0].device = "em0".to_string();
    assert!(has(&cfg, "carp[0].device", "invalid_device"));

    let mut cfg = valid_config();
    cfg.carp[1].device = cfg.carp[0].device.clone();
    assert!(has(&cfg, "carp[1].device", "duplicate_device"));

    let mut cfg = valid_config();
    cfg.carp[1].id = cfg.carp[0].id.clone();
    assert!(has(&cfg, "carp[1].id", "duplicate_id"));

    for bad in ["", "EM0", "em-0", "em0.10", "0em0"] {
        let mut cfg = valid_config();
        cfg.carp[0].parent = bad.to_string();
        assert!(
            has(&cfg, "carp[0].parent", "invalid_ifname"),
            "expected invalid_ifname for {bad:?}"
        );
    }

    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1"] {
        let mut cfg = valid_config();
        cfg.carp[0].address = bad.parse().unwrap();
        assert!(
            has(&cfg, "carp[0].address", "invalid_address"),
            "expected invalid_address for {bad}"
        );
    }

    let mut cfg = valid_config();
    cfg.carp[0].prefix_len = 0;
    assert!(has(&cfg, "carp[0].prefix_len", "invalid_prefix"));
    cfg.carp[0].prefix_len = 33;
    assert!(has(&cfg, "carp[0].prefix_len", "invalid_prefix"));
    cfg.carp[0].prefix_len = 32;
    assert!(cfg.validate().is_valid());
    cfg.carp[1].prefix_len = 129;
    assert!(has(&cfg, "carp[1].prefix_len", "invalid_prefix"));
    cfg.carp[1].prefix_len = 128;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.carp[0].vhid = 0;
    assert!(has(&cfg, "carp[0].vhid", "invalid_vhid"));
    cfg.carp[0].vhid = 255;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.carp[0].advbase = 0;
    assert!(has(&cfg, "carp[0].advbase", "invalid_advbase"));
    cfg.carp[0].advbase = 255;
    assert!(has(&cfg, "carp[0].advbase", "invalid_advbase"));
    cfg.carp[0].advbase = 254;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.carp[0].advskew = 255;
    assert!(has(&cfg, "carp[0].advskew", "invalid_advskew"));
    cfg.carp[0].advskew = 254;
    assert!(cfg.validate().is_valid());
}

#[test]
fn carp_secret_description_and_vhid_uniqueness() {
    for bad in [
        "",
        "short-pass",
        "has space",
        "tab\there",
        "line\nbreak",
        "quote\"pass",
        "single'quote",
        "back\\slash",
        "hash#mark",
        "semi;colon",
        &"x".repeat(129),
    ] {
        let mut cfg = valid_config();
        cfg.carp[0].pass = Some(bad.to_string());
        assert!(
            has(&cfg, "carp[0].pass", "invalid_pass"),
            "expected invalid_pass for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.carp[0].pass = None;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.carp[0].description = "x".repeat(129);
    assert!(has(&cfg, "carp[0].description", "invalid_description"));

    // Same VHID on the same parent collides, even across different carp devices.
    let mut cfg = valid_config();
    let mut third = carp("c3", "carp2", "em0", "10.0.0.2", 24, 1);
    third.description = "collision".to_string();
    cfg.carp.push(third);
    assert!(has(&cfg, "carp[2].vhid", "duplicate_vhid"));

    // Same VHID on a different parent is allowed.
    let mut cfg = valid_config();
    let mut third = carp("c3", "carp2", "em1", "10.0.0.2", 24, 1);
    third.enabled = true;
    cfg.carp.push(third);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn render_carp_hostname_ipv4_and_ipv6() {
    let mut entry = carp("c1", "carp0", "em0", "10.0.0.1", 24, 1);
    entry.pass = Some("carp-secret".to_string());
    assert_eq!(
        render_carp_hostname(&entry),
        "inet 10.0.0.1 255.255.255.0 10.0.0.255 vhid 1 carpdev em0 pass \"carp-secret\" advbase 1 advskew 0\n"
    );

    let mut entry = carp("c2", "carp1", "em1", "192.168.0.1", 24, 2);
    entry.advbase = 2;
    entry.advskew = 100;
    assert_eq!(
        render_carp_hostname(&entry),
        "inet 192.168.0.1 255.255.255.0 192.168.0.255 vhid 2 carpdev em1 advbase 2 advskew 100\n"
    );

    let mut entry = carp("c3", "carp2", "em2", "2001:db8::1", 64, 3);
    entry.pass = Some("v6secret".to_string());
    assert_eq!(
        render_carp_hostname(&entry),
        "inet6 2001:db8::1 64 vhid 3 carpdev em2 pass \"v6secret\" advbase 1 advskew 0\n"
    );

    let cfg = valid_config();
    assert_eq!(
        cfg.render_carp_hostname(&cfg.carp[0]),
        render_carp_hostname(&cfg.carp[0])
    );
    assert_eq!(
        cfg.render_pfsync_hostname(),
        render_pfsync_hostname(&cfg.pfsync)
    );
}

#[test]
fn render_pfsync_hostname_options() {
    let cfg = PfsyncConfig {
        enabled: true,
        device: "pfsync0".to_string(),
        syncdev: Some("em2".to_string()),
        syncpeer: Some("192.0.2.2".parse().unwrap()),
        defer: true,
        maxupd: Some(5),
        description: String::new(),
    };
    assert_eq!(
        render_pfsync_hostname(&cfg),
        "syncdev em2\ndefer\nmaxupd 5\nsyncpeer 192.0.2.2\nup\n"
    );

    let cfg = PfsyncConfig {
        syncdev: Some("em1".to_string()),
        syncpeer: Some("2001:db8::2".parse().unwrap()),
        ..Default::default()
    };
    assert_eq!(
        render_pfsync_hostname(&cfg),
        "syncdev em1\nsyncpeer 2001:db8::2\nup\n"
    );
    assert_eq!(render_pfsync_hostname(&PfsyncConfig::default()), "up\n");
}

fn cmd(program: &str, args: &[&str]) -> CommandSpec {
    CommandSpec::new(program).args(args.iter().copied())
}

#[test]
fn render_carp_runtime_commands_exact() {
    let mut disabled = carp("c4", "carp3", "em3", "10.0.0.9", 24, 9);
    disabled.enabled = false;
    let entries = vec![
        valid_config().carp[0].clone(),
        disabled,
        valid_config().carp[1].clone(),
    ];
    let commands = render_carp_runtime_commands(&entries);
    assert_eq!(
        commands,
        vec![
            cmd("ifconfig", &["carp0", "create"]).allow_failure(),
            cmd(
                "ifconfig",
                &[
                    "carp0",
                    "inet",
                    "10.0.0.1/24",
                    "vhid",
                    "1",
                    "carpdev",
                    "em0",
                    "advbase",
                    "1",
                    "advskew",
                    "0",
                    "pass",
                    "carp-secret-2026",
                    "up"
                ]
            )
            .sensitive(),
            cmd("ifconfig", &["carp1", "create"]).allow_failure(),
            cmd(
                "ifconfig",
                &[
                    "carp1",
                    "inet6",
                    "2001:db8::1/64",
                    "vhid",
                    "2",
                    "carpdev",
                    "em1",
                    "advbase",
                    "2",
                    "advskew",
                    "100",
                    "up"
                ]
            ),
        ]
    );
    assert!(commands[1].sensitive);
    assert!(!commands[3].sensitive);
    assert!(commands[1].redacted().contains("redacted"));
    assert!(!commands[1].redacted().contains("carp-secret"));
}

#[test]
fn render_pfsync_runtime_commands_exact() {
    assert!(render_pfsync_runtime_commands(&PfsyncConfig::default()).is_empty());

    let cfg = PfsyncConfig {
        enabled: true,
        device: "pfsync0".to_string(),
        syncdev: Some("em2".to_string()),
        syncpeer: Some("192.0.2.2".parse().unwrap()),
        defer: true,
        maxupd: Some(5),
        description: String::new(),
    };
    assert_eq!(
        render_pfsync_runtime_commands(&cfg),
        vec![
            cmd("ifconfig", &["pfsync0", "create"]).allow_failure(),
            cmd(
                "ifconfig",
                &[
                    "pfsync0",
                    "syncdev",
                    "em2",
                    "defer",
                    "maxupd",
                    "5",
                    "syncpeer",
                    "192.0.2.2",
                    "up"
                ]
            ),
        ]
    );

    let minimal = PfsyncConfig {
        enabled: true,
        device: "pfsync1".to_string(),
        ..Default::default()
    };
    assert_eq!(
        render_pfsync_runtime_commands(&minimal),
        vec![
            cmd("ifconfig", &["pfsync1", "create"]).allow_failure(),
            cmd("ifconfig", &["pfsync1", "up"]),
        ]
    );
}

#[test]
fn sysctl_entries_and_device_names() {
    assert!(ha_sysctl_entries(&HaConfig::default()).is_empty());
    let cfg = valid_config();
    assert_eq!(
        ha_sysctl_entries(&cfg),
        vec!["net.inet.carp.preempt=1", "net.inet.carp.log=2"]
    );
    let mut no_preempt = valid_config();
    no_preempt.preempt = false;
    assert_eq!(ha_sysctl_entries(&no_preempt), vec!["net.inet.carp.log=2"]);

    let mut pfsync_only = valid_config();
    pfsync_only.carp.clear();
    assert_eq!(ha_sysctl_entries(&pfsync_only), vec!["net.inet.carp.log=2"]);
    assert!(pfsync_only.carp_device_names().is_empty());

    let mut names = valid_config();
    names.carp[1].enabled = false;
    assert_eq!(
        names.carp_device_names(),
        vec!["carp0".to_string(), "carp1".to_string()]
    );
}

#[test]
fn debug_redacts_carp_passphrase_and_sync_token() {
    let mut cfg = valid_config();
    cfg.config_sync.peer_url = "https://peer.example.test/path?token=peer-url-secret".into();
    let rendered = format!("{cfg:?}");
    assert!(!rendered.contains("carp-secret"));
    assert!(!rendered.contains("peer-token-2026!"));
    assert!(!rendered.contains("peer-url-secret"));
    assert!(rendered.contains("<redacted>"));
    let carp = format!("{:?}", cfg.carp[0]);
    assert!(!carp.contains("carp-secret"));
    let sync = format!("{:?}", cfg.config_sync);
    assert!(!sync.contains("peer-token-2026!"));
    assert!(!sync.contains("peer-url-secret"));
}
