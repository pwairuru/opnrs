use opnrs_core::{CommandSpec, Severity};
use opnrs_services::pflow::{pflowproto_number, render_pflow_commands, PflowConfig, PflowProtocol};
use std::net::SocketAddr;

fn valid_config() -> PflowConfig {
    PflowConfig {
        enabled: true,
        device: "pflow0".to_string(),
        source: Some("192.0.2.1".parse().unwrap()),
        destination: Some("192.0.2.10:4739".parse::<SocketAddr>().unwrap()),
        protocol: PflowProtocol::V5,
        mtu: Some(1500),
    }
}

fn codes(cfg: &PflowConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|issue| issue.severity == Severity::Error)
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect()
}

fn has(cfg: &PflowConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

fn cmd(args: &[&str]) -> CommandSpec {
    CommandSpec::new("ifconfig").args(args.iter().copied())
}

#[test]
fn defaults_partial_toml_and_roundtrip() {
    let cfg = PflowConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.device, "pflow0");
    assert_eq!(cfg.source, None);
    assert_eq!(cfg.destination, None);
    assert_eq!(cfg.protocol, PflowProtocol::V5);
    assert_eq!(cfg.mtu, None);
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg, toml::from_str::<PflowConfig>("").unwrap());

    let parsed: PflowConfig = toml::from_str(
        r#"
enabled = true
source = "192.0.2.1"
destination = "192.0.2.10:4739"
"#,
    )
    .unwrap();
    assert_eq!(parsed.device, "pflow0");
    assert_eq!(parsed.protocol, PflowProtocol::V5);
    assert!(parsed.validate().is_valid());

    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: PflowConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: PflowConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);

    assert_eq!(serde_json::to_string(&PflowProtocol::V5).unwrap(), "\"v5\"");
    assert_eq!(
        serde_json::to_string(&PflowProtocol::Ipfix).unwrap(),
        "\"ipfix\""
    );
    assert_eq!(pflowproto_number(PflowProtocol::V5), 5);
    assert_eq!(pflowproto_number(PflowProtocol::Ipfix), 10);
    assert_eq!(PflowProtocol::Ipfix.pflowproto(), 10);
}

#[test]
fn validation_rules() {
    for bad in ["", "pflow", "PFLOW0", "pflowx", "pflow-1", "em0"] {
        let mut cfg = valid_config();
        cfg.device = bad.to_string();
        assert!(
            has(&cfg, "device", "invalid_device"),
            "expected invalid_device for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.device = "pflow12".to_string();
    assert!(cfg.validate().is_valid());

    for bad in ["0.0.0.0", "224.0.0.1", "ff02::1", "255.255.255.255"] {
        let mut cfg = valid_config();
        cfg.source = Some(bad.parse().unwrap());
        assert!(has(&cfg, "source", "invalid_source"));
        let mut cfg = valid_config();
        cfg.destination = Some(SocketAddr::new(bad.parse().unwrap(), 4739));
        assert!(has(&cfg, "destination", "invalid_destination"));
    }

    let mut cfg = valid_config();
    cfg.destination = Some("192.0.2.10:0".parse().unwrap());
    assert!(has(&cfg, "destination", "invalid_destination_port"));

    let mut cfg = valid_config();
    cfg.mtu = Some(0);
    assert!(has(&cfg, "mtu", "invalid_mtu"));
    cfg.mtu = Some(1500);
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.source = None;
    cfg.destination = None;
    assert!(has(&cfg, "source", "source_required"));
    assert!(has(&cfg, "destination", "destination_required"));

    // Structural checks still run while disabled.
    let mut cfg = valid_config();
    cfg.enabled = false;
    cfg.device = "bad".to_string();
    cfg.source = Some("0.0.0.0".parse().unwrap());
    cfg.destination = Some("192.0.2.10:0".parse().unwrap());
    assert!(has(&cfg, "device", "invalid_device"));
    assert!(has(&cfg, "source", "invalid_source"));
    assert!(has(&cfg, "destination", "invalid_destination_port"));

    let mut cfg = valid_config();
    cfg.enabled = false;
    cfg.source = None;
    cfg.destination = None;
    assert!(cfg.validate().is_valid());
}

#[test]
fn render_commands_exact() {
    let cfg = valid_config();
    assert_eq!(
        render_pflow_commands(&cfg),
        vec![
            cmd(&["pflow0", "create"]).allow_failure(),
            cmd(&[
                "pflow0",
                "flowsrc",
                "192.0.2.1",
                "flowdst",
                "192.0.2.10:4739",
                "pflowproto",
                "5",
                "mtu",
                "1500",
                "up"
            ]),
        ]
    );
    assert_eq!(cfg.render_commands(), render_pflow_commands(&cfg));

    let mut ipfix = valid_config();
    ipfix.device = "pflow1".to_string();
    ipfix.protocol = PflowProtocol::Ipfix;
    ipfix.mtu = None;
    ipfix.source = Some("2001:db8::1".parse().unwrap());
    ipfix.destination = Some("[2001:db8::2]:4739".parse().unwrap());
    assert_eq!(
        render_pflow_commands(&ipfix),
        vec![
            cmd(&["pflow1", "create"]).allow_failure(),
            cmd(&[
                "pflow1",
                "flowsrc",
                "2001:db8::1",
                "flowdst",
                "[2001:db8::2]:4739",
                "pflowproto",
                "10",
                "up"
            ]),
        ]
    );

    let mut disabled = valid_config();
    disabled.enabled = false;
    assert!(render_pflow_commands(&disabled).is_empty());

    // Enabled but incomplete config still creates the device and never panics.
    let mut incomplete = valid_config();
    incomplete.destination = None;
    assert_eq!(
        render_pflow_commands(&incomplete),
        vec![cmd(&["pflow0", "create"]).allow_failure()]
    );
}
