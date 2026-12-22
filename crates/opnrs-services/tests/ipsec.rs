use ipnet::IpNet;
use opnrs_core::Severity;
use opnrs_services::ipsec::{
    render_iked_conf, render_isakmpd_conf, render_sasyncd_conf, IpsecAuth, IpsecAuthMethod,
    IpsecConfig, IpsecIkeVersion, IpsecMode, IpsecRadiusConfig, IpsecTunnel, SasyncdControl,
};
use std::net::IpAddr;

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn tunnel(
    name: &str,
    version: IpsecIkeVersion,
    local_gateway: &str,
    remote_gateway: &str,
    local_network: &str,
    remote_network: &str,
    psk: Option<&str>,
) -> IpsecTunnel {
    IpsecTunnel {
        name: name.to_string(),
        version,
        mode: IpsecMode::Active,
        local_gateway: ip(local_gateway),
        remote_gateway: ip(remote_gateway),
        local_network: net(local_network),
        remote_network: net(remote_network),
        psk: psk.map(str::to_string),
        auth: IpsecAuth::Psk,
        local_cert_path: None,
        local_key_path: None,
        ca_path: None,
        srcid: None,
        dstid: None,
        config_pool: None,
        request_address: false,
        dns_servers: vec![],
        ikeauth: None,
    }
}

fn v2_tunnel() -> IpsecTunnel {
    tunnel(
        "lan",
        IpsecIkeVersion::Ikev2,
        "192.0.2.1",
        "192.0.2.2",
        "10.0.0.0/24",
        "10.1.0.0/24",
        Some("SuperSecretPSK2026"),
    )
}

fn v1_tunnel() -> IpsecTunnel {
    tunnel(
        "legacy",
        IpsecIkeVersion::Ikev1,
        "192.0.2.1",
        "192.0.2.2",
        "10.0.0.0/24",
        "10.1.0.0/24",
        Some("LegacySecret2026"),
    )
}

fn valid_v2_config() -> IpsecConfig {
    IpsecConfig {
        enabled: true,
        tunnels: vec![v2_tunnel()],
        ..IpsecConfig::default()
    }
}

fn valid_v1_config() -> IpsecConfig {
    IpsecConfig {
        enabled: true,
        tunnels: vec![v1_tunnel()],
        ..IpsecConfig::default()
    }
}

const SHAREDKEY_32: &str = "0123456789abcdef0123456789abcdef";
const SHAREDKEY_48: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";
const SHAREDKEY_64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn sasyncd_config() -> IpsecConfig {
    IpsecConfig {
        enabled: true,
        tunnels: vec![],
        sasyncd_enabled: true,
        sasyncd_peers: vec![ip("10.0.0.2"), ip("10.0.0.3")],
        sasyncd_interface: Some("carp1".to_string()),
        sasyncd_sharedkey: Some(
            "349fec85c11f6b658d5c457d4668e035f11dfdccb849d5053a8763787b74db70".to_string(),
        ),
        sasyncd_control: SasyncdControl::Iked,
        radius: None,
    }
}

fn codes(cfg: &IpsecConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &IpsecConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: IpsecConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert!(cfg.tunnels.is_empty());
    assert!(!cfg.sasyncd_enabled);
    assert!(cfg.sasyncd_peers.is_empty());
    assert_eq!(cfg.sasyncd_interface, None);
    assert_eq!(cfg.sasyncd_sharedkey, None);
    assert_eq!(cfg.sasyncd_control, SasyncdControl::Iked);
    assert_eq!(cfg, IpsecConfig::default());
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg.validate().warning_count(), 0);
    assert!(!cfg.has_ikev2());
    assert!(!cfg.has_ikev1());

    let cfg: IpsecConfig = toml::from_str(
        r#"
enabled = true
[[tunnels]]
name = "lan"
version = "ikev2"
local_gateway = "192.0.2.1"
remote_gateway = "192.0.2.2"
local_network = "10.0.0.0/24"
remote_network = "10.1.0.0/24"
psk = "SuperSecretPSK2026"
"#,
    )
    .unwrap();
    let t = &cfg.tunnels[0];
    assert_eq!(t.mode, IpsecMode::Active);
    assert_eq!(t.psk.as_deref(), Some("SuperSecretPSK2026"));
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert!(cfg.has_ikev2());
    assert!(!cfg.has_ikev1());

    // An `enabled` omitted from the document defaults to false, and tunnel
    // fields annotated with `#[serde(default)]` use their defaults.
    let cfg: IpsecConfig = toml::from_str(
        r#"
[[tunnels]]
name = "legacy"
version = "ikev1"
local_gateway = "192.0.2.1"
remote_gateway = "192.0.2.2"
local_network = "10.0.0.0/24"
remote_network = "10.1.0.0/24"
"#,
    )
    .unwrap();
    // Disabled with a missing IKEv1 PSK is still structurally invalid.
    assert_eq!(cfg.tunnels[0].mode, IpsecMode::Active);
    assert_eq!(cfg.tunnels[0].psk, None);
    assert!(has(&cfg, "tunnels[0].psk", "psk_required"));
    assert!(!cfg.enabled);
    assert!(cfg.has_ikev1());
    assert!(!cfg.has_ikev2());
}

#[test]
fn enum_serde_names_are_lowercase() {
    assert_eq!(
        serde_json::to_string(&IpsecIkeVersion::Ikev2).unwrap(),
        "\"ikev2\""
    );
    assert_eq!(
        serde_json::to_string(&IpsecIkeVersion::Ikev1).unwrap(),
        "\"ikev1\""
    );
    assert_eq!(
        serde_json::to_string(&IpsecMode::Active).unwrap(),
        "\"active\""
    );
    assert_eq!(
        serde_json::to_string(&IpsecMode::Passive).unwrap(),
        "\"passive\""
    );
    assert_eq!(
        serde_json::from_str::<IpsecIkeVersion>("\"ikev1\"").unwrap(),
        IpsecIkeVersion::Ikev1
    );
    assert_eq!(
        serde_json::from_str::<IpsecMode>("\"passive\"").unwrap(),
        IpsecMode::Passive
    );
    for (control, text) in [
        (SasyncdControl::Iked, "\"iked\""),
        (SasyncdControl::Isakmpd, "\"isakmpd\""),
        (SasyncdControl::All, "\"all\""),
        (SasyncdControl::None, "\"none\""),
    ] {
        assert_eq!(serde_json::to_string(&control).unwrap(), text);
        assert_eq!(
            serde_json::from_str::<SasyncdControl>(text).unwrap(),
            control
        );
    }
}

#[test]
fn rich_toml_and_json_roundtrip_keeps_secrets_in_fields() {
    let mut legacy = v1_tunnel();
    legacy.mode = IpsecMode::Passive;
    let cfg = IpsecConfig {
        enabled: true,
        tunnels: vec![v2_tunnel(), legacy],
        sasyncd_enabled: true,
        sasyncd_peers: vec![ip("10.0.0.2"), ip("2001:db8::3")],
        sasyncd_interface: Some("carp2".to_string()),
        sasyncd_sharedkey: Some(format!("0x{SHAREDKEY_64}")),
        sasyncd_control: SasyncdControl::All,
        radius: None,
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let text = toml::to_string(&cfg).unwrap();
    assert!(text.contains("SuperSecretPSK2026"));
    assert!(text.contains("LegacySecret2026"));
    assert!(text.contains(SHAREDKEY_64));
    let back: IpsecConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);

    let json = serde_json::to_string(&cfg).unwrap();
    assert!(json.contains("SuperSecretPSK2026"));
    assert!(json.contains("LegacySecret2026"));
    assert!(json.contains(SHAREDKEY_64));
    let back: IpsecConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);

    // The secret fields are public model fields so the API layer can redact
    // them, and the values survive serialization/deserialization untouched.
    assert_eq!(cfg.tunnels[0].psk.as_deref(), Some("SuperSecretPSK2026"));
    assert_eq!(cfg.tunnels[1].psk.as_deref(), Some("LegacySecret2026"));
    assert_eq!(cfg.sasyncd_sharedkey, Some(format!("0x{SHAREDKEY_64}")));
}

#[test]
fn enabled_requires_tunnel_unless_sasyncd_only() {
    let mut cfg = valid_v2_config();
    cfg.tunnels.clear();
    assert!(has(&cfg, "tunnels", "tunnels_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());

    // sasyncd-only configuration is allowed when enabled.
    let cfg = sasyncd_config();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert!(!cfg.has_ikev2());
    assert!(!cfg.has_ikev1());

    // ...but all required sasyncd fields must be present.
    let mut cfg = sasyncd_config();
    cfg.sasyncd_peers.clear();
    cfg.sasyncd_interface = None;
    cfg.sasyncd_sharedkey = None;
    assert!(has(&cfg, "sasyncd_peers", "peers_required"));
    assert!(has(&cfg, "sasyncd_interface", "interface_required"));
    assert!(has(&cfg, "sasyncd_sharedkey", "sharedkey_required"));
    // Empty peers list is the only required error when the others are valid.
    let mut cfg = sasyncd_config();
    cfg.sasyncd_peers.clear();
    assert!(has(&cfg, "sasyncd_peers", "peers_required"));
    assert!(!has(&cfg, "sasyncd_interface", "interface_required"));
    assert!(!has(&cfg, "sasyncd_sharedkey", "sharedkey_required"));
}

#[test]
fn tunnel_name_rules_and_uniqueness() {
    for good in [
        "a",
        "lan",
        "branch-office_1",
        "a2345678901234567890123456789012",
    ] {
        let mut cfg = valid_v2_config();
        cfg.tunnels[0].name = good.to_string();
        assert!(cfg.validate().is_valid(), "expected valid name {good:?}");
    }
    for bad in [
        "",
        "Lan",
        "1lan",
        "-lan",
        "_lan",
        "lan space",
        "lan.dot",
        "lan/name",
        "lan\"name",
        "lan\nname",
        "a23456789012345678901234567890123",
    ] {
        let mut cfg = valid_v2_config();
        cfg.tunnels[0].name = bad.to_string();
        assert!(
            has(&cfg, "tunnels[0].name", "invalid_name"),
            "expected invalid_name for {bad:?}"
        );
    }

    let mut cfg = valid_v2_config();
    let mut second = v2_tunnel();
    second.remote_gateway = ip("192.0.2.3");
    second.remote_network = net("10.2.0.0/24");
    cfg.tunnels.push(second);
    assert!(has(&cfg, "tunnels[1].name", "duplicate_name"));

    // Names are unique across versions too.
    let mut cfg = valid_v2_config();
    let mut legacy = v1_tunnel();
    legacy.name = "lan".to_string();
    cfg.tunnels.push(legacy);
    assert!(has(&cfg, "tunnels[1].name", "duplicate_name"));
}

#[test]
fn gateway_rules() {
    for bad in [
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "ff02::1",
        "ff00::1",
    ] {
        let mut cfg = valid_v2_config();
        cfg.tunnels[0].local_gateway = ip(bad);
        assert!(
            has(&cfg, "tunnels[0].local_gateway", "invalid_gateway"),
            "expected invalid local gateway {bad}"
        );
        let mut cfg = valid_v2_config();
        cfg.tunnels[0].remote_gateway = ip(bad);
        assert!(
            has(&cfg, "tunnels[0].remote_gateway", "invalid_gateway"),
            "expected invalid remote gateway {bad}"
        );
    }
    for good in [
        "192.0.2.1",
        "10.0.0.1",
        "127.0.0.1",
        "2001:db8::1",
        "fe80::1",
    ] {
        let mut cfg = valid_v2_config();
        cfg.tunnels[0].local_gateway = ip(good);
        cfg.tunnels[0].remote_gateway = ip("192.0.2.9");
        if ip(good) == ip("192.0.2.9") {
            continue;
        }
        assert!(
            cfg.validate().is_valid(),
            "expected valid gateway {good}: {:?}",
            codes(&cfg)
        );
    }

    let mut cfg = valid_v2_config();
    cfg.tunnels[0].remote_gateway = cfg.tunnels[0].local_gateway;
    assert!(has(&cfg, "tunnels[0].remote_gateway", "same_gateway"));

    // IKEv2 endpoint and traffic-selector address families are independent.
    let mut cfg = valid_v2_config();
    cfg.tunnels[0].local_gateway = ip("2001:db8::1");
    cfg.tunnels[0].remote_gateway = ip("192.0.2.2");
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    // Structural checks still run while disabled.
    let mut cfg = valid_v2_config();
    cfg.enabled = false;
    cfg.tunnels[0].local_gateway = ip("0.0.0.0");
    assert!(has(&cfg, "tunnels[0].local_gateway", "invalid_gateway"));
}

#[test]
fn tunnel_network_rules() {
    for bad in ["0.0.0.0/0", "::/0"] {
        let mut cfg = valid_v2_config();
        cfg.tunnels[0].local_network = net(bad);
        assert!(
            has(
                &cfg,
                "tunnels[0].local_network",
                "default_route_not_allowed"
            ),
            "expected default_route_not_allowed for {bad}"
        );
        let mut cfg = valid_v2_config();
        cfg.tunnels[0].remote_network = net(bad);
        assert!(
            has(
                &cfg,
                "tunnels[0].remote_network",
                "default_route_not_allowed"
            ),
            "expected default_route_not_allowed for {bad}"
        );
    }
    for bad in [
        "0.0.0.0/8",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::/64",
        "ff00::/8",
    ] {
        let mut cfg = valid_v2_config();
        cfg.tunnels[0].local_network = net(bad);
        assert!(
            has(&cfg, "tunnels[0].local_network", "invalid_network"),
            "expected invalid_network for {bad}"
        );
        let mut cfg = valid_v2_config();
        cfg.tunnels[0].remote_network = net(bad);
        assert!(
            has(&cfg, "tunnels[0].remote_network", "invalid_network"),
            "expected invalid_network for {bad}"
        );
    }
    for (local, remote) in [
        ("10.0.0.0/24", "10.1.0.0/24"),
        ("2001:db8:1::/64", "2001:db8:2::/64"),
        ("172.16.0.0/12", "192.168.0.0/16"),
    ] {
        let mut cfg = valid_v2_config();
        cfg.tunnels[0].local_network = net(local);
        cfg.tunnels[0].remote_network = net(remote);
        assert!(
            cfg.validate().is_valid(),
            "expected valid networks {local}, {remote}: {:?}",
            codes(&cfg)
        );
    }

    // Disabled configs still validate network structure.
    let mut cfg = valid_v2_config();
    cfg.enabled = false;
    cfg.tunnels[0].local_network = net("0.0.0.0/0");
    assert!(has(
        &cfg,
        "tunnels[0].local_network",
        "default_route_not_allowed"
    ));
}

#[test]
fn ikev1_rules_psk_ipv4_and_unique_remote_gateway() {
    let mut cfg = valid_v1_config();
    cfg.tunnels[0].psk = None;
    assert!(has(&cfg, "tunnels[0].psk", "psk_required"));
    cfg.tunnels[0].psk = Some(String::new());
    assert!(has(&cfg, "tunnels[0].psk", "invalid_psk"));
    assert!(!has(&cfg, "tunnels[0].psk", "psk_required"));
    cfg.tunnels[0].psk = Some("LegacySecret2026".to_string());
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let mut cfg = valid_v1_config();
    cfg.tunnels[0].local_network = net("2001:db8:1::/64");
    assert!(has(&cfg, "tunnels[0].local_network", "ikev1_ipv4_required"));
    let mut cfg = valid_v1_config();
    cfg.tunnels[0].remote_network = net("2001:db8:2::/64");
    assert!(has(
        &cfg,
        "tunnels[0].remote_network",
        "ikev1_ipv4_required"
    ));

    // IKEv1 validates IPv4 traffic selectors even when disabled.
    let mut cfg = valid_v1_config();
    cfg.enabled = false;
    cfg.tunnels[0].local_network = net("2001:db8:1::/64");
    assert!(has(&cfg, "tunnels[0].local_network", "ikev1_ipv4_required"));
    cfg.tunnels[0].local_network = net("10.0.0.0/24");
    cfg.tunnels[0].psk = None;
    assert!(has(&cfg, "tunnels[0].psk", "psk_required"));

    // Duplicate IKEv1 remote gateways conflict with [Phase 1] keys.
    let mut cfg = valid_v1_config();
    let mut second = v1_tunnel();
    second.name = "legacy-2".to_string();
    second.local_network = net("10.2.0.0/24");
    second.remote_network = net("10.3.0.0/24");
    cfg.tunnels.push(second);
    assert!(has(
        &cfg,
        "tunnels[1].remote_gateway",
        "duplicate_remote_gateway"
    ));

    // The same remote gateway is fine for distinct IKEv2 policies and when
    // one policy is IKEv2 and another IKEv1 (different daemons).
    let mut cfg = valid_v2_config();
    let mut second = v2_tunnel();
    second.name = "lan-2".to_string();
    second.local_network = net("10.2.0.0/24");
    second.remote_network = net("10.3.0.0/24");
    cfg.tunnels.push(second);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    cfg.tunnels.push(v1_tunnel());
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn psk_rules_reject_injection_and_weak_shapes() {
    let bad_psks = [
        String::new(),
        "x".repeat(129),
        "has space".to_string(),
        "tab\there".to_string(),
        "line\nbreak".to_string(),
        "carriage\rreturn".to_string(),
        "quote\"double".to_string(),
        "quote'single".to_string(),
        "back\\slash".to_string(),
        "hash#comment".to_string(),
        "semi;colon".to_string(),
        "bell\u{07}".to_string(),
        "pässword".to_string(),
    ];
    for bad in &bad_psks {
        let mut cfg = valid_v2_config();
        cfg.tunnels[0].psk = Some(bad.clone());
        assert!(
            has(&cfg, "tunnels[0].psk", "invalid_psk"),
            "expected invalid_psk for {bad:?}"
        );
    }

    for good in [
        "SuperSecretPSK2026".to_string(),
        "p@ss=w0rd!".to_string(),
        "0123456789abcdef".to_string(),
        "x".repeat(128),
    ] {
        let mut cfg = valid_v2_config();
        cfg.tunnels[0].psk = Some(good.clone());
        assert!(
            cfg.validate().is_valid(),
            "expected valid PSK {good:?}: {:?}",
            codes(&cfg)
        );
    }

    // IKEv2 PSK mode requires a non-empty PSK.
    let mut cfg = valid_v2_config();
    cfg.tunnels[0].psk = None;
    assert!(has(&cfg, "tunnels[0].psk", "psk_required"));
    cfg.tunnels[0].psk = Some(String::new());
    assert!(has(&cfg, "tunnels[0].psk", "invalid_psk"));

    // Certificate authentication does not require a PSK.
    let mut cfg = valid_v2_config();
    cfg.tunnels[0].auth = IpsecAuth::Certificate;
    cfg.tunnels[0].psk = None;
    cfg.tunnels[0].local_cert_path = Some("/etc/iked/certs/fw.example.com.crt".into());
    cfg.tunnels[0].local_key_path = Some("/etc/iked/private/local.key".into());
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn sasyncd_peer_rules() {
    let mut cfg = sasyncd_config();
    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1"] {
        cfg.sasyncd_peers = vec![ip(bad)];
        assert!(
            has(&cfg, "sasyncd_peers[0]", "invalid_peer"),
            "expected invalid_peer for {bad}"
        );
    }
    for good in ["10.0.0.2", "127.0.0.1", "2001:db8::3", "fe80::1"] {
        let mut cfg = sasyncd_config();
        cfg.sasyncd_peers = vec![ip(good)];
        assert!(
            cfg.validate().is_valid(),
            "expected valid peer {good}: {:?}",
            codes(&cfg)
        );
    }

    let mut cfg = sasyncd_config();
    cfg.sasyncd_peers = vec![ip("10.0.0.2"), ip("10.0.0.2")];
    assert!(has(&cfg, "sasyncd_peers[1]", "duplicate_peer"));

    let mut cfg = sasyncd_config();
    cfg.sasyncd_peers = vec![ip("2001:db8::1"), ip("2001:0db8::1")];
    assert!(has(&cfg, "sasyncd_peers[1]", "duplicate_peer"));

    // Structural checks run even when sasyncd is disabled.
    let mut cfg = sasyncd_config();
    cfg.sasyncd_enabled = false;
    cfg.sasyncd_peers = vec![ip("224.0.0.1")];
    assert!(has(&cfg, "sasyncd_peers[0]", "invalid_peer"));
}

#[test]
fn sasyncd_interface_and_sharedkey_rules() {
    for bad in [
        "",
        "CARP1",
        "carp-1",
        "carp 1",
        "carp1.10",
        "a234567890123456",
        "carp\n1",
    ] {
        let mut cfg = sasyncd_config();
        cfg.sasyncd_interface = Some(bad.to_string());
        assert!(
            has(&cfg, "sasyncd_interface", "invalid_interface"),
            "expected invalid_interface for {bad:?}"
        );
    }
    for good in ["carp0", "carp1", "carp123"] {
        let mut cfg = sasyncd_config();
        cfg.sasyncd_interface = Some(good.to_string());
        assert!(
            cfg.validate().is_valid(),
            "expected valid interface {good}: {:?}",
            codes(&cfg)
        );
    }

    for good in [
        SHAREDKEY_32.to_string(),
        format!("0x{SHAREDKEY_32}"),
        SHAREDKEY_48.to_string(),
        format!("0x{SHAREDKEY_48}"),
        SHAREDKEY_64.to_string(),
        format!("0x{SHAREDKEY_64}"),
        "ABCDEF0123456789ABCDEF0123456789".to_string(),
    ] {
        let mut cfg = sasyncd_config();
        cfg.sasyncd_sharedkey = Some(good.clone());
        assert!(
            cfg.validate().is_valid(),
            "expected valid sharedkey {good:?}: {:?}",
            codes(&cfg)
        );
    }

    for bad in [
        String::new(),
        "0x".to_string(),
        "0123456789abcdef".to_string(),
        "0123456789abcdef0123456789abcdef0".to_string(),
        format!("0X{SHAREDKEY_32}"),
        format!(" {SHAREDKEY_32}"),
        format!("{SHAREDKEY_32} "),
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".to_string(),
        format!("0x{}g", &SHAREDKEY_32[..31]),
    ] {
        let mut cfg = sasyncd_config();
        cfg.sasyncd_sharedkey = Some(bad.clone());
        assert!(
            has(&cfg, "sasyncd_sharedkey", "invalid_sharedkey"),
            "expected invalid_sharedkey for {bad:?}"
        );
    }

    // Controlled values given while disabled are still validated.
    let mut cfg = sasyncd_config();
    cfg.sasyncd_enabled = false;
    cfg.sasyncd_interface = Some("BAD IF".to_string());
    cfg.sasyncd_sharedkey = Some("short".to_string());
    assert!(has(&cfg, "sasyncd_interface", "invalid_interface"));
    assert!(has(&cfg, "sasyncd_sharedkey", "invalid_sharedkey"));

    // Disabled configs do not require any sasyncd fields.
    let cfg = IpsecConfig::default();
    assert!(cfg.validate().is_valid());
}

#[test]
fn render_iked_conf_exact() {
    let mut cfg = valid_v2_config();
    let mut v6 = tunnel(
        "v6",
        IpsecIkeVersion::Ikev2,
        "2001:db8::1",
        "2001:db8::2",
        "2001:db8:1::/64",
        "2001:db8:2::/64",
        None,
    );
    v6.auth = IpsecAuth::Certificate;
    v6.local_cert_path = Some("/etc/iked/certs/fw.example.com.crt".to_string());
    v6.local_key_path = Some("/etc/iked/private/local.key".to_string());
    v6.mode = IpsecMode::Passive;
    cfg.tunnels.push(v6);
    // Host bits are truncated to the network address.
    cfg.tunnels[0].local_network = net("10.0.0.5/24");
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let expected = "\
# Managed by opnrs - do not edit
ikev2 \"lan\" active esp \\
    from 10.0.0.0/24 to 10.1.0.0/24 \\
    local 192.0.2.1 peer 192.0.2.2 \\
    psk \"SuperSecretPSK2026\"
ikev2 \"v6\" passive esp \\
    from 2001:db8:1::/64 to 2001:db8:2::/64 \\
    local 2001:db8::1 peer 2001:db8::2
";
    assert_eq!(cfg.render_iked_conf(), expected);
    assert_eq!(render_iked_conf(&cfg), expected);
}

#[test]
fn render_iked_conf_skips_v1_and_empty() {
    assert_eq!(
        render_iked_conf(&IpsecConfig::default()),
        "# Managed by opnrs - do not edit\n"
    );
    assert_eq!(
        valid_v1_config().render_iked_conf(),
        "# Managed by opnrs - do not edit\n"
    );
}

#[test]
fn render_isakmpd_conf_exact() {
    let first = tunnel(
        "legacy-one",
        IpsecIkeVersion::Ikev1,
        "192.0.2.1",
        "192.0.2.2",
        "10.0.0.0/24",
        "10.1.0.0/24",
        Some("LegacySecret2026"),
    );
    let second = tunnel(
        "legacy-two",
        IpsecIkeVersion::Ikev1,
        "192.0.2.3",
        "192.0.2.4",
        "10.2.3.9/24",
        "10.3.0.0/16",
        Some("SecondSecret2026"),
    );
    let cfg = IpsecConfig {
        enabled: true,
        tunnels: vec![v2_tunnel(), first, second],
        ..IpsecConfig::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let expected = "\
# Managed by opnrs - do not edit
[General]
Use-Keynote=no

[Phase 1]
192.0.2.2= ISAKMP-peer-legacy-one
192.0.2.4= ISAKMP-peer-legacy-two

[Phase 2]
Connections= IPsec-legacy-one,IPsec-legacy-two

[ISAKMP-peer-legacy-one]
Phase= 1
Local-address= 192.0.2.1
Address= 192.0.2.2
Configuration= Phase1-psk
Authentication= LegacySecret2026

[IPsec-legacy-one]
Phase= 2
ISAKMP-peer= ISAKMP-peer-legacy-one
Configuration= Default-quick-mode
Local-ID= Net-legacy-one-local
Remote-ID= Net-legacy-one-remote

[Net-legacy-one-local]
ID-type= IPV4_ADDR_SUBNET
Network= 10.0.0.0
Netmask= 255.255.255.0

[Net-legacy-one-remote]
ID-type= IPV4_ADDR_SUBNET
Network= 10.1.0.0
Netmask= 255.255.255.0

[ISAKMP-peer-legacy-two]
Phase= 1
Local-address= 192.0.2.3
Address= 192.0.2.4
Configuration= Phase1-psk
Authentication= SecondSecret2026

[IPsec-legacy-two]
Phase= 2
ISAKMP-peer= ISAKMP-peer-legacy-two
Configuration= Default-quick-mode
Local-ID= Net-legacy-two-local
Remote-ID= Net-legacy-two-remote

[Net-legacy-two-local]
ID-type= IPV4_ADDR_SUBNET
Network= 10.2.3.0
Netmask= 255.255.255.0

[Net-legacy-two-remote]
ID-type= IPV4_ADDR_SUBNET
Network= 10.3.0.0
Netmask= 255.255.0.0

[Default-quick-mode]
EXCHANGE_TYPE= QUICK_MODE
Suites= QM-ESP-AES-256-SHA2-256-PFS-GRP14-SUITE

[Phase1-psk]
EXCHANGE_TYPE= ID_PROT
Transforms= Phase1-psk-xf

[Phase1-psk-xf]
ENCRYPTION_ALGORITHM= AES_CBC
KEY_LENGTH= 256,256:256
HASH_ALGORITHM= SHA2_256
AUTHENTICATION_METHOD= PRE_SHARED
GROUP_DESCRIPTION= MODP_2048
Life= LIFE_MAIN_MODE
";
    assert_eq!(cfg.render_isakmpd_conf(), expected);
    assert_eq!(render_isakmpd_conf(&cfg), expected);
    // IKEv2 tunnels are not emitted into isakmpd.conf.
    assert!(!expected.contains("ISAKMP-peer-lan"));
    assert!(!expected.contains("SuperSecretPSK2026"));
}

#[test]
fn render_isakmpd_conf_without_v1_tunnels() {
    let expected = "\
# Managed by opnrs - do not edit
[General]
Use-Keynote=no
";
    assert_eq!(render_isakmpd_conf(&IpsecConfig::default()), expected);
    assert_eq!(valid_v2_config().render_isakmpd_conf(), expected);
}

#[test]
fn render_sasyncd_conf_exact_and_prefix() {
    let cfg = sasyncd_config();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let expected = "\
# Managed by opnrs - do not edit
peer 10.0.0.2
peer 10.0.0.3
interface carp1
sharedkey 0x349fec85c11f6b658d5c457d4668e035f11dfdccb849d5053a8763787b74db70
control iked
";
    assert_eq!(cfg.render_sasyncd_conf(), expected);
    assert_eq!(render_sasyncd_conf(&cfg), expected);

    // A key that already has the 0x prefix is not double-prefixed.
    let mut cfg = sasyncd_config();
    cfg.sasyncd_sharedkey = Some(format!("0x{SHAREDKEY_48}"));
    let out = render_sasyncd_conf(&cfg);
    assert!(out.contains(&format!("sharedkey 0x{SHAREDKEY_48}\n")));
    assert!(!out.contains("0x0x"));

    // A key without the prefix gets 0x added by the renderer.
    let mut cfg = sasyncd_config();
    cfg.sasyncd_sharedkey = Some(SHAREDKEY_32.to_string());
    let out = render_sasyncd_conf(&cfg);
    assert!(out.contains(&format!("sharedkey 0x{SHAREDKEY_32}\n")));
}

#[test]
fn sasyncd_control_defaults_follow_configured_ike_versions() {
    // IKEv2-only deployment keeps control iked.
    let mut cfg = sasyncd_config();
    cfg.tunnels = vec![v2_tunnel()];
    cfg.sasyncd_control = SasyncdControl::Iked;
    assert_eq!(cfg.effective_sasyncd_control(), SasyncdControl::Iked);
    assert!(render_sasyncd_conf(&cfg).ends_with("control iked\n"));

    // IKEv1-only deployment targets isakmpd even with the default control.
    let mut cfg = sasyncd_config();
    cfg.tunnels = vec![v1_tunnel()];
    cfg.sasyncd_control = SasyncdControl::Iked;
    assert_eq!(cfg.effective_sasyncd_control(), SasyncdControl::Isakmpd);
    assert!(render_sasyncd_conf(&cfg).ends_with("control isakmpd\n"));

    // Mixed IKEv1 + IKEv2 deployment synchronizes both daemons.
    let mut cfg = sasyncd_config();
    cfg.tunnels = vec![v2_tunnel(), v1_tunnel()];
    cfg.sasyncd_control = SasyncdControl::Iked;
    assert_eq!(cfg.effective_sasyncd_control(), SasyncdControl::All);
    assert!(render_sasyncd_conf(&cfg).ends_with("control all\n"));

    // Explicit non-default controls are preserved.
    let mut cfg = sasyncd_config();
    cfg.tunnels = vec![v1_tunnel()];
    cfg.sasyncd_control = SasyncdControl::None;
    assert_eq!(cfg.effective_sasyncd_control(), SasyncdControl::None);
    assert!(render_sasyncd_conf(&cfg).ends_with("control none\n"));
}

#[test]
fn render_sasyncd_conf_controls_and_disabled() {
    for (control, keyword) in [
        (SasyncdControl::Iked, "iked"),
        (SasyncdControl::Isakmpd, "isakmpd"),
        (SasyncdControl::All, "all"),
        (SasyncdControl::None, "none"),
    ] {
        let mut cfg = sasyncd_config();
        cfg.sasyncd_control = control;
        let out = render_sasyncd_conf(&cfg);
        assert!(out.ends_with(&format!("control {keyword}\n")));
    }

    let mut disabled = sasyncd_config();
    disabled.sasyncd_enabled = false;
    assert_eq!(
        disabled.render_sasyncd_conf(),
        "# Managed by opnrs - do not edit\n"
    );
    assert_eq!(
        render_sasyncd_conf(&IpsecConfig::default()),
        "# Managed by opnrs - do not edit\n"
    );

    // Disabled configs render only the header even if fields are populated.
    let out = disabled.render_sasyncd_conf();
    assert!(!out.contains("peer "));
    assert!(!out.contains("sharedkey"));
    assert!(!out.contains("control"));
}

#[test]
fn render_never_panics_on_invalid_configs() {
    let mut bad = v2_tunnel();
    bad.name = "bad\"name\nikev2".to_string();
    bad.local_gateway = ip("0.0.0.0");
    bad.remote_gateway = ip("0.0.0.0");
    bad.local_network = net("0.0.0.0/0");
    bad.remote_network = net("224.0.0.0/4");
    bad.psk = Some("bad\"psk\\x\nline".to_string());
    let cfg = IpsecConfig {
        enabled: true,
        tunnels: vec![bad],
        ..IpsecConfig::default()
    };
    assert!(!cfg.validate().is_valid());
    let out = render_iked_conf(&cfg);
    assert!(out.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(out.contains("ikev2 \"bad\\\"name\\nikev2\" active esp"));
    // Quotes, backslashes and newlines in invalid PSKs are escaped so they
    // cannot break out of the quoted string or inject config lines.
    assert!(out.contains("psk \"bad\\\"psk\\\\x\\nline\""));
    assert_eq!(out.matches("ikev2 \"").count(), 1);

    let bad_v1 = tunnel(
        "bad",
        IpsecIkeVersion::Ikev1,
        "192.0.2.1",
        "192.0.2.2",
        "2001:db8:1::/64",
        "2001:db8:2::/64",
        None,
    );
    let cfg = IpsecConfig {
        enabled: true,
        tunnels: vec![bad_v1],
        ..IpsecConfig::default()
    };
    assert!(!cfg.validate().is_valid());
    let out = render_isakmpd_conf(&cfg);
    assert!(out.contains("[ISAKMP-peer-bad]"));
    assert!(out.contains("Network= 2001:db8:1::"));
    assert!(out.contains("Netmask= 64"));
    // No PSK means no Authentication line rather than an empty/injected one.
    assert!(!out.contains("Authentication="));

    let cfg = IpsecConfig {
        enabled: true,
        tunnels: vec![],
        sasyncd_enabled: true,
        sasyncd_peers: vec![],
        sasyncd_interface: None,
        sasyncd_sharedkey: None,
        sasyncd_control: SasyncdControl::None,
        radius: None,
    };
    assert!(!cfg.validate().is_valid());
    assert_eq!(
        render_sasyncd_conf(&cfg),
        "# Managed by opnrs - do not edit\ncontrol none\n"
    );
}

fn cert_tunnel() -> IpsecTunnel {
    let mut t = v2_tunnel();
    t.auth = IpsecAuth::Certificate;
    t.psk = None;
    t.local_cert_path = Some("/etc/iked/certs/fw.example.com.crt".to_string());
    t.local_key_path = Some("/etc/iked/private/local.key".to_string());
    t.ca_path = Some("/etc/iked/ca/ca.crt".to_string());
    t.srcid = Some("fw.example.com".to_string());
    t.dstid = Some("peer.example.com".to_string());
    t
}

fn mobile_tunnel() -> IpsecTunnel {
    let mut t = v2_tunnel();
    t.name = "mobile".to_string();
    t.mode = IpsecMode::Passive;
    t.psk = None;
    t.ikeauth = Some(IpsecAuthMethod::EapRadius);
    t.config_pool = Some(net("10.10.0.0/24"));
    t.dns_servers = vec![ip("10.10.0.1"), ip("10.10.0.2")];
    t
}

#[test]
fn new_tunnel_fields_default_in_partial_toml() {
    let cfg: IpsecConfig = toml::from_str(
        r#"
[[tunnels]]
name = "lan"
version = "ikev2"
local_gateway = "192.0.2.1"
remote_gateway = "192.0.2.2"
local_network = "10.0.0.0/24"
remote_network = "10.1.0.0/24"
psk = "SuperSecretPSK2026"
"#,
    )
    .unwrap();
    let tunnel = &cfg.tunnels[0];
    assert_eq!(tunnel.auth, IpsecAuth::Psk);
    assert_eq!(tunnel.local_cert_path, None);
    assert_eq!(tunnel.local_key_path, None);
    assert_eq!(tunnel.ca_path, None);
    assert_eq!(tunnel.srcid, None);
    assert_eq!(tunnel.dstid, None);
    assert_eq!(tunnel.config_pool, None);
    assert!(!tunnel.request_address);
    assert!(tunnel.dns_servers.is_empty());
    assert_eq!(tunnel.ikeauth, None);
    assert_eq!(cfg.radius, None);
    assert!(cfg.validate().is_valid());
}

#[test]
fn certificate_auth_validation() {
    for auth_name in ["psk", "certificate"] {
        // Enum names round trip.
        let parsed: IpsecAuth = serde_json::from_str(&format!("\"{auth_name}\"")).unwrap();
        if auth_name == "psk" {
            assert_eq!(parsed, IpsecAuth::Psk);
        } else {
            assert_eq!(parsed, IpsecAuth::Certificate);
        }
    }

    let mut cfg = valid_v2_config();
    cfg.tunnels[0] = cert_tunnel();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let mut cfg = valid_v2_config();
    let mut t = cert_tunnel();
    t.local_cert_path = None;
    cfg.tunnels[0] = t;
    assert!(has(&cfg, "tunnels[0].local_cert_path", "cert_required"));

    let mut cfg = valid_v2_config();
    let mut t = cert_tunnel();
    t.local_key_path = None;
    cfg.tunnels[0] = t;
    assert!(has(&cfg, "tunnels[0].local_key_path", "key_required"));

    for (field, bad) in [
        ("local_cert_path", "relative/cert.pem"),
        ("local_cert_path", "/etc/iked/../cert.pem"),
        ("local_cert_path", "/etc/iked/cert.pem\n"),
        ("local_key_path", "/etc/iked/private/"),
        ("ca_path", "/etc/iked/ca/bad path.crt"),
    ] {
        let mut cfg = valid_v2_config();
        let mut t = cert_tunnel();
        match field {
            "local_cert_path" => t.local_cert_path = Some(bad.to_string()),
            "local_key_path" => t.local_key_path = Some(bad.to_string()),
            "ca_path" => t.ca_path = Some(bad.to_string()),
            _ => unreachable!(),
        }
        cfg.tunnels[0] = t;
        assert!(
            has(&cfg, &format!("tunnels[0].{field}"), "invalid_path"),
            "expected invalid_path for {field}={bad:?}"
        );
    }

    // Paths are validated even for PSK tunnels when supplied.
    let mut cfg = valid_v2_config();
    cfg.tunnels[0].ca_path = Some("relative.pem".to_string());
    assert!(has(&cfg, "tunnels[0].ca_path", "invalid_path"));

    // IKEv1 does not support certificate auth and does not demand a PSK then.
    let mut cfg = valid_v1_config();
    cfg.tunnels[0] = cert_tunnel();
    cfg.tunnels[0].version = IpsecIkeVersion::Ikev1;
    cfg.tunnels[0].local_network = net("10.0.0.0/24");
    cfg.tunnels[0].remote_network = net("10.1.0.0/24");
    assert!(has(
        &cfg,
        "tunnels[0].auth",
        "certificate_not_supported_for_ikev1"
    ));
    assert!(!has(&cfg, "tunnels[0].psk", "psk_required"));
}

#[test]
fn ikeauth_identities_pool_and_dns_validation() {
    let mut cfg = valid_v2_config();
    cfg.tunnels[0] = cert_tunnel();
    for bad in ["", "bad value", "line\nbreak", "quote\"id", "semi;id"] {
        let mut t = cert_tunnel();
        t.srcid = Some(bad.to_string());
        cfg.tunnels[0] = t;
        assert!(has(&cfg, "tunnels[0].srcid", "invalid_srcid"));
        let mut t = cert_tunnel();
        t.dstid = Some(bad.to_string());
        cfg.tunnels[0] = t;
        assert!(has(&cfg, "tunnels[0].dstid", "invalid_dstid"));
    }
    let mut t = cert_tunnel();
    t.srcid = Some("/C=US/O=Example/CN=fw.example.com".to_string());
    t.dstid = Some("user@example.com".to_string());
    cfg.tunnels[0] = t;
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let mut cfg = valid_v2_config();
    cfg.tunnels[0].config_pool = Some(net("0.0.0.0/0"));
    cfg.tunnels[0].ikeauth = Some(IpsecAuthMethod::EapMschapV2);
    cfg.tunnels[0].psk = None;
    assert!(has(&cfg, "tunnels[0].config_pool", "invalid_pool"));
    cfg.tunnels[0].config_pool = Some(net("224.0.0.0/4"));
    assert!(has(&cfg, "tunnels[0].config_pool", "invalid_pool"));
    cfg.tunnels[0].config_pool = Some(net("10.10.0.0/24"));
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let mut cfg = valid_v2_config();
    cfg.tunnels[0].psk = None;
    cfg.tunnels[0].ikeauth = Some(IpsecAuthMethod::EapMschapV2);
    cfg.tunnels[0].request_address = true;
    assert!(has(&cfg, "tunnels[0].config_pool", "config_pool_required"));
    cfg.tunnels[0].config_pool = Some(net("10.10.0.0/24"));
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let mut cfg = valid_v2_config();
    cfg.tunnels[0].ikeauth = Some(IpsecAuthMethod::EapMschapV2);
    cfg.tunnels[0].psk = None;
    for bad in ["0.0.0.0", "224.0.0.1", "ff02::1"] {
        cfg.tunnels[0].dns_servers = vec![ip(bad)];
        assert!(has(&cfg, "tunnels[0].dns_servers[0]", "invalid_ip"));
    }
    cfg.tunnels[0].dns_servers = vec![ip("10.10.0.1"), ip("2001:db8::1")];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    // Mobile tunnel with only a PSK is rejected.
    let mut cfg = valid_v2_config();
    cfg.tunnels[0].config_pool = Some(net("10.10.0.0/24"));
    assert!(has(&cfg, "tunnels[0].ikeauth", "mobile_auth_required"));
    cfg.tunnels[0].ikeauth = Some(IpsecAuthMethod::EapMschapV2);
    cfg.tunnels[0].psk = None;
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    // Cert-auth mobile tunnel is allowed without ikeauth.
    let mut cfg = valid_v2_config();
    cfg.tunnels[0] = cert_tunnel();
    cfg.tunnels[0].config_pool = Some(net("10.10.0.0/24"));
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    // IKEv1 mobile options are rejected.
    let mut cfg = valid_v1_config();
    cfg.tunnels[0].config_pool = Some(net("10.10.0.0/24"));
    assert!(has(
        &cfg,
        "tunnels[0].config_pool",
        "mobile_not_supported_for_ikev1"
    ));

    assert_eq!(
        serde_json::to_string(&IpsecAuthMethod::Ecdsa256).unwrap(),
        "\"ecdsa256\""
    );
    assert_eq!(
        serde_json::to_string(&IpsecAuthMethod::EapMschapV2).unwrap(),
        "\"eap_mschap_v2\""
    );
    assert_eq!(
        serde_json::from_str::<IpsecAuthMethod>("\"eap-mschapv2\"").unwrap(),
        IpsecAuthMethod::EapMschapV2
    );
    assert_eq!(
        serde_json::from_str::<IpsecAuthMethod>("\"eap-radius\"").unwrap(),
        IpsecAuthMethod::EapRadius
    );
}

#[test]
fn radius_config_validation() {
    let mut cfg = valid_v2_config();
    cfg.tunnels[0] = mobile_tunnel();
    assert!(has(&cfg, "tunnels[0].ikeauth", "radius_required"));
    cfg.radius = Some(IpsecRadiusConfig {
        server: ip("192.0.2.10"),
        port: Some(1812),
        secret: "radiusSecret-2026".to_string(),
        nas_id: Some("fw01".to_string()),
    });
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    for bad in ["0.0.0.0", "224.0.0.1", "ff02::1"] {
        let mut cfg = valid_v2_config();
        cfg.tunnels[0] = mobile_tunnel();
        cfg.radius = Some(IpsecRadiusConfig {
            server: ip(bad),
            port: None,
            secret: "radiusSecret-2026".to_string(),
            nas_id: None,
        });
        assert!(has(&cfg, "radius.server", "invalid_server"));
    }
    let mut cfg = valid_v2_config();
    cfg.tunnels[0] = mobile_tunnel();
    cfg.radius = Some(IpsecRadiusConfig {
        server: ip("192.0.2.10"),
        port: Some(0),
        secret: "radiusSecret-2026".to_string(),
        nas_id: None,
    });
    assert!(has(&cfg, "radius.port", "invalid_port"));

    for bad in ["", "has space", "quote\"secret", "line\nbreak"] {
        let mut cfg = valid_v2_config();
        cfg.tunnels[0] = mobile_tunnel();
        cfg.radius = Some(IpsecRadiusConfig {
            server: ip("192.0.2.10"),
            port: None,
            secret: bad.to_string(),
            nas_id: None,
        });
        assert!(has(&cfg, "radius.secret", "invalid_secret"));
    }
    let mut cfg = valid_v2_config();
    cfg.tunnels[0] = mobile_tunnel();
    cfg.radius = Some(IpsecRadiusConfig {
        server: ip("192.0.2.10"),
        port: None,
        secret: "radiusSecret-2026".to_string(),
        nas_id: Some("bad nas".to_string()),
    });
    assert!(has(&cfg, "radius.nas_id", "invalid_nas_id"));
    // Structural validation applies to radius even when disabled.
    cfg.enabled = false;
    assert!(has(&cfg, "radius.nas_id", "invalid_nas_id"));
}

#[test]
fn render_iked_cert_auth_identities_and_eap() {
    let cfg = IpsecConfig {
        enabled: true,
        tunnels: vec![cert_tunnel()],
        ..IpsecConfig::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let expected = "\
# Managed by opnrs - do not edit
ikev2 \"lan\" active esp \\
    from 10.0.0.0/24 to 10.1.0.0/24 \\
    local 192.0.2.1 peer 192.0.2.2 \\
    srcid fw.example.com dstid peer.example.com
";
    assert_eq!(render_iked_conf(&cfg), expected);
    // Certificate/key paths are metadata, not iked.conf directives.
    assert!(!expected.contains("local_cert_path"));
    assert!(!expected.contains("/etc/iked/"));

    let cfg = IpsecConfig {
        enabled: true,
        tunnels: vec![mobile_tunnel()],
        radius: Some(IpsecRadiusConfig {
            server: ip("192.0.2.10"),
            port: Some(1812),
            secret: "radiusSecret-2026".to_string(),
            nas_id: Some("fw01".to_string()),
        }),
        ..IpsecConfig::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let expected = "\
# Managed by opnrs - do not edit
radius server 192.0.2.10 port 1812 secret \"radiusSecret-2026\"
ikev2 \"mobile\" passive esp \\
    from 10.0.0.0/24 to 10.1.0.0/24 \\
    local 192.0.2.1 peer 192.0.2.2 \\
    eap \"radius\" \\
    config address 10.10.0.0/24 \\
    config name-server 10.10.0.1 \\
    config name-server 10.10.0.2
";
    assert_eq!(render_iked_conf(&cfg), expected);
    assert!(!expected.contains("nasid"));
    assert!(!expected.contains("fw01"));

    let mut request = cert_tunnel();
    request.name = "client".to_string();
    request.srcid = None;
    request.dstid = None;
    request.psk = None;
    request.ikeauth = Some(IpsecAuthMethod::EapMschapV2);
    request.config_pool = Some(net("10.10.0.0/24"));
    request.request_address = true;
    request.dns_servers = vec![ip("10.10.0.1")];
    let cfg = IpsecConfig {
        enabled: true,
        tunnels: vec![request],
        ..IpsecConfig::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let out = render_iked_conf(&cfg);
    assert!(out.contains("    eap \"mschap-v2\" \\\n"));
    assert!(out.contains("    request address 10.10.0.0/24 \\\n"));
    assert!(out.contains("    config name-server 10.10.0.1\n"));
    assert!(!out.contains("config address"));

    // Optional ecdsa/rsa keywords render directly, not prefixed with ikeauth.
    for (method, keyword) in [
        (IpsecAuthMethod::Ecdsa256, "ecdsa256"),
        (IpsecAuthMethod::Ecdsa384, "ecdsa384"),
        (IpsecAuthMethod::Ecdsa521, "ecdsa521"),
        (IpsecAuthMethod::Rsa, "rsa"),
    ] {
        let mut t = cert_tunnel();
        t.ikeauth = Some(method);
        let cfg = IpsecConfig {
            enabled: true,
            tunnels: vec![t],
            ..IpsecConfig::default()
        };
        let out = render_iked_conf(&cfg);
        assert!(out.contains(&format!("    {keyword}\n")));
        assert!(!out.contains("ikeauth"));
    }

    // Radius without explicit port omits `port`.
    let cfg = IpsecConfig {
        enabled: false,
        radius: Some(IpsecRadiusConfig {
            server: ip("192.0.2.10"),
            port: None,
            secret: "radiusSecret-2026".to_string(),
            nas_id: None,
        }),
        ..IpsecConfig::default()
    };
    let out = render_iked_conf(&cfg);
    assert!(out.contains("radius server 192.0.2.10 secret \"radiusSecret-2026\"\n"));
    assert!(!out.contains("port 1812"));
}

#[test]
fn render_iked_radius_secret_escaped_and_validation_catches() {
    let cfg = IpsecConfig {
        enabled: true,
        tunnels: vec![],
        radius: Some(IpsecRadiusConfig {
            server: ip("192.0.2.10"),
            port: Some(1812),
            secret: "bad\"secret\nline".to_string(),
            nas_id: None,
        }),
        ..IpsecConfig::default()
    };
    assert!(!cfg.validate().is_valid());
    let out = render_iked_conf(&cfg);
    assert!(out.contains("secret \"bad\\\"secret\\nline\"\n"));
    assert_eq!(out.matches("radius server").count(), 1);
}

#[test]
fn debug_redacts_psk_sharedkey_and_radius_secret() {
    let cfg = IpsecConfig {
        enabled: true,
        tunnels: vec![v2_tunnel(), v1_tunnel()],
        sasyncd_enabled: true,
        sasyncd_peers: vec![ip("10.0.0.2")],
        sasyncd_interface: Some("carp1".to_string()),
        sasyncd_sharedkey: Some(SHAREDKEY_64.to_string()),
        sasyncd_control: SasyncdControl::All,
        radius: Some(IpsecRadiusConfig {
            server: ip("192.0.2.10"),
            port: Some(1812),
            secret: "RadiusSecret-2026".to_string(),
            nas_id: None,
        }),
    };
    let rendered = format!("{cfg:?}");
    for secret in [
        "SuperSecretPSK2026",
        "LegacySecret2026",
        SHAREDKEY_64,
        "RadiusSecret-2026",
    ] {
        assert!(!rendered.contains(secret), "Debug leaked {secret}");
    }
    assert!(rendered.contains("<redacted>"));
    let tunnel = format!("{:?}", cfg.tunnels[0]);
    assert!(!tunnel.contains("SuperSecretPSK2026"));
    let radius = format!("{:?}", cfg.radius.as_ref().unwrap());
    assert!(!radius.contains("RadiusSecret-2026"));
}

#[test]
fn ikev1_renderer_uses_strong_hash_and_group() {
    let out = valid_v1_config().render_isakmpd_conf();
    assert!(!out.contains("HASH_ALGORITHM= SHA\n"));
    assert!(!out.contains("MODP_1024"));
    assert!(!out.contains("QM-ESP-AES-SHA-PFS-SUITE"));
    assert!(out.contains("HASH_ALGORITHM= SHA2_256\n"));
    assert!(out.contains("GROUP_DESCRIPTION= MODP_2048\n"));
    assert!(out.contains("QM-ESP-AES-256-SHA2-256-PFS-GRP14-SUITE\n"));
}
