use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use ipnet::IpNet;
use opnrs_core::{CommandSpec, Id, Severity};
use opnrs_services::wireguard::{
    decode_wg_key, parse_endpoint, render_wireguard_commands, WgInterface, WgPeer, WireGuardConfig,
};

fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}

fn key_bytes(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, slot) in k.iter_mut().enumerate() {
        *slot = seed.wrapping_mul(31).wrapping_add(i as u8) | 1;
    }
    k
}

fn key_b64(seed: u8) -> String {
    STANDARD.encode(key_bytes(seed))
}

fn peer(id_s: &str, seed: u8) -> WgPeer {
    WgPeer {
        id: id(id_s),
        description: String::new(),
        public_key: key_b64(seed),
        preshared_key: None,
        endpoint: None,
        allowed_ips: Vec::new(),
        persistent_keepalive: None,
        enabled: true,
    }
}

fn iface(id_s: &str, name: &str, seed: u8) -> WgInterface {
    WgInterface {
        id: id(id_s),
        name: name.to_string(),
        description: String::new(),
        private_key: key_b64(seed),
        listen_port: None,
        rtable: None,
        addresses: Vec::new(),
        enabled: true,
        peers: Vec::new(),
    }
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn minimal_config() -> WireGuardConfig {
    let mut i = iface("if0", "wg0", 1);
    i.addresses = vec![net("10.0.0.1/24")];
    WireGuardConfig {
        enabled: true,
        interfaces: vec![i],
    }
}

fn codes(cfg: &WireGuardConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &WireGuardConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

fn rich_config() -> (
    WireGuardConfig,
    String,
    String,
    String,
    String,
    String,
    String,
) {
    let k1 = key_b64(1);
    let k2 = key_b64(2);
    let k3 = key_b64(3);
    let k4 = key_b64(4);
    let k5 = key_b64(5);
    let k6 = key_b64(6);

    let mut wg0 = iface("if-wg0", "wg0", 1);
    wg0.description = "HQ tunnel".to_string();
    wg0.listen_port = Some(51820);
    wg0.addresses = vec![net("10.10.0.1/24"), net("fd00:10::1/64")];
    let mut p1 = peer("peer1", 2);
    p1.description = "branch office".to_string();
    p1.preshared_key = Some(key_b64(3));
    p1.endpoint = Some("vpn.example.com:51821".to_string());
    p1.allowed_ips = vec![net("10.20.0.0/24"), net("192.168.50.0/24")];
    p1.persistent_keepalive = Some(25);
    let mut p2 = peer("peer2", 4);
    p2.endpoint = Some("[2001:db8::1]:51822".to_string());
    p2.allowed_ips = vec![net("172.16.0.0/16")];
    p2.enabled = false;
    let mut p3 = peer("peer3", 5);
    p3.allowed_ips = vec![net("10.30.0.0/24")];
    wg0.peers = vec![p1, p2, p3];

    let mut wg1 = iface("if-wg1", "wg1", 7);
    wg1.enabled = false;
    wg1.addresses = vec![net("10.99.0.1/24")];
    let mut disabled_if_peer = peer("peer-disabled-if", 8);
    disabled_if_peer.allowed_ips = vec![net("10.40.0.0/24")];
    wg1.peers = vec![disabled_if_peer];

    let mut wg2 = iface("if-wg2", "wg2", 6);
    wg2.addresses = vec![net("192.168.99.1/24")];

    (
        WireGuardConfig {
            enabled: true,
            interfaces: vec![wg0, wg1, wg2],
        },
        k1,
        k2,
        k3,
        k4,
        k5,
        k6,
    )
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: WireGuardConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert!(cfg.interfaces.is_empty());
    assert_eq!(cfg, WireGuardConfig::default());
    assert!(cfg.validate().is_valid());

    let k = key_b64(1);
    let cfg: WireGuardConfig = toml::from_str(&format!(
        r#"
enabled = true
[[interfaces]]
id = "if0"
name = "wg0"
private_key = "{k}"
addresses = ["10.0.0.1/24"]
"#
    ))
    .unwrap();
    let i = &cfg.interfaces[0];
    assert_eq!(i.description, "");
    assert_eq!(i.listen_port, None);
    assert!(i.enabled);
    assert!(i.peers.is_empty());
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let k2 = key_b64(2);
    let cfg: WireGuardConfig = toml::from_str(&format!(
        r#"
[[interfaces]]
id = "if0"
name = "wg0"
private_key = "{k}"
addresses = ["10.0.0.1/24"]
[[interfaces.peers]]
id = "p1"
public_key = "{k2}"
allowed_ips = ["10.1.0.0/24"]
"#
    ))
    .unwrap();
    let p = &cfg.interfaces[0].peers[0];
    assert_eq!(p.description, "");
    assert_eq!(p.preshared_key, None);
    assert_eq!(p.endpoint, None);
    assert_eq!(p.persistent_keepalive, None);
    assert!(p.enabled);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn rich_toml_and_json_roundtrip() {
    let (cfg, ..) = rich_config();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    let text = toml::to_string(&cfg).unwrap();
    let back: WireGuardConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: WireGuardConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn decode_wg_key_rules() {
    let bytes = key_bytes(9);
    let padded = STANDARD.encode(bytes);
    let unpadded = STANDARD_NO_PAD.encode(bytes);
    assert!(padded.ends_with('='));
    assert_eq!(decode_wg_key(&padded), Some(bytes));
    assert_eq!(decode_wg_key(&unpadded), Some(bytes));

    let zero_padded = STANDARD.encode([0u8; 32]);
    assert_eq!(decode_wg_key(&zero_padded), None);
    assert_eq!(decode_wg_key(&STANDARD_NO_PAD.encode([0u8; 32])), None);

    assert_eq!(decode_wg_key(&STANDARD.encode([1u8; 31])), None);
    assert_eq!(decode_wg_key(&STANDARD.encode([1u8; 33])), None);
    assert_eq!(decode_wg_key(""), None);
    assert_eq!(decode_wg_key("not base64!!!"), None);
    assert_eq!(decode_wg_key(&format!(" {padded}")), None);
    let url_safe = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xfbu8; 32]);
    assert_eq!(decode_wg_key(&url_safe), None);
}

#[test]
fn parse_endpoint_rules() {
    assert_eq!(
        parse_endpoint("203.0.113.5:51820"),
        Some(("203.0.113.5".to_string(), 51820))
    );
    assert_eq!(
        parse_endpoint("vpn.example.com:51820"),
        Some(("vpn.example.com".to_string(), 51820))
    );
    assert_eq!(
        parse_endpoint("VPN.Example.com:1"),
        Some(("VPN.Example.com".to_string(), 1))
    );
    assert_eq!(
        parse_endpoint("[2001:db8::1]:51820"),
        Some(("2001:db8::1".to_string(), 51820))
    );
    assert_eq!(
        parse_endpoint("[::1]:65535"),
        Some(("::1".to_string(), 65535))
    );
    for bad in [
        "",
        "host",
        "host:",
        ":51820",
        "host:0",
        "host:65536",
        "host:-1",
        "host:+80",
        "host:abc",
        "host:80:90",
        "2001:db8::1:51820",
        "[2001:db8::1]",
        "[2001:db8::1]51820",
        "[2001:db8::1]:0",
        "[2001:db8::1]:99999",
        "[not-ipv6]:51820",
        "bad host:51820",
        "host name:51820",
        " host:51820",
        "host:51820 ",
        "host:51820\n",
        "http://host:80",
        "-bad.example:51820",
    ] {
        assert_eq!(parse_endpoint(bad), None, "expected None for {bad:?}");
    }
}

#[test]
fn enabled_requires_interfaces() {
    let mut cfg = minimal_config();
    cfg.interfaces.clear();
    cfg.enabled = true;
    assert!(has(&cfg, "interfaces", "interfaces_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());
}

#[test]
fn interface_identity_and_name_rules() {
    let mut cfg = minimal_config();
    let mut second = iface("if0", "wg1", 2);
    second.addresses = vec![net("10.1.0.1/24")];
    cfg.interfaces.push(second);
    assert!(has(&cfg, "interfaces[1].id", "duplicate_id"));

    for bad in [
        "wg", "wg12345", "wgx", "wg0a", "WG0", "wg-1", "eth0", "em0", "",
    ] {
        let mut cfg = minimal_config();
        cfg.interfaces[0].name = bad.to_string();
        assert!(
            has(&cfg, "interfaces[0].name", "invalid_wg_name"),
            "expected invalid_wg_name for {bad:?}"
        );
    }
    for good in ["wg0", "wg9", "wg12", "wg1234"] {
        let mut cfg = minimal_config();
        cfg.interfaces[0].name = good.to_string();
        assert!(cfg.validate().is_valid(), "expected valid name {good:?}");
    }

    let mut cfg = minimal_config();
    let mut second = iface("if1", "wg0", 2);
    second.addresses = vec![net("10.1.0.1/24")];
    cfg.interfaces.push(second);
    assert!(has(&cfg, "interfaces[1].name", "duplicate_interface"));

    let mut cfg = minimal_config();
    cfg.interfaces[0].listen_port = Some(0);
    assert!(has(&cfg, "interfaces[0].listen_port", "invalid_port"));
    cfg.interfaces[0].listen_port = Some(51820);
    assert!(cfg.validate().is_valid());

    cfg.interfaces[0].description = "x".repeat(129);
    assert!(has(
        &cfg,
        "interfaces[0].description",
        "invalid_description"
    ));
    cfg.interfaces[0].description = "ok\u{01}".to_string();
    assert!(has(
        &cfg,
        "interfaces[0].description",
        "invalid_description"
    ));
    cfg.interfaces[0].description = "ok".to_string();
    assert!(cfg.validate().is_valid());
}

#[test]
fn private_key_rules() {
    let mut cfg = minimal_config();
    cfg.interfaces[0].private_key = "not-a-key".to_string();
    assert!(has(&cfg, "interfaces[0].private_key", "invalid_key"));

    cfg.interfaces[0].private_key = STANDARD.encode([0u8; 32]);
    assert!(has(&cfg, "interfaces[0].private_key", "invalid_key"));

    // Padded vs unpadded spelling of the same key.
    let mut cfg = minimal_config();
    let mut second = iface("if1", "wg1", 1);
    second.private_key = STANDARD_NO_PAD.encode(key_bytes(1));
    second.addresses = vec![net("10.1.0.1/24")];
    cfg.interfaces.push(second);
    assert!(has(&cfg, "interfaces[1].private_key", "duplicate_key"));
}

#[test]
fn address_rules() {
    let mut cfg = minimal_config();
    cfg.interfaces[0].addresses.clear();
    assert!(has(&cfg, "interfaces[0].addresses", "addresses_required"));
    cfg.interfaces[0].enabled = false;
    assert!(cfg.validate().is_valid());

    let mut cfg = minimal_config();
    cfg.interfaces[0].addresses = vec![net("10.0.0.1/24"), net("10.0.0.1/24")];
    assert!(has(&cfg, "interfaces[0].addresses[1]", "duplicate_address"));

    let mut cfg = minimal_config();
    let mut second = iface("if1", "wg1", 2);
    second.addresses = vec![net("10.0.0.1/24")];
    cfg.interfaces.push(second);
    assert!(has(&cfg, "interfaces[1].addresses[0]", "duplicate_address"));
}

#[test]
fn peer_id_key_and_conflict_rules() {
    // duplicate peer IDs across interfaces
    let mut cfg = minimal_config();
    cfg.interfaces[0].peers = vec![peer("p1", 2)];
    let mut second = iface("if1", "wg1", 3);
    second.addresses = vec![net("10.1.0.1/24")];
    second.peers = vec![peer("p1", 4)];
    cfg.interfaces.push(second);
    assert!(has(&cfg, "interfaces[1].peers[0].id", "duplicate_id"));

    // invalid public key
    let mut cfg = minimal_config();
    let mut p = peer("p1", 2);
    p.public_key = "garbage".to_string();
    cfg.interfaces[0].peers = vec![p];
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].public_key",
        "invalid_key"
    ));

    // all-zero public key
    let mut cfg = minimal_config();
    let mut p = peer("p1", 2);
    p.public_key = STANDARD.encode([0u8; 32]);
    cfg.interfaces[0].peers = vec![p];
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].public_key",
        "invalid_key"
    ));

    // duplicate public key across peers
    let mut cfg = minimal_config();
    let mut second = iface("if1", "wg1", 3);
    second.addresses = vec![net("10.1.0.1/24")];
    cfg.interfaces[0].peers = vec![peer("p1", 2), peer("p2", 2)];
    cfg.interfaces.push(second);
    assert!(has(
        &cfg,
        "interfaces[0].peers[1].public_key",
        "duplicate_key"
    ));

    // public key equals own interface private key
    let mut cfg = minimal_config();
    let mut p = peer("p1", 1);
    p.public_key = key_b64(1);
    cfg.interfaces[0].peers = vec![p];
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].public_key",
        "key_conflict"
    ));

    // public key equals a *later* interface's private key
    let mut cfg = minimal_config();
    let mut p = peer("p1", 3);
    p.public_key = key_b64(3);
    cfg.interfaces[0].peers = vec![p];
    let mut second = iface("if1", "wg1", 3);
    second.addresses = vec![net("10.1.0.1/24")];
    cfg.interfaces.push(second);
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].public_key",
        "key_conflict"
    ));
}

#[test]
fn peer_preshared_endpoint_allowed_and_keepalive_rules() {
    let mut cfg = minimal_config();
    let mut p = peer("p1", 2);
    p.preshared_key = Some(STANDARD.encode([0u8; 32]));
    cfg.interfaces[0].peers = vec![p];
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].preshared_key",
        "invalid_key"
    ));

    let mut cfg = minimal_config();
    let mut p = peer("p1", 2);
    p.preshared_key = Some("nope".to_string());
    cfg.interfaces[0].peers = vec![p];
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].preshared_key",
        "invalid_key"
    ));

    let mut cfg = minimal_config();
    let mut p = peer("p1", 2);
    p.endpoint = Some("not an endpoint".to_string());
    cfg.interfaces[0].peers = vec![p];
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].endpoint",
        "invalid_endpoint"
    ));

    // allowed_ips required for enabled peers only
    let mut cfg = minimal_config();
    cfg.interfaces[0].peers = vec![peer("p1", 2)];
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].allowed_ips",
        "allowed_ips_required"
    ));
    cfg.interfaces[0].peers[0].enabled = false;
    assert!(cfg.validate().is_valid());

    // duplicate allowed IPs
    let mut cfg = minimal_config();
    let mut p = peer("p1", 2);
    p.allowed_ips = vec![net("10.0.0.0/24"), net("10.0.0.0/24")];
    cfg.interfaces[0].peers = vec![p];
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].allowed_ips[1]",
        "duplicate_allowed_ip"
    ));

    // keepalive 0 invalid, 1..=65535 valid
    let mut cfg = minimal_config();
    let mut p = peer("p1", 2);
    p.allowed_ips = vec![net("10.0.0.0/24")];
    p.persistent_keepalive = Some(0);
    cfg.interfaces[0].peers = vec![p];
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].persistent_keepalive",
        "invalid_keepalive"
    ));
    cfg.interfaces[0].peers[0].persistent_keepalive = Some(65535);
    assert!(cfg.validate().is_valid());

    // description
    let mut cfg = minimal_config();
    let mut p = peer("p1", 2);
    p.allowed_ips = vec![net("10.0.0.0/24")];
    p.description = "x".repeat(129);
    cfg.interfaces[0].peers = vec![p];
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].description",
        "invalid_description"
    ));
    cfg.interfaces[0].peers[0].description = "peer\tdesc".to_string();
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].description",
        "invalid_description"
    ));
    cfg.interfaces[0].peers[0].description = "peer desc".to_string();
    assert!(cfg.validate().is_valid());
}

#[test]
fn disabled_peer_on_enabled_interface_without_allowed_ips_is_valid() {
    let mut cfg = minimal_config();
    let mut p = peer("p1", 2);
    p.enabled = false;
    cfg.interfaces[0].peers = vec![p];
    assert!(cfg.validate().is_valid());
}

fn cmd(program: &str, args: &[&str]) -> CommandSpec {
    CommandSpec::new(program).args(args.iter().copied())
}

#[test]
fn render_commands_exact_ordering_and_args() {
    let (cfg, k1, k2, k3, _k4, k5, k6) = rich_config();
    let commands = render_wireguard_commands(&cfg);
    let expected = vec![
        cmd("ifconfig", &["wg0", "create"]),
        cmd("ifconfig", &["wg0", "wgkey", &k1, "wgport", "51820"]).sensitive(),
        cmd("ifconfig", &["wg0", "-wgpeerall"]),
        cmd(
            "ifconfig",
            &[
                "wg0",
                "wgpeer",
                &k2,
                "wgdescr",
                "branch office",
                "wgaip",
                "10.20.0.0/24",
                "wgaip",
                "192.168.50.0/24",
                "wgendpoint",
                "vpn.example.com",
                "51821",
                "wgpka",
                "25",
                "wgpsk",
                &k3,
            ],
        )
        .sensitive(),
        cmd("ifconfig", &["wg0", "wgpeer", &k5, "wgaip", "10.30.0.0/24"]).sensitive(),
        cmd("ifconfig", &["wg0", "inet", "10.10.0.1/24"]),
        cmd("ifconfig", &["wg0", "inet6", "fd00:10::1/64"]),
        cmd("ifconfig", &["wg0", "description", "HQ tunnel"]),
        cmd("ifconfig", &["wg0", "up"]),
        cmd("ifconfig", &["wg2", "create"]),
        cmd("ifconfig", &["wg2", "wgkey", &k6]).sensitive(),
        cmd("ifconfig", &["wg2", "-wgpeerall"]),
        cmd("ifconfig", &["wg2", "inet", "192.168.99.1/24"]),
        cmd("ifconfig", &["wg2", "up"]),
    ];
    assert_eq!(commands, expected);
    assert_eq!(cfg.render_commands(), expected);
}

#[test]
fn sensitivity_and_redaction_never_leak_keys() {
    let (cfg, k1, k2, k3, k4, k5, k6) = rich_config();
    let commands = cfg.render_commands();
    assert!(!commands.is_empty());
    let secrets = [k1, k2, k3, k4, k5, k6];
    for command in &commands {
        let redacted = command.redacted();
        for secret in &secrets {
            assert!(
                !redacted.contains(secret.as_str()),
                "redacted command leaked key: {redacted}"
            );
        }
        if command.sensitive {
            assert!(redacted.contains("[redacted"));
        } else {
            let has_key_arg = command.args.iter().any(|a| {
                secrets.iter().any(|s| a == s) || a == "wgkey" || a == "wgpsk" || a == "wgpeer"
            });
            assert!(
                !has_key_arg,
                "non-sensitive command carries key material: {command:?}"
            );
        }
    }
    // Commands with wgkey or wgpsk are sensitive.
    for command in &commands {
        if command.args.iter().any(|a| a == "wgkey" || a == "wgpsk") {
            assert!(
                command.sensitive,
                "key command must be sensitive: {command:?}"
            );
        }
    }
}

#[test]
fn render_endpoint_ipv6_and_empty_configs() {
    let mut cfg = minimal_config();
    let mut p = peer("p1", 2);
    p.endpoint = Some("[2001:db8::1]:51822".to_string());
    p.allowed_ips = vec![net("10.20.0.0/24")];
    cfg.interfaces[0].peers = vec![p];
    let commands = cfg.render_commands();
    let peer_cmd = commands
        .iter()
        .find(|c| c.args.iter().any(|a| a == "wgpeer"))
        .unwrap();
    let k2 = key_b64(2);
    assert_eq!(
        peer_cmd.args,
        vec![
            "wg0",
            "wgpeer",
            k2.as_str(),
            "wgaip",
            "10.20.0.0/24",
            "wgendpoint",
            "2001:db8::1",
            "51822",
        ]
    );
    assert!(peer_cmd.sensitive);

    assert!(WireGuardConfig::default().render_commands().is_empty());

    // Disabled interfaces are skipped even when the config is enabled.
    let mut disabled_iface = minimal_config();
    disabled_iface.interfaces[0].enabled = false;
    assert!(disabled_iface.render_commands().is_empty());

    // The renderer filters on interface.enabled (like other renderers, it
    // does not consult the service-level enabled flag).
    let mut service_disabled = minimal_config();
    service_disabled.enabled = false;
    assert!(!service_disabled.render_commands().is_empty());
}

#[test]
fn render_never_panics_on_invalid_config() {
    let mut i = iface("if0", "wg0", 1);
    i.listen_port = Some(0);
    i.addresses = vec![net("10.0.0.1/24")];
    let mut p = peer("p1", 2);
    p.endpoint = Some("bad endpoint".to_string());
    p.preshared_key = Some("bad-psk".to_string());
    p.allowed_ips = vec![net("10.20.0.0/24")];
    p.persistent_keepalive = Some(0);
    i.peers = vec![p];
    let cfg = WireGuardConfig {
        enabled: true,
        interfaces: vec![i],
    };
    assert!(!cfg.validate().is_valid());
    let commands = cfg.render_commands();
    assert!(!commands.is_empty());
    assert!(commands.iter().any(|c| c.sensitive));
    assert!(commands
        .iter()
        .any(|c| c.args.contains(&"wgpsk".to_string())));
    assert!(!commands
        .iter()
        .any(|c| c.args.contains(&"wgendpoint".to_string())));
}

#[test]
fn interface_addresses_reject_unspecified_multicast_and_loopback() {
    for bad in [
        "0.0.0.0/24",
        "127.0.0.1/24",
        "224.0.0.1/24",
        "255.255.255.255/32",
        "::/64",
        "::1/64",
        "ff02::1/64",
    ] {
        let mut cfg = minimal_config();
        cfg.interfaces[0].addresses = vec![net(bad)];
        assert!(
            has(&cfg, "interfaces[0].addresses[0]", "invalid_address"),
            "expected invalid_address for {bad}"
        );
    }
    for good in ["10.0.0.1/24", "192.168.1.1/24", "fd00::1/64"] {
        let mut cfg = minimal_config();
        cfg.interfaces[0].addresses = vec![net(good)];
        assert!(
            cfg.validate().is_valid(),
            "expected valid address {good}: {:?}",
            codes(&cfg)
        );
    }
}

#[test]
fn allowed_ips_reject_invalid_and_overlapping_prefixes() {
    for bad in [
        "0.0.0.0/0",
        "127.0.0.0/8",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::/0",
        "::1/128",
        "ff00::/8",
    ] {
        let mut cfg = minimal_config();
        let mut p = peer("p1", 2);
        p.allowed_ips = vec![net(bad)];
        cfg.interfaces[0].peers = vec![p];
        assert!(
            has(
                &cfg,
                "interfaces[0].peers[0].allowed_ips[0]",
                "invalid_allowed_ip"
            ),
            "expected invalid_allowed_ip for {bad}"
        );
    }

    // Normalized duplicate prefixes within a peer are rejected.
    let mut cfg = minimal_config();
    let mut p = peer("p1", 2);
    p.allowed_ips = vec![net("10.0.0.0/24"), net("10.0.0.1/24")];
    cfg.interfaces[0].peers = vec![p];
    assert!(has(
        &cfg,
        "interfaces[0].peers[0].allowed_ips[1]",
        "duplicate_allowed_ip"
    ));

    // Overlapping prefixes across peers are rejected.
    let mut cfg = minimal_config();
    let mut p1 = peer("p1", 2);
    p1.allowed_ips = vec![net("10.0.0.0/8")];
    let mut p2 = peer("p2", 3);
    p2.allowed_ips = vec![net("10.1.0.0/16")];
    cfg.interfaces[0].peers = vec![p1, p2];
    assert!(has(
        &cfg,
        "interfaces[0].peers[1].allowed_ips[0]",
        "overlapping_allowed_ip"
    ));

    // Disjoint prefixes across peers remain valid.
    let mut cfg = minimal_config();
    let mut p1 = peer("p1", 2);
    p1.allowed_ips = vec![net("10.20.0.0/24")];
    let mut p2 = peer("p2", 3);
    p2.allowed_ips = vec![net("10.30.0.0/24")];
    cfg.interfaces[0].peers = vec![p1, p2];
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn endpoints_reject_unspecified_multicast_loopback_and_local_names() {
    for bad in [
        "0.0.0.0:51820",
        "127.0.0.1:51820",
        "224.0.0.1:51820",
        "[::]:51820",
        "[::1]:51820",
        "[ff02::1]:51820",
        "localhost:51820",
        "peer.local:51820",
    ] {
        let mut cfg = minimal_config();
        let mut p = peer("p1", 2);
        p.endpoint = Some(bad.to_string());
        p.allowed_ips = vec![net("10.20.0.0/24")];
        cfg.interfaces[0].peers = vec![p];
        assert!(
            has(&cfg, "interfaces[0].peers[0].endpoint", "invalid_endpoint"),
            "expected invalid_endpoint for {bad}"
        );
    }
    let mut cfg = minimal_config();
    let mut p = peer("p1", 2);
    p.endpoint = Some("203.0.113.5:51820".to_string());
    p.allowed_ips = vec![net("10.20.0.0/24")];
    cfg.interfaces[0].peers = vec![p];
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
}

#[test]
fn rendered_commands_never_allow_failure() {
    let (cfg, ..) = rich_config();
    assert!(
        cfg.render_commands()
            .iter()
            .all(|command| !command.allow_failure),
        "WireGuard commands must fail apply on first error"
    );
}

#[test]
fn debug_redacts_private_and_preshared_keys() {
    let (cfg, k1, _k2, k3, _k4, _k5, k6) = rich_config();
    let rendered = format!("{cfg:?}");
    for secret in [k1, k3, k6] {
        assert!(!rendered.contains(&secret), "Debug leaked key material");
    }
    assert!(rendered.contains("<redacted>"));
    let iface = format!("{:?}", cfg.interfaces[0]);
    assert!(!iface.contains(&key_b64(1)));
    let peer = format!("{:?}", cfg.interfaces[0].peers[0]);
    assert!(!peer.contains(&key_b64(3)));
}

#[test]
fn rtable_defaults_serde_validation_and_render() {
    let cfg: WireGuardConfig = toml::from_str(
        r#"
enabled = false
[[interfaces]]
id = "if0"
name = "wg0"
private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
rtable = 3
"#,
    )
    .unwrap();
    // Key decodes but is all-zero; serde still parses the field.
    assert_eq!(cfg.interfaces[0].rtable, Some(3));
    assert!(!cfg.validate().is_valid());
    assert_eq!(iface("if0", "wg0", 1).rtable, None);
    assert!(serde_json::from_str::<WireGuardConfig>(
        r#"{"interfaces":[{"id":"if0","name":"wg0","private_key":"x","rtable":256}]}"#
    )
    .is_err());

    // None -> no wgrtable argument at all.
    let mut cfg = minimal_config();
    let commands = cfg.render_commands();
    assert!(!commands
        .iter()
        .any(|c| c.args.iter().any(|a| a == "wgrtable")));

    // wgrtable is appended after wgport on the sensitive key command.
    let k1 = key_b64(1);
    cfg.interfaces[0].listen_port = Some(51820);
    cfg.interfaces[0].rtable = Some(0);
    let commands = cfg.render_commands();
    let key_cmd = commands
        .iter()
        .find(|c| c.args.iter().any(|a| a == "wgkey"))
        .unwrap();
    assert_eq!(
        key_cmd.args,
        vec![
            "wg0",
            "wgkey",
            k1.as_str(),
            "wgport",
            "51820",
            "wgrtable",
            "0",
        ]
    );
    assert!(key_cmd.sensitive);

    cfg.interfaces[0].rtable = Some(255);
    let commands = cfg.render_commands();
    let key_cmd = commands
        .iter()
        .find(|c| c.args.iter().any(|a| a == "wgkey"))
        .unwrap();
    assert_eq!(
        &key_cmd.args[key_cmd.args.len() - 4..],
        &["wgport", "51820", "wgrtable", "255"]
    );
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}
