use opnrs_core::Severity;
use opnrs_services::npppd::{
    render_npppd_conf, render_npppd_users, NpppdConfig, NpppdProtocol, NpppdUser,
    NPPPD_CONFIG_FILE, NPPPD_USERS_FILE,
};
use std::net::{IpAddr, Ipv4Addr};

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

fn addr(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn user(name: &str, password: &str) -> NpppdUser {
    NpppdUser {
        name: name.to_string(),
        password: password.to_string(),
        framed_ip: None,
    }
}

fn valid_config() -> NpppdConfig {
    let mut alice = user("alice", "secret pass");
    alice.framed_ip = Some(ip(10, 0, 0, 101));
    NpppdConfig {
        enabled: true,
        protocol: NpppdProtocol::L2tp,
        listen: vec![addr("0.0.0.0"), addr("::")],
        max_sessions: Some(100),
        pool_start: Some(ip(10, 0, 0, 2)),
        pool_end: Some(ip(10, 0, 0, 254)),
        local_address: Some(ip(10, 0, 0, 1)),
        dns_servers: vec![addr("8.8.8.8")],
        pppx_interface: "pppx0".to_string(),
        users: vec![alice, user("bob", "s3cr3t!")],
    }
}

fn codes(cfg: &NpppdConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &NpppdConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: NpppdConfig = toml::from_str("enabled = false").unwrap();
    assert!(!cfg.enabled);
    assert_eq!(cfg.protocol, NpppdProtocol::L2tp);
    assert!(cfg.listen.is_empty());
    assert_eq!(cfg.max_sessions, None);
    assert_eq!(cfg.pool_start, None);
    assert_eq!(cfg.pool_end, None);
    assert_eq!(cfg.local_address, None);
    assert!(cfg.dns_servers.is_empty());
    assert_eq!(cfg.pppx_interface, "pppx0");
    assert!(cfg.users.is_empty());
    assert_eq!(cfg, NpppdConfig::default());
    assert_eq!(
        NpppdConfig::default(),
        toml::from_str::<NpppdConfig>("").unwrap()
    );
    assert!(cfg.validate().is_valid());

    let cfg: NpppdConfig = toml::from_str(
        r#"
enabled = true
protocol = "l2tp"
listen = ["0.0.0.0"]
"#,
    )
    .unwrap();
    assert_eq!(cfg.protocol, NpppdProtocol::L2tp);
    assert_eq!(cfg.listen, vec![addr("0.0.0.0")]);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let cfg: NpppdConfig = toml::from_str(
        r#"
enabled = true
protocol = "pptp"
listen = ["0.0.0.0"]
[[users]]
name = "alice"
password = "secret"
"#,
    )
    .unwrap();
    assert_eq!(cfg.protocol, NpppdProtocol::Pptp);
    assert_eq!(cfg.pppx_interface, "pppx0");
    assert_eq!(cfg.users[0].framed_ip, None);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn full_toml_and_json_roundtrip() {
    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: NpppdConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: NpppdConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
    assert_eq!(
        serde_json::to_value(NpppdProtocol::L2tp).unwrap(),
        serde_json::json!("l2tp")
    );
    assert_eq!(
        serde_json::to_value(NpppdProtocol::Pptp).unwrap(),
        serde_json::json!("pptp")
    );
}

#[test]
fn valid_config_has_no_issues() {
    let cfg = valid_config();
    let report = cfg.validate();
    assert!(report.is_valid(), "{report:?}");
    assert_eq!(report.issues().len(), 0);
}

#[test]
fn listen_validation_and_uniqueness() {
    let mut cfg = valid_config();
    cfg.listen = vec![addr("0.0.0.0")];
    assert!(cfg.validate().is_valid());
    cfg.listen.clear();
    assert!(has(&cfg, "listen", "listen_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.listen = vec![addr("224.0.0.1")];
    assert!(has(&cfg, "listen[0]", "invalid_listen"));
    cfg.listen = vec![addr("255.255.255.255")];
    assert!(has(&cfg, "listen[0]", "invalid_listen"));
    cfg.listen = vec![addr("ff02::1")];
    assert!(has(&cfg, "listen[0]", "invalid_listen"));
    cfg.listen = vec![addr("0.0.0.0"), addr("0.0.0.0")];
    assert!(has(&cfg, "listen[1]", "duplicate_listen"));

    // PPTP only listens on IPv4.
    let mut cfg = valid_config();
    cfg.protocol = NpppdProtocol::Pptp;
    cfg.listen = vec![addr("::")];
    assert!(has(&cfg, "listen[0]", "invalid_listen"));
    cfg.listen = vec![addr("0.0.0.0")];
    assert!(cfg.validate().is_valid());
    cfg.listen = vec![addr("2001:db8::1")];
    assert!(has(&cfg, "listen[0]", "invalid_listen"));
}

#[test]
fn max_sessions_bounds() {
    let mut cfg = valid_config();
    cfg.max_sessions = None;
    assert!(cfg.validate().is_valid());
    for good in [1, 100_000] {
        cfg.max_sessions = Some(good);
        assert!(cfg.validate().is_valid());
    }
    for bad in [0, 100_001, u32::MAX] {
        cfg.max_sessions = Some(bad);
        assert!(
            has(&cfg, "max_sessions", "invalid_max_sessions"),
            "expected invalid max_sessions {bad}"
        );
    }
}

#[test]
fn pool_validation() {
    let mut cfg = valid_config();
    cfg.pool_start = None;
    cfg.pool_end = None;
    assert!(cfg.validate().is_valid());

    cfg.pool_start = Some(ip(10, 0, 0, 2));
    cfg.pool_end = None;
    assert!(has(&cfg, "pool_end", "pool_range_incomplete"));

    cfg.pool_start = None;
    cfg.pool_end = Some(ip(10, 0, 0, 254));
    assert!(has(&cfg, "pool_start", "pool_range_incomplete"));

    cfg.pool_start = Some(ip(10, 0, 0, 20));
    cfg.pool_end = Some(ip(10, 0, 0, 10));
    assert!(has(&cfg, "pool_start", "invalid_pool_range"));

    cfg.pool_start = Some(ip(10, 0, 0, 10));
    cfg.pool_end = Some(ip(10, 0, 0, 10));
    assert!(cfg.validate().is_valid());

    for bad in [
        ip(0, 0, 0, 0),
        ip(127, 0, 0, 1),
        ip(169, 254, 0, 1),
        ip(224, 0, 0, 1),
        ip(255, 255, 255, 255),
    ] {
        let mut cfg = valid_config();
        cfg.pool_start = Some(bad);
        assert!(
            has(&cfg, "pool_start", "invalid_pool_address"),
            "expected invalid pool start {bad}"
        );
        let mut cfg = valid_config();
        cfg.pool_end = Some(bad);
        assert!(
            has(&cfg, "pool_end", "invalid_pool_address"),
            "expected invalid pool end {bad}"
        );
    }
}

#[test]
fn local_address_validation() {
    for bad in [
        ip(0, 0, 0, 0),
        ip(127, 0, 0, 1),
        ip(169, 254, 1, 1),
        ip(224, 0, 0, 1),
        ip(255, 255, 255, 255),
    ] {
        let mut cfg = valid_config();
        cfg.local_address = Some(bad);
        assert!(
            has(&cfg, "local_address", "invalid_local_address"),
            "expected invalid local_address {bad}"
        );
    }
    let mut cfg = valid_config();
    cfg.local_address = None;
    assert!(cfg.validate().is_valid());
}

#[test]
fn interface_name_validation() {
    let mut cfg = valid_config();
    for good in ["pppx0", "pppac0", "pppx15"] {
        cfg.pppx_interface = good.to_string();
        assert!(cfg.validate().is_valid(), "expected valid interface {good}");
    }
    for bad in ["", "PPX0", "pppx0.1", "pppx-0", "0pppx", "a234567890123456"] {
        cfg.pppx_interface = bad.to_string();
        assert!(
            has(&cfg, "pppx_interface", "invalid_ifname"),
            "expected invalid_ifname for {bad:?}"
        );
    }
}

#[test]
fn dns_server_validation() {
    let mut cfg = valid_config();
    cfg.dns_servers = vec![addr("8.8.8.8"), addr("1.1.1.1")];
    assert!(cfg.validate().is_valid());
    cfg.dns_servers = vec![addr("2001:4860:4860::8888"), addr("::1")];
    assert!(cfg.validate().is_valid());

    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1"] {
        let mut cfg = valid_config();
        cfg.dns_servers = vec![addr(bad)];
        assert!(
            has(&cfg, "dns_servers[0]", "invalid_dns_server"),
            "expected invalid dns server {bad}"
        );
    }

    let mut cfg = valid_config();
    cfg.dns_servers = vec![addr("8.8.8.8"), addr("8.8.8.8")];
    assert!(has(&cfg, "dns_servers[1]", "duplicate_dns_server"));

    let mut cfg = valid_config();
    cfg.dns_servers = vec![addr("8.8.8.8"), addr("1.1.1.1"), addr("9.9.9.9")];
    assert!(has(&cfg, "dns_servers", "too_many_dns_servers"));
    cfg.dns_servers.clear();
    assert!(cfg.validate().is_valid());
}

#[test]
fn user_name_validation_and_uniqueness() {
    let mut cfg = valid_config();
    cfg.users = vec![user("alice", "pw")];
    for good in ["alice", "user_1", "bob@example.com", "a.b-c+d", "1user"] {
        cfg.users[0].name = good.to_string();
        assert!(
            cfg.validate().is_valid(),
            "expected valid username {good:?}: {:?}",
            codes(&cfg)
        );
    }
    for bad in [
        "",
        "alice:bob",
        "alice|bob",
        "alice bob",
        "alice\nbob",
        "alice\tbob",
        "#alice",
        "-alice",
        "alice!",
        "päss",
    ] {
        cfg.users[0].name = bad.to_string();
        assert!(
            has(&cfg, "users[0].name", "invalid_username"),
            "expected invalid_username for {bad:?}"
        );
    }
    cfg.users[0].name = "a".repeat(129);
    assert!(has(&cfg, "users[0].name", "invalid_username"));
    cfg.users[0].name = "a".repeat(128);
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.users = vec![user("alice", "pw"), user("alice", "pw2")];
    assert!(has(&cfg, "users[1].name", "duplicate_user"));
}

#[test]
fn user_password_validation() {
    let mut cfg = valid_config();
    cfg.users = vec![user("alice", "secret")];
    for good in [
        "secret",
        "taro's password",
        "p@ss w0rd!",
        "a\\b^c",
        "pipe|ok",
    ] {
        cfg.users[0].password = good.to_string();
        assert!(
            cfg.validate().is_valid(),
            "expected valid password {good:?}: {:?}",
            codes(&cfg)
        );
    }
    for bad in [
        "",
        "pass:word",
        "pass\nword",
        "pass\rword",
        "pass\tword",
        "pass\0word",
        "päss",
        "pass\u{7f}",
    ] {
        cfg.users[0].password = bad.to_string();
        assert!(
            has(&cfg, "users[0].password", "invalid_password"),
            "expected invalid_password for {bad:?}"
        );
    }
}

#[test]
fn user_framed_ip_validation_and_uniqueness() {
    let mut cfg = valid_config();
    cfg.users = vec![user("alice", "pw")];
    cfg.users[0].framed_ip = Some(ip(10, 0, 0, 101));
    assert!(cfg.validate().is_valid());

    for bad in [
        ip(0, 0, 0, 0),
        ip(127, 0, 0, 1),
        ip(169, 254, 0, 1),
        ip(224, 0, 0, 1),
        ip(255, 255, 255, 255),
    ] {
        cfg.users[0].framed_ip = Some(bad);
        assert!(
            has(&cfg, "users[0].framed_ip", "invalid_framed_ip"),
            "expected invalid framed_ip {bad}"
        );
    }

    let mut cfg = valid_config();
    cfg.users = vec![user("alice", "pw"), user("bob", "pw2")];
    cfg.users[0].framed_ip = Some(ip(10, 0, 0, 101));
    cfg.users[1].framed_ip = Some(ip(10, 0, 0, 101));
    assert!(has(&cfg, "users[1].framed_ip", "duplicate_framed_ip"));

    // Multiple users without a static framed IP are allowed.
    cfg.users[1].framed_ip = None;
    assert!(cfg.validate().is_valid());
}

#[test]
fn render_conf_matches_sample_syntax() {
    let cfg = valid_config();
    let expected = r#"# Managed by opnrs - do not edit
set max-session 100
authentication LOCAL type local {
  users-file "/etc/npppd/opnrs-users"
}
tunnel L2TP protocol l2tp {
  listen on 0.0.0.0
  listen on ::
}
ipcp IPCP {
  pool-address 10.0.0.2-10.0.0.254
  dns-servers 8.8.8.8
}
interface pppx0 address 10.0.0.1 ipcp IPCP
bind tunnel from L2TP authenticated by LOCAL to pppx0
"#;
    assert_eq!(render_npppd_conf(&cfg), expected);
    assert_eq!(cfg.render_npppd_conf(), expected);
    assert_eq!(cfg.bind_tunnel_name(), "L2TP");
    assert_eq!(NPPPD_USERS_FILE, "/etc/npppd/opnrs-users");
    assert_eq!(NPPPD_CONFIG_FILE, "/etc/npppd/opnrs.conf");
}

#[test]
fn render_conf_pptp_and_optional_fields() {
    let mut cfg = valid_config();
    cfg.protocol = NpppdProtocol::Pptp;
    cfg.listen = vec![addr("0.0.0.0")];
    cfg.max_sessions = None;
    cfg.dns_servers = vec![addr("8.8.8.8"), addr("1.1.1.1")];
    cfg.pppx_interface = "pppac3".to_string();
    let rendered = render_npppd_conf(&cfg);
    assert_eq!(cfg.bind_tunnel_name(), "PPTP");
    assert!(rendered.contains("tunnel PPTP protocol pptp {\n  listen on 0.0.0.0\n}"));
    assert!(rendered.contains("  dns-servers 8.8.8.8 1.1.1.1\n"));
    assert!(rendered.contains("interface pppac3 address 10.0.0.1 ipcp IPCP\n"));
    assert!(rendered.contains("bind tunnel from PPTP authenticated by LOCAL to pppac3\n"));
    assert!(!rendered.contains("set max-session"));

    let mut cfg = valid_config();
    cfg.pool_start = None;
    cfg.pool_end = None;
    cfg.dns_servers.clear();
    let rendered = render_npppd_conf(&cfg);
    assert!(!rendered.contains("pool-address"));
    assert!(!rendered.contains("dns-servers"));
    assert!(rendered.contains("ipcp IPCP {\n}\n"));
    assert!(rendered.contains("interface pppx0 address 10.0.0.1 ipcp IPCP\n"));

    // Default config still renders a deterministic header/auth/tunnel.
    let rendered = render_npppd_conf(&NpppdConfig::default());
    assert!(rendered.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(rendered.contains("authentication LOCAL type local {\n"));
    assert!(rendered.contains("tunnel L2TP protocol l2tp\n"));
    assert!(!rendered.contains("ipcp IPCP"));
    assert!(!rendered.contains("bind tunnel"));
}

#[test]
fn enabled_listen_only_render_omits_interface() {
    let cfg = NpppdConfig {
        enabled: true,
        listen: vec![addr("192.0.2.1")],
        ..Default::default()
    };
    assert!(cfg.validate().is_valid());
    let rendered = render_npppd_conf(&cfg);
    assert!(rendered.contains("tunnel L2TP protocol l2tp {\n  listen on 192.0.2.1\n}\n"));
    assert!(!rendered.contains("interface "));
    assert!(!rendered.contains("bind tunnel"));
}

#[test]
fn render_users_cgetent_format_and_escaping() {
    let cfg = valid_config();
    let expected = concat!(
        "# Managed by opnrs - do not edit\n",
        "alice:\\\n",
        "\t:password=secret pass:\\\n",
        "\t:framed-ip-address=10.0.0.101:\n",
        "bob:\\\n",
        "\t:password=s3cr3t!:\n",
    );
    assert_eq!(render_npppd_users(&cfg), expected);
    assert_eq!(cfg.render_npppd_users(), expected);

    let cfg = NpppdConfig {
        users: vec![user("carol", "a\\b^c")],
        ..Default::default()
    };
    let rendered = render_npppd_users(&cfg);
    assert!(rendered.contains("carol:\\\n\t:password=a\\\\b\\^c:\n"));
    assert!(!rendered.contains("\\^:"));
    assert!(!rendered.contains("framed-ip-address"));

    let rendered = render_npppd_users(&NpppdConfig::default());
    assert_eq!(rendered, "# Managed by opnrs - do not edit\n");
}

#[test]
fn debug_redacts_user_passwords() {
    let cfg = valid_config();
    let rendered = format!("{cfg:?}");
    for secret in ["secret pass", "s3cr3t!"] {
        assert!(!rendered.contains(secret), "Debug leaked {secret}");
    }
    assert!(rendered.contains("<redacted>"));
    let user = format!("{:?}", cfg.users[0]);
    assert!(!user.contains("secret pass"));
    assert!(user.contains("<redacted>"));
}
