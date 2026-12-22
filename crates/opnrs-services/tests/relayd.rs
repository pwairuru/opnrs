use opnrs_core::Severity;
use opnrs_services::relayd::{
    render_relayd_conf, HttpExpect, RelaydAgentx, RelaydBackend, RelaydCheck, RelaydConfig,
    RelaydLogLevel, RelaydMode, RelaydProtocol, RelaydProxyProtocol, RelaydRedirect,
    RelaydRedirectProto, RelaydRelay, RelaydRouter,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn backend(addr: &str, port: u16) -> RelaydBackend {
    RelaydBackend {
        address: ip(addr),
        port,
    }
}

fn base_relay(name: &str) -> RelaydRelay {
    RelaydRelay {
        name: name.to_string(),
        listen_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        listen_port: 18082,
        protocol: RelaydProtocol::Http,
        backends: vec![backend("127.0.0.1", 18083)],
        check_path: None,
        mode: RelaydMode::RoundRobin,
        mode_key: None,
        check: RelaydCheck::None,
        listen_tls: false,
        forward_tls: false,
        transparent: false,
        retry: None,
        proxy_protocol: None,
        session_timeout_secs: None,
        table_disabled: false,
        table_retry: None,
        table_timeout_ms: None,
        table_interval_secs: None,
        demote_group: None,
        http_websockets: false,
        http_headerlen: None,
        tcp_nodelay: true,
        tcp_sack: false,
        tcp_splice: true,
        tls_ciphers: None,
    }
}

fn valid_relay(name: &str) -> RelaydRelay {
    RelaydRelay {
        check_path: Some("/".to_string()),
        ..base_relay(name)
    }
}

fn valid_redirect(name: &str) -> RelaydRedirect {
    RelaydRedirect {
        name: name.to_string(),
        listen_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        listen_port: 8080,
        proto: RelaydRedirectProto::Tcp,
        backends: vec![backend("127.0.0.1", 8081)],
        pftag: None,
        session_timeout_secs: None,
        sticky_address: false,
        check: RelaydCheck::Tcp,
        mode: RelaydMode::RoundRobin,
        mode_key: None,
        table_disabled: false,
        table_retry: None,
        table_timeout_ms: None,
        table_interval_secs: None,
        demote_group: None,
        disabled: false,
    }
}

fn valid_router(name: &str) -> RelaydRouter {
    RelaydRouter {
        name: name.to_string(),
        routes: vec!["0.0.0.0/0".parse().unwrap()],
        gateways: vec![backend("192.0.2.1", 80)],
        rtable: None,
        rtlabel: None,
        check: RelaydCheck::Icmp,
        mode: RelaydMode::RoundRobin,
        mode_key: None,
        table_disabled: false,
    }
}

fn valid_config() -> RelaydConfig {
    RelaydConfig {
        enabled: true,
        relays: vec![
            valid_relay("web"),
            RelaydRelay {
                name: "db".to_string(),
                listen_address: IpAddr::V6(Ipv6Addr::LOCALHOST),
                listen_port: 18084,
                protocol: RelaydProtocol::Tcp,
                backends: vec![backend("127.0.0.1", 18085)],
                check_path: None,
                ..base_relay("db")
            },
        ],
        ..RelaydConfig::default()
    }
}

fn codes(cfg: &RelaydConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &RelaydConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: RelaydConfig = toml::from_str("").unwrap();
    assert!(!cfg.enabled);
    assert!(cfg.relays.is_empty());
    assert!(cfg.redirects.is_empty());
    assert!(cfg.routers.is_empty());
    assert_eq!(cfg, RelaydConfig::default());
    assert!(cfg.validate().is_valid());

    for (text, expected) in [
        ("roundrobin", RelaydMode::RoundRobin),
        ("hash", RelaydMode::Hash),
        ("loadbalance", RelaydMode::LoadBalance),
        ("random", RelaydMode::Random),
        ("source-hash", RelaydMode::SourceHash),
        ("least-states", RelaydMode::LeastStates),
    ] {
        let mode: RelaydMode = serde_json::from_str(&format!("\"{text}\"")).unwrap();
        assert_eq!(mode, expected);
        assert_eq!(serde_json::to_string(&mode).unwrap(), format!("\"{text}\""));
    }

    let cfg: RelaydConfig = toml::from_str(
        r#"
enabled = false
[[relays]]
name = "web"
listen_address = "127.0.0.1"
listen_port = 8080
[[relays.backends]]
address = "127.0.0.1"
port = 8081
"#,
    )
    .unwrap();
    let relay = &cfg.relays[0];
    assert_eq!(relay.protocol, RelaydProtocol::Http);
    assert_eq!(relay.check_path, None);
    assert_eq!(relay.mode, RelaydMode::RoundRobin);
    assert_eq!(relay.check, RelaydCheck::None);
    assert!(relay.tcp_nodelay);
    assert!(relay.tcp_splice);
    assert!(!relay.tcp_sack);
    assert!(cfg.validate().is_valid());

    let cfg: RelaydConfig = toml::from_str(
        r#"
[[relays]]
name = "tcp_relay"
listen_address = "::1"
listen_port = 9000
protocol = "tcp"
[[relays.backends]]
address = "192.0.2.10"
port = 9001
"#,
    )
    .unwrap();
    assert_eq!(cfg.relays[0].protocol, RelaydProtocol::Tcp);
    assert!(cfg.validate().is_valid());
}

#[test]
fn toml_and_json_roundtrip() {
    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: RelaydConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: RelaydConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn rich_config_toml_and_json_roundtrip() {
    let cfg = RelaydConfig {
        enabled: true,
        relays: vec![RelaydRelay {
            name: "web".to_string(),
            listen_address: ip("127.0.0.1"),
            listen_port: 443,
            protocol: RelaydProtocol::Http,
            backends: vec![backend("192.0.2.10", 8080), backend("192.0.2.11", 8080)],
            check_path: None,
            mode: RelaydMode::LoadBalance,
            mode_key: Some("sessid".to_string()),
            check: RelaydCheck::Https {
                path: "/health".to_string(),
                host: Some("www.example.test".to_string()),
                expect: HttpExpect::Code(201),
            },
            listen_tls: true,
            forward_tls: false,
            transparent: false,
            retry: Some(2),
            proxy_protocol: Some(RelaydProxyProtocol::V2),
            session_timeout_secs: Some(300),
            table_disabled: false,
            table_retry: Some(3),
            table_timeout_ms: Some(500),
            table_interval_secs: Some(20),
            demote_group: Some("uplinks".to_string()),
            http_websockets: true,
            http_headerlen: Some(16384),
            tcp_nodelay: false,
            tcp_sack: true,
            tcp_splice: false,
            tls_ciphers: Some("HIGH:!aNULL".to_string()),
        }],
        timeout_ms: Some(1000),
        interval_secs: Some(10),
        prefork: Some(4),
        log_level: Some(RelaydLogLevel::Verbose),
        log_state_changes: true,
        log_host_checks: true,
        log_connection: true,
        log_connection_errors: true,
        socket_path: Some("/var/run/relayd.sock".to_string()),
        agentx: Some(RelaydAgentx {
            context: Some("opnrs".to_string()),
            path: Some("/var/agentx/master".to_string()),
        }),
        redirects: vec![valid_redirect("rdr")],
        routers: vec![valid_router("uplinks")],
    };
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());
    let text = toml::to_string(&cfg).unwrap();
    let back: RelaydConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: RelaydConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn check_json_shape() {
    let check: RelaydCheck = serde_json::from_str(
        r#"{"type":"http","path":"/health","host":"www.example.test","expect":{"code":204}}"#,
    )
    .unwrap();
    assert_eq!(
        check,
        RelaydCheck::Http {
            path: "/health".into(),
            host: Some("www.example.test".into()),
            expect: HttpExpect::Code(204),
        }
    );
    let check: RelaydCheck =
        serde_json::from_str(r#"{"type":"https","path":"/","expect":{"digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#)
            .unwrap();
    assert!(matches!(
        check,
        RelaydCheck::Https {
            expect: HttpExpect::Digest(_),
            ..
        }
    ));
    assert_eq!(
        serde_json::to_value(RelaydCheck::Tcp).unwrap(),
        serde_json::json!({"type":"tcp"})
    );
}

#[test]
fn toml_live_fixture_inline_tables_parse() {
    let cfg: RelaydConfig = toml::from_str(
        r#"
enabled = true
timeout_ms = 500
interval_secs = 10
prefork = 3
log_level = "brief"
log_state_changes = true

[[relays]]
name = "rrweb"
listen_address = "127.0.0.1"
listen_port = 18082
protocol = "http"
mode = "roundrobin"
check = { type = "http", path = "/", expect = { code = 200 } }
backends = [
    { address = "127.0.0.1", port = 18083 },
    { address = "127.0.0.2", port = 18083 },
]

[[relays]]
name = "hashweb"
listen_address = "127.0.0.1"
listen_port = 18085
protocol = "http"
mode = "hash"
mode_key = "0x000102030405060708090a0b0c0d0e0f"
check = { type = "tcp" }
backends = [
    { address = "127.0.0.1", port = 18083 },
    { address = "127.0.0.2", port = 18083 },
]

[[redirects]]
name = "rdr"
listen_address = "127.0.0.1"
listen_port = 8080
proto = "tcp"
mode = "least-states"
check = { type = "tcp" }
backends = [{ address = "192.0.2.10", port = 8080 }]

[[routers]]
name = "uplinks"
routes = ["0.0.0.0/0", "192.0.2.0/24"]
gateways = [
    { address = "192.0.2.1", port = 80 },
    { address = "192.0.2.2", port = 80 },
]
rtable = 7
rtlabel = "wan"
check = { type = "icmp" }
mode = "roundrobin"
"#,
    )
    .unwrap();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());
    assert_eq!(cfg.relays.len(), 2);
    assert_eq!(cfg.relays[1].mode, RelaydMode::Hash);
    assert_eq!(cfg.redirects[0].mode, RelaydMode::LeastStates);
    assert_eq!(cfg.routers[0].rtable, Some(7));
}

#[test]
fn valid_config_is_clean() {
    let report = valid_config().validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report.issues().is_empty());
}

#[test]
fn relay_names_and_uniqueness() {
    for bad in ["", "Web", "1web", "web-1", "web.1", &"a".repeat(33)] {
        let mut cfg = valid_config();
        cfg.relays[0].name = bad.to_string();
        assert!(
            has(&cfg, "relays[0].name", "invalid_name"),
            "expected invalid_name for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.relays[0].name = "a".to_string();
    assert!(cfg.validate().is_valid());
    cfg.relays[0].name = "a".repeat(32);
    assert!(cfg.validate().is_valid());
    cfg.relays[0].name = "web_2".to_string();
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.relays[1].name = "web".to_string();
    assert!(has(&cfg, "relays[1].name", "duplicate_name"));
}

#[test]
fn listen_address_and_port_validation() {
    for bad in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1"] {
        let mut cfg = valid_config();
        cfg.relays[0].listen_address = ip(bad);
        assert!(
            has(&cfg, "relays[0].listen_address", "invalid_listen_address"),
            "expected invalid_listen_address for {bad}"
        );
    }
    for good in ["127.0.0.1", "::1", "192.0.2.1", "2001:db8::1"] {
        let mut cfg = valid_config();
        cfg.relays[0].listen_address = ip(good);
        assert!(cfg.validate().is_valid(), "expected valid listen {good}");
    }

    let mut cfg = valid_config();
    cfg.relays[0].listen_port = 0;
    assert!(has(&cfg, "relays[0].listen_port", "invalid_port"));
}

#[test]
fn backend_validation() {
    let mut cfg = valid_config();
    cfg.relays[0].backends.clear();
    assert!(has(&cfg, "relays[0].backends", "backends_required"));

    let mut cfg = valid_config();
    cfg.relays[0].backends = vec![backend("0.0.0.0", 80)];
    assert!(has(
        &cfg,
        "relays[0].backends[0].address",
        "invalid_backend_address"
    ));

    let mut cfg = valid_config();
    cfg.relays[0].backends = vec![backend("ff02::1", 80)];
    assert!(has(
        &cfg,
        "relays[0].backends[0].address",
        "invalid_backend_address"
    ));

    let mut cfg = valid_config();
    cfg.relays[0].backends = vec![backend("127.0.0.1", 0)];
    assert!(has(&cfg, "relays[0].backends[0].port", "invalid_port"));

    let mut cfg = valid_config();
    cfg.relays[0].backends = vec![
        backend("127.0.0.1", 18083),
        backend("192.0.2.10", 18083),
        backend("::1", 18084),
    ];
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    let mut cfg = valid_config();
    cfg.relays[0].backends = vec![backend("127.0.0.1", 18083), backend("127.0.0.1", 18083)];
    assert!(has(&cfg, "relays[0].backends[1]", "duplicate_backend"));
}

#[test]
fn check_path_validation() {
    for good in ["/", "/health", "/a?b=c&d=e", "/static/index.html"] {
        let mut cfg = valid_config();
        cfg.relays[0].check_path = Some(good.to_string());
        assert!(
            cfg.validate().is_valid(),
            "expected valid check path {good:?}: {:?}",
            codes(&cfg)
        );
    }
    for bad in [
        "",
        "health",
        "/bad path",
        "/a\"b",
        "/a'b",
        "/a;b",
        "/a{b",
        "/a}b",
        "/a\\b",
        "/a\nb",
        "/tab\tpath",
        "/café",
    ] {
        let mut cfg = valid_config();
        cfg.relays[0].check_path = Some(bad.to_string());
        assert!(
            has(&cfg, "relays[0].check_path", "invalid_check_path"),
            "expected invalid_check_path for {bad:?}"
        );
    }

    let mut cfg = valid_config();
    cfg.relays[0].check_path = None;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.relays[1].check_path = Some("/".to_string());
    assert!(has(&cfg, "relays[1].check_path", "invalid_check_path"));
}

#[test]
fn check_variants_validate_and_render() {
    let cases = [
        (RelaydCheck::Tcp, "check tcp"),
        (RelaydCheck::Icmp, "check icmp"),
        (RelaydCheck::Tls, "check tls"),
        (
            RelaydCheck::Http {
                path: "/health".to_string(),
                host: Some("www.example.test".to_string()),
                expect: HttpExpect::Code(204),
            },
            "check http \"/health\" host \"www.example.test\" code 204",
        ),
        (
            RelaydCheck::Https {
                path: "/status".to_string(),
                host: None,
                expect: HttpExpect::Digest("a".repeat(40)),
            },
            "check https \"/status\" digest \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
        ),
        (
            RelaydCheck::Script {
                path: "/usr/local/bin/check".to_string(),
            },
            "check script \"/usr/local/bin/check\"",
        ),
        (
            RelaydCheck::Send {
                data: "HELO".to_string(),
                expect: "220 *".to_string(),
                tls: false,
            },
            "check send \"HELO\" expect \"220 *\"",
        ),
        (
            RelaydCheck::Send {
                data: String::new(),
                expect: "220 *".to_string(),
                tls: true,
            },
            "check send nothing expect \"220 *\" tls",
        ),
        (
            RelaydCheck::Binary {
                send: "deadbeef".to_string(),
                expect: "cafebabe".to_string(),
                tls: true,
            },
            "check binary send \"deadbeef\" expect \"cafebabe\" tls",
        ),
    ];
    for (check, expected_phrase) in cases {
        let mut relay = base_relay("svc");
        relay.protocol = RelaydProtocol::Tcp;
        relay.check = check;
        let cfg = RelaydConfig {
            enabled: true,
            relays: vec![relay],
            ..RelaydConfig::default()
        };
        assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
        let rendered = cfg.render();
        assert!(
            rendered.contains(expected_phrase),
            "missing {expected_phrase:?} in:\n{rendered}"
        );
    }
}

#[test]
fn check_validation_errors() {
    let mut cfg = valid_config();
    cfg.relays[0].check = RelaydCheck::Http {
        path: "health".to_string(),
        host: None,
        expect: HttpExpect::Code(200),
    };
    assert!(has(&cfg, "relays[0].check.path", "invalid_check_path"));
}

#[test]
fn check_field_validation_matrix() {
    let bad_cases: Vec<(RelaydCheck, &str, &str)> = vec![
        (
            RelaydCheck::Http {
                path: "/health".into(),
                host: Some("bad host".into()),
                expect: HttpExpect::Code(200),
            },
            "relays[0].check.host",
            "invalid_check_host",
        ),
        (
            RelaydCheck::Http {
                path: "/health".into(),
                host: None,
                expect: HttpExpect::Code(99),
            },
            "relays[0].check.expect",
            "invalid_check_code",
        ),
        (
            RelaydCheck::Https {
                path: "/health".into(),
                host: None,
                expect: HttpExpect::Digest("xyz".into()),
            },
            "relays[0].check.expect",
            "invalid_check_digest",
        ),
        (
            RelaydCheck::Script {
                path: "relative/check".into(),
            },
            "relays[0].check.path",
            "invalid_check_script",
        ),
        (
            RelaydCheck::Send {
                data: "bad\"data".into(),
                expect: "ok".into(),
                tls: false,
            },
            "relays[0].check.data",
            "invalid_check_send",
        ),
        (
            RelaydCheck::Send {
                data: String::new(),
                expect: String::new(),
                tls: false,
            },
            "relays[0].check.expect",
            "invalid_check_expect",
        ),
        (
            RelaydCheck::Binary {
                send: "abc".into(),
                expect: "00".into(),
                tls: false,
            },
            "relays[0].check.send",
            "invalid_check_binary",
        ),
        (
            RelaydCheck::Binary {
                send: "00".into(),
                expect: String::new(),
                tls: false,
            },
            "relays[0].check.expect",
            "invalid_check_binary",
        ),
    ];
    for (check, path, code) in bad_cases {
        let mut cfg = valid_config();
        cfg.relays[0].check_path = None;
        cfg.relays[0].check = check;
        assert!(
            has(&cfg, path, code),
            "expected {path} {code}: {:?}",
            codes(&cfg)
        );
    }
}

#[test]
fn enabled_requires_relays() {
    let mut cfg = valid_config();
    cfg.relays.clear();
    assert!(has(&cfg, "relays", "relays_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());
}

#[test]
fn render_rich_config_exact() {
    let cfg = valid_config();
    let expected = "\
# Managed by opnrs - do not edit
table <opnrs_web_18083> { 127.0.0.1 }

http protocol \"opnrs_web\" {
    match header set \"X-Forwarded-For\" value \"$REMOTE_ADDR\"
    tcp nodelay
}

relay \"web\" {
    listen on 127.0.0.1 port 18082
    protocol \"opnrs_web\"
    forward to <opnrs_web_18083> port 18083 mode roundrobin check http \"/\" code 200
}

protocol \"opnrs_db\" {
    tcp nodelay
}

relay \"db\" {
    listen on ::1 port 18084
    protocol \"opnrs_db\"
    forward to 127.0.0.1 port 18085
}
";
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_relayd_conf(), expected);
    assert_eq!(render_relayd_conf(&cfg), expected);
}

#[test]
fn render_direct_http_without_check() {
    let cfg = RelaydConfig {
        enabled: true,
        relays: vec![base_relay("web")],
        ..RelaydConfig::default()
    };
    let expected = "\
# Managed by opnrs - do not edit
http protocol \"opnrs_web\" {
    match header set \"X-Forwarded-For\" value \"$REMOTE_ADDR\"
    tcp nodelay
}

relay \"web\" {
    listen on 127.0.0.1 port 18082
    protocol \"opnrs_web\"
    forward to 127.0.0.1 port 18083
}
";
    assert_eq!(cfg.render(), expected);
}

#[test]
fn render_multiple_backends_groups_by_port() {
    let mut relay = base_relay("lb");
    relay.protocol = RelaydProtocol::Tcp;
    relay.backends = vec![backend("127.0.0.1", 18091), backend("192.0.2.10", 18092)];
    let cfg = RelaydConfig {
        enabled: true,
        relays: vec![relay],
        ..RelaydConfig::default()
    };
    let expected = "\
# Managed by opnrs - do not edit
table <opnrs_lb_18091> { 127.0.0.1 }
table <opnrs_lb_18092> { 192.0.2.10 }

protocol \"opnrs_lb\" {
    tcp nodelay
}

relay \"lb\" {
    listen on 127.0.0.1 port 18082
    protocol \"opnrs_lb\"
    forward to <opnrs_lb_18091> port 18091 mode roundrobin
    forward to <opnrs_lb_18092> port 18092 mode roundrobin
}
";
    assert_eq!(cfg.render(), expected);
}

#[test]
fn render_same_port_backends_share_one_table() {
    let mut relay = base_relay("lb");
    relay.protocol = RelaydProtocol::Tcp;
    relay.backends = vec![
        backend("127.0.0.1", 8080),
        backend("192.0.2.10", 8080),
        backend("127.0.0.1", 8080),
    ];
    relay.check = RelaydCheck::Tcp;
    relay.mode = RelaydMode::LoadBalance;
    relay.mode_key = Some("client".to_string());
    relay.table_retry = Some(2);
    let cfg = RelaydConfig {
        enabled: true,
        relays: vec![relay],
        ..RelaydConfig::default()
    };
    let rendered = cfg.render();
    assert!(
        rendered.contains("table <opnrs_lb_8080> { 127.0.0.1 retry 2, 192.0.2.10 retry 2 }"),
        "{rendered}"
    );
    assert!(
        rendered
            .contains("forward to <opnrs_lb_8080> port 8080 mode loadbalance \"client\" check tcp"),
        "{rendered}"
    );
    assert_eq!(rendered.matches("table <").count(), 1);
    assert_eq!(rendered.matches("forward to").count(), 1);
}

#[test]
fn render_all_modes_and_keys() {
    let mut configs = Vec::new();
    let cases = [
        (RelaydMode::RoundRobin, None, "mode roundrobin"),
        (
            RelaydMode::Hash,
            Some("0x000102030405060708090a0b0c0d0e0f"),
            "mode hash 0x000102030405060708090a0b0c0d0e0f",
        ),
        (
            RelaydMode::LoadBalance,
            Some("sessid"),
            "mode loadbalance \"sessid\"",
        ),
        (RelaydMode::Random, None, "mode random"),
        (
            RelaydMode::SourceHash,
            Some("client-src"),
            "mode source-hash \"client-src\"",
        ),
    ];
    for (mode, key, expected) in cases {
        let mut relay = base_relay("lb");
        relay.protocol = RelaydProtocol::Tcp;
        relay.mode = mode;
        relay.mode_key = key.map(str::to_string);
        relay.backends = vec![backend("127.0.0.1", 8080), backend("192.0.2.10", 8080)];
        let cfg = RelaydConfig {
            enabled: true,
            relays: vec![relay],
            ..RelaydConfig::default()
        };
        assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
        let rendered = cfg.render();
        assert!(
            rendered.contains(expected),
            "missing {expected:?}:\n{rendered}"
        );
        configs.push(rendered);
    }
    assert_eq!(configs.len(), 5);
}

#[test]
fn mode_validation_rules() {
    let mut cfg = valid_config();
    cfg.relays[0].mode = RelaydMode::LeastStates;
    assert!(has(&cfg, "relays[0].mode", "mode_not_supported"));

    let mut cfg = valid_config();
    cfg.relays[0].mode = RelaydMode::Random;
    cfg.relays[0].mode_key = Some("key".into());
    assert!(has(&cfg, "relays[0].mode_key", "mode_key_not_supported"));

    for bad in [
        "0x1234",
        "0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        &"a".repeat(129),
        "bad key",
    ] {
        let mut cfg = valid_config();
        cfg.relays[0].mode = RelaydMode::Hash;
        cfg.relays[0].mode_key = Some(bad.to_string());
        assert!(
            has(&cfg, "relays[0].mode_key", "invalid_mode_key"),
            "expected invalid_mode_key for {bad:?}"
        );
    }
    for good in ["0x000102030405060708090a0b0c0d0e0f", "safe-key_1", "sessid"] {
        let mut cfg = valid_config();
        cfg.relays[0].mode = RelaydMode::LoadBalance;
        cfg.relays[0].mode_key = Some(good.to_string());
        assert!(cfg.validate().is_valid(), "{good}: {:?}", codes(&cfg));
    }
}

#[test]
fn render_rich_relay_options_exact() {
    let relay = RelaydRelay {
        name: "web".to_string(),
        listen_address: ip("127.0.0.1"),
        listen_port: 443,
        protocol: RelaydProtocol::Http,
        backends: vec![
            backend("192.0.2.10", 8080),
            backend("192.0.2.11", 8080),
            backend("192.0.2.12", 8081),
        ],
        check_path: None,
        mode: RelaydMode::LoadBalance,
        mode_key: Some("sessid".to_string()),
        check: RelaydCheck::Https {
            path: "/health".to_string(),
            host: Some("www.example.test".to_string()),
            expect: HttpExpect::Code(201),
        },
        listen_tls: true,
        forward_tls: true,
        transparent: true,
        retry: Some(2),
        proxy_protocol: Some(RelaydProxyProtocol::V2),
        session_timeout_secs: Some(300),
        table_disabled: true,
        table_retry: Some(3),
        table_timeout_ms: Some(500),
        table_interval_secs: Some(20),
        demote_group: Some("uplinks".to_string()),
        http_websockets: true,
        http_headerlen: Some(16384),
        tcp_nodelay: true,
        tcp_sack: true,
        tcp_splice: false,
        tls_ciphers: Some("HIGH:!aNULL".to_string()),
    };
    let cfg = RelaydConfig {
        enabled: true,
        relays: vec![relay],
        ..RelaydConfig::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
    let expected = "\
# Managed by opnrs - do not edit
table <opnrs_web_8080> disable { 192.0.2.10 retry 3, 192.0.2.11 retry 3 }
table <opnrs_web_8081> disable { 192.0.2.12 retry 3 }

http protocol \"opnrs_web\" {
    match header set \"X-Forwarded-For\" value \"$REMOTE_ADDR\"
    http headerlen 16384
    http websockets
    tcp nodelay
    tcp sack
    tcp no splice
    tls ciphers \"HIGH:!aNULL\"
}

relay \"web\" {
    listen on 127.0.0.1 port 443 tls
    protocol \"opnrs_web\"
    session timeout 300
    transparent forward with tls to <opnrs_web_8080> port 8080 mode loadbalance \"sessid\" check https \"/health\" host \"www.example.test\" code 201 timeout 500 demote \"uplinks\" interval 20 proxy-protocol v2
    transparent forward with tls to <opnrs_web_8081> port 8081 mode loadbalance \"sessid\" check https \"/health\" host \"www.example.test\" code 201 timeout 500 demote \"uplinks\" interval 20 proxy-protocol v2
}
";
    assert_eq!(cfg.render(), expected);
}

#[test]
fn render_direct_relay_tls_retry_proxy_and_timeout() {
    let mut relay = base_relay("tcp");
    relay.protocol = RelaydProtocol::Tcp;
    relay.listen_port = 2222;
    relay.listen_tls = true;
    relay.forward_tls = true;
    relay.transparent = true;
    relay.retry = Some(4);
    relay.proxy_protocol = Some(RelaydProxyProtocol::V1);
    relay.session_timeout_secs = Some(120);
    relay.tcp_nodelay = false;
    relay.tcp_sack = true;
    relay.tcp_splice = false;
    let cfg = RelaydConfig {
        enabled: true,
        relays: vec![relay],
        ..RelaydConfig::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
    let expected = "\
# Managed by opnrs - do not edit
protocol \"opnrs_tcp\" {
    tcp sack
    tcp no splice
}

relay \"tcp\" {
    listen on 127.0.0.1 port 2222 tls
    protocol \"opnrs_tcp\"
    session timeout 120
    transparent forward with tls to 127.0.0.1 port 18083 retry 4 proxy-protocol v1
}
";
    assert_eq!(cfg.render(), expected);
}

#[test]
fn relay_option_validation_ranges() {
    let mut cfg = valid_config();
    cfg.relays[0].session_timeout_secs = Some(0);
    assert!(has(
        &cfg,
        "relays[0].session_timeout_secs",
        "invalid_session_timeout"
    ));
    cfg.relays[0].session_timeout_secs = Some(i32::MAX as u32 + 1);
    assert!(has(
        &cfg,
        "relays[0].session_timeout_secs",
        "invalid_session_timeout"
    ));

    let mut cfg = valid_config();
    cfg.relays[0].table_timeout_ms = Some(0);
    assert!(has(&cfg, "relays[0].table_timeout_ms", "invalid_timeout"));
    cfg.relays[0].table_timeout_ms = Some(60_001);
    assert!(has(&cfg, "relays[0].table_timeout_ms", "invalid_timeout"));

    let mut cfg = valid_config();
    cfg.relays[0].table_interval_secs = Some(15);
    assert!(has(
        &cfg,
        "relays[0].table_interval_secs",
        "invalid_table_interval"
    ));
    cfg.relays[0].table_interval_secs = Some(20);
    assert!(cfg.validate().is_valid());
    cfg.interval_secs = Some(5);
    cfg.relays[0].table_interval_secs = Some(20);
    assert!(cfg.validate().is_valid());
    cfg.relays[0].table_interval_secs = Some(12);
    assert!(has(
        &cfg,
        "relays[0].table_interval_secs",
        "invalid_table_interval"
    ));

    let mut cfg = valid_config();
    cfg.relays[0].demote_group = Some("Bad Group".into());
    assert!(has(&cfg, "relays[0].demote_group", "invalid_demote_group"));
    cfg.relays[0].demote_group = Some("uplinks".into());
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.relays[0].http_headerlen = Some(0);
    assert!(has(
        &cfg,
        "relays[0].http_headerlen",
        "invalid_http_headerlen"
    ));
    cfg.relays[0].http_headerlen = Some(131_073);
    assert!(has(
        &cfg,
        "relays[0].http_headerlen",
        "invalid_http_headerlen"
    ));

    let mut cfg = valid_config();
    cfg.relays[0].tls_ciphers = Some("bad ciphers".into());
    assert!(has(&cfg, "relays[0].tls_ciphers", "invalid_tls_ciphers"));
}

#[test]
fn global_settings_render_exact() {
    let cfg = RelaydConfig {
        enabled: false,
        relays: Vec::new(),
        timeout_ms: Some(1000),
        interval_secs: Some(5),
        prefork: Some(4),
        log_level: Some(RelaydLogLevel::Verbose),
        log_state_changes: true,
        log_host_checks: true,
        log_connection_errors: true,
        log_connection: true,
        socket_path: Some("/var/run/relayd.sock".to_string()),
        agentx: Some(RelaydAgentx {
            context: Some("opnrs".to_string()),
            path: Some("/var/agentx/master".to_string()),
        }),
        redirects: Vec::new(),
        routers: Vec::new(),
    };
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
    let expected = "\
# Managed by opnrs - do not edit
interval 5
timeout 1000
prefork 4
log state changes
log host checks
log connection
log connection errors
log level verbose
socket \"/var/run/relayd.sock\"
agentx context \"opnrs\" path \"/var/agentx/master\"
";
    assert_eq!(cfg.render(), expected);
}

#[test]
fn global_settings_validation() {
    let mut cfg = valid_config();
    cfg.interval_secs = Some(0);
    assert!(has(&cfg, "interval_secs", "invalid_interval"));
    cfg.interval_secs = Some(86_401);
    assert!(has(&cfg, "interval_secs", "invalid_interval"));

    let mut cfg = valid_config();
    cfg.timeout_ms = Some(0);
    assert!(has(&cfg, "timeout_ms", "invalid_timeout"));
    cfg.timeout_ms = Some(10_001);
    assert!(has(&cfg, "timeout_ms", "invalid_timeout"));
    cfg.interval_secs = Some(20);
    cfg.timeout_ms = Some(10_000);
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.prefork = Some(0);
    assert!(has(&cfg, "prefork", "invalid_prefork"));
    cfg.prefork = Some(33);
    assert!(has(&cfg, "prefork", "invalid_prefork"));

    let mut cfg = valid_config();
    cfg.socket_path = Some("relative.sock".into());
    assert!(has(&cfg, "socket_path", "invalid_socket_path"));

    let mut cfg = valid_config();
    cfg.agentx = Some(RelaydAgentx {
        context: Some("bad context".into()),
        path: Some("relative".into()),
    });
    assert!(has(&cfg, "agentx.context", "invalid_agentx_context"));
    assert!(has(&cfg, "agentx.path", "invalid_agentx_path"));
}

#[test]
fn redirect_render_and_validation() {
    let redirect = RelaydRedirect {
        name: "web".to_string(),
        listen_address: ip("127.0.0.1"),
        listen_port: 8080,
        proto: RelaydRedirectProto::Udp,
        backends: vec![backend("192.0.2.10", 8080), backend("192.0.2.11", 8080)],
        pftag: Some("REDIRECTED".to_string()),
        session_timeout_secs: Some(900),
        sticky_address: true,
        check: RelaydCheck::Tcp,
        mode: RelaydMode::LeastStates,
        mode_key: None,
        table_disabled: false,
        table_retry: Some(2),
        table_timeout_ms: Some(300),
        table_interval_secs: Some(20),
        demote_group: Some("uplinks".to_string()),
        disabled: true,
    };
    let cfg = RelaydConfig {
        enabled: true,
        redirects: vec![redirect],
        ..RelaydConfig::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
    let expected = "\
# Managed by opnrs - do not edit
table <opnrs_rdr_web_8080> { 192.0.2.10 retry 2, 192.0.2.11 retry 2 }

redirect \"web\" {
    listen on 127.0.0.1 udp port 8080
    disable
    sticky-address
    pftag \"REDIRECTED\"
    session timeout 900
    forward to <opnrs_rdr_web_8080> port 8080 mode least-states check tcp timeout 300 demote \"uplinks\" interval 20
}
";
    assert_eq!(cfg.render(), expected);
}

#[test]
fn redirect_validation_rules() {
    let mut cfg = RelaydConfig {
        enabled: true,
        redirects: vec![valid_redirect("rdr")],
        ..RelaydConfig::default()
    };
    assert!(cfg.validate().is_valid());

    cfg.redirects[0].check = RelaydCheck::None;
    assert!(has(&cfg, "redirects[0].check", "check_required"));
    cfg.redirects[0].check = RelaydCheck::Tcp;

    cfg.redirects[0].mode = RelaydMode::Hash;
    assert!(has(&cfg, "redirects[0].mode", "mode_not_supported"));
    cfg.redirects[0].mode = RelaydMode::LoadBalance;
    assert!(has(&cfg, "redirects[0].mode", "mode_not_supported"));
    cfg.redirects[0].mode = RelaydMode::SourceHash;
    cfg.redirects[0].mode_key = Some("0x1234".into());
    assert!(has(&cfg, "redirects[0].mode_key", "invalid_mode_key"));
    cfg.redirects[0].mode_key = Some("client".into());
    assert!(cfg.validate().is_valid());
    cfg.redirects[0].mode = RelaydMode::LeastStates;
    assert!(has(&cfg, "redirects[0].mode_key", "mode_key_not_supported"));
    cfg.redirects[0].mode_key = None;
    assert!(cfg.validate().is_valid());

    cfg.redirects[0].backends = vec![backend("192.0.2.10", 8080), backend("192.0.2.11", 8081)];
    assert!(has(&cfg, "redirects[0].backends", "mixed_backend_ports"));

    cfg.redirects[0].backends = vec![backend("192.0.2.10", 8080)];
    cfg.redirects[0].pftag = Some("bad tag".into());
    assert!(has(&cfg, "redirects[0].pftag", "invalid_pftag"));

    let cfg = RelaydConfig {
        enabled: true,
        redirects: vec![valid_redirect("rdr"), valid_redirect("rdr")],
        ..RelaydConfig::default()
    };
    assert!(has(&cfg, "redirects[1].name", "duplicate_name"));
}

#[test]
fn router_render_and_validation() {
    let router = RelaydRouter {
        name: "uplinks".to_string(),
        routes: vec![
            "0.0.0.0/0".parse().unwrap(),
            "192.0.2.0/24".parse().unwrap(),
        ],
        gateways: vec![backend("192.0.2.1", 80), backend("192.0.2.2", 80)],
        rtable: Some(7),
        rtlabel: Some("wan".to_string()),
        check: RelaydCheck::Icmp,
        mode: RelaydMode::RoundRobin,
        mode_key: None,
        table_disabled: false,
    };
    let cfg = RelaydConfig {
        enabled: true,
        routers: vec![router],
        ..RelaydConfig::default()
    };
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));
    let expected = "\
# Managed by opnrs - do not edit
table <opnrs_rt_uplinks_80> { 192.0.2.1, 192.0.2.2 }

router \"uplinks\" {
    route 0.0.0.0/0
    route 192.0.2.0/24
    rtable 7
    rtlabel \"wan\"
    forward to <opnrs_rt_uplinks_80> port 80 mode roundrobin check icmp
}
";
    assert_eq!(cfg.render(), expected);
}

#[test]
fn router_validation_rules() {
    let mut cfg = RelaydConfig {
        enabled: true,
        routers: vec![valid_router("uplinks")],
        ..RelaydConfig::default()
    };
    assert!(cfg.validate().is_valid());

    cfg.routers[0].routes.clear();
    assert!(has(&cfg, "routers[0].routes", "routes_required"));
    cfg.routers[0].routes = vec![
        "0.0.0.0/0".parse().unwrap(),
        "2001:db8::/64".parse().unwrap(),
    ];
    assert!(has(&cfg, "routers[0].routes[1]", "mixed_route_family"));
    cfg.routers[0].routes = vec!["0.0.0.0/0".parse().unwrap(), "0.0.0.0/0".parse().unwrap()];
    assert!(has(&cfg, "routers[0].routes[1]", "duplicate_route"));
    cfg.routers[0].routes = vec!["0.0.0.0/0".parse().unwrap()];

    cfg.routers[0].gateways.clear();
    assert!(has(&cfg, "routers[0].gateways", "gateways_required"));
    cfg.routers[0].gateways = vec![backend("0.0.0.0", 80)];
    assert!(has(
        &cfg,
        "routers[0].gateways[0].address",
        "invalid_gateway_address"
    ));
    cfg.routers[0].gateways = vec![backend("192.0.2.1", 0)];
    assert!(has(&cfg, "routers[0].gateways[0].port", "invalid_port"));
    cfg.routers[0].gateways = vec![backend("192.0.2.1", 80), backend("192.0.2.2", 81)];
    assert!(has(&cfg, "routers[0].gateways", "mixed_gateway_ports"));
    cfg.routers[0].gateways = vec![backend("192.0.2.1", 80), backend("2001:db8::1", 80)];
    assert!(has(&cfg, "routers[0].gateways[1]", "mixed_gateway_family"));
    cfg.routers[0].gateways = vec![backend("192.0.2.1", 80), backend("192.0.2.1", 80)];
    assert!(has(&cfg, "routers[0].gateways[1]", "duplicate_gateway"));
    cfg.routers[0].gateways = vec![backend("192.0.2.1", 80)];

    cfg.routers[0].rtlabel = Some("bad label".into());
    assert!(has(&cfg, "routers[0].rtlabel", "invalid_rtlabel"));
    cfg.routers[0].rtlabel = Some("wan".into());

    cfg.routers[0].check = RelaydCheck::Http {
        path: "bad".into(),
        host: None,
        expect: HttpExpect::Code(200),
    };
    assert!(has(&cfg, "routers[0].check.path", "invalid_check_path"));
    cfg.routers[0].check = RelaydCheck::Icmp;

    cfg.routers[0].mode = RelaydMode::LeastStates;
    assert!(has(&cfg, "routers[0].mode", "mode_not_supported"));
    cfg.routers[0].mode = RelaydMode::Hash;
    cfg.routers[0].mode_key = Some("key".into());
    assert!(cfg.validate().is_valid());

    cfg.routers[0].gateways = vec![backend("2001:db8::1", 80)];
    assert!(has(&cfg, "routers[0].gateways", "gateway_family_mismatch"));
}

#[test]
fn render_empty_and_disabled() {
    let empty = RelaydConfig::default();
    assert_eq!(empty.render(), "# Managed by opnrs - do not edit\n");

    let mut cfg = valid_config();
    cfg.enabled = false;
    assert_eq!(cfg.render(), valid_config().render());
}

#[test]
fn render_never_panics_on_weird_values() {
    let cfg = RelaydConfig {
        enabled: true,
        relays: vec![RelaydRelay {
            name: "bad name\nrelay evil".to_string(),
            listen_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            listen_port: 0,
            protocol: RelaydProtocol::Http,
            backends: vec![RelaydBackend {
                address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                port: 0,
            }],
            check_path: Some("/bad\"path\n".to_string()),
            ..base_relay("bad name\nrelay evil")
        }],
        ..RelaydConfig::default()
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render();
    assert!(out.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(out.contains("check http \"/bad\\\"path\\n\" code 200"));
}
