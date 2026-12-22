use opnrs_core::Severity;
use opnrs_services::inetd::{
    render_inetd_conf, InetdConfig, InetdProtocol, InetdService, InetdSocketType,
};
use std::net::{IpAddr, Ipv4Addr};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn internal(
    name: &str,
    bind: Option<&str>,
    socket: InetdSocketType,
    proto: InetdProtocol,
) -> InetdService {
    let bind_address = Some(bind.map(ip).unwrap_or_else(|| match proto {
        InetdProtocol::Tcp6 | InetdProtocol::Udp6 => ip("::1"),
        InetdProtocol::Tcp | InetdProtocol::Udp => ip("127.0.0.1"),
    }));
    InetdService {
        service: name.to_string(),
        bind_address,
        socket_type: socket,
        protocol: proto,
        wait: false,
        max_instances: None,
        user: "nobody".to_string(),
        internal: true,
        program: String::new(),
        args: vec![],
    }
}

fn external(name: &str, program: &str, args: &[&str]) -> InetdService {
    InetdService {
        service: name.to_string(),
        bind_address: Some(ip("127.0.0.1")),
        socket_type: InetdSocketType::Stream,
        protocol: InetdProtocol::Tcp,
        wait: false,
        max_instances: None,
        user: "nobody".to_string(),
        internal: false,
        program: program.to_string(),
        args: args.iter().map(|s| s.to_string()).collect(),
    }
}

fn valid_config() -> InetdConfig {
    let mut comsat = external("comsat", "/usr/libexec/comsat", &["comsat"]);
    comsat.bind_address = Some(ip("127.0.0.1"));
    comsat.socket_type = InetdSocketType::Dgram;
    comsat.protocol = InetdProtocol::Udp;
    comsat.wait = true;

    let mut comsat6 = comsat.clone();
    comsat6.bind_address = Some(ip("::1"));
    comsat6.protocol = InetdProtocol::Udp6;

    InetdConfig {
        enabled: true,
        services: vec![
            internal(
                "daytime",
                Some("127.0.0.1"),
                InetdSocketType::Stream,
                InetdProtocol::Tcp,
            ),
            internal(
                "daytime",
                Some("::1"),
                InetdSocketType::Stream,
                InetdProtocol::Tcp6,
            ),
            comsat,
            comsat6,
        ],
    }
}

fn codes(cfg: &InetdConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &InetdConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg: InetdConfig = toml::from_str("").unwrap();
    assert!(!cfg.enabled);
    assert!(cfg.services.is_empty());
    assert_eq!(cfg, InetdConfig::default());
    assert!(cfg.validate().is_valid());

    let cfg: InetdConfig = toml::from_str(
        r#"
enabled = true
[[services]]
service = "echo"
bind_address = "127.0.0.1"
socket_type = "stream"
protocol = "tcp"
internal = true
"#,
    )
    .unwrap();
    let svc = &cfg.services[0];
    assert_eq!(svc.bind_address, Some(ip("127.0.0.1")));
    assert!(!svc.wait);
    assert_eq!(svc.max_instances, None);
    assert_eq!(svc.user, "nobody");
    assert!(svc.program.is_empty());
    assert!(svc.args.is_empty());
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    // Omitted bind address and user defaults are hardened: wildcard binds are
    // rejected even though the default user is unprivileged.
    let cfg: InetdConfig = toml::from_str(
        r#"
enabled = true
[[services]]
service = "echo"
socket_type = "stream"
protocol = "tcp"
internal = true
"#,
    )
    .unwrap();
    assert_eq!(cfg.services[0].bind_address, None);
    assert_eq!(cfg.services[0].user, "nobody");
    assert!(has(
        &cfg,
        "services[0].bind_address",
        "bind_address_required"
    ));

    let cfg: InetdConfig = toml::from_str(
        r#"
enabled = false
[[services]]
service = "daytime"
bind_address = "127.0.0.1"
socket_type = "stream"
protocol = "tcp"
wait = true
max_instances = 7
user = "nobody"
internal = true
"#,
    )
    .unwrap();
    let svc = &cfg.services[0];
    assert!(svc.wait);
    assert_eq!(svc.max_instances, Some(7));
    assert_eq!(svc.user, "nobody");
    assert!(cfg.validate().is_valid());
}

#[test]
fn toml_and_json_roundtrip() {
    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: InetdConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: InetdConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn valid_config_is_clean() {
    let report = valid_config().validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report.issues().is_empty());
}

#[test]
fn service_name_validation() {
    for good in ["echo", "a", "Daytime-1", "a_b-c9"] {
        let mut cfg = valid_config();
        cfg.services[0] = external(good, "/usr/bin/true", &[]);
        assert!(
            cfg.validate().is_valid(),
            "expected valid service {good:?}: {:?}",
            codes(&cfg)
        );
    }
    for bad in [
        "",
        "-echo",
        "_echo",
        "bad name",
        "bad/name",
        "bad;name",
        "bad\nname",
        "echo\n",
        "café",
        &"a".repeat(33),
    ] {
        let mut cfg = valid_config();
        cfg.services[0] = external(bad, "/usr/bin/true", &[]);
        assert!(
            has(&cfg, "services[0].service", "invalid_service"),
            "expected invalid_service for {bad:?}"
        );
    }
}

#[test]
fn internal_service_names() {
    for name in ["echo", "discard", "chargen", "daytime", "time"] {
        let mut cfg = valid_config();
        cfg.services[0] = internal(name, None, InetdSocketType::Stream, InetdProtocol::Tcp);
        assert!(cfg.validate().is_valid(), "expected valid internal {name}");
    }
    for bad in ["custom", "Echo", "http"] {
        let mut cfg = valid_config();
        cfg.services[0] = internal(bad, None, InetdSocketType::Stream, InetdProtocol::Tcp);
        assert!(
            has(&cfg, "services[0].service", "invalid_internal_service"),
            "expected invalid_internal_service for {bad:?}"
        );
    }
}

#[test]
fn duplicate_detection() {
    let mut cfg = valid_config();
    cfg.services.push(cfg.services[0].clone());
    assert!(has(&cfg, "services[4]", "duplicate_service"));

    // Same service name on a different protocol or address is allowed.
    let cfg = valid_config();
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    let mut cfg = valid_config();
    let mut dup = cfg.services[0].clone();
    dup.internal = false;
    dup.program = "/usr/bin/true".to_string();
    cfg.services.push(dup);
    assert!(has(&cfg, "services[4]", "duplicate_service"));

    let mut cfg = valid_config();
    let mut other = cfg.services[2].clone();
    other.service = "COMSAT".to_string();
    cfg.services.push(other);
    assert!(has(&cfg, "services[4]", "duplicate_service"));
}

#[test]
fn bind_address_validation() {
    for bad in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1"] {
        let mut cfg = valid_config();
        cfg.services[0] = internal(
            "echo",
            Some(bad),
            InetdSocketType::Stream,
            InetdProtocol::Tcp6,
        );
        assert!(
            has(&cfg, "services[0].bind_address", "invalid_bind_address"),
            "expected invalid_bind_address for {bad}"
        );
    }

    let mut cfg = valid_config();
    cfg.services[0] = internal(
        "echo",
        Some("127.0.0.1"),
        InetdSocketType::Stream,
        InetdProtocol::Tcp6,
    );
    assert!(has(
        &cfg,
        "services[0].bind_address",
        "incompatible_address_family"
    ));

    let mut cfg = valid_config();
    cfg.services[0] = internal(
        "echo",
        Some("::1"),
        InetdSocketType::Stream,
        InetdProtocol::Tcp,
    );
    assert!(has(
        &cfg,
        "services[0].bind_address",
        "incompatible_address_family"
    ));

    let mut cfg = valid_config();
    cfg.services[0] = internal(
        "echo",
        Some("::1"),
        InetdSocketType::Stream,
        InetdProtocol::Tcp6,
    );
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.services[0] = internal("echo", None, InetdSocketType::Stream, InetdProtocol::Tcp6);
    assert!(cfg.validate().is_valid());
}

#[test]
fn socket_type_and_protocol_compatibility() {
    for (socket, proto) in [
        (InetdSocketType::Stream, InetdProtocol::Udp),
        (InetdSocketType::Stream, InetdProtocol::Udp6),
        (InetdSocketType::Dgram, InetdProtocol::Tcp),
        (InetdSocketType::Dgram, InetdProtocol::Tcp6),
    ] {
        let mut cfg = valid_config();
        cfg.services[0] = internal("echo", None, socket, proto);
        assert!(
            has(&cfg, "services[0].protocol", "incompatible_protocol"),
            "expected incompatible_protocol for {socket:?} + {proto:?}"
        );
    }

    for (socket, proto) in [
        (InetdSocketType::Stream, InetdProtocol::Tcp),
        (InetdSocketType::Stream, InetdProtocol::Tcp6),
        (InetdSocketType::Dgram, InetdProtocol::Udp),
        (InetdSocketType::Dgram, InetdProtocol::Udp6),
    ] {
        let mut cfg = valid_config();
        cfg.services[0] = internal("echo", None, socket, proto);
        assert!(
            cfg.validate().is_valid(),
            "expected valid {socket:?} + {proto:?}: {:?}",
            codes(&cfg)
        );
    }
}

#[test]
fn max_instances_and_wait_validation() {
    let mut cfg = valid_config();
    cfg.services[0].max_instances = Some(0);
    assert!(has(
        &cfg,
        "services[0].max_instances",
        "invalid_max_instances"
    ));

    for max in [1, 10, 255] {
        let mut cfg = valid_config();
        cfg.services[0].max_instances = Some(max);
        assert!(cfg.validate().is_valid());
        cfg.services[0].wait = true;
        assert!(cfg.validate().is_valid());
    }
}

#[test]
fn user_validation() {
    for good in ["nobody", "_nsd", "www-data", "a", "user_1"] {
        let mut cfg = valid_config();
        cfg.services[0].user = good.to_string();
        assert!(
            cfg.validate().is_valid(),
            "expected valid user {good:?}: {:?}",
            codes(&cfg)
        );
    }
    let mut cfg = valid_config();
    cfg.services[0].user = "root".to_string();
    assert!(has(&cfg, "services[0].user", "root_user_forbidden"));
    for bad in [
        "",
        "Root",
        "1root",
        "-root",
        "root.root",
        "root:wheel",
        "bad user",
        "bad\nuser",
        "root;sh",
        &"a".repeat(33),
    ] {
        let mut cfg = valid_config();
        cfg.services[0].user = bad.to_string();
        assert!(
            has(&cfg, "services[0].user", "invalid_user"),
            "expected invalid_user for {bad:?}"
        );
    }
}

#[test]
fn missing_bind_address_is_rejected() {
    let cfg = InetdConfig {
        enabled: true,
        services: vec![InetdService {
            service: "echo".to_string(),
            bind_address: None,
            socket_type: InetdSocketType::Stream,
            protocol: InetdProtocol::Tcp,
            wait: false,
            max_instances: None,
            user: "nobody".to_string(),
            internal: true,
            program: String::new(),
            args: vec![],
        }],
    };
    assert!(has(
        &cfg,
        "services[0].bind_address",
        "bind_address_required"
    ));
}

#[test]
fn internal_and_external_fields() {
    let mut cfg = valid_config();
    cfg.services[0].program = "/usr/bin/echo".to_string();
    assert!(has(&cfg, "services[0].program", "unexpected_program"));
    cfg.services[0].program.clear();
    cfg.services[0].args = vec!["echo".to_string()];
    assert!(has(&cfg, "services[0].args", "unexpected_args"));
    // Render still emits only "internal" for an internal service.
    let rendered = cfg.render();
    assert!(rendered.contains("127.0.0.1:daytime stream tcp nowait nobody internal\n"));

    let mut cfg = valid_config();
    cfg.services[2] = external("comsat", "", &[]);
    assert!(has(&cfg, "services[2].program", "program_required"));

    for bad in [
        "usr/libexec/comsat",
        "/usr/libexec/comsat arg",
        "/usr/libexec/com;sat",
        "/usr/libexec/comsat\"",
        "/usr/libexec/comsat\n",
        "/usr/libexec/café",
        "/",
    ] {
        let mut cfg = valid_config();
        cfg.services[2] = external("comsat", bad, &[]);
        assert!(
            has(&cfg, "services[2].program", "invalid_program"),
            "expected invalid_program for {bad:?}"
        );
    }

    for good in [
        "/usr/libexec/ftpd",
        "/usr/sbin/echo",
        "/usr/local/bin/my-tool_1.2",
    ] {
        let mut cfg = valid_config();
        cfg.services[2] = external("comsat", good, &["comsat"]);
        assert!(
            cfg.validate().is_valid(),
            "expected valid program {good:?}: {:?}",
            codes(&cfg)
        );
    }

    let mut cfg = valid_config();
    cfg.services[2] = external(
        "comsat",
        "/usr/libexec/ftpd",
        &["ftpd", "-US", "--flag=value", "/path"],
    );
    assert!(cfg.validate().is_valid(), "{:?}", codes(&cfg));

    for bad in [
        "",
        "two words",
        "tab\targ",
        "new\nline",
        "quote\"arg",
        "single'arg",
        "semi;arg",
        "back\\slash",
        "café",
    ] {
        let mut cfg = valid_config();
        cfg.services[2] = external("comsat", "/usr/libexec/ftpd", &[bad]);
        assert!(
            has(&cfg, "services[2].args[0]", "invalid_arg"),
            "expected invalid_arg for {bad:?}"
        );
    }
}

#[test]
fn enabled_requires_services() {
    let mut cfg = valid_config();
    cfg.services.clear();
    assert!(has(&cfg, "services", "services_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());
}

#[test]
fn render_rich_config_exact() {
    let cfg = valid_config();
    let expected = "\
# Managed by opnrs - do not edit
127.0.0.1:daytime stream tcp nowait nobody internal
[::1]:daytime stream tcp6 nowait nobody internal
127.0.0.1:comsat dgram udp wait nobody /usr/libexec/comsat comsat
[::1]:comsat dgram udp6 wait nobody /usr/libexec/comsat comsat
";
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_inetd_conf(), expected);
    assert_eq!(render_inetd_conf(&cfg), expected);
}

#[test]
fn render_unbound_and_max_instances() {
    let mut echo = internal("echo", None, InetdSocketType::Stream, InetdProtocol::Tcp);
    echo.max_instances = Some(10);
    let mut day = internal("daytime", None, InetdSocketType::Stream, InetdProtocol::Tcp);
    day.wait = true;
    day.max_instances = Some(5);
    let mut echo6 = echo.clone();
    echo6.bind_address = Some(ip("::1"));
    echo6.protocol = InetdProtocol::Tcp6;

    let cfg = InetdConfig {
        enabled: true,
        services: vec![
            echo,
            day,
            echo6,
            external("echo", "/usr/bin/echo", &["echo", "hello"]),
        ],
    };
    let expected = "\
# Managed by opnrs - do not edit
127.0.0.1:echo stream tcp nowait.10 nobody internal
127.0.0.1:daytime stream tcp wait.5 nobody internal
[::1]:echo stream tcp6 nowait.10 nobody internal
127.0.0.1:echo stream tcp nowait nobody /usr/bin/echo echo hello
";
    assert_eq!(cfg.render(), expected);
}

#[test]
fn render_empty_and_disabled() {
    let empty = InetdConfig::default();
    assert_eq!(empty.render(), "# Managed by opnrs - do not edit\n");

    let cfg = InetdConfig {
        enabled: false,
        services: vec![internal(
            "echo",
            None,
            InetdSocketType::Stream,
            InetdProtocol::Tcp,
        )],
    };
    assert_eq!(
        cfg.render(),
        "# Managed by opnrs - do not edit\n127.0.0.1:echo stream tcp nowait nobody internal\n"
    );
}

#[test]
fn render_never_panics_on_weird_values() {
    let cfg = InetdConfig {
        enabled: true,
        services: vec![InetdService {
            service: "bad\nservice".to_string(),
            bind_address: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            socket_type: InetdSocketType::Dgram,
            protocol: InetdProtocol::Tcp6,
            wait: true,
            max_instances: Some(0),
            user: "Bad User".to_string(),
            internal: false,
            program: "/usr/bin/bad program".to_string(),
            args: vec!["bad arg".to_string()],
        }],
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render();
    assert!(out.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(out.contains(
        "0.0.0.0:bad\nservice dgram tcp6 wait.0 Bad User /usr/bin/bad program bad arg\n"
    ));
}
