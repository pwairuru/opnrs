use ipnet::IpNet;
use opnrs_core::Severity;
use opnrs_services::radiusd::{
    preserve_radiusd_secrets, redact_radiusd, render_radiusd_conf, RadiusdAccountRule,
    RadiusdAuthRule, RadiusdClient, RadiusdConfig, RadiusdListener, RadiusdModule,
    RadiusdModuleOption, REDACTED,
};
use std::net::IpAddr;

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

fn net(value: &str) -> IpNet {
    value.parse().unwrap()
}

fn listener(address: &str, accounting: bool, port: Option<u16>) -> RadiusdListener {
    RadiusdListener {
        address: ip(address),
        accounting,
        port,
    }
}

fn client(network: &str, secret: &str, msgauth_required: bool) -> RadiusdClient {
    RadiusdClient {
        network: net(network),
        secret: secret.to_string(),
        msgauth_required,
    }
}

fn option(key: &str, value: &str) -> RadiusdModuleOption {
    RadiusdModuleOption {
        key: key.to_string(),
        value: value.to_string(),
    }
}

fn module(name: &str, path: Option<&str>, options: Vec<RadiusdModuleOption>) -> RadiusdModule {
    RadiusdModule {
        name: name.to_string(),
        path: path.map(str::to_string),
        options,
    }
}

fn auth_rule(patterns: &[&str], module: &str, decorate_by: &[&str]) -> RadiusdAuthRule {
    RadiusdAuthRule {
        patterns: patterns.iter().map(|p| p.to_string()).collect(),
        module: module.to_string(),
        decorate_by: decorate_by.iter().map(|m| m.to_string()).collect(),
    }
}

fn account_rule(
    quick: bool,
    patterns: &[&str],
    module: &str,
    decorate_by: &[&str],
) -> RadiusdAccountRule {
    RadiusdAccountRule {
        quick,
        patterns: patterns.iter().map(|p| p.to_string()).collect(),
        module: module.to_string(),
        decorate_by: decorate_by.iter().map(|m| m.to_string()).collect(),
    }
}

fn valid_config() -> RadiusdConfig {
    RadiusdConfig {
        enabled: true,
        listeners: vec![
            listener("0.0.0.0", false, None),
            listener("0.0.0.0", true, None),
            listener("::", false, None),
            listener("::", true, None),
        ],
        clients: vec![
            client("127.0.0.1/32", "secret", false),
            client("192.168.0.0/24", "other-secret", true),
        ],
        modules: vec![
            module("bsdauth", None, vec![option("restrict-group", "operator")]),
            module(
                "radius",
                None,
                vec![
                    option("secret", "testing123"),
                    option("server", "127.0.0.1"),
                ],
            ),
            module("standard", None, vec![]),
            module(
                "strip-realm",
                Some("/usr/libexec/radiusd/radiusd_standard"),
                vec![option("strip-atmark-realm", "true")],
            ),
        ],
        authenticate: vec![
            auth_rule(&["*@local"], "bsdauth", &["strip-realm"]),
            auth_rule(&["*"], "radius", &[]),
        ],
        authentication_filters: vec![],
        accounting: vec![account_rule(false, &["*"], "standard", &[])],
    }
}

fn codes(cfg: &RadiusdConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| (i.path.clone(), i.code.clone()))
        .collect()
}

fn has(cfg: &RadiusdConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_and_partial_toml() {
    let cfg = RadiusdConfig::default();
    assert!(!cfg.enabled);
    assert!(cfg.listeners.is_empty());
    assert!(cfg.clients.is_empty());
    assert!(cfg.modules.is_empty());
    assert!(cfg.authenticate.is_empty());
    assert!(cfg.authentication_filters.is_empty());
    assert!(cfg.accounting.is_empty());
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg.validate().warning_count(), 0);
    assert_eq!(
        render_radiusd_conf(&cfg),
        "# Managed by opnrs - do not edit\n"
    );
    assert_eq!(cfg, toml::from_str::<RadiusdConfig>("").unwrap());

    let parsed: RadiusdConfig = toml::from_str(
        r#"
enabled = false

[[listeners]]
address = "0.0.0.0"

[[clients]]
network = "127.0.0.1/32"
secret = "partial-secret"

[[modules]]
name = "bsdauth"

[[modules.options]]
key = "restrict-group"
value = "operator"

[[authenticate]]
patterns = ["*@local"]
module = "bsdauth"

[[authentication_filters]]
patterns = ["*@corp"]
module = "bsdauth"

[[accounting]]
patterns = ["*"]
module = "bsdauth"
"#,
    )
    .unwrap();
    assert!(!parsed.enabled);
    assert!(!parsed.listeners[0].accounting);
    assert_eq!(parsed.listeners[0].port, None);
    assert!(parsed.clients[0].msgauth_required);
    assert_eq!(parsed.modules[0].path, None);
    assert_eq!(parsed.modules[0].options[0].key, "restrict-group");
    assert!(parsed.authenticate[0].decorate_by.is_empty());
    assert!(parsed.authentication_filters[0].decorate_by.is_empty());
    assert!(!parsed.accounting[0].quick);
    assert!(parsed.validate().is_valid(), "{:?}", parsed.validate());
}

#[test]
fn toml_and_json_roundtrip() {
    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    assert!(text.contains("testing123"));
    let back: RadiusdConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);

    let json = serde_json::to_string(&cfg).unwrap();
    assert!(json.contains("testing123"));
    let back: RadiusdConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn valid_config_is_clean_and_renders_exact() {
    let cfg = valid_config();
    let report = cfg.validate();
    assert!(report.is_valid(), "{report:?}");
    assert!(report.issues().is_empty());

    let expected = "\
# Managed by opnrs - do not edit
listen on 0.0.0.0
listen on 0.0.0.0 accounting
listen on ::
listen on :: accounting
client 127.0.0.1/32 {
    secret \"secret\"
    msgauth-required no
}
client 192.168.0.0/24 {
    secret \"other-secret\"
    msgauth-required yes
}
module bsdauth {
    set restrict-group \"operator\"
}
module radius {
    set secret \"testing123\"
    set server \"127.0.0.1\"
}
module standard
module strip-realm \"/usr/libexec/radiusd/radiusd_standard\" {
    set strip-atmark-realm \"true\"
}
authenticate *@local by bsdauth decorate-by strip-realm
authenticate * by radius
account * to standard
";
    assert_eq!(render_radiusd_conf(&cfg), expected);
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.render_radiusd_conf(), expected);
}

#[test]
fn render_special_options_and_rules() {
    let mut cfg = valid_config();
    cfg.listeners = vec![
        listener("192.0.2.1", false, Some(1812)),
        listener("192.0.2.1", true, Some(1646)),
    ];
    cfg.clients = vec![client("10.0.0.1/24", "secret", true)];
    cfg.modules = vec![module(
        "standard",
        None,
        vec![option("note", "hello \"world\" \\ test")],
    )];
    cfg.authenticate = vec![];
    cfg.authentication_filters = vec![auth_rule(&["*"], "standard", &[])];
    cfg.accounting = vec![account_rule(true, &["ops-*", "*@corp"], "standard", &[])];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let rendered = render_radiusd_conf(&cfg);
    assert!(rendered.contains("listen on 192.0.2.1 port 1812\n"));
    assert!(rendered.contains("listen on 192.0.2.1 accounting port 1646\n"));
    assert!(rendered.contains("client 10.0.0.0/24 {\n"));
    assert!(rendered.contains("set note \"hello \\\"world\\\" \\\\ test\"\n"));
    assert!(rendered.contains("authentication-filter * by standard\n"));
    assert!(rendered.contains("account quick ops-* *@corp to standard\n"));
    assert!(!rendered.contains("module radius"));
}

#[test]
fn enabled_requires_core_stanzas() {
    let mut cfg = valid_config();
    cfg.listeners.clear();
    assert!(has(&cfg, "listeners", "listeners_required"));

    let mut cfg = valid_config();
    cfg.clients.clear();
    assert!(has(&cfg, "clients", "clients_required"));

    let mut cfg = valid_config();
    cfg.authenticate.clear();
    cfg.accounting.clear();
    assert!(has(&cfg, "authenticate", "auth_rule_required"));
    cfg.authentication_filters = vec![auth_rule(&["*"], "standard", &[])];
    assert!(!has(&cfg, "authenticate", "auth_rule_required"));

    let mut cfg = valid_config();
    cfg.enabled = false;
    cfg.listeners.clear();
    cfg.clients.clear();
    cfg.authenticate.clear();
    cfg.accounting.clear();
    assert!(cfg.validate().is_valid());
}

#[test]
fn listener_validation() {
    for good in ["0.0.0.0", "::", "192.0.2.1", "2001:db8::1", "127.0.0.1"] {
        let mut cfg = valid_config();
        cfg.listeners = vec![listener(good, false, None)];
        assert!(
            cfg.validate().is_valid(),
            "expected valid listen address {good}"
        );
    }
    for bad in ["224.0.0.1", "255.255.255.255", "ff02::1", "ff00::1"] {
        let mut cfg = valid_config();
        cfg.listeners = vec![listener(bad, false, None)];
        assert!(
            has(&cfg, "listeners[0].address", "invalid_listen_address"),
            "expected invalid listen address {bad}"
        );
    }

    let mut cfg = valid_config();
    cfg.listeners = vec![listener("0.0.0.0", false, Some(0))];
    assert!(has(&cfg, "listeners[0].port", "invalid_port"));

    let mut cfg = valid_config();
    cfg.listeners = vec![
        listener("0.0.0.0", false, None),
        listener("0.0.0.0", false, Some(1812)),
    ];
    assert!(has(&cfg, "listeners[1].address", "duplicate_listener"));

    let mut cfg = valid_config();
    cfg.listeners = vec![
        listener("0.0.0.0", false, None),
        listener("0.0.0.0", true, Some(1812)),
    ];
    assert!(has(&cfg, "listeners[1].address", "duplicate_listener"));

    let mut cfg = valid_config();
    cfg.listeners = vec![
        listener("0.0.0.0", false, None),
        listener("0.0.0.0", true, None),
        listener("0.0.203.0", false, Some(1)),
    ];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn client_validation() {
    for good in [
        "127.0.0.1/32",
        "192.168.0.99/24",
        "10.0.0.1/8",
        "2001:db8::/64",
    ] {
        let mut cfg = valid_config();
        let mut c = client("127.0.0.1/32", "secret", true);
        c.network = net(good);
        cfg.clients = vec![c];
        assert!(
            cfg.validate().is_valid(),
            "expected valid client network {good}: {:?}",
            codes(&cfg)
        );
    }
    for bad in [
        "0.0.0.0/0",
        "::/0",
        "0.0.0.0/8",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::/64",
        "ff00::/8",
    ] {
        let mut cfg = valid_config();
        let mut c = client("127.0.0.1/32", "secret", true);
        c.network = net(bad);
        cfg.clients = vec![c];
        assert!(
            has(&cfg, "clients[0].network", "invalid_client_network"),
            "expected invalid client network {bad}"
        );
    }

    let mut cfg = valid_config();
    cfg.clients = vec![
        client("192.168.0.0/24", "secret", true),
        client("192.168.0.1/24", "other", true),
    ];
    assert!(has(&cfg, "clients[1].network", "duplicate_client_network"));

    for bad in [
        "",
        "has space",
        "line\nbreak",
        "quote\"",
        "back\\slash",
        "semi;colon",
        "hash#mark",
    ] {
        let mut cfg = valid_config();
        cfg.clients = vec![client("127.0.0.1/32", bad, true)];
        assert!(
            has(&cfg, "clients[0].secret", "invalid_secret"),
            "expected invalid secret {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.clients = vec![client("127.0.0.1/32", &"a".repeat(129), true)];
    assert!(has(&cfg, "clients[0].secret", "invalid_secret"));
}

#[test]
fn module_validation() {
    for good in [
        "bsdauth",
        "eap2mschap",
        "file",
        "ipcp",
        "radius",
        "standard",
    ] {
        let mut cfg = valid_config();
        cfg.modules = vec![module(good, None, vec![])];
        cfg.authenticate = vec![auth_rule(&["*"], good, &[])];
        cfg.accounting = vec![];
        assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    }

    let mut cfg = valid_config();
    cfg.modules = vec![module("standard", Some("/usr/libexec/radiusd/x"), vec![])];
    assert!(has(&cfg, "modules[0].path", "path_not_allowed"));

    let mut cfg = valid_config();
    cfg.modules = vec![module("custom-module", None, vec![])];
    assert!(has(&cfg, "modules[0].path", "module_path_required"));

    for bad in ["relative/path", "/etc/../module", "/etc/bad path", "", "/"] {
        let mut cfg = valid_config();
        cfg.modules = vec![module("custom-module", Some(bad), vec![])];
        assert!(
            has(&cfg, "modules[0].path", "invalid_module_path"),
            "expected invalid module path {bad:?}"
        );
    }

    let mut cfg = valid_config();
    cfg.modules = vec![
        module("bsdauth", None, vec![]),
        module("bsdauth", None, vec![]),
    ];
    assert!(has(&cfg, "modules[1].name", "duplicate_module"));

    for bad in ["", "1module", "bad module", "bad/name", "bad\"name"] {
        let mut cfg = valid_config();
        cfg.modules = vec![module("bsdauth", None, vec![]), module(bad, None, vec![])];
        assert!(
            has(&cfg, "modules[1].name", "invalid_module_name"),
            "expected invalid module name {bad:?}"
        );
    }

    let mut cfg = valid_config();
    cfg.modules = vec![module(
        "standard",
        None,
        vec![option("bad key", "v"), option("-bad", "v"), option("", "v")],
    )];
    assert!(has(&cfg, "modules[0].options[0].key", "invalid_option_key"));
    assert!(has(&cfg, "modules[0].options[1].key", "invalid_option_key"));
    assert!(has(&cfg, "modules[0].options[2].key", "invalid_option_key"));

    let mut cfg = valid_config();
    cfg.modules = vec![module(
        "standard",
        None,
        vec![option("note", "one"), option("note", "two")],
    )];
    assert!(has(
        &cfg,
        "modules[0].options[1].key",
        "duplicate_option_key"
    ));

    let mut cfg = valid_config();
    cfg.modules = vec![module(
        "standard",
        None,
        vec![option("empty", ""), option("control", "line\nbreak")],
    )];
    assert!(has(
        &cfg,
        "modules[0].options[0].value",
        "invalid_option_value"
    ));
    assert!(has(
        &cfg,
        "modules[0].options[1].value",
        "invalid_option_value"
    ));
}

#[test]
fn auth_filter_and_account_rule_validation() {
    let mut cfg = valid_config();
    cfg.authenticate = vec![auth_rule(&[], "radius", &[])];
    assert!(has(&cfg, "authenticate[0].patterns", "patterns_required"));

    let mut cfg = valid_config();
    cfg.accounting = vec![account_rule(true, &[], "standard", &[])];
    assert!(has(&cfg, "accounting[0].patterns", "patterns_required"));

    for bad in [
        "bad pattern",
        "bad\"quote",
        "bad'quote",
        "bad\\escape",
        "bad#comment",
        "bad;semi",
        "bad{brace}",
        "bad\nline",
    ] {
        let mut cfg = valid_config();
        cfg.authenticate = vec![auth_rule(&[bad], "radius", &[])];
        assert!(
            has(&cfg, "authenticate[0].patterns[0]", "invalid_pattern"),
            "expected invalid pattern {bad:?}"
        );
    }

    let mut cfg = valid_config();
    cfg.authenticate = vec![auth_rule(&["*"], "missing", &[])];
    assert!(has(&cfg, "authenticate[0].module", "unknown_module"));

    let mut cfg = valid_config();
    cfg.authenticate = vec![auth_rule(&["*"], "radius", &["missing-deco"])];
    assert!(has(
        &cfg,
        "authenticate[0].decorate_by[0]",
        "unknown_module"
    ));

    let mut cfg = valid_config();
    cfg.authentication_filters = vec![auth_rule(&["*"], "missing-filter", &[])];
    assert!(has(
        &cfg,
        "authentication_filters[0].module",
        "unknown_module"
    ));

    let mut cfg = valid_config();
    cfg.accounting = vec![account_rule(false, &["*"], "missing-account", &[])];
    assert!(has(&cfg, "accounting[0].module", "unknown_module"));

    let mut cfg = valid_config();
    cfg.accounting = vec![account_rule(false, &["*"], "standard", &["missing-deco"])];
    assert!(has(&cfg, "accounting[0].decorate_by[0]", "unknown_module"));

    let mut cfg = valid_config();
    cfg.authentication_filters = vec![auth_rule(&["*@corp"], "radius", &["strip-realm"])];
    cfg.accounting = vec![account_rule(true, &["*"], "standard", &["strip-realm"])];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn debug_and_redaction_mask_secrets() {
    let mut cfg = valid_config();
    cfg.modules.push(module(
        "custom",
        Some("/usr/libexec/radiusd/custom"),
        vec![
            option("password", "OptionPassword2026"),
            option("Server", "127.0.0.1"),
        ],
    ));
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let rendered = format!("{cfg:?}");
    assert!(!rendered.contains("testing123"));
    assert!(!rendered.contains("other-secret"));
    assert!(!rendered.contains("OptionPassword2026"));
    assert!(rendered.contains("<redacted>"));
    assert!(rendered.contains("127.0.0.1"));

    redact_radiusd(&mut cfg);
    assert_eq!(cfg.clients[0].secret, REDACTED);
    assert_eq!(cfg.clients[1].secret, REDACTED);
    assert_eq!(
        cfg.modules
            .iter()
            .find(|m| m.name == "radius")
            .unwrap()
            .options
            .iter()
            .find(|o| o.key == "secret")
            .unwrap()
            .value,
        REDACTED
    );
    assert_eq!(
        cfg.modules
            .iter()
            .find(|m| m.name == "custom")
            .unwrap()
            .options[0]
            .value,
        REDACTED
    );
    assert_eq!(
        cfg.modules
            .iter()
            .find(|m| m.name == "custom")
            .unwrap()
            .options[1]
            .value,
        "127.0.0.1"
    );

    let mut explicit = valid_config();
    explicit.clients[0].secret.clear();
    redact_radiusd(&mut explicit);
    assert_eq!(explicit.clients[0].secret, "");
    assert_eq!(explicit.clients[1].secret, REDACTED);
}

#[test]
fn preserve_secrets_restores_matching_values() {
    let original = valid_config();
    let mut redacted = original.clone();
    redacted.redact_secrets();
    assert!(redacted.validate().is_valid(), "{:?}", redacted.validate());
    assert_eq!(redacted.clients[0].secret, REDACTED);

    let mut incoming = redacted.clone();
    incoming.clients[1].secret = "new-secret".to_string();
    incoming.clients[1].network = net("192.168.0.99/24");
    incoming
        .modules
        .iter_mut()
        .find(|m| m.name == "radius")
        .unwrap()
        .options[1]
        .value = "192.0.2.10".to_string();
    incoming.preserve_secrets(&original).unwrap();
    assert_eq!(incoming.clients[0].secret, "secret");
    assert_eq!(incoming.clients[1].secret, "new-secret");
    assert_eq!(
        incoming
            .modules
            .iter()
            .find(|m| m.name == "radius")
            .unwrap()
            .options[0]
            .value,
        "testing123"
    );
    assert_eq!(
        incoming
            .modules
            .iter()
            .find(|m| m.name == "radius")
            .unwrap()
            .options[1]
            .value,
        "192.0.2.10"
    );
}

#[test]
fn preserve_secrets_rejects_unmatched_placeholders() {
    let original = valid_config();
    let mut incoming = original.clone();
    redact_radiusd(&mut incoming);
    incoming.clients.push(client("10.9.0.0/16", REDACTED, true));
    let err = preserve_radiusd_secrets(&mut incoming, &original).unwrap_err();
    assert!(err.contains(REDACTED));
    assert!(err.contains("10.9.0.0/16"));
    assert!(!err.contains("other-secret"));
    assert_eq!(incoming.clients[0].secret, "secret");

    let mut incoming = valid_config();
    incoming.modules.push(module(
        "custom",
        Some("/usr/libexec/radiusd/custom"),
        vec![option("secret", REDACTED)],
    ));
    let err = preserve_radiusd_secrets(&mut incoming, &original).unwrap_err();
    assert!(err.contains("custom"));
    assert!(err.contains("secret"));
    assert!(!err.contains("testing123"));

    let mut incoming = valid_config();
    incoming.modules[1].options[0].value = REDACTED.to_string();
    let already_redacted = {
        let mut old = valid_config();
        redact_radiusd(&mut old);
        old
    };
    let err = preserve_radiusd_secrets(&mut incoming, &already_redacted).unwrap_err();
    assert!(err.contains("radius"));
    assert!(!err.contains("testing123"));

    let mut incoming = valid_config();
    incoming.modules[1].options[1].value = REDACTED.to_string();
    preserve_radiusd_secrets(&mut incoming, &original).unwrap();
    assert_eq!(incoming.modules[1].options[1].value, REDACTED);
}

#[test]
fn render_never_panics_on_invalid_config() {
    let cfg = RadiusdConfig {
        enabled: true,
        listeners: vec![listener("0.0.0.0", false, Some(0))],
        clients: vec![client("127.0.0.1/32", "", true)],
        modules: vec![module("", Some("relative"), vec![option("", "")])],
        authenticate: vec![auth_rule(&[], "", &[])],
        authentication_filters: vec![],
        accounting: vec![account_rule(false, &[], "", &[])],
    };
    assert!(!cfg.validate().is_valid());
    let rendered = render_radiusd_conf(&cfg);
    assert!(rendered.starts_with("# Managed by opnrs - do not edit\n"));
    assert!(rendered.contains("listen on 0.0.0.0 port 0\n"));
}
