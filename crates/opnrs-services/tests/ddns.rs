use opnrs_core::{Id, Severity};
use opnrs_services::ddns::{
    preserve_ddns_secrets, redact_ddns, DdnsConfig, DdnsProvider, DdnsService, HttpMethod,
    TsigAlgorithm, REDACTED,
};
use std::net::IpAddr;

fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}

fn service(id_s: &str, name: &str, provider: DdnsProvider) -> DdnsService {
    DdnsService {
        id: id(id_s),
        name: name.to_string(),
        enabled: true,
        description: String::new(),
        provider,
    }
}

fn valid_config() -> DdnsConfig {
    DdnsConfig {
        enabled: true,
        update_interval_secs: 300,
        services: vec![
            service(
                "s1",
                "DynDNS",
                DdnsProvider::DynDns2 {
                    server: "members.dyndns.org".to_string(),
                    hostname: "home.example.com".to_string(),
                    username: "user1".to_string(),
                    password: "dyn-secret".to_string(),
                },
            ),
            service(
                "s2",
                "HTTP",
                DdnsProvider::Http {
                    update_url: "https://dns.example.test/update?host=home.example.com".to_string(),
                    method: HttpMethod::Post,
                    username: Some("api-user".to_string()),
                    password: Some("http-secret".to_string()),
                },
            ),
            service(
                "s3",
                "RFC2136",
                DdnsProvider::Rfc2136 {
                    server: "192.0.2.53".parse().unwrap(),
                    port: 53,
                    zone: "example.com".to_string(),
                    record: "home.example.com".to_string(),
                    ttl: 300,
                    key_name: "ddns-key.example.com".to_string(),
                    key_secret: "c2VjcmV0LWtleS1tYXRlcmlhbA==".to_string(),
                    key_algorithm: TsigAlgorithm::HmacSha256,
                },
            ),
        ],
    }
}

fn codes(cfg: &DdnsConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|issue| issue.severity == Severity::Error)
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect()
}

fn has(cfg: &DdnsConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn debug_redacts_url_embedded_secrets() {
    let mut cfg = valid_config();
    cfg.services[1].provider = DdnsProvider::Http {
        update_url: "https://updater.example.test/update?token=ddns-url-secret".into(),
        method: HttpMethod::Get,
        username: Some("user".into()),
        password: Some("Ddns-Password-Secret".into()),
    };
    let rendered = format!("{cfg:?}");
    assert!(!rendered.contains("ddns-url-secret"));
    assert!(!rendered.contains("Ddns-Password-Secret"));
    assert!(rendered.contains("<redacted>"));
}

#[test]
fn defaults_and_partial_toml() {
    let cfg = DdnsConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.update_interval_secs, 300);
    assert!(cfg.services.is_empty());
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg, toml::from_str::<DdnsConfig>("").unwrap());

    let parsed: DdnsConfig = toml::from_str(
        r#"
enabled = true
[[services]]
id = "s1"
name = "http"
description = ""
[services.provider]
type = "http"
update_url = "https://dns.example.test/update"
"#,
    )
    .unwrap();
    assert!(parsed.services[0].enabled);
    match &parsed.services[0].provider {
        DdnsProvider::Http {
            method,
            username,
            password,
            ..
        } => {
            assert_eq!(*method, HttpMethod::Get);
            assert_eq!(*username, None);
            assert_eq!(*password, None);
        }
        _ => panic!("unexpected provider"),
    }
    assert!(parsed.validate().is_valid());

    let parsed: DdnsConfig = toml::from_str(
        r#"
[[services]]
id = "s2"
name = "rfc"
[services.provider]
type = "rfc2136"
server = "192.0.2.53"
zone = "example.com"
record = "home.example.com"
key_name = "key.example.com"
key_secret = "c2VjcmV0"
"#,
    )
    .unwrap();
    match &parsed.services[0].provider {
        DdnsProvider::Rfc2136 {
            port,
            ttl,
            key_algorithm,
            ..
        } => {
            assert_eq!(*port, 53);
            assert_eq!(*ttl, 300);
            assert_eq!(*key_algorithm, TsigAlgorithm::HmacSha256);
        }
        _ => panic!("unexpected provider"),
    }
    assert!(parsed.validate().is_valid());
}

#[test]
fn valid_config_and_serde_roundtrip() {
    let cfg = valid_config();
    let report = cfg.validate();
    assert!(report.is_valid(), "{report:?}");
    assert_eq!(report.issues().len(), 0);

    let text = toml::to_string(&cfg).unwrap();
    let back: DdnsConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: DdnsConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn provider_serde_tags_and_enums() {
    let dyn_cfg: DdnsConfig = serde_json::from_str(
        r#"{
            "enabled": true,
            "services": [{
                "id": "s1",
                "name": "dyn",
                "enabled": true,
                "description": "",
                "provider": {
                    "type": "dyndns2",
                    "server": "members.dyndns.org",
                    "hostname": "home.example.com",
                    "username": "u",
                    "password": "p"
                }
            }]
        }"#,
    )
    .unwrap();
    let value = serde_json::to_value(&dyn_cfg).unwrap();
    assert_eq!(value["services"][0]["provider"]["type"], "dyndns2");

    // Aliases are accepted for deserialization.
    let parsed: DdnsProvider = serde_json::from_str(
        r#"{"type":"dyn_dns2","server":"members.dyndns.org","hostname":"home.example.com","username":"u","password":"p"}"#,
    )
    .unwrap();
    assert!(matches!(parsed, DdnsProvider::DynDns2 { .. }));

    assert_eq!(serde_json::to_string(&HttpMethod::Get).unwrap(), "\"get\"");
    assert_eq!(
        serde_json::to_string(&HttpMethod::Post).unwrap(),
        "\"post\""
    );
    assert_eq!(
        serde_json::to_string(&TsigAlgorithm::HmacSha256).unwrap(),
        "\"hmac-sha256\""
    );
    assert_eq!(
        serde_json::to_string(&TsigAlgorithm::HmacSha512).unwrap(),
        "\"hmac-sha512\""
    );
    assert_eq!(
        serde_json::from_str::<TsigAlgorithm>("\"hmac_sha512\"").unwrap(),
        TsigAlgorithm::HmacSha512
    );
    assert_eq!(
        serde_json::from_str::<TsigAlgorithm>("\"hmacsha256\"").unwrap(),
        TsigAlgorithm::HmacSha256
    );
    assert_eq!(TsigAlgorithm::HmacSha256.as_str(), "hmac-sha256");
    assert_eq!(TsigAlgorithm::HmacSha512.as_str(), "hmac-sha512");
}

#[test]
fn update_interval_and_required_services() {
    for bad in [0u32, 9, 86_401, u32::MAX] {
        let mut cfg = valid_config();
        cfg.update_interval_secs = bad;
        assert!(has(&cfg, "update_interval_secs", "invalid_update_interval"));
    }
    for good in [10u32, 300, 86_400] {
        let mut cfg = valid_config();
        cfg.update_interval_secs = good;
        assert!(cfg.validate().is_valid());
    }
    let mut cfg = valid_config();
    cfg.services.clear();
    assert!(has(&cfg, "services", "services_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());
}

#[test]
fn service_identity_validation() {
    let mut cfg = valid_config();
    cfg.services[1].id = cfg.services[0].id.clone();
    assert!(has(&cfg, "services[1].id", "duplicate_id"));

    let mut cfg = valid_config();
    cfg.services[1].name = "dyndns".to_string();
    assert!(has(&cfg, "services[1].name", "duplicate_name"));

    for bad in ["", &"x".repeat(129), "bad\nname"] {
        let mut cfg = valid_config();
        cfg.services[0].name = bad.to_string();
        assert!(has(&cfg, "services[0].name", "invalid_name"));
    }
    let mut cfg = valid_config();
    cfg.services[0].description = "x".repeat(129);
    assert!(has(&cfg, "services[0].description", "invalid_description"));
}

#[test]
fn dyndns2_validation() {
    for bad in ["", "bad host", "bad/host", "a..b"] {
        let mut cfg = valid_config();
        if let DdnsProvider::DynDns2 { server, .. } = &mut cfg.services[0].provider {
            *server = bad.to_string();
        }
        assert!(
            has(&cfg, "services[0].provider.server", "invalid_host"),
            "expected invalid_host for {bad:?}"
        );
    }
    for good in ["members.dyndns.org", "192.0.2.10", "2001:db8::10"] {
        let mut cfg = valid_config();
        if let DdnsProvider::DynDns2 { server, .. } = &mut cfg.services[0].provider {
            *server = good.to_string();
        }
        assert!(cfg.validate().is_valid(), "expected valid server {good}");
    }

    for bad in ["", "bad host", "a..b", "host.", ".host"] {
        let mut cfg = valid_config();
        if let DdnsProvider::DynDns2 { hostname, .. } = &mut cfg.services[0].provider {
            *hostname = bad.to_string();
        }
        assert!(has(
            &cfg,
            "services[0].provider.hostname",
            "invalid_hostname"
        ));
    }

    for bad in ["", "has space", "line\nbreak", "carriage\r"] {
        let mut cfg = valid_config();
        if let DdnsProvider::DynDns2 { username, .. } = &mut cfg.services[0].provider {
            *username = bad.to_string();
        }
        assert!(has(
            &cfg,
            "services[0].provider.username",
            "invalid_username"
        ));
    }
    for bad in ["", "line\nbreak", "carriage\rreturn", &"x".repeat(257)] {
        let mut cfg = valid_config();
        if let DdnsProvider::DynDns2 { password, .. } = &mut cfg.services[0].provider {
            *password = bad.to_string();
        }
        assert!(has(
            &cfg,
            "services[0].provider.password",
            "invalid_password"
        ));
    }
}

#[test]
fn http_provider_validation() {
    for bad in [
        "",
        "ftp://dns.example.test/update",
        "dns.example.test/update",
        "https://dns.example.test/update\r\nX: y",
        "https://bad host/update",
        "https://dns.example.test:0/update",
    ] {
        let mut cfg = valid_config();
        if let DdnsProvider::Http { update_url, .. } = &mut cfg.services[1].provider {
            *update_url = bad.to_string();
        }
        assert!(
            has(&cfg, "services[1].provider.update_url", "invalid_url"),
            "expected invalid_url for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    if let DdnsProvider::Http { username, .. } = &mut cfg.services[1].provider {
        *username = Some("bad user".to_string());
    }
    assert!(has(
        &cfg,
        "services[1].provider.username",
        "invalid_username"
    ));
    let mut cfg = valid_config();
    if let DdnsProvider::Http { password, .. } = &mut cfg.services[1].provider {
        *password = Some("bad\r\npassword".to_string());
    }
    assert!(has(
        &cfg,
        "services[1].provider.password",
        "invalid_password"
    ));

    let mut cfg = valid_config();
    if let DdnsProvider::Http {
        update_url,
        method,
        username,
        password,
    } = &mut cfg.services[1].provider
    {
        *update_url = "http://127.0.0.1:8080/nic/update".to_string();
        *method = HttpMethod::Get;
        *username = None;
        *password = None;
    }
    assert!(cfg.validate().is_valid());
}

#[test]
fn rfc2136_validation() {
    for bad in ["0.0.0.0", "224.0.0.1", "ff02::1", "255.255.255.255"] {
        let mut cfg = valid_config();
        if let DdnsProvider::Rfc2136 { server, .. } = &mut cfg.services[2].provider {
            *server = bad.parse::<IpAddr>().unwrap();
        }
        assert!(has(&cfg, "services[2].provider.server", "invalid_ip"));
    }
    let mut cfg = valid_config();
    if let DdnsProvider::Rfc2136 { port, .. } = &mut cfg.services[2].provider {
        *port = 0;
    }
    assert!(has(&cfg, "services[2].provider.port", "invalid_port"));

    for bad in ["", "bad zone", "zone.", ".zone", "a..b"] {
        let mut cfg = valid_config();
        if let DdnsProvider::Rfc2136 { zone, .. } = &mut cfg.services[2].provider {
            *zone = bad.to_string();
        }
        assert!(has(&cfg, "services[2].provider.zone", "invalid_zone"));
    }
    for bad in ["", "bad record", "record.", "a..b"] {
        let mut cfg = valid_config();
        if let DdnsProvider::Rfc2136 { record, .. } = &mut cfg.services[2].provider {
            *record = bad.to_string();
        }
        assert!(has(&cfg, "services[2].provider.record", "invalid_record"));
    }
    for bad in ["", "bad key", "key.", "a..b"] {
        let mut cfg = valid_config();
        if let DdnsProvider::Rfc2136 { key_name, .. } = &mut cfg.services[2].provider {
            *key_name = bad.to_string();
        }
        assert!(has(
            &cfg,
            "services[2].provider.key_name",
            "invalid_key_name"
        ));
    }
    for bad in ["", "not base64!", "a", "=====", "a b c"] {
        let mut cfg = valid_config();
        if let DdnsProvider::Rfc2136 { key_secret, .. } = &mut cfg.services[2].provider {
            *key_secret = bad.to_string();
        }
        assert!(
            has(
                &cfg,
                "services[2].provider.key_secret",
                "invalid_key_secret"
            ),
            "expected invalid_key_secret for {bad:?}"
        );
    }
    for good in ["c2VjcmV0", "c2VjcmV0LWtleS1tYXRlcmlhbA==", "YWJjZA"] {
        let mut cfg = valid_config();
        if let DdnsProvider::Rfc2136 {
            key_secret,
            key_algorithm,
            ttl,
            port,
            ..
        } = &mut cfg.services[2].provider
        {
            *key_secret = good.to_string();
            *key_algorithm = TsigAlgorithm::HmacSha512;
            *ttl = 600;
            *port = 5353;
        }
        assert!(cfg.validate().is_valid(), "expected valid secret {good}");
    }
    let mut cfg = valid_config();
    if let DdnsProvider::Rfc2136 { server, .. } = &mut cfg.services[2].provider {
        *server = "127.0.0.1".parse().unwrap();
    }
    assert!(cfg.validate().is_valid());
}

#[test]
fn redaction_and_preservation_roundtrip() {
    let original = valid_config();
    let mut exposed = original.clone();
    redact_ddns(&mut exposed);

    match &exposed.services[0].provider {
        DdnsProvider::DynDns2 { password, .. } => assert_eq!(password, REDACTED),
        _ => panic!("unexpected provider"),
    }
    match &exposed.services[1].provider {
        DdnsProvider::Http {
            username, password, ..
        } => {
            assert_eq!(username.as_deref(), Some("api-user"));
            assert_eq!(password.as_deref(), Some(REDACTED));
        }
        _ => panic!("unexpected provider"),
    }
    match &exposed.services[2].provider {
        DdnsProvider::Rfc2136 { key_secret, .. } => assert_eq!(key_secret, REDACTED),
        _ => panic!("unexpected provider"),
    }
    let json = serde_json::to_string(&exposed).unwrap();
    assert!(!json.contains("dyn-secret"));
    assert!(!json.contains("http-secret"));
    assert!(!json.contains("c2VjcmV0LWtleS1tYXRlcmlhbA=="));

    // Simulate PUT: placeholders come back; secrets are restored only when
    // the id and destination are unchanged.
    let mut incoming = exposed.clone();
    preserve_ddns_secrets(&mut incoming, &original).expect("roundtrip preserves secrets");
    assert_eq!(incoming, original);
    assert!(incoming.validate().is_valid());

    // A different id with the same service name must not reuse the secret.
    let mut renamed = exposed.clone();
    renamed.services[0].id = id("s-new");
    assert!(preserve_ddns_secrets(&mut renamed, &original).is_err());

    // Placeholders for brand-new services are rejected outright.
    let mut new_service = exposed.clone();
    new_service.services.push(service(
        "s4",
        "New",
        DdnsProvider::DynDns2 {
            server: "members.dyndns.org".to_string(),
            hostname: "new.example.com".to_string(),
            username: "u".to_string(),
            password: REDACTED.to_string(),
        },
    ));
    assert!(preserve_ddns_secrets(&mut new_service, &original).is_err());

    // Reusing a stored secret after changing the destination is rejected for
    // every provider kind.
    for mutate in [
        |cfg: &mut DdnsConfig| {
            if let DdnsProvider::DynDns2 { server, .. } = &mut cfg.services[0].provider {
                *server = "evil.example".into();
            }
        },
        |cfg: &mut DdnsConfig| {
            if let DdnsProvider::Http { update_url, .. } = &mut cfg.services[1].provider {
                *update_url = "https://evil.example/update".into();
            }
        },
        |cfg: &mut DdnsConfig| {
            if let DdnsProvider::Rfc2136 { server, .. } = &mut cfg.services[2].provider {
                *server = "192.0.2.99".parse().unwrap();
            }
        },
    ] {
        let mut changed = exposed.clone();
        mutate(&mut changed);
        assert!(preserve_ddns_secrets(&mut changed, &original).is_err());
    }

    // Empty existing passwords stay empty and are never replaced with the
    // placeholder.
    let mut empty = valid_config();
    if let DdnsProvider::Http { password, .. } = &mut empty.services[1].provider {
        *password = None;
    }
    let mut empty_exposed = empty.clone();
    redact_ddns(&mut empty_exposed);
    match &empty_exposed.services[1].provider {
        DdnsProvider::Http { password, .. } => assert_eq!(*password, None),
        _ => panic!("unexpected provider"),
    }
    preserve_ddns_secrets(&mut empty_exposed, &empty).expect("empty secret roundtrip");
    assert_eq!(empty_exposed, empty);
}
