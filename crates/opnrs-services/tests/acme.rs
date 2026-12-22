use opnrs_core::{Id, Severity};
use opnrs_services::acme::{render_acme_client_conf, AcmeAuthority, AcmeConfig, AcmeDomain};

fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}

fn authority(id_s: &str, name: &str) -> AcmeAuthority {
    AcmeAuthority {
        id: id(id_s),
        name: name.to_string(),
        api_url: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
        account_key_path: "/etc/acme/letsencrypt-privkey.pem".to_string(),
        contact: vec!["mailto:admin@example.com".to_string()],
    }
}

fn domain(id_s: &str, handle: &str, name: Option<&str>) -> AcmeDomain {
    AcmeDomain {
        id: id(id_s),
        handle: handle.to_string(),
        domain: name.map(str::to_string),
        alternative_names: vec!["www.example.com".to_string()],
        domain_key_path: "/etc/opnrs/acme/example.com.key".to_string(),
        certificate_path: "/etc/opnrs/acme/example.com.crt".to_string(),
        full_chain_path: "/etc/opnrs/acme/example.com.fullchain.pem".to_string(),
        challenge_dir: Some("/var/www/acme".to_string()),
        profile: None,
        authority: Some("letsencrypt".to_string()),
        enabled: true,
        description: String::new(),
    }
}

fn valid_config() -> AcmeConfig {
    AcmeConfig {
        enabled: true,
        challenge_dir: None,
        authorities: vec![authority("a1", "letsencrypt")],
        domains: vec![domain("d1", "example.com", Some("example.com"))],
    }
}

fn codes(cfg: &AcmeConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|issue| issue.severity == Severity::Error)
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect()
}

fn has(cfg: &AcmeConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_partial_toml_and_roundtrip() {
    let cfg = AcmeConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.challenge_dir, None);
    assert!(cfg.authorities.is_empty());
    assert!(cfg.domains.is_empty());
    assert!(cfg.validate().is_valid());
    assert!(cfg.validation_handles().is_empty());
    assert_eq!(cfg, toml::from_str::<AcmeConfig>("").unwrap());

    let parsed: AcmeConfig = toml::from_str(
        r#"
[[authorities]]
id = "a1"
name = "letsencrypt"
api_url = "https://acme-v02.api.letsencrypt.org/directory"
account_key_path = "/etc/acme/account.key"
"#,
    )
    .unwrap();
    assert!(parsed.authorities[0].contact.is_empty());

    let parsed: AcmeConfig = toml::from_str(
        r#"
[[domains]]
id = "d1"
handle = "example.com"
domain_key_path = "/etc/ssl/private/example.com.key"
certificate_path = "/etc/ssl/example.com.crt"
full_chain_path = "/etc/ssl/example.com.fullchain.pem"
"#,
    )
    .unwrap();
    assert_eq!(parsed.domains[0].domain, None);
    assert!(parsed.domains[0].alternative_names.is_empty());
    assert_eq!(parsed.domains[0].challenge_dir, None);
    assert_eq!(parsed.domains[0].profile, None);
    assert_eq!(parsed.domains[0].authority, None);
    assert!(parsed.domains[0].enabled);
    assert_eq!(parsed.domains[0].description, "");

    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: AcmeConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: AcmeConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
}

#[test]
fn enabled_requires_authority_and_enabled_domain() {
    let mut cfg = valid_config();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
    assert_eq!(cfg.validation_handles(), vec!["example.com".to_string()]);

    cfg.authorities.clear();
    assert!(has(&cfg, "authorities", "authorities_required"));

    let mut cfg = valid_config();
    cfg.domains[0].enabled = false;
    assert!(has(&cfg, "domains", "domains_required"));
    assert!(cfg.validation_handles().is_empty());
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.authorities.push(authority("a2", "letsencrypt-staging"));
    cfg.domains[0].enabled = true;
    let mut second = domain("d2", "example.org", Some("example.org"));
    second.enabled = false;
    cfg.domains.push(second);
    assert_eq!(cfg.validation_handles(), vec!["example.com".to_string()]);
    assert!(cfg.validate().is_valid());
}

#[test]
fn authority_validation() {
    let mut cfg = valid_config();
    cfg.authorities[0].id = cfg.authorities[0].id.clone();
    cfg.authorities.push(authority("a1", "other"));
    assert!(has(&cfg, "authorities[1].id", "duplicate_id"));

    let mut cfg = valid_config();
    cfg.authorities.push(authority("a2", "LETSENCRYPT"));
    assert!(has(&cfg, "authorities[1].name", "duplicate_name"));

    for bad in [
        "",
        "bad name",
        "bad/name",
        "-bad",
        "bad\"name",
        "a".repeat(65).as_str(),
    ] {
        let mut cfg = valid_config();
        cfg.authorities[0].name = bad.to_string();
        assert!(
            has(&cfg, "authorities[0].name", "invalid_name"),
            "expected invalid_name for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.authorities[0].name = "my-ca.example_1".to_string();
    cfg.domains[0].authority = Some("my-ca.example_1".to_string());
    assert!(cfg.validate().is_valid());

    for bad in [
        "",
        "ftp://ca.example.test/dir",
        "https://",
        "https://ca.example.test:0/dir",
        "http://bad host/dir",
        "https://ca.example.test/dir?x=1 2",
    ] {
        let mut cfg = valid_config();
        cfg.authorities[0].api_url = bad.to_string();
        assert!(
            has(&cfg, "authorities[0].api_url", "invalid_url"),
            "expected invalid_url for {bad:?}"
        );
    }
    for good in [
        "https://acme-v02.api.letsencrypt.org/directory",
        "http://127.0.0.1:14000/dir",
        "https://[2001:db8::1]:8443/acme",
    ] {
        let mut cfg = valid_config();
        cfg.authorities[0].api_url = good.to_string();
        assert!(cfg.validate().is_valid(), "expected valid URL {good}");
    }

    for bad in [
        "",
        "relative/key.pem",
        "/etc/acme/../key.pem",
        "/etc/acme/key.pem\n",
        "/etc/acme/key.pem;rm",
        "/etc/acme/",
        "//etc/key.pem",
        "/etc/acme/bad path",
        "/etc/passwd",
        "/etc/ssh/authorized_keys",
        "/tmp/evil.key",
        "/etc/opnrs-evil/key.pem",
    ] {
        let mut cfg = valid_config();
        cfg.authorities[0].account_key_path = bad.to_string();
        assert!(
            has(&cfg, "authorities[0].account_key_path", "invalid_path"),
            "expected invalid_path for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.authorities[0].account_key_path = "/etc/acme/account.key".to_string();
    assert!(cfg.validate().is_valid());

    for bad in [
        "",
        "has space",
        "bad\ncontact",
        "quote\"contact",
        "semi;contact",
    ] {
        let mut cfg = valid_config();
        cfg.authorities[0].contact = vec![bad.to_string()];
        assert!(
            has(&cfg, "authorities[0].contact[0]", "invalid_contact"),
            "expected invalid_contact for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.authorities[0].contact = vec![
        "mailto:admin@example.com".to_string(),
        "https://example.com/contact".to_string(),
    ];
    assert!(cfg.validate().is_valid());
}

#[test]
fn domain_validation() {
    let mut cfg = valid_config();
    cfg.domains
        .push(domain("d1", "other.example", Some("other.example")));
    assert!(has(&cfg, "domains[1].id", "duplicate_id"));

    let mut cfg = valid_config();
    cfg.domains
        .push(domain("d2", "EXAMPLE.COM", Some("other.example")));
    assert!(has(&cfg, "domains[1].handle", "duplicate_handle"));

    for bad in [
        "",
        "bad handle",
        "bad/handle",
        "-bad",
        "bad\"handle",
        "x".repeat(254).as_str(),
    ] {
        let mut cfg = valid_config();
        cfg.domains[0].handle = bad.to_string();
        assert!(
            has(&cfg, "domains[0].handle", "invalid_handle"),
            "expected invalid_handle for {bad:?}"
        );
    }
    // Handle must be a DNS name when no explicit domain is set.
    let mut cfg = valid_config();
    cfg.domains[0].domain = None;
    cfg.domains[0].handle = "my_handle".to_string();
    assert!(has(&cfg, "domains[0].handle", "invalid_domain_handle"));
    cfg.domains[0].handle = "example.org".to_string();
    assert!(cfg.validate().is_valid());
    cfg.domains[0].handle = "example.org-ecdsa".to_string();
    assert!(cfg.validate().is_valid());

    for bad in [
        "",
        "bad domain",
        "example.com.",
        ".example.com",
        "a..b",
        "-bad.example",
        "*.example.com",
    ] {
        let mut cfg = valid_config();
        cfg.domains[0].domain = Some(bad.to_string());
        assert!(
            has(&cfg, "domains[0].domain", "invalid_domain"),
            "expected invalid_domain for {bad:?}"
        );
    }
    for bad in [
        "",
        "bad domain",
        "www.example.com.",
        "*.example.com",
        "a..b",
    ] {
        let mut cfg = valid_config();
        cfg.domains[0].alternative_names = vec![bad.to_string()];
        assert!(
            has(&cfg, "domains[0].alternative_names[0]", "invalid_domain"),
            "expected invalid_domain for alt {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.domains[0].alternative_names = vec![
        "www.example.com".to_string(),
        "mail.example.com".to_string(),
    ];
    assert!(cfg.validate().is_valid());

    for (field, bad) in [
        ("domain_key_path", "relative.key"),
        ("certificate_path", "/etc/ssl/../cert.pem"),
        ("full_chain_path", "/etc/ssl/bad path.pem"),
        ("challenge_dir", "var/www/acme"),
        ("domain_key_path", "/etc/passwd"),
        ("certificate_path", "/tmp/example.com.crt"),
        ("full_chain_path", "/etc/opnrs-evil/chain.pem"),
        ("challenge_dir", "/srv/acme"),
        ("domain_key_path", "/etc/opnrs/config.toml"),
        ("certificate_path", "/etc/opnrs/unbound.conf"),
        ("challenge_dir", "/etc/opnrs/pf"),
    ] {
        let mut cfg = valid_config();
        match field {
            "domain_key_path" => cfg.domains[0].domain_key_path = bad.to_string(),
            "certificate_path" => cfg.domains[0].certificate_path = bad.to_string(),
            "full_chain_path" => cfg.domains[0].full_chain_path = bad.to_string(),
            "challenge_dir" => cfg.domains[0].challenge_dir = Some(bad.to_string()),
            _ => unreachable!(),
        }
        assert!(
            has(&cfg, &format!("domains[0].{field}"), "invalid_path"),
            "expected invalid_path for {field}={bad:?}"
        );
    }

    let mut cfg = valid_config();
    cfg.challenge_dir = Some("relative/acme".to_string());
    assert!(has(&cfg, "challenge_dir", "invalid_path"));
    cfg.challenge_dir = Some("/var/www/acme".to_string());
    assert!(cfg.validate().is_valid());
    // Global challenge dir is validated even when disabled.
    cfg.enabled = false;
    cfg.challenge_dir = Some("/var/www/../acme".to_string());
    assert!(has(&cfg, "challenge_dir", "invalid_path"));

    let mut cfg = valid_config();
    cfg.domains[0].profile = Some("bad profile".to_string());
    assert!(has(&cfg, "domains[0].profile", "invalid_profile"));

    let mut cfg = valid_config();
    cfg.domains[0].authority = Some("unknown".to_string());
    assert!(has(&cfg, "domains[0].authority", "invalid_authority"));
    cfg.domains[0].authority = None;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.domains[0].description = "x".repeat(129);
    assert!(has(&cfg, "domains[0].description", "invalid_description"));
}

#[test]
fn render_exact_and_disable_filtering() {
    let mut cfg = valid_config();
    cfg.authorities[0].contact = vec![
        "mailto:admin@example.com".to_string(),
        "mailto:security@example.com".to_string(),
    ];
    cfg.domains[0].alternative_names = vec![
        "www.example.com".to_string(),
        "mail.example.com".to_string(),
    ];
    cfg.domains[0].profile = Some("shortlived".to_string());
    let mut disabled = domain("d2", "disabled.example", Some("disabled.example"));
    disabled.enabled = false;
    cfg.domains.push(disabled);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());

    let expected = "\
# Managed by opnrs - do not edit
authority letsencrypt {
    api url \"https://acme-v02.api.letsencrypt.org/directory\"
    account key \"/etc/acme/letsencrypt-privkey.pem\"
    contact \"mailto:admin@example.com, mailto:security@example.com\"
}

domain example.com {
    domain name \"example.com\"
    alternative names { www.example.com mail.example.com }
    domain key \"/etc/opnrs/acme/example.com.key\"
    domain certificate \"/etc/opnrs/acme/example.com.crt\"
    domain full chain certificate \"/etc/opnrs/acme/example.com.fullchain.pem\"
    profile \"shortlived\"
    challengedir \"/var/www/acme\"
    sign with letsencrypt
}

";
    assert_eq!(render_acme_client_conf(&cfg), expected);
    assert_eq!(cfg.render(), expected);
    assert_eq!(cfg.validation_handles(), vec!["example.com".to_string()]);
}

#[test]
fn render_challenge_dir_fallback_and_no_domain_or_authority() {
    let cfg = AcmeConfig {
        enabled: false,
        challenge_dir: Some("/var/www/acme".to_string()),
        authorities: vec![],
        domains: vec![AcmeDomain {
            id: id("d1"),
            handle: "example.org".to_string(),
            domain: None,
            alternative_names: vec![],
            domain_key_path: "/etc/opnrs/acme/example.org.key".to_string(),
            certificate_path: "/etc/opnrs/acme/example.org.crt".to_string(),
            full_chain_path: "/etc/opnrs/acme/example.org.fullchain.pem".to_string(),
            challenge_dir: None,
            profile: None,
            authority: None,
            enabled: true,
            description: String::new(),
        }],
    };
    let out = cfg.render();
    assert!(!out.contains("authority "));
    assert!(out.contains("domain example.org {\n"));
    assert!(!out.contains("domain name"));
    assert!(!out.contains("alternative names"));
    assert!(!out.contains("profile"));
    assert!(out.contains("    challengedir \"/var/www/acme\"\n"));
    assert!(!out.contains("sign with"));

    let mut override_cfg = cfg.clone();
    override_cfg.domains[0].challenge_dir = Some("/var/opnrs/acme".to_string());
    let out = override_cfg.render();
    assert!(out.contains("    challengedir \"/var/opnrs/acme\"\n"));
    assert!(!out.contains("/var/www/acme"));

    // Paths outside managed directories are rejected.
    let mut bad = cfg.clone();
    bad.domains[0].challenge_dir = Some("/srv/acme".to_string());
    assert!(has(&bad, "domains[0].challenge_dir", "invalid_path"));
    bad.domains[0].challenge_dir = None;
    bad.challenge_dir = Some("/tmp/acme".to_string());
    assert!(has(&bad, "challenge_dir", "invalid_path"));
    let mut managed = cfg.clone();
    managed.domains[0].challenge_dir = Some("/var/opnrs/acme".to_string());
    assert!(managed.validate().is_valid(), "{:?}", managed.validate());
}

#[test]
fn render_never_panics_on_invalid_values() {
    let cfg = AcmeConfig {
        enabled: true,
        challenge_dir: Some("rel\"dir".to_string()),
        authorities: vec![AcmeAuthority {
            id: id("a1"),
            name: "bad\"name".to_string(),
            api_url: "not a url".to_string(),
            account_key_path: "rel\nkey".to_string(),
            contact: vec!["bad\"contact".to_string()],
        }],
        domains: vec![AcmeDomain {
            id: id("d1"),
            handle: "bad\"handle".to_string(),
            domain: Some("bad domain".to_string()),
            alternative_names: vec!["bad\"name".to_string()],
            domain_key_path: "rel".to_string(),
            certificate_path: "rel".to_string(),
            full_chain_path: "rel".to_string(),
            challenge_dir: None,
            profile: Some("bad\"profile".to_string()),
            authority: Some("bad\"authority".to_string()),
            enabled: true,
            description: String::new(),
        }],
    };
    assert!(!cfg.validate().is_valid());
    let out = cfg.render();
    assert!(out.contains("api url \"not a url\""));
    assert!(out.contains("contact \"bad\\\"contact\""));
    assert!(out.contains("domain key \"rel\""));
}
