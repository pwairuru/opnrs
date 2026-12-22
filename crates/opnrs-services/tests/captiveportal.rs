use opnrs_auth::{LdapConfig, RadiusConfig};
use opnrs_core::{Id, Severity};
use opnrs_services::captiveportal::{
    preserve_portal_secrets, redact_portal, render_captive_portal_anchor, CaptivePortalConfig,
    PortalAuthMode, PortalLayout, PortalTemplateConfig, PortalVoucher, CAPTIVE_TABLE,
};

fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}

fn voucher(id_s: &str, code: &str) -> PortalVoucher {
    PortalVoucher {
        id: id(id_s),
        code: code.to_string(),
        description: String::new(),
        max_clients: 1,
        session_timeout_secs: None,
        expires_at: None,
        enabled: true,
    }
}

fn valid_config() -> CaptivePortalConfig {
    CaptivePortalConfig {
        enabled: true,
        interfaces: vec!["em1".to_string(), "em2".to_string()],
        portal_port: 8088,
        redirect_url: Some("https://portal.example.test/".to_string()),
        auth_mode: PortalAuthMode::ClickThrough,
        password_hash: None,
        title: "Guest WiFi".to_string(),
        welcome_text: "Welcome!".to_string(),
        session_timeout_secs: 3600,
        idle_timeout_secs: 600,
        allowed_hosts: vec!["192.0.2.10".to_string(), "2001:db8::10".to_string()],
        vouchers: vec![voucher("v1", "ABCD-1234"), voucher("v2", "guest-2026")],
        bypass_entries: Vec::new(),
        auth_methods: Vec::new(),
        ldap: None,
        active_directory: None,
        radius: None,
        template: PortalTemplateConfig::default(),
    }
}

fn ldap_fixture() -> LdapConfig {
    LdapConfig {
        enabled: true,
        url: "ldaps://ldap.example.test:636".to_string(),
        bind_dn: Some("cn=service,dc=example,dc=test".to_string()),
        bind_password: Some("Ldap-Bind-Secret".to_string()),
        base_dn: "ou=people,dc=example,dc=test".to_string(),
        user_filter: "(uid={username})".to_string(),
        group_attribute: "memberOf".to_string(),
        timeout_secs: 5,
        tls_ca_path: None,
        verify_tls: true,
        description: "directory".to_string(),
    }
}

fn ad_fixture() -> LdapConfig {
    LdapConfig {
        enabled: true,
        url: "ldaps://dc1.example.test:636".to_string(),
        bind_dn: Some("CN=svc-portal,DC=example,DC=test".to_string()),
        bind_password: Some("Ad-Bind-Secret".to_string()),
        base_dn: "DC=example,DC=test".to_string(),
        user_filter: "(sAMAccountName={username})".to_string(),
        group_attribute: "memberOf".to_string(),
        timeout_secs: 5,
        tls_ca_path: None,
        verify_tls: true,
        description: "domain".to_string(),
    }
}

fn radius_fixture() -> RadiusConfig {
    RadiusConfig {
        enabled: true,
        server: "192.0.2.10".to_string(),
        port: 1812,
        secret: "Radius-Shared-Secret".to_string(),
        nas_identifier: Some("opnrs-portal".to_string()),
        timeout_secs: 5,
        retries: 1,
        group_attribute: Some(25),
        accounting_enabled: false,
        accounting_port: 1813,
        description: "radius".to_string(),
    }
}

#[test]
fn debug_redacts_password_hash_voucher_codes_and_backend_secrets() {
    let mut cfg = valid_config();
    cfg.password_hash = Some("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$secret-hash".to_string());
    cfg.ldap = Some(ldap_fixture());
    cfg.active_directory = Some(ad_fixture());
    cfg.radius = Some(radius_fixture());
    let rendered = format!("{cfg:?}");
    for secret in [
        "secret-hash",
        "ABCD-1234",
        "guest-2026",
        "Ldap-Bind-Secret",
        "Ad-Bind-Secret",
        "Radius-Shared-Secret",
    ] {
        assert!(!rendered.contains(secret), "Debug leaked {secret}");
    }
    assert!(rendered.contains("<redacted>"));
    let voucher = format!("{:?}", cfg.vouchers[0]);
    assert!(!voucher.contains("ABCD-1234"));
    assert!(voucher.contains("<redacted>"));
}

fn codes(cfg: &CaptivePortalConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|issue| issue.severity == Severity::Error)
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect()
}

fn has(cfg: &CaptivePortalConfig, path: &str, code: &str) -> bool {
    codes(cfg).iter().any(|(p, c)| p == path && c == code)
}

#[test]
fn defaults_partial_toml_and_roundtrip() {
    let cfg = CaptivePortalConfig::default();
    assert!(!cfg.enabled);
    assert!(cfg.interfaces.is_empty());
    assert_eq!(cfg.portal_port, 8088);
    assert_eq!(cfg.redirect_url, None);
    assert_eq!(cfg.auth_mode, PortalAuthMode::ClickThrough);
    assert_eq!(cfg.password_hash, None);
    assert_eq!(cfg.title, "Captive Portal");
    assert_eq!(cfg.welcome_text, "");
    assert_eq!(cfg.session_timeout_secs, 3600);
    assert_eq!(cfg.idle_timeout_secs, 600);
    assert!(cfg.allowed_hosts.is_empty());
    assert!(cfg.vouchers.is_empty());
    assert!(cfg.validate().is_valid());
    assert_eq!(cfg, toml::from_str::<CaptivePortalConfig>("").unwrap());
    assert_eq!(CAPTIVE_TABLE, "opnrs_cp_authed");

    let parsed: CaptivePortalConfig = toml::from_str(
        r#"
[[vouchers]]
id = "v1"
code = "WIFI-2026"
"#,
    )
    .unwrap();
    assert_eq!(parsed.vouchers[0].max_clients, 1);
    assert_eq!(parsed.vouchers[0].description, "");
    assert_eq!(parsed.vouchers[0].session_timeout_secs, None);
    assert_eq!(parsed.vouchers[0].expires_at, None);
    assert!(parsed.vouchers[0].enabled);

    let cfg = valid_config();
    let text = toml::to_string(&cfg).unwrap();
    let back: CaptivePortalConfig = toml::from_str(&text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: CaptivePortalConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate());
}

#[test]
fn auth_mode_validation() {
    let mut cfg = valid_config();
    cfg.auth_mode = PortalAuthMode::Password;
    assert!(has(&cfg, "password_hash", "password_hash_required"));
    cfg.password_hash = Some("plaintext".to_string());
    assert!(has(&cfg, "password_hash", "invalid_password_hash"));
    cfg.password_hash = Some("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$hash".to_string());
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.auth_mode = PortalAuthMode::Voucher;
    assert!(cfg.validate().is_valid());
    for voucher in &mut cfg.vouchers {
        voucher.enabled = false;
    }
    assert!(has(&cfg, "vouchers", "vouchers_required"));
    cfg.vouchers[0].enabled = true;
    assert!(cfg.validate().is_valid());

    assert_eq!(
        serde_json::to_string(&PortalAuthMode::ClickThrough).unwrap(),
        "\"click_through\""
    );
    assert_eq!(
        serde_json::from_str::<PortalAuthMode>("\"clickthrough\"").unwrap(),
        PortalAuthMode::ClickThrough
    );
    assert_eq!(
        serde_json::to_string(&PortalAuthMode::Voucher).unwrap(),
        "\"voucher\""
    );
    assert_eq!(
        serde_json::to_string(&PortalAuthMode::LocalUsers).unwrap(),
        "\"local_users\""
    );
    assert_eq!(
        serde_json::to_string(&PortalAuthMode::ActiveDirectory).unwrap(),
        "\"active_directory\""
    );
    assert_eq!(
        serde_json::from_str::<PortalAuthMode>("\"local\"").unwrap(),
        PortalAuthMode::LocalUsers
    );
    assert_eq!(
        serde_json::from_str::<PortalAuthMode>("\"ad\"").unwrap(),
        PortalAuthMode::ActiveDirectory
    );
    assert_eq!(
        serde_json::from_str::<PortalAuthMode>("\"activedirectory\"").unwrap(),
        PortalAuthMode::ActiveDirectory
    );
    assert_eq!(
        serde_json::from_str::<PortalAuthMode>("\"ldap\"").unwrap(),
        PortalAuthMode::Ldap
    );
    assert_eq!(
        serde_json::from_str::<PortalAuthMode>("\"radius\"").unwrap(),
        PortalAuthMode::Radius
    );
    assert_eq!(
        PortalAuthMode::parse("click-through"),
        Some(PortalAuthMode::ClickThrough)
    );
    assert_eq!(
        PortalAuthMode::parse("local"),
        Some(PortalAuthMode::LocalUsers)
    );
    assert_eq!(
        PortalAuthMode::parse("AD"),
        Some(PortalAuthMode::ActiveDirectory)
    );
    assert_eq!(PortalAuthMode::parse("sso"), None);
}

#[test]
fn effective_methods_and_multi_method_validation() {
    let mut cfg = valid_config();
    assert_eq!(
        cfg.effective_auth_methods(),
        vec![PortalAuthMode::ClickThrough]
    );
    cfg.auth_mode = PortalAuthMode::Password;
    assert_eq!(cfg.effective_auth_methods(), vec![PortalAuthMode::Password]);
    cfg.auth_methods = vec![PortalAuthMode::ClickThrough, PortalAuthMode::LocalUsers];
    assert_eq!(
        cfg.effective_auth_methods(),
        vec![PortalAuthMode::ClickThrough, PortalAuthMode::LocalUsers]
    );
    // The legacy auth_mode is ignored once auth_methods is populated.
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    let mut cfg = valid_config();
    cfg.auth_methods = vec![PortalAuthMode::LocalUsers];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    let mut cfg = valid_config();
    cfg.auth_methods = vec![PortalAuthMode::LocalUsers, PortalAuthMode::LocalUsers];
    assert!(has(&cfg, "auth_methods[1]", "duplicate_auth_method"));

    // LDAP requires a configured, enabled backend.
    let mut cfg = valid_config();
    cfg.auth_methods = vec![PortalAuthMode::Ldap];
    assert!(has(&cfg, "ldap", "ldap_required"));
    let mut disabled = ldap_fixture();
    disabled.enabled = false;
    cfg.ldap = Some(disabled);
    assert!(has(&cfg, "ldap.enabled", "ldap_disabled"));
    let mut empty_url = ldap_fixture();
    empty_url.url = String::new();
    cfg.ldap = Some(empty_url);
    assert!(has(&cfg, "ldap.url", "ldap_url_required"));
    cfg.ldap = Some(ldap_fixture());
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    // Active Directory requires an ldaps:// backend with sAMAccountName defaults.
    let mut cfg = valid_config();
    cfg.auth_methods = vec![PortalAuthMode::ActiveDirectory];
    assert!(has(&cfg, "active_directory", "active_directory_required"));
    let mut plain = ad_fixture();
    plain.url = "ldap://dc1.example.test:389".to_string();
    cfg.active_directory = Some(plain);
    assert!(has(&cfg, "active_directory.url", "ldaps_required"));
    cfg.active_directory = Some(ad_fixture());
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    // RADIUS requires server/secret and an enabled backend.
    let mut cfg = valid_config();
    cfg.auth_methods = vec![PortalAuthMode::Radius];
    assert!(has(&cfg, "radius", "radius_required"));
    let mut disabled = radius_fixture();
    disabled.enabled = false;
    cfg.radius = Some(disabled);
    assert!(has(&cfg, "radius.enabled", "radius_disabled"));
    let mut missing_server = radius_fixture();
    missing_server.server = String::new();
    cfg.radius = Some(missing_server);
    assert!(has(&cfg, "radius.server", "radius_server_required"));
    cfg.radius = Some(radius_fixture());
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    // A multi-method portal validates every enabled method.
    let mut cfg = valid_config();
    cfg.auth_methods = vec![
        PortalAuthMode::ClickThrough,
        PortalAuthMode::Voucher,
        PortalAuthMode::LocalUsers,
    ];
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());
    cfg.vouchers.iter_mut().for_each(|v| v.enabled = false);
    assert!(has(&cfg, "vouchers", "vouchers_required"));
}

#[test]
fn template_and_asset_validation() {
    let tpl = PortalTemplateConfig::default();
    assert_eq!(tpl.layout, PortalLayout::Card);
    let mut cfg = valid_config();
    cfg.template = tpl.clone();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    let mut cfg = valid_config();
    cfg.template.accent_color = "blue".to_string();
    assert!(has(&cfg, "template.accent_color", "invalid_color"));
    cfg.template.accent_color = "#abc".to_string();
    cfg.template.background_color = "#12345".to_string();
    assert!(has(&cfg, "template.background_color", "invalid_color"));
    cfg.template.background_color = "#F1F5F9".to_string();
    assert!(cfg.validate().is_valid());

    for bad in [
        "javascript:alert(1)",
        "//evil.example/logo.png",
        "/static/logo.png\" onerror=\"x",
        "data:image/png;base64,AAAA",
        "/static/bad logo.png",
    ] {
        let mut cfg = valid_config();
        cfg.template.logo_url = Some(bad.to_string());
        assert!(
            has(&cfg, "template.logo_url", "invalid_logo_url"),
            "expected invalid_logo_url for {bad:?}"
        );
    }
    for good in [
        "https://cdn.example.test/logo.png",
        "http://192.0.2.1/logo.svg",
        "/static/logo.svg",
    ] {
        let mut cfg = valid_config();
        cfg.template.logo_url = Some(good.to_string());
        assert!(cfg.validate().is_valid(), "expected valid logo {good}");
    }

    for bad in [
        "<script>alert(1)</script>",
        "<SCRIPT src=x></script>",
        "<iframe src=\"https://evil.test\"></iframe>",
        "<object data=x></object>",
        "<embed src=x>",
        "<a href=\"javascript:alert(1)\">x</a>",
        "<img src=x onerror=alert(1)>",
        "<body onload=alert(1)>",
        "<div onmouseover=alert(1)>",
        "bad\u{0007}html",
    ] {
        let mut cfg = valid_config();
        cfg.template.header_html = bad.to_string();
        assert!(
            has(&cfg, "template.header_html", "invalid_header_html"),
            "expected invalid_header_html for {bad:?}"
        );
        cfg.template.header_html = String::new();
        cfg.template.footer_html = bad.to_string();
        assert!(
            has(&cfg, "template.footer_html", "invalid_footer_html"),
            "expected invalid_footer_html for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.template.header_html = "<h1>Welcome</h1>\n".to_string();
    cfg.template.footer_html = "<p>Support: help@example.test</p>".to_string();
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    let mut cfg = valid_config();
    cfg.template.custom_css = "body { color: red; }".to_string();
    assert!(cfg.validate().is_valid());
    cfg.template.custom_css = "</style><script>alert(1)</script>".to_string();
    assert!(has(&cfg, "template.custom_css", "invalid_css"));
    cfg.template.custom_css = "x".repeat(8193);
    assert!(has(&cfg, "template.custom_css", "invalid_css"));

    let mut cfg = valid_config();
    cfg.template.terms_text = "x".repeat(2049);
    assert!(has(&cfg, "template.terms_text", "invalid_terms_text"));
    cfg.template.terms_text = "Terms\nline2".to_string();
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.template.success_text = "x".repeat(513);
    assert!(has(&cfg, "template.success_text", "invalid_success_text"));
    cfg.template.logged_out_text = "x".repeat(513);
    assert!(has(
        &cfg,
        "template.logged_out_text",
        "invalid_logged_out_text"
    ));
    cfg.template.success_text = String::new();
    cfg.template.logged_out_text = String::new();
    assert!(cfg.validate().is_valid());

    assert_eq!(
        serde_json::to_string(&PortalLayout::Split).unwrap(),
        "\"split\""
    );
    assert_eq!(PortalLayout::parse("banner"), Some(PortalLayout::Banner));
    assert_eq!(PortalLayout::parse("grid"), None);
    let roundtrip: PortalTemplateConfig =
        toml::from_str("layout = \"split\"\naccent_color = \"#112233\"\n").unwrap();
    assert_eq!(roundtrip.layout, PortalLayout::Split);
    assert_eq!(roundtrip.accent_color, "#112233");
    assert_eq!(roundtrip.background_color, "#f1f5f9");
    assert_eq!(roundtrip.success_text, "You are connected to the Internet.");
    assert_eq!(roundtrip.logged_out_text, "You have been signed out.");
}

#[test]
fn portal_secret_redaction_and_preservation() {
    let mut cfg = valid_config();
    cfg.password_hash = Some("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$hash".to_string());
    cfg.ldap = Some(ldap_fixture());
    cfg.active_directory = Some(ad_fixture());
    cfg.radius = Some(radius_fixture());
    let original = cfg.clone();

    let mut redacted = cfg.clone();
    redact_portal(&mut redacted);
    assert_eq!(redacted.password_hash.as_deref(), Some("[redacted]"));
    assert_eq!(redacted.vouchers[0].code, "[redacted]");
    assert_eq!(
        redacted.ldap.as_ref().unwrap().bind_password.as_deref(),
        Some("[redacted]")
    );
    assert_eq!(
        redacted
            .active_directory
            .as_ref()
            .unwrap()
            .bind_password
            .as_deref(),
        Some("[redacted]")
    );
    assert_eq!(redacted.radius.as_ref().unwrap().secret, "[redacted]");
    assert!(!format!("{:?}", redacted.ldap).contains("Ldap-Bind-Secret"));
    assert!(!format!("{:?}", redacted.radius).contains("Radius-Shared-Secret"));

    preserve_portal_secrets(&mut redacted, &original);
    assert_eq!(redacted, original);

    // Method helper delegates to the same functions.
    let mut via_method = original.clone();
    via_method.redact_secrets();
    assert_eq!(via_method.vouchers[0].code, "[redacted]");
    via_method.preserve_secrets(&original);
    assert_eq!(via_method, original);

    // Placeholders without a matching stored secret are cleared, never stored.
    let mut fresh = CaptivePortalConfig {
        password_hash: Some("[redacted]".to_string()),
        vouchers: vec![voucher("v9", "[redacted]")],
        ldap: Some(LdapConfig {
            bind_password: Some("[redacted]".to_string()),
            ..LdapConfig::default()
        }),
        radius: Some(RadiusConfig {
            secret: "[redacted]".to_string(),
            ..RadiusConfig::default()
        }),
        ..CaptivePortalConfig::default()
    };
    preserve_portal_secrets(&mut fresh, &CaptivePortalConfig::default());
    assert_eq!(fresh.password_hash, None);
    assert_eq!(fresh.vouchers[0].code, "");
    assert_eq!(fresh.ldap.unwrap().bind_password, None);
    assert_eq!(fresh.radius.unwrap().secret, "");
}

#[test]
fn new_config_fields_roundtrip_and_partial_defaults() {
    let mut cfg = valid_config();
    cfg.auth_methods = vec![
        PortalAuthMode::LocalUsers,
        PortalAuthMode::Ldap,
        PortalAuthMode::ActiveDirectory,
        PortalAuthMode::Radius,
    ];
    cfg.ldap = Some(ldap_fixture());
    cfg.active_directory = Some(ad_fixture());
    cfg.radius = Some(radius_fixture());
    cfg.template.layout = PortalLayout::Banner;
    cfg.template.logo_url = Some("/static/logo.svg".to_string());
    cfg.template.header_html = "<h1>Guest</h1>".to_string();
    cfg.template.custom_css = ".x { color: red; }".to_string();
    cfg.template.terms_text = "Acceptable use".to_string();
    let toml_text = toml::to_string(&cfg).unwrap();
    let back: CaptivePortalConfig = toml::from_str(&toml_text).unwrap();
    assert_eq!(back, cfg);
    let json = serde_json::to_string(&cfg).unwrap();
    let back: CaptivePortalConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    let parsed: CaptivePortalConfig = toml::from_str(
        r#"
auth_methods = ["local", "ldap"]
[template]
layout = "split"
"#,
    )
    .unwrap();
    assert_eq!(
        parsed.auth_methods,
        vec![PortalAuthMode::LocalUsers, PortalAuthMode::Ldap]
    );
    assert_eq!(parsed.template.layout, PortalLayout::Split);
}

#[test]
fn interface_port_url_and_text_validation() {
    let mut cfg = valid_config();
    cfg.interfaces.clear();
    assert!(has(&cfg, "interfaces", "interfaces_required"));
    cfg.enabled = false;
    assert!(cfg.validate().is_valid());

    for bad in ["", "EM1", "em-1", "em1.10", "0em1", "a234567890123456"] {
        let mut cfg = valid_config();
        cfg.interfaces = vec![bad.to_string()];
        assert!(
            has(&cfg, "interfaces[0]", "invalid_ifname"),
            "expected invalid_ifname for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.interfaces = vec!["em1".to_string(), "em1".to_string()];
    assert!(has(&cfg, "interfaces[1]", "duplicate_interface"));

    let mut cfg = valid_config();
    cfg.portal_port = 0;
    assert!(has(&cfg, "portal_port", "invalid_port"));
    cfg.portal_port = 1;
    assert!(cfg.validate().is_valid());

    for bad in [
        "ftp://portal.example.test",
        "portal.example.test",
        "javascript:alert(1)",
        "https://portal.example.test/bad path",
    ] {
        let mut cfg = valid_config();
        cfg.redirect_url = Some(bad.to_string());
        assert!(
            has(&cfg, "redirect_url", "invalid_url"),
            "expected invalid_url for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.redirect_url = None;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.title = String::new();
    assert!(has(&cfg, "title", "invalid_title"));
    cfg.title = "x".repeat(129);
    assert!(has(&cfg, "title", "invalid_title"));
    cfg.title = "bad\ntitle".to_string();
    assert!(has(&cfg, "title", "invalid_title"));
    cfg.title = "Guest".to_string();
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.welcome_text = "x".repeat(2049);
    assert!(has(&cfg, "welcome_text", "invalid_welcome_text"));
    cfg.welcome_text = "line1\nline2".to_string();
    assert!(cfg.validate().is_valid());

    for bad in [59u32, 604_801, 0] {
        let mut cfg = valid_config();
        cfg.session_timeout_secs = bad;
        assert!(has(&cfg, "session_timeout_secs", "invalid_session_timeout"));
    }
    for good in [60u32, 604_800] {
        let mut cfg = valid_config();
        cfg.session_timeout_secs = good;
        assert!(cfg.validate().is_valid());
    }
    for bad in [0u32, 604_801] {
        let mut cfg = valid_config();
        cfg.idle_timeout_secs = bad;
        assert!(has(&cfg, "idle_timeout_secs", "invalid_idle_timeout"));
    }
    let mut cfg = valid_config();
    cfg.idle_timeout_secs = 604_800;
    assert!(cfg.validate().is_valid());
}

#[test]
fn allowed_hosts_and_voucher_validation() {
    for bad in [
        "",
        "example.com",
        "10.0.0.0/24",
        "10.0.0.1:80",
        "not-an-ip",
        "10.0.0.1\n",
    ] {
        let mut cfg = valid_config();
        cfg.allowed_hosts = vec![bad.to_string()];
        assert!(
            has(&cfg, "allowed_hosts[0]", "invalid_host"),
            "expected invalid_host for {bad:?}"
        );
    }
    let mut cfg = valid_config();
    cfg.allowed_hosts = vec!["10.0.0.1".to_string(), "2001:db8::1".to_string()];
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.vouchers[1].id = cfg.vouchers[0].id.clone();
    assert!(has(&cfg, "vouchers[1].id", "duplicate_id"));

    let mut cfg = valid_config();
    cfg.vouchers[1].code = cfg.vouchers[0].code.clone();
    assert!(has(&cfg, "vouchers[1].code", "duplicate_code"));

    for bad in [
        "",
        "abc",
        "a".repeat(65).as_str(),
        "bad code",
        "bad_code",
        "code!",
        "a\nbcd",
    ] {
        let mut cfg = valid_config();
        cfg.vouchers[0].code = bad.to_string();
        assert!(
            has(&cfg, "vouchers[0].code", "invalid_code"),
            "expected invalid_code for {bad:?}"
        );
    }
    for good in ["abcd", "ABCD-1234", "a-b_c"] {
        let mut cfg = valid_config();
        cfg.vouchers[0].code = good.to_string();
        // a-b_c has underscore rejected; so only check allowed ones.
        if good == "a-b_c" {
            assert!(has(&cfg, "vouchers[0].code", "invalid_code"));
        } else {
            assert!(cfg.validate().is_valid(), "expected valid code {good}");
        }
    }

    let mut cfg = valid_config();
    cfg.vouchers[0].max_clients = 0;
    assert!(has(&cfg, "vouchers[0].max_clients", "invalid_max_clients"));
    cfg.vouchers[0].max_clients = 255;
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.vouchers[0].session_timeout_secs = Some(59);
    assert!(has(
        &cfg,
        "vouchers[0].session_timeout_secs",
        "invalid_session_timeout"
    ));
    cfg.vouchers[0].session_timeout_secs = Some(1800);
    assert!(cfg.validate().is_valid());

    let mut cfg = valid_config();
    cfg.vouchers[0].description = "x".repeat(129);
    assert!(has(&cfg, "vouchers[0].description", "invalid_description"));
}

#[test]
fn render_anchor_exact() {
    let cfg = valid_config();
    let expected = "\
# Managed by opnrs - do not edit
pass in quick on em1 proto { tcp udp } from any to any port 53
pass in quick on em1 proto udp from any to any port { 67 68 }
pass in quick on em1 proto tcp from any to any port 8088
pass in quick on em1 proto tcp from any to any port 80 rdr-to (em1) port 8088
pass in quick on em1 from 192.0.2.10 to any keep state
pass in quick on em1 from 2001:db8::10 to any keep state
pass in quick on em1 from <opnrs_cp_authed> to any keep state
block in quick on em1 all label \"opnrs-captive-portal\"
pass in quick on em2 proto { tcp udp } from any to any port 53
pass in quick on em2 proto udp from any to any port { 67 68 }
pass in quick on em2 proto tcp from any to any port 8088
pass in quick on em2 proto tcp from any to any port 80 rdr-to (em2) port 8088
pass in quick on em2 from 192.0.2.10 to any keep state
pass in quick on em2 from 2001:db8::10 to any keep state
pass in quick on em2 from <opnrs_cp_authed> to any keep state
block in quick on em2 all label \"opnrs-captive-portal\"
";
    assert_eq!(render_captive_portal_anchor(&cfg), expected);
    assert_eq!(cfg.render_pf_anchor(), expected);
}

#[test]
fn render_custom_port_no_allowed_hosts_and_empty() {
    let mut cfg = valid_config();
    cfg.portal_port = 12345;
    cfg.interfaces = vec!["vio0".to_string()];
    cfg.allowed_hosts.clear();
    let out = cfg.render();
    assert!(out.contains("pass in quick on vio0 proto tcp from any to any port 12345\n"));
    assert!(out.contains(
        "pass in quick on vio0 proto tcp from any to any port 80 rdr-to (vio0) port 12345\n"
    ));
    assert!(!out.contains("from 192.0.2.10"));
    assert!(out.contains("pass in quick on vio0 from <opnrs_cp_authed> to any keep state\n"));
    assert!(out.ends_with("block in quick on vio0 all label \"opnrs-captive-portal\"\n"));

    let empty = CaptivePortalConfig::default();
    assert_eq!(
        render_captive_portal_anchor(&empty),
        "# Managed by opnrs - do not edit\n"
    );
}
