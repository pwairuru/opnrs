#![allow(clippy::field_reassign_with_default)]
mod common;

use axum::http::{Method, StatusCode};
use common::{make_user, TestClient};
use opnrs_auth::{LdapConfig, RadiusConfig, Role};
use opnrs_config::Config;
use opnrs_core::Id;
use opnrs_services::captiveportal::{
    CaptivePortalConfig, PortalAuthMode, PortalLayout, PortalTemplateConfig, PortalVoucher,
};

fn portal_config(auth_mode: PortalAuthMode, hash: Option<String>) -> Config {
    let mut cfg = Config::default();
    cfg.network.interfaces.push(opnrs_net::Interface {
        name: "em0".into(),
        description: "LAN".into(),
        enabled: true,
        ipv4: opnrs_net::Ipv4Config::static_address("192.168.1.1".parse().unwrap(), 24),
        ipv6: opnrs_net::Ipv6Config::none(),
        mtu: None,
        rdomain: None,
        mpls: false,
    });
    let mut cp = CaptivePortalConfig::default();
    cp.enabled = true;
    cp.interfaces = vec!["em0".into()];
    cp.portal_port = 18088;
    cp.auth_mode = auth_mode;
    cp.password_hash = hash;
    cp.title = "Test Portal".into();
    cp.welcome_text = "Welcome".into();
    cp.session_timeout_secs = 600;
    cp.idle_timeout_secs = 120;
    cfg.captiveportal = cp;
    cfg
}

fn csrf_from_page(body: &str) -> String {
    let marker = "name=\"_csrf\" value=\"";
    let start = body.find(marker).unwrap() + marker.len();
    let end = body[start..].find('"').unwrap() + start;
    body[start..end].to_string()
}

#[tokio::test]
async fn clickthrough_portal_authorizes_and_logs_out() {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let mut cfg = portal_config(PortalAuthMode::ClickThrough, None);
    cfg.users.push(make_user(
        &hasher,
        "admin",
        "Admin-Password-2026",
        Role::Admin,
    ));
    let t = TestClient::from_config(cfg, hasher);
    // The portal is not mounted on the main admin/router listener.
    let main = t.get("/portal", &[]).await;
    assert_eq!(main.status, StatusCode::NOT_FOUND);
    let page = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.50:50000",
        )
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("Test Portal"));
    assert!(page.body.contains("Connect to the Internet"));
    assert!(page.body.contains("/portal/theme.css"));
    let csp = page.header("content-security-policy").unwrap_or_default();
    assert!(csp.contains("style-src 'self'"), "{csp}");
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert_eq!(page.header("cache-control").as_deref(), Some("no-store"));
    let theme = t
        .request_with_peer(
            Method::GET,
            "/portal/theme.css",
            None,
            None,
            &[],
            "192.168.1.50:50000",
        )
        .await;
    assert_eq!(theme.status, StatusCode::OK, "{}", theme.body);
    assert_eq!(
        theme.header("content-type").as_deref(),
        Some("text/css; charset=utf-8")
    );
    assert!(theme.body.contains("--portal-accent: #2563eb;"));
    assert!(theme.body.contains("--portal-bg: #f1f5f9;"));
    let main_theme = t.get("/portal/theme.css", &[]).await;
    assert_eq!(main_theme.status, StatusCode::NOT_FOUND);
    let csrf_cookie = page
        .cookie_value("opnrs_portal_csrf")
        .expect("portal csrf cookie");
    let csrf = csrf_from_page(&page.body);
    assert!(!csrf.is_empty());
    t.mock.push_stdout("");
    let body = format!("_csrf={csrf}");
    let auth = t
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some(body),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={csrf_cookie}"))],
            "192.168.1.50:50000",
        )
        .await;
    assert_eq!(auth.status, StatusCode::OK, "{}", auth.body);
    assert!(auth.body.contains("Connected as click-through"));
    assert_eq!(t.state.portal.len(), 1);
    let call = t
        .mock
        .calls()
        .into_iter()
        .find(|c| c.program == "pfctl")
        .unwrap();
    assert_eq!(
        call.args,
        vec!["-t", "opnrs_cp_authed", "-T", "add", "192.168.1.50"]
    );
    // Logout requires CSRF; a cross-site request leaves the session intact.
    let bad_logout = t
        .request_with_peer(
            Method::POST,
            "/portal/logout",
            Some(String::new()),
            Some("application/x-www-form-urlencoded"),
            &[],
            "192.168.1.50:50000",
        )
        .await;
    assert_eq!(bad_logout.status, StatusCode::BAD_REQUEST);
    assert_eq!(t.state.portal.len(), 1);

    // Logout removes authorization and pf table entry.
    t.mock.push_stdout("");
    let out = t
        .request_with_peer(
            Method::POST,
            "/portal/logout",
            Some(format!("_csrf={csrf}")),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={csrf_cookie}"))],
            "192.168.1.50:50000",
        )
        .await;
    assert_eq!(out.status, StatusCode::OK);
    assert_eq!(t.state.portal.len(), 0);
    let calls = t.mock.calls();
    let last = calls.iter().rev().find(|c| c.program == "pfctl").unwrap();
    assert_eq!(
        last.args,
        vec!["-t", "opnrs_cp_authed", "-T", "delete", "192.168.1.50"]
    );

    // Disabling the captive portal plugin hides the listener routes entirely.
    t.state
        .mutate_config("admin", "plugin.disable", "captiveportal", None, |cfg| {
            cfg.plugins.enabled.retain(|p| p != "captiveportal");
            Ok(())
        })
        .unwrap();
    t.state.apply_config("admin", false, None).unwrap();
    let disabled = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.50:50000",
        )
        .await;
    assert_eq!(disabled.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn voucher_portal_enforces_limits_and_expiry() {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let mut cfg = portal_config(PortalAuthMode::Voucher, None);
    cfg.captiveportal.vouchers.push(PortalVoucher {
        id: Id::parse("v1").unwrap(),
        code: "WIFI-2026".into(),
        description: "guest".into(),
        max_clients: 1,
        session_timeout_secs: Some(600),
        expires_at: Some(opnrs_auth::Clock::now_unix(&opnrs_auth::SystemClock) + 3600),
        enabled: true,
    });
    let t = TestClient::from_config(cfg, hasher);
    let page = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.60:50000",
        )
        .await;
    let cookie = page.cookie_value("opnrs_portal_csrf").unwrap();
    let csrf = csrf_from_page(&page.body);
    t.mock.push_stdout("");
    let ok = t
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some(format!("_csrf={csrf}&voucher=WIFI-2026")),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={cookie}"))],
            "192.168.1.60:50000",
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert!(ok.body.contains("Connected as voucher:v1"));
    assert_eq!(
        t.state
            .portal
            .voucher_count("WIFI-2026", opnrs_auth::Clock::now_unix(t.clock.as_ref())),
        1
    );
    assert_eq!(
        t.state.portal.list()[0].expires_at - t.state.portal.list()[0].started_at,
        600
    );

    // Second client cannot reuse exhausted voucher.
    let page2 = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.61:50000",
        )
        .await;
    let cookie2 = page2.cookie_value("opnrs_portal_csrf").unwrap();
    let csrf2 = csrf_from_page(&page2.body);
    let denied = t
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some(format!("_csrf={csrf2}&voucher=WIFI-2026")),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={cookie2}"))],
            "192.168.1.61:50000",
        )
        .await;
    assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
    assert!(denied.body.contains("Invalid or exhausted voucher"));

    // Expired sessions are removed from memory and the pf table even when the
    // client only reloads the portal page (without waiting for the periodic sweep).
    t.clock.advance(700);
    t.mock.push_stdout("");
    let expired_page = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.60:50000",
        )
        .await;
    assert_eq!(expired_page.status, StatusCode::OK, "{}", expired_page.body);
    assert!(t.state.portal.is_empty());
    let delete = t
        .mock
        .calls()
        .into_iter()
        .rev()
        .find(|c| c.program == "pfctl")
        .unwrap();
    assert_eq!(
        delete.args,
        vec!["-t", "opnrs_cp_authed", "-T", "delete", "192.168.1.60"]
    );
}

#[tokio::test]
async fn password_portal_verifies_hash_and_rejects_bad_csrf() {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let hash = hasher.hash("Portal-Password-2026").unwrap();
    let cfg = portal_config(PortalAuthMode::Password, Some(hash));
    let t = TestClient::from_config(cfg, hasher);
    let resp = t
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some("_csrf=bad&password=x".into()),
            Some("application/x-www-form-urlencoded"),
            &[],
            "192.168.1.70:50000",
        )
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);
    assert_eq!(t.state.portal.len(), 0);

    let page = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.70:50000",
        )
        .await;
    let cookie = page.cookie_value("opnrs_portal_csrf").unwrap();
    let csrf = csrf_from_page(&page.body);
    let wrong = t
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some(format!("_csrf={csrf}&password=wrong")),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={cookie}"))],
            "192.168.1.70:50000",
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    t.mock.push_stdout("");
    let page = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.70:50000",
        )
        .await;
    let cookie = page.cookie_value("opnrs_portal_csrf").unwrap();
    let csrf = csrf_from_page(&page.body);
    let good = t
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some(format!("_csrf={csrf}&password=Portal-Password-2026")),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={cookie}"))],
            "192.168.1.70:50000",
        )
        .await;
    assert_eq!(good.status, StatusCode::OK, "{}", good.body);
    assert!(good.body.contains("Connected as password"));
}

#[tokio::test]
async fn local_user_portal_authenticates_case_insensitively() {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let mut cfg = portal_config(PortalAuthMode::LocalUsers, None);
    cfg.captiveportal.auth_methods = vec![PortalAuthMode::LocalUsers];
    cfg.users.push(make_user(
        &hasher,
        "admin",
        "Admin-Password-2026",
        Role::Admin,
    ));
    cfg.users.push(make_user(
        &hasher,
        "portaluser",
        "Portal-User-Password-2026",
        Role::Viewer,
    ));
    let t = TestClient::from_config(cfg, hasher);
    let page = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.80:50000",
        )
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("name=\"method\" value=\"local_users\""));
    assert!(page.body.contains("name=\"username\""));
    let cookie = page.cookie_value("opnrs_portal_csrf").unwrap();
    let csrf = csrf_from_page(&page.body);

    let wrong = t
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some(format!(
                "_csrf={csrf}&method=local_users&username=portaluser&password=wrong"
            )),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={cookie}"))],
            "192.168.1.80:50000",
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(wrong.body.contains("Invalid username or password"));

    let page = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.80:50000",
        )
        .await;
    let cookie = page.cookie_value("opnrs_portal_csrf").unwrap();
    let csrf = csrf_from_page(&page.body);
    t.mock.push_stdout("");
    let ok = t
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some(format!(
                "_csrf={csrf}&method=local_users&username=PortalUser&password=Portal-User-Password-2026"
            )),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={cookie}"))],
            "192.168.1.80:50000",
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert!(ok.body.contains("Connected as portaluser"));
    assert_eq!(t.state.portal.list()[0].identity, "portaluser");

    // Disabled local users cannot authenticate.
    let mut disabled_cfg = portal_config(PortalAuthMode::LocalUsers, None);
    disabled_cfg.captiveportal.auth_methods = vec![PortalAuthMode::LocalUsers];
    disabled_cfg.users.push(make_user(
        &t.hasher,
        "admin",
        "Admin-Password-2026",
        Role::Admin,
    ));
    let mut user = make_user(
        &t.hasher,
        "disableduser",
        "Disabled-Password-2026",
        Role::Viewer,
    );
    user.disabled = true;
    disabled_cfg.users.push(user);
    let t2 = TestClient::from_config(disabled_cfg, t.hasher.clone());
    let page = t2
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.81:50000",
        )
        .await;
    let cookie = page.cookie_value("opnrs_portal_csrf").unwrap();
    let csrf = csrf_from_page(&page.body);
    let denied = t2
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some(format!(
                "_csrf={csrf}&method=local_users&username=disableduser&password=Disabled-Password-2026"
            )),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={cookie}"))],
            "192.168.1.81:50000",
        )
        .await;
    assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn portal_renders_multiple_methods_and_custom_template() {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let hash = hasher.hash("Portal-Password-2026").unwrap();
    let mut cfg = portal_config(PortalAuthMode::ClickThrough, Some(hash));
    cfg.captiveportal.auth_methods = vec![
        PortalAuthMode::ClickThrough,
        PortalAuthMode::Password,
        PortalAuthMode::Voucher,
        PortalAuthMode::LocalUsers,
    ];
    cfg.captiveportal.vouchers.push(PortalVoucher {
        id: Id::parse("v-multi").unwrap(),
        code: "MULTI-2026".into(),
        description: "multi".into(),
        max_clients: 2,
        session_timeout_secs: None,
        expires_at: None,
        enabled: true,
    });
    cfg.captiveportal.template = PortalTemplateConfig {
        layout: PortalLayout::Banner,
        accent_color: "#123abc".into(),
        background_color: "#ffffff".into(),
        logo_url: Some("/static/custom-logo.png".into()),
        header_html: "<h1>Custom Header</h1>".into(),
        footer_html: "<p>Custom Footer</p>".into(),
        custom_css: ".custom-portal { color: #123456; }".into(),
        terms_text: "Terms of Service".into(),
        success_text: "Welcome aboard!".into(),
        logged_out_text: "Signed out now.".into(),
    };
    let t = TestClient::from_config(cfg, hasher);
    let page = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.90:50000",
        )
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("portal-layout-banner"));
    assert!(page.body.contains("/portal/theme.css"));
    assert!(!page.body.contains("<style"));
    assert!(page.body.contains("/static/custom-logo.png"));
    assert!(!page.body.contains("<h1>Custom Header</h1>"));
    assert!(page.body.contains("&lt;h1&gt;Custom Header&lt;/h1&gt;"));
    assert!(!page.body.contains("<p>Custom Footer</p>"));
    assert!(page.body.contains("&lt;p&gt;Custom Footer&lt;/p&gt;"));
    let theme = t
        .request_with_peer(
            Method::GET,
            "/portal/theme.css",
            None,
            None,
            &[],
            "192.168.1.90:50000",
        )
        .await;
    assert_eq!(theme.status, StatusCode::OK, "{}", theme.body);
    assert!(theme.body.contains("--portal-accent: #123abc"));
    assert!(theme.body.contains("--portal-bg: #ffffff"));
    assert!(theme.body.contains(".custom-portal { color: #123456; }"));
    assert!(page.body.contains("Terms of Service"));
    assert!(page.body.contains("Connect to the Internet"));
    assert!(page.body.contains("name=\"method\" value=\"password\""));
    assert!(page.body.contains("name=\"method\" value=\"voucher\""));
    assert!(page.body.contains("name=\"method\" value=\"local_users\""));

    // Method must be enabled.
    let cookie = page.cookie_value("opnrs_portal_csrf").unwrap();
    let csrf = csrf_from_page(&page.body);
    let denied = t
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some(format!("_csrf={csrf}&method=ldap&username=x&password=y")),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={cookie}"))],
            "192.168.1.90:50000",
        )
        .await;
    assert_eq!(denied.status, StatusCode::BAD_REQUEST);

    // Explicit voucher method still works alongside other methods.
    let page = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.91:50000",
        )
        .await;
    let cookie = page.cookie_value("opnrs_portal_csrf").unwrap();
    let csrf = csrf_from_page(&page.body);
    t.mock.push_stdout("");
    let ok = t
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some(format!("_csrf={csrf}&method=voucher&voucher=MULTI-2026")),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={cookie}"))],
            "192.168.1.91:50000",
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert!(ok.body.contains("Connected as voucher:v-multi"));
    assert!(ok.body.contains("Welcome aboard!"));

    let logout = t
        .request_with_peer(
            Method::POST,
            "/portal/logout",
            Some(format!("_csrf={csrf}")),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={cookie}"))],
            "192.168.1.91:50000",
        )
        .await;
    assert_eq!(logout.status, StatusCode::OK);
    assert!(logout.body.contains("Signed out now."));
}

#[tokio::test]
async fn portal_api_redacts_and_preserves_backend_secrets() {
    let t = TestClient::new();
    let admin = t.create_token("admin").await;
    let auth = format!("Bearer {admin}");
    let mut cp = CaptivePortalConfig::default();
    cp.portal_port = 18088;
    cp.auth_methods = vec![
        PortalAuthMode::LocalUsers,
        PortalAuthMode::Ldap,
        PortalAuthMode::ActiveDirectory,
        PortalAuthMode::Radius,
    ];
    cp.auth_mode = cp.auth_methods[0];
    cp.password_hash = Some(t.hasher.hash("Portal-Password-2026").unwrap());
    cp.vouchers.push(PortalVoucher {
        id: Id::parse("v1").unwrap(),
        code: "WIFI-2026".into(),
        description: "guest".into(),
        max_clients: 2,
        session_timeout_secs: Some(600),
        expires_at: None,
        enabled: true,
    });
    cp.ldap = Some(LdapConfig {
        enabled: true,
        url: "ldaps://ldap.example.test:636".into(),
        bind_dn: Some("cn=service,dc=example,dc=test".into()),
        bind_password: Some("Ldap-Bind-Secret".into()),
        base_dn: "ou=people,dc=example,dc=test".into(),
        user_filter: "(uid={username})".into(),
        group_attribute: "memberOf".into(),
        timeout_secs: 5,
        tls_ca_path: None,
        verify_tls: true,
        description: String::new(),
    });
    cp.active_directory = Some(LdapConfig {
        enabled: true,
        url: "ldaps://dc1.example.test:636".into(),
        bind_dn: Some("CN=svc-portal,DC=example,DC=test".into()),
        bind_password: Some("Ad-Bind-Secret".into()),
        base_dn: "DC=example,DC=test".into(),
        user_filter: "(sAMAccountName={username})".into(),
        group_attribute: "memberOf".into(),
        timeout_secs: 5,
        tls_ca_path: None,
        verify_tls: true,
        description: String::new(),
    });
    cp.radius = Some(RadiusConfig {
        enabled: true,
        server: "192.0.2.10".into(),
        secret: "Radius-Shared-Secret".into(),
        nas_identifier: Some("opnrs-portal".into()),
        ..RadiusConfig::default()
    });
    let original_hash = cp.password_hash.clone().unwrap();
    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/captiveportal",
            Some(serde_json::to_value(&cp).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    for secret in [
        "Ldap-Bind-Secret",
        "Ad-Bind-Secret",
        "Radius-Shared-Secret",
        "WIFI-2026",
        original_hash.as_str(),
    ] {
        assert!(!put.body.contains(secret), "leaked {secret}: {}", put.body);
    }
    assert_eq!(put.json()["data"]["ldap"]["bind_password"], "[redacted]");
    assert_eq!(
        put.json()["data"]["active_directory"]["bind_password"],
        "[redacted]"
    );
    assert_eq!(put.json()["data"]["radius"]["secret"], "[redacted]");
    assert_eq!(put.json()["data"]["vouchers"][0]["code"], "[redacted]");
    assert_eq!(put.json()["data"]["auth_mode"], "local_users");

    let stored = t.state.config().captiveportal;
    assert_eq!(
        stored.ldap.as_ref().unwrap().bind_password.as_deref(),
        Some("Ldap-Bind-Secret")
    );
    assert_eq!(
        stored
            .active_directory
            .as_ref()
            .unwrap()
            .bind_password
            .as_deref(),
        Some("Ad-Bind-Secret")
    );
    assert_eq!(
        stored.radius.as_ref().unwrap().secret,
        "Radius-Shared-Secret"
    );

    let get = t
        .get("/api/v1/captiveportal", &[("authorization", &auth)])
        .await;
    assert_eq!(get.status, StatusCode::OK);
    assert!(!get.body.contains("Ldap-Bind-Secret"));
    assert!(!get.body.contains("Radius-Shared-Secret"));
    assert_eq!(get.json()["data"]["password_hash"], "[redacted]");

    // Round-trip the redacted GET payload: secrets must be restored from the
    // stored config instead of persisting [redacted] placeholders.
    let mut redacted: CaptivePortalConfig =
        serde_json::from_value(get.json()["data"].clone()).unwrap();
    redacted.title = "Updated Portal".into();
    let put2 = t
        .json_req(
            Method::PUT,
            "/api/v1/captiveportal",
            Some(serde_json::to_value(&redacted).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(put2.status, StatusCode::OK, "{}", put2.body);
    let stored = t.state.config().captiveportal;
    assert_eq!(stored.title, "Updated Portal");
    assert_eq!(
        stored.password_hash.as_deref(),
        Some(original_hash.as_str())
    );
    assert_eq!(stored.vouchers[0].code, "WIFI-2026");
    assert_eq!(
        stored.ldap.as_ref().unwrap().bind_password.as_deref(),
        Some("Ldap-Bind-Secret")
    );
    assert_eq!(
        stored
            .active_directory
            .as_ref()
            .unwrap()
            .bind_password
            .as_deref(),
        Some("Ad-Bind-Secret")
    );
    assert_eq!(
        stored.radius.as_ref().unwrap().secret,
        "Radius-Shared-Secret"
    );
}

#[tokio::test]
async fn portal_ui_settings_save_methods_backends_template_and_keep_secrets() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", common::ADMIN_PASSWORD).await;
    let csrf = t.ui_csrf(&cookie).await;
    let form = [
        ("_csrf", csrf.as_str()),
        ("interfaces", "em0"),
        ("portal_port", "18088"),
        ("redirect_url", ""),
        ("auth_mode", "click_through"),
        ("auth_methods", "click_through"),
        ("auth_methods", "local_users"),
        ("auth_methods", "ldap"),
        ("auth_methods", "active_directory"),
        ("auth_methods", "radius"),
        ("password", ""),
        ("title", "UI Portal"),
        ("welcome_text", "Hello"),
        ("session_timeout_secs", "600"),
        ("idle_timeout_secs", "120"),
        ("allowed_hosts", ""),
        ("ldap_url", "ldaps://ldap.example.test:636"),
        ("ldap_bind_dn", "cn=svc,dc=example,dc=test"),
        ("ldap_bind_password", "Ui-Ldap-Secret"),
        ("ldap_base_dn", "ou=people,dc=example,dc=test"),
        ("ldap_user_filter", "(uid={username})"),
        ("ldap_group_attribute", "memberOf"),
        ("ldap_timeout_secs", "5"),
        ("ldap_tls_ca_path", ""),
        ("ldap_verify_tls", "1"),
        ("ldap_description", "ui ldap"),
        ("ad_url", "ldaps://dc1.example.test:636"),
        ("ad_bind_dn", "CN=svc,DC=example,DC=test"),
        ("ad_bind_password", "Ui-Ad-Secret"),
        ("ad_base_dn", "DC=example,DC=test"),
        ("ad_user_filter", "(sAMAccountName={username})"),
        ("ad_group_attribute", "memberOf"),
        ("ad_timeout_secs", "5"),
        ("ad_tls_ca_path", ""),
        ("ad_verify_tls", "1"),
        ("ad_description", "ui ad"),
        ("radius_server", "192.0.2.20"),
        ("radius_port", "1812"),
        ("radius_secret", "Ui-Radius-Secret"),
        ("radius_nas_identifier", "ui-nas"),
        ("radius_timeout_secs", "5"),
        ("radius_retries", "1"),
        ("radius_group_attribute", "25"),
        ("radius_accounting_port", "1813"),
        ("radius_description", "ui radius"),
        ("layout", "split"),
        ("accent_color", "#112233"),
        ("background_color", "#f8fafc"),
        ("logo_url", "/static/logo.svg"),
        ("header_html", "<h1>UI Header</h1>"),
        ("footer_html", "<p>UI Footer</p>"),
        ("custom_css", ".x { color: red; }"),
        ("terms_text", "UI Terms"),
        ("success_text", "Connected OK"),
        ("logged_out_text", "Logged out OK"),
    ];
    let saved = t
        .post_form("/services/captiveportal/settings", Some(&cookie), &form)
        .await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER, "{}", saved.body);
    let cp = t.state.config().captiveportal;
    assert_eq!(
        cp.auth_methods,
        vec![
            PortalAuthMode::ClickThrough,
            PortalAuthMode::LocalUsers,
            PortalAuthMode::Ldap,
            PortalAuthMode::ActiveDirectory,
            PortalAuthMode::Radius,
        ]
    );
    assert_eq!(cp.auth_mode, PortalAuthMode::ClickThrough);
    let ldap = cp.ldap.as_ref().expect("ldap config");
    assert!(ldap.enabled);
    assert_eq!(ldap.url, "ldaps://ldap.example.test:636");
    assert_eq!(ldap.bind_password.as_deref(), Some("Ui-Ldap-Secret"));
    assert_eq!(ldap.description, "ui ldap");
    let ad = cp.active_directory.as_ref().expect("ad config");
    assert!(ad.enabled);
    assert_eq!(ad.user_filter, "(sAMAccountName={username})");
    assert_eq!(ad.bind_password.as_deref(), Some("Ui-Ad-Secret"));
    let radius = cp.radius.as_ref().expect("radius config");
    assert!(radius.enabled);
    assert_eq!(radius.secret, "Ui-Radius-Secret");
    assert_eq!(radius.server, "192.0.2.20");
    assert_eq!(cp.template.layout, PortalLayout::Split);
    assert_eq!(cp.template.accent_color, "#112233");
    assert_eq!(cp.template.background_color, "#f8fafc");
    assert_eq!(cp.template.logo_url.as_deref(), Some("/static/logo.svg"));
    assert_eq!(cp.template.header_html, "<h1>UI Header</h1>");
    assert_eq!(cp.template.footer_html, "<p>UI Footer</p>");
    assert_eq!(cp.template.custom_css, ".x { color: red; }");
    assert_eq!(cp.template.terms_text, "UI Terms");
    assert_eq!(cp.template.success_text, "Connected OK");
    assert_eq!(cp.template.logged_out_text, "Logged out OK");

    let page = t
        .get("/services/captiveportal", &[("cookie", &cookie)])
        .await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains("Ui-Ldap-Secret"));
    assert!(!page.body.contains("Ui-Ad-Secret"));
    assert!(!page.body.contains("Ui-Radius-Secret"));
    assert!(page.body.contains("value=\"ldap\" checked"));
    assert!(page.body.contains("value=\"radius\" checked"));
    assert!(page.body.contains("/static/logo.svg"));

    // Re-saving with blank secret fields keeps the stored secrets.
    let form_keep: Vec<(&str, &str)> = form
        .iter()
        .map(|(key, value)| match *key {
            "ldap_bind_password" | "ad_bind_password" | "radius_secret" => (*key, ""),
            "title" => (*key, "UI Portal Two"),
            _ => (*key, *value),
        })
        .collect();
    let saved = t
        .post_form(
            "/services/captiveportal/settings",
            Some(&cookie),
            &form_keep,
        )
        .await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER, "{}", saved.body);
    let cp = t.state.config().captiveportal;
    assert_eq!(cp.title, "UI Portal Two");
    assert_eq!(
        cp.ldap.as_ref().unwrap().bind_password.as_deref(),
        Some("Ui-Ldap-Secret")
    );
    assert_eq!(
        cp.active_directory
            .as_ref()
            .unwrap()
            .bind_password
            .as_deref(),
        Some("Ui-Ad-Secret")
    );
    assert_eq!(cp.radius.as_ref().unwrap().secret, "Ui-Radius-Secret");

    // Removing a method disables its backend but keeps the configuration.
    let form_remove: Vec<(&str, &str)> = form_keep
        .iter()
        .filter(|(key, value)| !(*key == "auth_methods" && *value == "ldap"))
        .copied()
        .collect();
    let saved = t
        .post_form(
            "/services/captiveportal/settings",
            Some(&cookie),
            &form_remove,
        )
        .await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER, "{}", saved.body);
    let cp = t.state.config().captiveportal;
    assert!(!cp.auth_methods.contains(&PortalAuthMode::Ldap));
    assert!(!cp.ldap.as_ref().unwrap().enabled);
}

#[tokio::test]
async fn portal_api_rejects_script_injection_and_new_redacted_secrets() {
    let t = TestClient::new();
    let admin = t.create_token("admin").await;
    let auth = format!("Bearer {admin}");
    let mut cp = CaptivePortalConfig::default();
    cp.template.header_html = "<script>alert(1)</script>".into();
    let bad = t
        .json_req(
            Method::PUT,
            "/api/v1/captiveportal",
            Some(serde_json::to_value(&cp).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert!(!bad.status.is_success(), "unexpected success: {}", bad.body);
    assert_eq!(t.state.config().captiveportal.template.header_html, "");

    let mut cp = CaptivePortalConfig::default();
    cp.template.custom_css = "body {}</style><script>alert(1)</script>".into();
    let bad = t
        .json_req(
            Method::PUT,
            "/api/v1/captiveportal",
            Some(serde_json::to_value(&cp).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert!(!bad.status.is_success(), "unexpected success: {}", bad.body);
    assert_eq!(t.state.config().captiveportal.template.custom_css, "");

    let mut cp = CaptivePortalConfig::default();
    cp.ldap = Some(LdapConfig {
        enabled: true,
        url: "ldaps://ldap.example.test:636".into(),
        bind_dn: Some("cn=service,dc=example,dc=test".into()),
        bind_password: Some("[redacted]".into()),
        base_dn: "ou=people,dc=example,dc=test".into(),
        ..LdapConfig::default()
    });
    let bad = t
        .json_req(
            Method::PUT,
            "/api/v1/captiveportal",
            Some(serde_json::to_value(&cp).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{}", bad.body);
}

#[tokio::test]
async fn portal_cookie_is_usable_over_plain_http_when_admin_tls_is_enabled() {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let mut cfg = portal_config(PortalAuthMode::ClickThrough, None);
    cfg.web.listen = "0.0.0.0:8443".into();
    cfg.web.tls.cert_path = Some("/etc/ssl/opnrs/cert.pem".into());
    cfg.web.tls.key_path = Some("/etc/ssl/opnrs/key.pem".into());
    cfg.web.secure_cookies = true;
    let t = TestClient::from_config(cfg, hasher);
    let page = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.50:50000",
        )
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let cookie = page
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with("opnrs_portal_csrf="))
        .expect("portal csrf cookie");
    assert!(
        !cookie.contains("Secure"),
        "plain HTTP portal listener must not set Secure on its CSRF cookie: {cookie}"
    );
    let csrf_cookie = page.cookie_value("opnrs_portal_csrf").unwrap();
    let csrf = csrf_from_page(&page.body);
    t.mock.push_stdout("");
    let auth = t
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some(format!("_csrf={csrf}")),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={csrf_cookie}"))],
            "192.168.1.50:50000",
        )
        .await;
    assert_eq!(auth.status, StatusCode::OK, "{}", auth.body);
    assert!(auth.body.contains("Connected as click-through"));
}

#[tokio::test]
async fn expired_portal_pf_delete_failure_is_retried_until_success() {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let cfg = portal_config(PortalAuthMode::ClickThrough, None);
    let t = TestClient::from_config(cfg, hasher);
    let page = t
        .request_with_peer(
            Method::GET,
            "/portal",
            None,
            None,
            &[],
            "192.168.1.80:50000",
        )
        .await;
    let csrf_cookie = page.cookie_value("opnrs_portal_csrf").unwrap();
    let csrf = csrf_from_page(&page.body);
    t.mock.push_stdout("");
    let auth = t
        .request_with_peer(
            Method::POST,
            "/portal/auth",
            Some(format!("_csrf={csrf}")),
            Some("application/x-www-form-urlencoded"),
            &[("cookie", &format!("opnrs_portal_csrf={csrf_cookie}"))],
            "192.168.1.80:50000",
        )
        .await;
    assert_eq!(auth.status, StatusCode::OK, "{}", auth.body);
    assert_eq!(t.state.portal.len(), 1);
    t.clock.advance(700);
    // First expiry tick: pfctl delete fails; the session is gone but deletion
    // is queued in the portal state for retry.
    t.mock.push_output(1, "", "pfctl failed");
    let removed = opnrs_web::ui::portal::expire_portal_sessions(&t.state).await;
    assert_eq!(removed, 0);
    assert!(t.state.portal.is_empty());
    // Second tick: the queued deletion is retried and succeeds.
    t.mock.push_stdout("");
    let removed = opnrs_web::ui::portal::expire_portal_sessions(&t.state).await;
    assert_eq!(removed, 1);
    let deletes: Vec<_> = t
        .mock
        .calls()
        .into_iter()
        .filter(|c| c.program == "pfctl" && c.args.contains(&"delete".to_string()))
        .collect();
    assert_eq!(deletes.len(), 2, "failed delete must be retried");
    assert_eq!(
        deletes[1].args,
        vec!["-t", "opnrs_cp_authed", "-T", "delete", "192.168.1.80"]
    );
}
