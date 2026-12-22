mod common;

use axum::http::StatusCode;
use common::{TestClient, ADMIN_PASSWORD};
use opnrs_services::ipsec::{IpsecIkeVersion, IpsecMode, SasyncdControl};
use opnrs_services::npppd::NpppdProtocol;

struct Ui {
    t: TestClient,
    cookie: String,
    csrf: String,
}

impl Ui {
    async fn admin() -> Self {
        let t = TestClient::new();
        let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
        let csrf = t.ui_csrf(&cookie).await;
        Ui { t, cookie, csrf }
    }

    async fn get(&self, path: &str) -> common::Resp {
        self.t.get_cookie(path, &self.cookie).await
    }

    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> common::Resp {
        let mut form: Vec<(&str, &str)> = vec![("_csrf", &self.csrf)];
        form.extend_from_slice(fields);
        self.t.post_form(path, Some(&self.cookie), &form).await
    }
}

const TUNNEL_PSK: &str = "SuperSecretPSK2026";
const SASYNCD_KEY: &str = "0123456789abcdef0123456789abcdef";
const USER_PASSWORD: &str = "Ppp-S3cret-Pass#7";

#[tokio::test]
async fn ui_ipsec_tunnel_secret_never_rendered_and_delete() {
    let ui = Ui::admin().await;

    let page = ui.get("/vpn/ipsec").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("action=\"/vpn/ipsec/settings\""));
    assert!(page.body.contains("action=\"/vpn/ipsec/tunnels\""));
    assert!(page.body.contains("action=\"/vpn/ipsec/sasyncd\""));
    assert!(page.body.contains("iked"));
    assert!(page.body.contains("isakmpd"));

    let form = [
        ("name", "branch"),
        ("version", "ikev2"),
        ("mode", "active"),
        ("local_gateway", "192.0.2.1"),
        ("remote_gateway", "198.51.100.2"),
        ("local_network", "192.168.1.0/24"),
        ("remote_network", "10.10.0.0/24"),
        ("psk", TUNNEL_PSK),
    ];
    let resp = ui.post("/vpn/ipsec/tunnels", &form).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let tunnels = ui.t.state.config().ipsec.tunnels;
    assert_eq!(tunnels.len(), 1);
    assert_eq!(tunnels[0].name, "branch");
    assert_eq!(tunnels[0].version, IpsecIkeVersion::Ikev2);
    assert_eq!(tunnels[0].mode, IpsecMode::Active);
    assert_eq!(tunnels[0].local_gateway.to_string(), "192.0.2.1");
    assert_eq!(tunnels[0].remote_gateway.to_string(), "198.51.100.2");
    assert_eq!(tunnels[0].local_network.to_string(), "192.168.1.0/24");
    assert_eq!(tunnels[0].remote_network.to_string(), "10.10.0.0/24");
    assert_eq!(tunnels[0].psk.as_deref(), Some(TUNNEL_PSK));

    let page = ui.get("/vpn/ipsec").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("branch"));
    assert!(page.body.contains("ikev2"));
    assert!(page.body.contains("192.168.1.0/24"));
    assert!(page.body.contains(">set<"));
    assert!(
        !page.body.contains(TUNNEL_PSK),
        "tunnel PSK leaked into HTML"
    );

    // IKEv2 PSK authentication requires a pre-shared key.
    let keyless = [
        ("name", "hub"),
        ("version", "ikev2"),
        ("mode", "passive"),
        ("auth", "psk"),
        ("local_gateway", "192.0.2.1"),
        ("remote_gateway", "203.0.113.5"),
        ("local_network", "192.168.1.0/24"),
        ("remote_network", "10.20.0.0/24"),
        ("psk", ""),
    ];
    let resp = ui.post("/vpn/ipsec/tunnels", &keyless).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(ui.t.state.config().ipsec.tunnels.len(), 1);

    // IKEv2 certificate authentication is the public-key mode.
    let cert_tunnel = [
        ("name", "hub"),
        ("version", "ikev2"),
        ("mode", "passive"),
        ("auth", "certificate"),
        ("local_gateway", "192.0.2.1"),
        ("remote_gateway", "203.0.113.5"),
        ("local_network", "192.168.1.0/24"),
        ("remote_network", "10.20.0.0/24"),
        ("local_cert_path", "/etc/iked/certs/hub.crt"),
        ("local_key_path", "/etc/iked/private/local.key"),
        ("psk", ""),
    ];
    let resp = ui.post("/vpn/ipsec/tunnels", &cert_tunnel).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let tunnels = ui.t.state.config().ipsec.tunnels;
    assert_eq!(tunnels.len(), 2);
    assert_eq!(tunnels[1].psk, None);

    // Enabling IPsec with tunnels is valid.
    let resp = ui.post("/vpn/ipsec/settings", &[("enabled", "1")]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().ipsec.enabled);

    let resp = ui.post("/vpn/ipsec/tunnels/0/delete", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    let tunnels = ui.t.state.config().ipsec.tunnels;
    assert_eq!(tunnels.len(), 1);
    assert_eq!(tunnels[0].name, "hub");
    let missing = ui.post("/vpn/ipsec/tunnels/9/delete", &[]).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ui_ipsec_sasyncd_persists_and_preserves_sharedkey() {
    let ui = Ui::admin().await;

    let form = [
        ("sasyncd_enabled", ""),
        ("peers", "198.51.100.2\n198.51.100.3"),
        ("interface", "carp1"),
        ("sharedkey", SASYNCD_KEY),
        ("control", "all"),
    ];
    let resp = ui.post("/vpn/ipsec/sasyncd", &form).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let ip = ui.t.state.config().ipsec;
    assert_eq!(ip.sasyncd_peers.len(), 2);
    assert_eq!(ip.sasyncd_peers[0].to_string(), "198.51.100.2");
    assert_eq!(ip.sasyncd_interface.as_deref(), Some("carp1"));
    assert_eq!(ip.sasyncd_sharedkey.as_deref(), Some(SASYNCD_KEY));
    assert_eq!(ip.sasyncd_control, SasyncdControl::All);
    assert!(!ip.sasyncd_enabled);

    // Blank sharedkey on save preserves the existing secret; enable sasyncd.
    let form = [
        ("sasyncd_enabled", "1"),
        ("peers", "198.51.100.2\n198.51.100.3"),
        ("interface", "carp1"),
        ("sharedkey", ""),
        ("control", "iked"),
    ];
    let resp = ui.post("/vpn/ipsec/sasyncd", &form).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let ip = ui.t.state.config().ipsec;
    assert!(ip.sasyncd_enabled);
    assert_eq!(ip.sasyncd_peers.len(), 2);
    assert_eq!(ip.sasyncd_interface.as_deref(), Some("carp1"));
    assert_eq!(ip.sasyncd_sharedkey.as_deref(), Some(SASYNCD_KEY));
    assert_eq!(ip.sasyncd_control, SasyncdControl::Iked);

    // Entering a new sharedkey replaces it.
    let new_key = "fedcba9876543210fedcba9876543210";
    let form = [
        ("sasyncd_enabled", "1"),
        ("peers", "198.51.100.2"),
        ("interface", "carp1"),
        ("sharedkey", new_key),
        ("control", "all"),
    ];
    let resp = ui.post("/vpn/ipsec/sasyncd", &form).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(
        ui.t.state.config().ipsec.sasyncd_sharedkey.as_deref(),
        Some(new_key)
    );

    let page = ui.get("/vpn/ipsec").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("carp1"));
    assert!(page.body.contains("198.51.100.2"));
    assert!(page.body.contains(">set<"));
    assert!(
        !page.body.contains(SASYNCD_KEY),
        "sharedkey leaked into HTML"
    );
    assert!(!page.body.contains(new_key), "sharedkey leaked into HTML");
}

#[tokio::test]
async fn ui_npppd_settings_users_and_secret_redaction() {
    let ui = Ui::admin().await;

    let page = ui.get("/vpn/npppd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("action=\"/vpn/npppd/settings\""));
    assert!(page.body.contains("action=\"/vpn/npppd/users\""));
    assert!(page.body.contains("net.pipex.enable=1"));

    let settings = [
        ("enabled", "1"),
        ("protocol", "l2tp"),
        ("listen", "192.0.2.1"),
        ("max_sessions", "100"),
        ("pool_start", "10.50.0.100"),
        ("pool_end", "10.50.0.200"),
        ("local_address", "10.50.0.1"),
        ("pppx_interface", "pppx0"),
        ("dns_servers", "192.168.1.1\n192.168.1.2"),
    ];
    let resp = ui.post("/vpn/npppd/settings", &settings).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let n = ui.t.state.config().npppd;
    assert!(n.enabled);
    assert_eq!(n.protocol, NpppdProtocol::L2tp);
    assert_eq!(n.listen.len(), 1);
    assert_eq!(n.listen[0].to_string(), "192.0.2.1");
    assert_eq!(n.max_sessions, Some(100));
    assert_eq!(
        n.pool_start.map(|a| a.to_string()).as_deref(),
        Some("10.50.0.100")
    );
    assert_eq!(
        n.pool_end.map(|a| a.to_string()).as_deref(),
        Some("10.50.0.200")
    );
    assert_eq!(
        n.local_address.map(|a| a.to_string()).as_deref(),
        Some("10.50.0.1")
    );
    assert_eq!(n.pppx_interface, "pppx0");
    assert_eq!(n.dns_servers.len(), 2);

    let user = [
        ("name", "alice"),
        ("password", USER_PASSWORD),
        ("framed_ip", "10.50.0.101"),
    ];
    let resp = ui.post("/vpn/npppd/users", &user).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let users = ui.t.state.config().npppd.users;
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].name, "alice");
    assert_eq!(users[0].password, USER_PASSWORD);
    assert_eq!(
        users[0].framed_ip.map(|a| a.to_string()).as_deref(),
        Some("10.50.0.101")
    );

    // Duplicate usernames are rejected by model validation.
    let dup = ui.post("/vpn/npppd/users", &user).await;
    assert_eq!(dup.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(ui.t.state.config().npppd.users.len(), 1);

    let page = ui.get("/vpn/npppd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("alice"));
    assert!(page.body.contains("10.50.0.101"));
    assert!(page.body.contains(">set<"));
    assert!(
        !page.body.contains(USER_PASSWORD),
        "user password leaked into HTML"
    );

    let resp = ui.post("/vpn/npppd/users/0/delete", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().npppd.users.is_empty());
    let missing = ui.post("/vpn/npppd/users/0/delete", &[]).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ui_vpn_forms_require_csrf_and_reject_malformed_input() {
    let ui = Ui::admin().await;
    let before = ui.t.state.config();

    for path in [
        "/vpn/ipsec/settings",
        "/vpn/ipsec/tunnels",
        "/vpn/ipsec/sasyncd",
        "/vpn/npppd/settings",
        "/vpn/npppd/users",
    ] {
        let resp =
            ui.t.post_form(path, Some(&ui.cookie), &[("enabled", "1")])
                .await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}");
        assert!(
            resp.body.contains("missing or invalid CSRF token"),
            "{path}"
        );
    }
    assert_eq!(ui.t.state.config(), before);

    let bad_tunnel = [
        ("name", "branch"),
        ("version", "ikev2"),
        ("mode", "active"),
        ("local_gateway", "not-an-ip"),
        ("remote_gateway", "198.51.100.2"),
        ("local_network", "192.168.1.0/24"),
        ("remote_network", "10.10.0.0/24"),
        ("psk", ""),
    ];
    let resp = ui.post("/vpn/ipsec/tunnels", &bad_tunnel).await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);
    assert!(resp.body.contains("Error 400"));

    let bad_listen = [
        ("enabled", ""),
        ("protocol", "l2tp"),
        ("listen", "999.1.1.1"),
        ("max_sessions", ""),
        ("pool_start", ""),
        ("pool_end", ""),
        ("local_address", ""),
        ("pppx_interface", "pppx0"),
        ("dns_servers", ""),
    ];
    let resp = ui.post("/vpn/npppd/settings", &bad_listen).await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);

    let bad_user = [
        ("name", "alice"),
        ("password", USER_PASSWORD),
        ("framed_ip", "10.0.0.999"),
    ];
    let resp = ui.post("/vpn/npppd/users", &bad_user).await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);

    let missing_password = [("name", "bob"), ("password", ""), ("framed_ip", "")];
    let resp = ui.post("/vpn/npppd/users", &missing_password).await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);

    assert_eq!(ui.t.state.config(), before);
}

#[tokio::test]
async fn ui_ipsec_radius_rejects_blank_or_placeholder_secret_after_server_change() {
    let ui = Ui::admin().await;
    let tunnel = [
        ("name", "radius-hub"),
        ("version", "ikev2"),
        ("mode", "active"),
        ("local_gateway", "192.0.2.1"),
        ("remote_gateway", "192.0.2.2"),
        ("local_network", "192.168.1.0/24"),
        ("remote_network", "10.0.0.0/24"),
        ("psk", "Tunnel-PSK-Secret-2026"),
    ];
    let resp = ui.post("/vpn/ipsec/tunnels", &tunnel).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let secret = "Radius-Secret-2026";
    let form = [
        ("enabled", "1"),
        ("radius_server", "192.0.2.10"),
        ("radius_port", "1812"),
        ("radius_secret", secret),
        ("radius_nas_id", "fw01"),
    ];
    let resp = ui.post("/vpn/ipsec/settings", &form).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let radius = ui.t.state.config().ipsec.radius.unwrap();
    assert_eq!(radius.server.to_string(), "192.0.2.10");
    assert_eq!(radius.secret, secret);

    // Blank secret keeps the stored one when server, port and NAS id match.
    let same = [
        ("enabled", "1"),
        ("radius_server", "192.0.2.10"),
        ("radius_port", "1812"),
        ("radius_secret", ""),
        ("radius_nas_id", "fw01"),
    ];
    let resp = ui.post("/vpn/ipsec/settings", &same).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(
        ui.t.state.config().ipsec.radius.as_ref().unwrap().secret,
        secret
    );

    // Changing the server with a blank secret is rejected and keeps the old config.
    let changed_blank = [
        ("enabled", "1"),
        ("radius_server", "192.0.2.11"),
        ("radius_port", "1812"),
        ("radius_secret", ""),
        ("radius_nas_id", "fw01"),
    ];
    let resp = ui.post("/vpn/ipsec/settings", &changed_blank).await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
    assert_eq!(
        ui.t.state
            .config()
            .ipsec
            .radius
            .as_ref()
            .unwrap()
            .server
            .to_string(),
        "192.0.2.10"
    );

    // Changing the server with a [redacted] placeholder is also rejected.
    let changed_placeholder = [
        ("enabled", "1"),
        ("radius_server", "192.0.2.11"),
        ("radius_port", "1812"),
        ("radius_secret", "[redacted]"),
        ("radius_nas_id", "fw01"),
    ];
    let resp = ui.post("/vpn/ipsec/settings", &changed_placeholder).await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
    assert!(!resp.body.contains(secret));
    assert_eq!(
        ui.t.state.config().ipsec.radius.as_ref().unwrap().secret,
        secret
    );
}

#[tokio::test]
async fn ui_add_forms_reject_redacted_placeholders_for_new_secrets() {
    let ui = Ui::admin().await;
    ui.t.state
        .mutate_config("admin", "test.openvpn", "openvpn", None, |cfg| {
            if !cfg.plugins.enabled.iter().any(|p| p == "openvpn") {
                cfg.plugins.enabled.push("openvpn".into());
            }
            Ok(())
        })
        .unwrap();
    let openvpn = [
        ("name", "client9"),
        ("role", "client"),
        ("proto", "udp"),
        ("port", "1194"),
        ("dev", "tun"),
        ("remote_host", "vpn.example.test"),
        ("remote_port", "1194"),
        ("ca_path", "/etc/ssl/opnrs/ca.crt"),
        ("cert_path", "/etc/ssl/opnrs/client.crt"),
        ("key_path", "/etc/ssl/opnrs/client.key"),
        ("auth_user", "alice"),
        ("auth_password", "[redacted]"),
        ("cipher", "AES-256-GCM"),
        ("auth", "SHA256"),
        ("keepalive_interval", "10"),
        ("keepalive_timeout", "120"),
        ("enabled", "1"),
    ];
    let resp = ui.post("/vpn/openvpn/instances", &openvpn).await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
    assert!(ui.t.state.config().openvpn.instances.is_empty());

    let tunnel = [
        ("name", "redacted-psk"),
        ("version", "ikev2"),
        ("mode", "active"),
        ("local_gateway", "192.0.2.1"),
        ("remote_gateway", "192.0.2.2"),
        ("local_network", "192.168.1.0/24"),
        ("remote_network", "10.0.0.0/24"),
        ("psk", "[redacted]"),
    ];
    let resp = ui.post("/vpn/ipsec/tunnels", &tunnel).await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
    assert!(ui.t.state.config().ipsec.tunnels.is_empty());
}
