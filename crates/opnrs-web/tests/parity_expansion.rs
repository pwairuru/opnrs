mod common;

use axum::http::{Method, StatusCode};
use common::{TestClient, ADMIN_PASSWORD};
use serde_json::json;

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

    async fn post_form(&self, path: &str, fields: &[(&str, &str)]) -> common::Resp {
        let mut form = vec![("_csrf", self.csrf.as_str())];
        form.extend_from_slice(fields);
        self.t.post_form(path, Some(&self.cookie), &form).await
    }
}

#[tokio::test]
async fn plugin_enable_disable_installs_and_removes_packages() {
    let ui = Ui::admin().await;
    let (cookie, csrf) = ui.t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    // Package-backed plugins are opt-in. Enable Squid (installs its package),
    // then disable it (removes the package).
    assert!(!ui
        .t
        .state
        .config()
        .plugins
        .enabled
        .contains(&"squid".to_string()));
    let resp =
        ui.t.json_req(Method::POST, "/api/v1/plugins/squid/enable", None, &hdr)
            .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert!(ui.t.mock.was_called("pkg_add", &["-I", "squid"]));
    assert!(ui
        .t
        .state
        .config()
        .plugins
        .enabled
        .contains(&"squid".to_string()));
    assert_eq!(resp.json()["data"]["packages_installed"][0], "squid");

    ui.t.mock.clear();
    let resp =
        ui.t.json_req(Method::POST, "/api/v1/plugins/squid/disable", None, &hdr)
            .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert!(ui.t.mock.was_called("pkg_delete", &["squid"]));
    assert!(!ui
        .t
        .state
        .config()
        .plugins
        .enabled
        .contains(&"squid".to_string()));
    assert_eq!(resp.json()["data"]["packages_removed"][0], "squid");

    // Plugin list exposes package metadata for the package-backed features.
    let list = ui.t.get("/api/v1/plugins", &[("cookie", &cookie)]).await;
    let plugins = list.json()["data"].as_array().unwrap().clone();
    for (id, pkg) in [
        ("squid", "squid"),
        ("suricata", "suricata"),
        ("openvpn", "openvpn"),
    ] {
        let p = plugins.iter().find(|p| p["id"] == id).unwrap();
        assert_eq!(p["packages"][0], pkg);
    }

    // Offline bundle manifest resolution passes local dependency and package files.
    let root = ui.t.deploy_root();
    let bundle = root.join("usr/local/share/opnrs/packages");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("libfoo-1.0.tgz"), b"fake").unwrap();
    std::fs::write(bundle.join("squid-6.10.tgz"), b"fake").unwrap();
    std::fs::write(
        bundle.join("manifest.txt"),
        "squid\tsquid-6.10.tgz\tlibfoo-1.0.tgz\nlibfoo\tlibfoo-1.0.tgz\t\n",
    )
    .unwrap();
    let spec = opnrs_web::packages::install_package_spec(root, "squid").unwrap();
    assert_eq!(spec.program, "pkg_add");
    assert_eq!(spec.args[0], "-I");
    assert!(spec.args[1].ends_with("libfoo-1.0.tgz"));
    assert!(spec.args[2].ends_with("squid-6.10.tgz"));
}

#[tokio::test]
async fn wireless_ui_and_api_round_trip_redacts_psk() {
    let ui = Ui::admin().await;
    let page = ui.get("/interfaces/wireless").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Wireless Access Point"));

    let resp = ui
        .post_form("/interfaces/wireless/settings", &[("enabled", "1")])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);

    let resp = ui
        .post_form(
            "/interfaces/wireless/radios",
            &[
                ("interface", "wlan0"),
                ("parent", "iwm0"),
                ("description", "Guest AP"),
                ("ssid", "OPNrs Guest"),
                ("security", "wpa2_psk"),
                ("psk", "Wireless-Secret-2026"),
                ("band", "g"),
                ("channel", "6"),
                ("ipv4_mode", "static"),
                ("ipv4_address", "192.168.50.1"),
                ("ipv4_subnet_bits", "24"),
                ("ipv6_mode", "none"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(ui.t.state.config().wireless.enabled);
    let radio = &ui.t.state.config().wireless.radios[0];
    assert_eq!(radio.interface, "wlan0");
    assert_eq!(radio.psk.as_deref(), Some("Wireless-Secret-2026"));

    let api = ui.get("/api/v1/wireless").await;
    assert_eq!(api.status, StatusCode::OK);
    assert_eq!(api.json()["data"]["radios"][0]["psk"], "[redacted]");
    assert!(!api.body.contains("Wireless-Secret-2026"));
    assert!(!ui
        .get("/interfaces/wireless")
        .await
        .body
        .contains("Wireless-Secret-2026"));

    // Plan contains hostname.wlan0 with hostap configuration and PRIVATE mode.
    let plan =
        ui.t.get("/api/v1/config/plan", &[("cookie", &ui.cookie)])
            .await;
    assert_eq!(plan.status, StatusCode::OK);
    let plan_json = plan.json();
    let artifacts = plan_json["data"]["artifacts"].as_array().unwrap();
    let host = artifacts
        .iter()
        .find(|a| a["path"] == "etc/hostname.wlan0")
        .expect("hostname.wlan0 artifact");
    assert_eq!(host["mode"], "600"); // 0600
    assert_eq!(host["sensitive"], true);
    let rendered =
        ui.t.state
            .registry
            .render_all(&ui.t.state.config())
            .unwrap();
    let body = rendered
        .artifacts
        .iter()
        .find(|a| a.path == "etc/hostname.wlan0")
        .unwrap()
        .text_content()
        .unwrap();
    assert!(body.contains("mediaopt hostap"));
    assert!(body.contains("nwid"));
}

#[tokio::test]
async fn shaper_classes_and_rule_reference_ui() {
    let ui = Ui::admin().await;
    let resp = ui
        .post_form(
            "/firewall/shaper/classes",
            &[
                ("name", "interactive"),
                ("priority", "6"),
                ("delay_ms", "5"),
                ("description", "Voice and SSH"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let shaper = ui.t.get("/api/v1/shaper", &[("cookie", &ui.cookie)]).await;
    assert_eq!(shaper.json()["data"]["classes"][0]["name"], "interactive");
    assert_eq!(shaper.json()["data"]["classes"][0]["priority"], 6);
    assert!(ui
        .get("/firewall/shaper")
        .await
        .body
        .contains("interactive"));

    // Create a rule referencing the class through the form.
    let resp = ui
        .post_form(
            "/firewall/rules/new",
            &[
                ("action", "pass"),
                ("direction", "in"),
                ("interface", "em0"),
                ("family", "inet"),
                ("protocol", "tcp"),
                ("src_addr_type", "any"),
                ("src_port_type", "any"),
                ("dst_addr_type", "any"),
                ("dst_port_type", "port"),
                ("dst_port_value", "443"),
                ("state", "keep"),
                ("shaper_class", "interactive"),
                ("label", "shaped-class"),
                ("enabled", "1"),
                ("quick", "1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let cfg = ui.t.state.config();
    assert_eq!(
        cfg.firewall.rules[0].shaper_class.as_deref(),
        Some("interactive")
    );

    let del = ui
        .post_form("/firewall/shaper/classes/interactive/delete", &[])
        .await;
    assert_eq!(del.status, StatusCode::CONFLICT, "{}", del.body);
}

#[tokio::test]
async fn granular_section_permissions_restrict_ui_and_api() {
    let ui = Ui::admin().await;
    let (cookie, csrf) = ui.t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let resp =
        ui.t.json_req(
            Method::POST,
            "/api/v1/users",
            Some(json!({
                "username": "fwonly",
                "password": "Strong-Section-Passw0rd#1",
                "role": "operator",
                "description": "Firewall only",
                "permissions": ["firewall"]
            })),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);

    let login = ui.t.api_login("fwonly", "Strong-Section-Passw0rd#1").await;
    assert_eq!(login.status, StatusCode::OK);
    let auth = format!(
        "Bearer {}",
        login.json()["data"]["csrf_token"].as_str().unwrap()
    );
    let _ = auth;
    let user_cookie = login.session_cookie();

    // Firewall section allowed; services status section denied.
    assert_eq!(
        ui.t.get("/api/v1/firewall/rules", &[("cookie", &user_cookie)])
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        ui.t.get("/api/v1/dns", &[("cookie", &user_cookie)])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let page = ui.t.get_cookie("/firewall/rules", &user_cookie).await;
    assert_eq!(page.status, StatusCode::OK);
    let denied = ui.t.get_cookie("/services/dns", &user_cookie).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert!(!page.body.contains("href=\"/services/dns\""));
}

#[tokio::test]
async fn radius_accounting_packet_contains_rfc2866_attributes() {
    let cfg = opnrs_auth::RadiusConfig {
        enabled: true,
        server: "127.0.0.1".into(),
        port: 1812,
        secret: "shared-secret-2026".into(),
        nas_identifier: Some("opnrs-fw".into()),
        accounting_enabled: true,
        accounting_port: 1813,
        ..opnrs_auth::RadiusConfig::default()
    };
    let event = opnrs_auth::AccountingEvent {
        username: "alice".into(),
        session_id: "sess-1".into(),
        status: opnrs_auth::AccountingStatus::Start,
        session_time_secs: 0,
        calling_station_id: Some("192.0.2.10".into()),
        framed_ip: Some("192.0.2.10".parse().unwrap()),
    };
    let packet = opnrs_auth::build_accounting_request(&cfg, &event, 9).unwrap();
    assert_eq!(packet[0], 4, "Accounting-Request code");
    assert_eq!(packet[1], 9);
    let declared = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    assert_eq!(declared, packet.len());
    assert!(
        packet.windows(2).any(|w| w == [40, 6]),
        "Acct-Status-Type attribute present"
    );
    assert!(
        packet.windows(2).any(|w| w == [44, 8]),
        "Acct-Session-Id attribute present"
    );
    // Changing a byte must change the request authenticator.
    let mut altered = event.clone();
    altered.username = "bob".into();
    let packet2 = opnrs_auth::build_accounting_request(&cfg, &altered, 9).unwrap();
    assert_ne!(packet[4..20], packet2[4..20]);
}

#[tokio::test]
async fn new_service_pages_render_and_apis_validate() {
    let ui = Ui::admin().await;
    for id in ["squid", "suricata", "openvpn"] {
        ui.t.state
            .mutate_config("admin", "plugin.enable", id, None, |cfg| {
                if !cfg.plugins.enabled.iter().any(|p| p == id) {
                    cfg.plugins.enabled.push(id.to_string());
                }
                Ok(())
            })
            .unwrap();
    }
    for (path, title) in [
        ("/services/squid", "Squid Proxy"),
        ("/services/suricata", "Suricata IDS"),
        ("/vpn/openvpn", "OpenVPN"),
        ("/firewall/geoip", "GeoIP"),
        ("/system/packages", "Packages"),
        ("/system/firmware", "Firmware Update"),
    ] {
        let page = ui.get(path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}");
        assert!(page.body.contains(title), "{path} missing {title}");
    }

    let resp = ui
        .post_form(
            "/services/squid/settings",
            &[
                ("listen_port", "3129"),
                ("allowed_networks", "192.168.1.0/24"),
                ("blocked_domains", ""),
                ("cache_enabled", "1"),
                ("cache_mem_mb", "64"),
                ("cache_dir_mb", "256"),
                ("max_object_mb", "32"),
                ("transparent_interfaces", ""),
                ("dns_nameservers", ""),
                ("description", ""),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(ui.t.state.config().squid.listen_port, 3129);
    assert!(ui.t.state.config().squid.enabled);

    let hdr = [
        ("cookie", ui.cookie.as_str()),
        ("x-csrf-token", ui.csrf.as_str()),
    ];
    let iface =
        ui.t.json_req(
            Method::POST,
            "/api/v1/interfaces",
            Some(json!({
                "name": "em0",
                "description": "LAN",
                "enabled": true,
                "ipv4": {"mode": "static", "address": "192.168.1.1", "subnet_bits": 24},
                "ipv6": {"mode": "none"}
            })),
            &hdr,
        )
        .await;
    assert_eq!(iface.status, StatusCode::CREATED, "{}", iface.body);

    let resp = ui
        .post_form(
            "/services/suricata/settings",
            &[
                ("mode", "ids"),
                ("interfaces", "em0"),
                ("home_net", "192.168.1.0/24"),
                ("external_net", "!$HOME_NET"),
                ("rule_files", "suricata.rules"),
                ("default_rule_path", "/var/db/suricata/rules"),
                ("update_interval_hours", "24"),
                ("eve_enabled", "1"),
                ("eve_path", "/var/log/opnrs/suricata/eve.json"),
                ("description", ""),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(ui.t.state.config().suricata.enabled);
    assert_eq!(
        ui.t.state.config().suricata.mode,
        opnrs_services::SuricataMode::Ids
    );

    let resp = ui
        .post_form(
            "/vpn/openvpn/instances",
            &[
                ("name", "server1"),
                ("role", "server"),
                ("proto", "udp"),
                ("port", "1194"),
                ("dev", "tun"),
                ("server_network", "10.8.0.0/24"),
                ("ca_path", "/etc/ssl/opnrs/ca.crt"),
                ("cert_path", "/etc/ssl/opnrs/server.crt"),
                ("key_path", "/etc/ssl/opnrs/server.key"),
                ("cipher", "AES-256-GCM"),
                ("auth", "SHA256"),
                ("keepalive_interval", "10"),
                ("keepalive_timeout", "120"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(ui.t.state.config().openvpn.instances.len(), 1);
    let api = ui.t.get("/api/v1/openvpn", &[("cookie", &ui.cookie)]).await;
    assert_eq!(api.status, StatusCode::OK);
    assert_eq!(api.json()["data"]["instances"][0]["name"], "server1");
}
