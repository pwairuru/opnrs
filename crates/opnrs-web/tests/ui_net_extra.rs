mod common;

use axum::http::StatusCode;
use common::{TestClient, ADMIN_PASSWORD};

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

    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> common::Resp {
        let mut form: Vec<(&str, &str)> = vec![("_csrf", &self.csrf)];
        form.extend_from_slice(fields);
        self.t.post_form(path, Some(&self.cookie), &form).await
    }

    async fn get(&self, path: &str) -> common::Resp {
        self.t.get_cookie(path, &self.cookie).await
    }
}

const PAGES: &[(&str, &str)] = &[
    ("/services/dhcpclient", "DHCP/SLAAC Clients"),
    ("/services/dhcrelay", "DHCP Relay"),
    ("/services/httpd", "HTTP Server"),
    ("/services/unwind", "Unwind Resolver"),
    ("/services/snmpd", "SNMP Agent"),
    ("/services/lldpd", "LLDP"),
    ("/services/smtpd", "SMTP Server"),
    ("/services/proxies", "FTP/TFTP Proxies"),
];

#[tokio::test]
async fn all_new_network_daemon_pages_render_with_menu_and_forms() {
    let ui = Ui::admin().await;
    for (path, title) in PAGES {
        let page = ui.get(path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}");
        assert!(
            page.body.contains(&format!("<h1>{title}</h1>")),
            "{path} title"
        );
        assert!(
            page.body
                .contains(&format!("class=\"menu-item active\" href=\"{path}\"")),
            "{path} active menu entry"
        );
        assert!(
            page.body.contains(&format!("action=\"{path}/settings\"")),
            "{path} form"
        );
        assert!(page.body.contains("_csrf"), "{path} csrf");
    }
    let dashboard = ui.get("/").await;
    for label in [
        "DHCP/SLAAC Clients",
        "DHCP Relay",
        "HTTP Server",
        "Unwind Resolver",
        "SNMP Agent",
        "LLDP",
        "SMTP Server",
        "FTP/TFTP Proxies",
    ] {
        assert!(
            dashboard.body.contains(label),
            "dashboard menu missing {label}"
        );
    }
}

#[tokio::test]
async fn ui_dhcpclient_and_dhcrelay_flows() {
    let ui = Ui::admin().await;
    let r = ui
        .post(
            "/services/dhcpclient/settings",
            &[
                ("enabled", "1"),
                ("rapid_commit", "1"),
                ("slaacd", "1"),
                ("resolvd", "1"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = ui
        .post(
            "/services/dhcpclient/v4",
            &[
                ("name", "vether0"),
                ("ignore_dns", "1"),
                ("ignore_routes", "1"),
                ("prefer_ipv6", "1"),
                ("send_hostname", "edge"),
                ("client_id", "01:aa:bb:cc:dd:ee:ff"),
                ("vendor_class_id", "opnrs"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = ui
        .post(
            "/services/dhcpclient/pd",
            &[
                ("upstream_interface", "vether0"),
                ("downstream_interfaces", "vether1/64"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    {
        let c = ui.t.state.config();
        assert!(c.dhcpclient.enabled);
        assert!(c.dhcpclient.rapid_commit);
        assert_eq!(c.dhcpclient.v4_interfaces.len(), 1);
        assert_eq!(
            c.dhcpclient.v4_interfaces[0].send_hostname.as_deref(),
            Some("edge")
        );
        assert_eq!(
            c.dhcpclient.prefix_delegation[0].downstream_interfaces[0].prefix_len,
            64
        );
    }
    let page = ui.get("/services/dhcpclient").await;
    assert!(page.body.contains("vether0"));
    assert!(page.body.contains("prefer ipv6"));
    assert!(page.body.contains("vether1/64"));
    assert!(page.body.contains("/services/dhcpclient/v4/0/delete"));
    assert!(page.body.contains("/services/dhcpclient/pd/0/delete"));

    // Invalid prefix length is rejected before mutation.
    let r = ui
        .post(
            "/services/dhcpclient/pd",
            &[
                ("upstream_interface", "vether0"),
                ("downstream_interfaces", "vether1/not-a-number"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let r = ui.post("/services/dhcpclient/v4/0/delete", &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = ui.post("/services/dhcpclient/pd/0/delete", &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().dhcpclient.v4_interfaces.is_empty());
    assert!(ui.t.state.config().dhcpclient.prefix_delegation.is_empty());
    assert_eq!(
        ui.post("/services/dhcpclient/v4/9/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // DHCP relay saves both v4 and v6 settings.
    let r = ui
        .post(
            "/services/dhcrelay/settings",
            &[
                ("enabled", "1"),
                ("ipv4_enabled", "1"),
                ("v4_interface", "vether0"),
                ("v4_servers", "10.251.0.1"),
                ("add_agent_info", "1"),
                ("circuit_id", "live-circuit"),
                ("ipv6_enabled", "1"),
                ("v6_interface", "vether1"),
                ("v6_destinations", "fd10:250::2%vether0"),
                ("v6_remote_id", "relay6"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let cfg = ui.t.state.config().dhcrelay;
    assert!(cfg.enabled);
    assert_eq!(
        cfg.ipv4.as_ref().unwrap().servers[0].to_string(),
        "10.251.0.1"
    );
    assert_eq!(
        cfg.ipv4.as_ref().unwrap().circuit_id.as_deref(),
        Some("live-circuit")
    );
    assert!(cfg.ipv4.as_ref().unwrap().add_agent_info);
    assert_eq!(
        cfg.ipv6.as_ref().unwrap().destinations,
        vec!["fd10:250::2%vether0"]
    );
    let page = ui.get("/services/dhcrelay").await;
    assert!(page.body.contains("live-circuit"));
    assert!(page.body.contains("fd10:250::2%vether0"));

    // Bad server IP rejected.
    let r = ui
        .post(
            "/services/dhcrelay/settings",
            &[
                ("enabled", "1"),
                ("ipv4_enabled", "1"),
                ("v4_interface", "vether0"),
                ("v4_servers", "not-an-ip"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn ui_httpd_unwind_lldpd_flows() {
    let ui = Ui::admin().await;
    // Configure a server first; enabling httpd without servers is rejected.
    let r = ui
        .post(
            "/services/httpd/servers",
            &[
                ("name", "opnrs.live"),
                ("listen_address", "127.0.0.1"),
                ("listen_port", "18084"),
                ("root", "/opnrs"),
                ("index_content", "OPNRS_HTTPD_LIVE\n"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = ui
        .post(
            "/services/httpd/settings",
            &[("enabled", "1"), ("prefork", "2")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = ui
        .post(
            "/services/httpd/locations",
            &[
                ("server_index", "0"),
                ("path", "/old/*"),
                ("redirect", "https://example.test/new"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    {
        let c = ui.t.state.config().httpd;
        assert!(c.enabled);
        assert_eq!(c.prefork, Some(2));
        assert_eq!(c.servers[0].name, "opnrs.live");
        assert_eq!(c.servers[0].locations[0].path, "/old/*");
        assert_eq!(
            c.servers[0].locations[0].redirect.as_deref(),
            Some("https://example.test/new")
        );
    }
    let page = ui.get("/services/httpd").await;
    assert!(page.body.contains("opnrs.live"));
    assert!(page.body.contains("127.0.0.1:18084"));
    assert!(page.body.contains("/old/*"));
    assert!(page.body.contains("generated index.html"));
    // Duplicate listener rejected through validation error page.
    let r = ui
        .post(
            "/services/httpd/servers",
            &[
                ("name", "dup.live"),
                ("listen_address", "127.0.0.1"),
                ("listen_port", "18084"),
                ("root", "/dup"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = ui
        .post("/services/httpd/servers/0/locations/0/delete", &[])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    // Removing the last server while enabled is rejected; disable first.
    let r = ui.post("/services/httpd/servers/0/delete", &[]).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = ui
        .post("/services/httpd/settings", &[("prefork", "2")])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = ui.post("/services/httpd/servers/0/delete", &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().httpd.servers.is_empty());

    let r = ui
        .post(
            "/services/unwind/settings",
            &[
                ("enabled", "1"),
                ("log_blocked", "1"),
                ("blocklist", "blocked.live\n"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = ui
        .post(
            "/services/unwind/forwarders",
            &[("address", "127.0.0.1"), ("port", "15353")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = ui
        .post(
            "/services/unwind/forces",
            &[
                ("resolver", "forwarder"),
                ("domains", "home.arpa"),
                ("accept_bogus", "1"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    {
        let c = ui.t.state.config().unwind;
        assert_eq!(c.force.len(), 1);
        assert_eq!(
            c.force[0].resolver,
            opnrs_services::unwind::UnwindResolverType::Forwarder
        );
        assert!(c.force[0].accept_bogus);
        assert_eq!(c.force[0].domains, vec!["home.arpa"]);
    }
    let page = ui.get("/services/unwind").await;
    assert!(page.body.contains("127.0.0.1"));
    assert!(page.body.contains("blocked.live"));
    assert!(page.body.contains("home.arpa"));
    assert!(page.body.contains("accept bogus"));
    assert_eq!(
        ui.post("/services/unwind/forwarders/0/delete", &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert!(ui.t.state.config().unwind.forwarders.is_empty());
    assert_eq!(
        ui.post("/services/unwind/forces/0/delete", &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert!(ui.t.state.config().unwind.force.is_empty());
    // DoT without auth name fails validation.
    let r = ui
        .post(
            "/services/unwind/forwarders",
            &[("address", "192.0.2.53"), ("tls", "1")],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    let r = ui
        .post("/services/lldpd/settings", &[("enabled", "1")])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().lldpd.enabled);
    let page = ui.get("/services/lldpd").await;
    assert!(page.body.contains("lldpd"));
    assert!(page.body.contains("checked"));
}

#[tokio::test]
async fn ui_snmpd_secrets_never_rendered_and_oids_users_crud() {
    let ui = Ui::admin().await;
    let community = "UiSnmpSecretCommunity";
    let auth_key = "UiAuthKey-2026";
    let enc_key = "UiEncKey-2026X";
    let r = ui
        .post(
            "/services/snmpd/settings",
            &[
                ("enabled", "1"),
                ("listen_address", "127.0.0.1"),
                ("listen_port", "10161"),
                ("seclevel", "auth"),
                ("community", community),
                ("system_contact", "ops@example.test"),
                ("system_location", "Lab"),
                ("system_name", "fw01.live"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = ui
        .post(
            "/services/snmpd/users",
            &[
                ("name", "monitor"),
                ("auth_protocol", "hmac-sha256"),
                ("auth_key", auth_key),
                ("enc_cipher", "aes"),
                ("enc_key", enc_key),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = ui
        .post(
            "/services/snmpd/oids",
            &[
                ("oid", "1.3.6.1.4.1.30155.42.1"),
                ("name", "opnrsLive"),
                ("value_type", "string"),
                ("value", "ok"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);

    let page = ui.get("/services/snmpd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("monitor"));
    assert!(page.body.contains("auth hmac-sha256 (key set)"));
    assert!(page.body.contains("enc aes (key set)"));
    assert!(page.body.contains("opnrsLive"));
    assert!(page.body.contains("1.3.6.1.4.1.30155.42.1"));
    assert!(
        !page.body.contains(community),
        "SNMP community leaked to HTML"
    );
    assert!(
        !page.body.contains(auth_key),
        "SNMP auth key leaked to HTML"
    );
    assert!(
        !page.body.contains(enc_key),
        "SNMP encryption key leaked to HTML"
    );
    assert!(page.body.contains("set - blank keeps current"));

    // Saving with blank community keeps the stored secret.
    let r = ui
        .post(
            "/services/snmpd/settings",
            &[
                ("enabled", "1"),
                ("listen_address", "127.0.0.1"),
                ("listen_port", "10161"),
                ("seclevel", "auth"),
                ("community", ""),
                ("system_contact", "ops@example.test"),
                ("system_location", "Lab Rack 2"),
                ("system_name", "fw01.live"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let cfg = ui.t.state.config().snmpd;
    assert_eq!(cfg.read_only_community.as_deref(), Some(community));
    assert_eq!(cfg.users[0].auth_key.as_deref(), Some(auth_key));
    assert_eq!(cfg.users[0].enc_key.as_deref(), Some(enc_key));
    assert_eq!(cfg.system_location.as_deref(), Some("Lab Rack 2"));

    // Deleting the only user while the community remains is allowed.
    let r = ui.post("/services/snmpd/users/0/delete", &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = ui.post("/services/snmpd/oids/0/delete", &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(ui.t.state.config().snmpd.users.is_empty());
    assert!(ui.t.state.config().snmpd.oids.is_empty());

    // Clearing the community while disabled succeeds; while enabled without
    // users or a community it is rejected by validation.
    let r = ui
        .post(
            "/services/snmpd/settings",
            &[
                ("enabled", "1"),
                ("listen_address", "127.0.0.1"),
                ("listen_port", "10161"),
                ("seclevel", "auth"),
                ("clear_community", "1"),
                ("system_contact", "ops@example.test"),
                ("system_location", "Lab Rack 2"),
                ("system_name", "fw01.live"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = ui
        .post(
            "/services/snmpd/settings",
            &[
                ("listen_address", "127.0.0.1"),
                ("listen_port", "10161"),
                ("seclevel", "auth"),
                ("clear_community", "1"),
                ("system_contact", "ops@example.test"),
                ("system_location", "Lab Rack 2"),
                ("system_name", "fw01.live"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(ui.t.state.config().snmpd.read_only_community.is_none());
    // Invalid OID fails validation.
    let r = ui
        .post(
            "/services/snmpd/oids",
            &[
                ("oid", "not-an-oid"),
                ("name", "bad"),
                ("value_type", "string"),
                ("value", "x"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn ui_smtpd_and_proxies_flows() {
    let ui = Ui::admin().await;
    let r = ui
        .post(
            "/services/smtpd/settings",
            &[
                ("enabled", "1"),
                ("listen_address", "127.0.0.1"),
                ("listen_port", "2525"),
                ("hostname", "mail.live.example"),
                ("local_delivery", "1"),
                ("relay_enabled", "1"),
                ("relay_host", "192.0.2.25"),
                ("relay_port", "2526"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let cfg = ui.t.state.config().smtpd;
    assert!(cfg.enabled);
    assert_eq!(cfg.listen_port, 2525);
    assert_eq!(cfg.hostname.as_deref(), Some("mail.live.example"));
    assert_eq!(cfg.relay.as_ref().unwrap().host, "192.0.2.25");
    assert_eq!(cfg.relay.as_ref().unwrap().port, 2526);
    let page = ui.get("/services/smtpd").await;
    assert!(page.body.contains("mail.live.example"));
    assert!(page.body.contains("192.0.2.25"));
    // Disabling both local delivery and relay fails validation.
    let r = ui
        .post(
            "/services/smtpd/settings",
            &[
                ("enabled", "1"),
                ("listen_address", "127.0.0.1"),
                ("listen_port", "2525"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    let r = ui
        .post(
            "/services/proxies/settings",
            &[
                ("enabled", "1"),
                ("ftp_enabled", "1"),
                ("ftp_interface", "vether0"),
                ("ftp_listen_address", "127.0.0.1"),
                ("ftp_listen_port", "8021"),
                ("ftp_anonymous_only", "1"),
                ("ftp_max_sessions", "50"),
                ("ftp_tag", "ftp-proxy"),
                ("tftp_enabled", "1"),
                ("tftp_interface", "vether0"),
                ("tftp_listen_address", "127.0.0.1"),
                ("tftp_listen_port", "6969"),
                ("tftp_transwait", "3"),
                ("tftp_verbose", "1"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let cfg = ui.t.state.config().proxies;
    assert!(cfg.enabled);
    assert_eq!(cfg.ftp.as_ref().unwrap().interface, "vether0");
    assert_eq!(cfg.ftp.as_ref().unwrap().max_sessions, Some(50));
    assert!(cfg.tftp.as_ref().unwrap().verbose);
    assert_eq!(cfg.tftp.as_ref().unwrap().transwait, 3);
    let page = ui.get("/services/proxies").await;
    assert!(page.body.contains("vether0"));
    assert!(page.body.contains("ftp-proxy"));
    // Family mismatch fails validation.
    let r = ui
        .post(
            "/services/proxies/settings",
            &[
                ("enabled", "1"),
                ("ftp_enabled", "1"),
                ("ftp_interface", "vether0"),
                ("ftp_listen_address", "::1"),
                ("ftp_listen_port", "8021"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn disabling_plugin_hides_menu_page_forms_and_api_until_reenabled() {
    let ui = Ui::admin().await;
    // Enabled plugin: sidebar entry, page and API all present.
    let dash = ui.get("/").await;
    assert!(dash.body.contains("href=\"/services/httpd\""));
    assert_eq!(ui.get("/services/httpd").await.status, StatusCode::OK);
    let api = ui.t.get("/api/v1/httpd", &[("cookie", &ui.cookie)]).await;
    assert_eq!(api.status, StatusCode::OK);

    let r = ui.post("/system/plugins/httpd/disable", &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let dash = ui.get("/").await;
    assert!(
        !dash.body.contains("href=\"/services/httpd\""),
        "disabled plugin still in sidebar"
    );
    assert!(
        !dash.body.contains("HTTP Server"),
        "disabled plugin label still in sidebar"
    );
    let page = ui.get("/services/httpd").await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    assert!(page.body.contains("Error 404"));
    assert!(page.body.contains("plugin `httpd` is disabled"));
    let post = ui
        .post(
            "/services/httpd/settings",
            &[("enabled", "1"), ("prefork", "2")],
        )
        .await;
    assert_eq!(post.status, StatusCode::NOT_FOUND);
    let api = ui.t.get("/api/v1/httpd", &[("cookie", &ui.cookie)]).await;
    assert_eq!(api.status, StatusCode::NOT_FOUND);
    assert!(api.body.contains("plugin `httpd` is disabled"));
    // Other plugins remain visible and reachable.
    assert!(dash.body.contains("href=\"/services/unwind\""));
    assert_eq!(ui.get("/services/unwind").await.status, StatusCode::OK);

    let r = ui.post("/system/plugins/httpd/enable", &[]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let dash = ui.get("/").await;
    assert!(dash.body.contains("href=\"/services/httpd\""));
    assert_eq!(ui.get("/services/httpd").await.status, StatusCode::OK);
    assert_eq!(
        ui.t.get("/api/v1/httpd", &[("cookie", &ui.cookie)])
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn disabling_firewall_plugin_hides_dashboard_widget_and_action() {
    let ui = Ui::admin().await;
    let dash = ui.get("/").await;
    assert!(dash.body.contains("Firewall (pf)"));
    assert!(dash.body.contains("href=\"/firewall/rules/new\""));
    // Dependents must be disabled before firewall itself.
    for id in [
        "proxies",
        "nat",
        "ha",
        "multiwan",
        "shaper",
        "captiveportal",
        "pflow",
        "squid",
        "suricata",
        "geoip",
        "spamd",
        "firewall",
    ] {
        let r = ui.post(&format!("/system/plugins/{id}/disable"), &[]).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "disable {id}: {}", r.body);
    }
    let dash = ui.get("/").await;
    assert_eq!(dash.status, StatusCode::OK);
    assert!(!dash.body.contains("Firewall (pf)"));
    assert!(!dash.body.contains("/firewall/rules/new"));
    assert!(!dash.body.contains("href=\"/firewall/rules\""));
    let rules = ui.get("/firewall/rules").await;
    assert_eq!(rules.status, StatusCode::NOT_FOUND);
    assert_eq!(
        ui.t.get("/api/v1/firewall/rules", &[("cookie", &ui.cookie)])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // Status/dashboard core pages still work without firewall plugin.
    assert_eq!(ui.get("/status/interfaces").await.status, StatusCode::OK);
    assert_eq!(ui.get("/status/services").await.status, StatusCode::OK);

    for id in [
        "firewall",
        "nat",
        "proxies",
        "ha",
        "multiwan",
        "shaper",
        "captiveportal",
        "pflow",
        "squid",
        "suricata",
        "geoip",
        "spamd",
    ] {
        let r = ui.post(&format!("/system/plugins/{id}/enable"), &[]).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "enable {id}: {}", r.body);
    }
    let dash = ui.get("/").await;
    assert!(dash.body.contains("Firewall (pf)"));
    assert_eq!(ui.get("/firewall/rules").await.status, StatusCode::OK);
}

#[tokio::test]
async fn ui_snmpv3_add_rejects_redacted_placeholder_keys() {
    let ui = Ui::admin().await;
    let r = ui
        .post(
            "/services/snmpd/users",
            &[
                ("name", "evil"),
                ("auth_protocol", "hmac-sha256"),
                ("auth_key", "[redacted]"),
                ("enc_cipher", "aes"),
                ("enc_key", ""),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(ui.t.state.config().snmpd.users.is_empty());
}
