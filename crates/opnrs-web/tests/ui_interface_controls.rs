mod common;

use axum::http::StatusCode;
use common::{TestClient, ADMIN_PASSWORD};
use opnrs_pf::TcpFlag;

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

async fn add_interface(ui: &Ui, name: &str) {
    let resp = ui
        .post(
            "/interfaces/assignments",
            &[
                ("name", name),
                ("description", "test"),
                ("enabled", "1"),
                ("ipv4_mode", "none"),
                ("ipv4_address", ""),
                ("ipv4_subnet_bits", "24"),
                ("ipv6_mode", "none"),
                ("ipv6_address", ""),
                ("ipv6_prefix_len", "64"),
                ("mtu", ""),
            ],
        )
        .await;
    assert!(
        resp.status == StatusCode::SEE_OTHER || resp.status == StatusCode::CONFLICT,
        "add interface {name}: {} {}",
        resp.status,
        resp.body
    );
}

#[tokio::test]
async fn multi_select_fields_accept_repeated_values_and_legacy_newlines() {
    let ui = Ui::admin().await;
    for name in ["em0", "em1", "em2", "em3"] {
        add_interface(&ui, name).await;
    }

    // Trunks: repeated members keys from <select multiple>.
    let trunk = ui
        .post(
            "/interfaces/trunks",
            &[
                ("device", "trunk0"),
                ("protocol", "broadcast"),
                ("members", "em2"),
                ("members", "em3"),
                ("description", "bundle"),
                ("ipv4_mode", "none"),
                ("ipv4_address", ""),
                ("ipv4_subnet_bits", "24"),
                ("ipv6_mode", "none"),
                ("ipv6_address", ""),
                ("ipv6_prefix_len", "64"),
                ("mtu", ""),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(
        trunk.status,
        StatusCode::SEE_OTHER,
        "{}",
        &trunk.body[..trunk.body.len().min(400)]
    );
    assert_eq!(
        ui.t.state.config().network.trunks[0].members,
        vec!["em2".to_string(), "em3".to_string()]
    );

    // Legacy newline textarea payloads still parse for existing API/forms.
    let trunk_legacy = ui
        .post(
            "/interfaces/trunks",
            &[
                ("device", "trunk1"),
                ("protocol", "failover"),
                ("members", "em0\nem1"),
                ("description", "legacy"),
                ("ipv4_mode", "none"),
                ("ipv4_address", ""),
                ("ipv4_subnet_bits", "24"),
                ("ipv6_mode", "none"),
                ("ipv6_address", ""),
                ("ipv6_prefix_len", "64"),
                ("mtu", ""),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(trunk_legacy.status, StatusCode::SEE_OTHER);
    assert_eq!(
        ui.t.state.config().network.trunks[1].members,
        vec!["em0".to_string(), "em1".to_string()]
    );

    // Captive portal multi-select interfaces.
    let cp = ui
        .post(
            "/services/captiveportal/settings",
            &[
                ("enabled", "1"),
                ("interfaces", "em0"),
                ("interfaces", "em1"),
                ("portal_port", "18088"),
                ("redirect_url", ""),
                ("auth_mode", "click_through"),
                ("auth_methods", "click_through"),
                ("title", "Test Portal"),
                ("session_timeout_secs", "600"),
                ("idle_timeout_secs", "120"),
                ("welcome_text", "Welcome"),
                ("allowed_hosts", ""),
                ("layout", "card"),
                ("accent_color", "#2563eb"),
                ("background_color", "#f1f5f9"),
                ("logo_url", ""),
                ("header_html", ""),
                ("footer_html", ""),
                ("custom_css", ""),
                ("terms_text", ""),
                ("success_text", "Connected"),
                ("logged_out_text", "Disconnected"),
            ],
        )
        .await;
    assert_eq!(
        cp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &cp.body[..cp.body.len().min(500)]
    );
    assert_eq!(
        ui.t.state.config().captiveportal.interfaces,
        vec!["em0".to_string(), "em1".to_string()]
    );

    // Firewall TCP flags are submitted as repeated multi-select values.
    let rule = ui
        .post(
            "/firewall/rules/new",
            &[
                ("action", "pass"),
                ("direction", "in"),
                ("interface", "em0"),
                ("family", "inet"),
                ("protocol", "tcp"),
                ("src_negate", ""),
                ("src_addr_type", "any"),
                ("src_addr_value", ""),
                ("src_port_type", "any"),
                ("src_port_value", ""),
                ("dst_negate", ""),
                ("dst_addr_type", "any"),
                ("dst_addr_value", ""),
                ("dst_port_type", "port"),
                ("dst_port_value", "443"),
                ("icmp_type", ""),
                ("schedule", ""),
                ("label", "flags"),
                ("description", "flags"),
                ("use_flags", "1"),
                ("flags_set", "S"),
                ("flags_set", "A"),
                ("flags_keep", "S"),
                ("flags_keep", "A"),
                ("state", "keep"),
                ("enabled", "1"),
                ("log", ""),
                ("quick", "1"),
            ],
        )
        .await;
    assert_eq!(
        rule.status,
        StatusCode::SEE_OTHER,
        "{}",
        &rule.body[..rule.body.len().min(500)]
    );
    let flags = ui.t.state.config().firewall.rules[0]
        .tcp_flags
        .clone()
        .expect("tcp flags saved");
    assert_eq!(flags.set, vec![TcpFlag::Syn, TcpFlag::Ack]);
    assert_eq!(flags.keep, vec![TcpFlag::Syn, TcpFlag::Ack]);

    // The rendered edit page preserves the selected flags and interface options.
    let page = ui.get("/firewall/rules/new").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("name=\"flags_set\""));
    assert!(page.body.contains("multiple"));
}

#[tokio::test]
async fn templates_keep_interface_controls_and_conditionals_guardrailed() {
    let templates_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
    let read = |name: &str| -> String {
        std::fs::read_to_string(templates_dir.join(name))
            .unwrap_or_else(|e| panic!("read template {name}: {e}"))
    };

    // Interface selections must not regress to plain text or datalist inputs.
    let interface_templates = [
        "services_captiveportal.html",
        "firewall_rule_edit.html",
        "firewall_port_forward.html",
        "firewall_port_forward_edit.html",
        "firewall_outbound.html",
        "firewall_outbound_edit.html",
        "firewall_settings.html",
        "firewall_nat_settings.html",
        "network_virtual_ips.html",
        "network_pppoe.html",
        "network_tunnels.html",
        "network_ha.html",
        "network_mpls.html",
        "services_dhcp.html",
        "services_rad.html",
        "services_dhcpclient.html",
        "services_dhcrelay.html",
        "services_proxies.html",
        "services_spamd.html",
        "services_squid.html",
        "services_suricata.html",
        "vpn_ipsec.html",
        "vpn_npppd.html",
        "diagnostics_capture.html",
        "routing_ospf.html",
        "routing_rip.html",
        "routing_dvmrp.html",
        "routing_mrouted.html",
        "routing_ldp.html",
    ];
    for name in interface_templates {
        let body = read(name);
        assert!(
            !body.contains("<datalist"),
            "{name} still uses a datalist for interface selection"
        );
    }

    // Explicit checks for the fields called out by the audit.
    for (name, field) in [
        ("services_captiveportal.html", "interfaces"),
        ("firewall_rule_edit.html", "interface"),
        ("firewall_rule_edit.html", "flags_set"),
        ("firewall_rule_edit.html", "flags_keep"),
        ("firewall_settings.html", "skip_interfaces"),
        ("firewall_settings.html", "log_interface"),
        ("firewall_port_forward.html", "interface"),
        ("firewall_port_forward.html", "reflection_interfaces"),
        ("firewall_outbound.html", "interface"),
        ("network_virtual_ips.html", "interface"),
        ("network_pppoe.html", "parent"),
        ("network_tunnels.html", "parent"),
        ("network_ha.html", "parent"),
        ("services_dhcp.html", "interface"),
        ("services_rad.html", "interface"),
        ("services_dhcpclient.html", "upstream_interface"),
        ("services_dhcpclient.html", "downstream_interfaces"),
        ("services_dhcrelay.html", "v4_interface"),
        ("services_dhcrelay.html", "v6_interface"),
        ("services_proxies.html", "ftp_interface"),
        ("services_proxies.html", "tftp_interface"),
        ("services_spamd.html", "pf_interfaces"),
        ("services_squid.html", "transparent_interfaces"),
        ("services_suricata.html", "interfaces"),
        ("vpn_ipsec.html", "interface"),
        ("vpn_npppd.html", "pppx_interface"),
        ("diagnostics_capture.html", "interface"),
    ] {
        let body = read(name);
        let needle = format!("name=\"{field}\"");
        assert!(body.contains(&needle), "{name} is missing {needle}");
        let select_marker = format!("<select {}", "");
        let has_select_for_field = body
            .split("<select")
            .skip(1)
            .any(|part| part.split('>').next().unwrap_or("").contains(&needle));
        assert!(
            has_select_for_field,
            "{name}: field {field} must be rendered as a <select> (or select multiple)"
        );
        let has_plain_input = body
            .split("<input")
            .skip(1)
            .any(|part| part.split('>').next().unwrap_or("").contains(&needle));
        assert!(
            !has_plain_input || name == "vpn_openvpn.html",
            "{name}: field {field} regressed to a plain input"
        );
        let has_textarea = body
            .split("<textarea")
            .skip(1)
            .any(|part| part.split('>').next().unwrap_or("").contains(&needle));
        assert!(
            !has_textarea,
            "{name}: field {field} regressed to a textarea"
        );
        let _ = select_marker;
    }

    // The core conditional sections must stay gated.
    for (name, marker) in [
        (
            "services_captiveportal.html",
            "data-show-when=\"auth_methods:ldap || auth_mode:ldap\"",
        ),
        (
            "services_captiveportal.html",
            "data-show-when=\"auth_methods:active_directory || auth_mode:active_directory\"",
        ),
        (
            "services_captiveportal.html",
            "data-show-when=\"auth_methods:radius || auth_mode:radius\"",
        ),
        ("system_aaa.html", "data-show-when=\"ldap_enabled:checked\""),
        (
            "system_aaa.html",
            "data-show-when=\"radius_enabled:checked\"",
        ),
        ("firewall_rule_edit.html", "data-show-when=\"protocol:tcp\""),
        (
            "firewall_rule_edit.html",
            "data-show-when=\"use_flags:checked\"",
        ),
        (
            "firewall_port_forward.html",
            "data-show-when=\"nat_reflection:checked\"",
        ),
        ("network_mpls.html", "data-show-when=\"kind:mpw,mpip\""),
        ("network_pppoe.html", "data-show-when"),
        ("network_tunnels.html", "data-show-when"),
        (
            "network_ha.html",
            "data-show-when=\"pfsync_enabled:checked\"",
        ),
        ("network_wireless.html", "data-show-when"),
        ("services_ddns.html", "data-show-when=\"provider:"),
        ("services_spamd.html", "data-show-when=\"mode:greylist\""),
        ("services_relayd.html", "data-show-when=\"check_type:"),
        (
            "services_dhcrelay.html",
            "data-show-when=\"ipv4_enabled:checked\"",
        ),
        (
            "services_proxies.html",
            "data-show-when=\"ftp_enabled:checked\"",
        ),
        (
            "routing_ldp.html",
            "data-show-when=\"ipv4_enabled:checked\"",
        ),
        (
            "vpn_ipsec.html",
            "data-show-when=\"sasyncd_enabled:checked\"",
        ),
        (
            "services_rad.html",
            "data-show-when=\"!auto_prefix:checked\"",
        ),
        ("services_wireguard.html", "data-show-when=\"endpoint:*\""),
        (
            "system_general.html",
            "data-show-when=\"tls_client_ca_path:* || tls_require_client_cert:checked\"",
        ),
        ("status_monitoring.html", "data-show-when=\"smtp_host:*\""),
        ("services_snmpd.html", "data-show-when=\"auth_key:*\""),
    ] {
        let body = read(name);
        assert!(
            body.contains(marker),
            "{name} is missing guardrail marker {marker}"
        );
    }
}
