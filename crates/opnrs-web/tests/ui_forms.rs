mod common;

use axum::http::StatusCode;
use common::{extract_meta_csrf, TestClient, ADMIN_PASSWORD};
use serde_json::json;

const KEY1: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const KEY2: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
const KEY3: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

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

fn first_id(html: &str, prefix: &str, suffix: &str) -> String {
    for part in html.split(prefix).skip(1) {
        if let Some(end) = part.find(suffix) {
            let id = &part[..end];
            if !id.is_empty() && !id.contains('"') && !id.contains('<') && !id.contains(' ') {
                return id.to_string();
            }
        }
    }
    panic!("no id found for prefix {prefix}");
}

fn iface_form<'a>(
    name: &'a str,
    desc: &'a str,
    mode: &'a str,
    addr: &'a str,
    bits: &'a str,
) -> Vec<(&'a str, &'a str)> {
    vec![
        ("name", name),
        ("description", desc),
        ("enabled", "1"),
        ("ipv4_mode", mode),
        ("ipv4_address", addr),
        ("ipv4_subnet_bits", bits),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
    ]
}

#[tokio::test]
async fn ui_system_general_saves_and_reports_validation_errors() {
    let ui = Ui::admin().await;
    let resp = ui
        .post(
            "/system/general",
            &[
                ("hostname", "fw01"),
                ("domain", "home.arpa"),
                ("timezone", "Europe/Berlin"),
                ("theme", "opnsense-dark"),
                ("dns_servers", "9.9.9.9\n2620:fe::fe"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(resp.location().contains("kind=success"));
    let cfg = ui.t.state.config();
    assert_eq!(cfg.system.hostname, "fw01");
    assert_eq!(cfg.system.domain, "home.arpa");
    assert_eq!(cfg.system.timezone, "Europe/Berlin");
    // The theme is a browser preference now; the general form ignores it.
    assert_eq!(cfg.web.theme, opnrs_config::Theme::Opnsense);
    assert_eq!(cfg.system.dns_servers.len(), 2);
    let page = ui.get("/system/general").await;
    assert!(page.body.contains("data-theme=\"opnsense\""));
    assert!(page.body.contains("id=\"account-toggle\""));
    assert!(page.body.contains("id=\"account-menu\""));
    assert!(!page.body.contains("name=\"theme\""));
    assert!(page.body.contains("value=\"fw01\""));
    assert!(page.body.contains("Europe/Berlin"));

    let bad = ui
        .post(
            "/system/general",
            &[
                ("hostname", "NOT VALID"),
                ("domain", "bad domain"),
                ("timezone", "../etc/passwd"),
                ("theme", "opnsense"),
                ("dns_servers", "nonsense"),
            ],
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert!(bad.body.contains("Error 400"));
    assert_eq!(ui.t.state.config().system.hostname, "fw01");

    let bad_ip = ui
        .post(
            "/system/general",
            &[
                ("hostname", "fw01"),
                ("domain", "lan"),
                ("timezone", "UTC"),
                ("theme", "opnsense"),
                ("dns_servers", "999.1.1.1"),
            ],
        )
        .await;
    assert_eq!(bad_ip.status, StatusCode::BAD_REQUEST);
    let bad_validation = ui
        .post(
            "/system/general",
            &[
                ("hostname", "Upper"),
                ("domain", "lan"),
                ("timezone", "UTC"),
                ("theme", "opnsense"),
                ("dns_servers", ""),
            ],
        )
        .await;
    assert_eq!(bad_validation.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        bad_validation.body.contains("invalid_hostname")
            || bad_validation.body.contains("network.interfaces")
            || bad_validation.body.contains("Error 422")
    );
}

#[tokio::test]
async fn ui_interface_create_edit_delete_flow() {
    let ui = Ui::admin().await;
    let resp = ui
        .post(
            "/interfaces/assignments",
            &iface_form("em0", "LAN", "static", "192.168.1.1", "24"),
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    let cfg = ui.t.state.config();
    assert_eq!(cfg.network.interfaces.len(), 1);
    assert_eq!(cfg.network.interfaces[0].name, "em0");
    let list = ui.get("/interfaces/assignments").await;
    assert!(list.body.contains("em0"));
    assert!(list.body.contains("LAN"));
    assert!(list.body.contains("192.168.1.1/24"));
    assert!(list.body.contains("/interfaces/assignments/edit/em0"));

    let edit = ui.get("/interfaces/assignments/edit/em0").await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit.body.contains("value=\"em0\""));
    assert!(edit.body.contains("value=\"192.168.1.1\""));

    let mut form = iface_form("em0", "LAN edited", "static", "192.168.1.1", "24");
    form.push(("mtu", "1400"));
    let resp = ui.post("/interfaces/assignments/edit/em0", &form).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    let cfg = ui.t.state.config();
    assert_eq!(cfg.network.interfaces[0].description, "LAN edited");
    assert_eq!(cfg.network.interfaces[0].mtu, Some(1400));

    let bad = ui
        .post(
            "/interfaces/assignments",
            &iface_form("BAD NAME", "x", "none", "", "24"),
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(bad.body.contains("Error 422"));
    assert!(bad.body.contains("network.interfaces[1]"));

    let resp = ui.post("/interfaces/assignments/em0/delete", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().network.interfaces.is_empty());
    let missing = ui.post("/interfaces/assignments/em0/delete", &[]).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ui_vlan_trunk_gateway_route_forms() {
    let ui = Ui::admin().await;
    assert_eq!(
        ui.post(
            "/interfaces/assignments",
            &iface_form("em0", "LAN", "static", "192.168.1.1", "24")
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(
            "/interfaces/assignments",
            &iface_form("em1", "WAN", "static", "192.0.2.2", "24")
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(
            "/interfaces/assignments",
            &iface_form("em2", "t1", "none", "", "24")
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(
            "/interfaces/assignments",
            &iface_form("em3", "t2", "none", "", "24")
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );

    // VLAN
    let vlan = [
        ("device", "vlan10"),
        ("parent", "em0"),
        ("tag", "10"),
        ("description", "Guest"),
        ("ipv4_mode", "static"),
        ("ipv4_address", "10.10.0.1"),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
        ("enabled", "1"),
    ];
    let resp = ui.post("/interfaces/vlans", &vlan).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let page = ui.get("/interfaces/vlans").await;
    assert!(page.body.contains("vlan10"));
    assert!(page.body.contains("vlan 10 on em0"));
    let vlan_id = first_id(&page.body, "href=\"/interfaces/vlans/edit/", "\"");
    let edit = ui.get(&format!("/interfaces/vlans/edit/{vlan_id}")).await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit.body.contains("value=\"vlan10\""));
    let bad_tag = [
        ("device", "vlan5000"),
        ("parent", "em0"),
        ("tag", "5000"),
        ("description", ""),
        ("ipv4_mode", "none"),
        ("ipv4_address", ""),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
        ("enabled", "1"),
    ];
    assert_eq!(
        ui.post("/interfaces/vlans", &bad_tag).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Trunk
    let trunk = [
        ("device", "trunk0"),
        ("members", "em2\nem3"),
        ("protocol", "broadcast"),
        ("description", "uplink"),
        ("ipv4_mode", "none"),
        ("ipv4_address", ""),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
        ("enabled", "1"),
    ];
    let resp = ui.post("/interfaces/trunks", &trunk).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let page = ui.get("/interfaces/trunks").await;
    assert!(page.body.contains("trunk0"));
    assert!(page.body.contains("broadcast"));

    // Gateway
    let gw = [
        ("name", "WAN_GW"),
        ("interface", "em1"),
        ("family", "inet"),
        ("address", "192.0.2.1"),
        ("description", "upstream"),
        ("default_gateway", "1"),
        ("enabled", "1"),
    ];
    let resp = ui.post("/interfaces/gateways", &gw).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let page = ui.get("/interfaces/gateways").await;
    assert!(page.body.contains("WAN_GW"));
    assert!(page.body.contains("192.0.2.1"));
    let gw_edit = ui.get("/interfaces/gateways/edit/gw1").await;
    assert!(gw_edit.status == StatusCode::OK || gw_edit.status == StatusCode::NOT_FOUND);
    let gw_view = ui.get("/interfaces/gateways").await;
    let href = first_id(&gw_view.body, "href=\"/interfaces/gateways/edit/", "\"");
    let edit = ui.get(&format!("/interfaces/gateways/edit/{href}")).await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit.body.contains("value=\"WAN_GW\""));

    // Static route
    let route = [
        ("network", "10.99.0.0/24"),
        ("gateway", "WAN_GW"),
        ("description", "lab"),
        ("enabled", "1"),
    ];
    let resp = ui.post("/interfaces/routes", &route).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let page = ui.get("/interfaces/routes").await;
    assert!(page.body.contains("10.99.0.0/24"));
    let rt_href = first_id(&page.body, "href=\"/interfaces/routes/edit/", "\"");
    let edit = ui.get(&format!("/interfaces/routes/edit/{rt_href}")).await;
    assert_eq!(edit.status, StatusCode::OK);
    let resp = ui
        .post(
            &format!("/interfaces/routes/edit/{rt_href}"),
            &[
                ("network", "10.99.0.0/24"),
                ("gateway", "WAN_GW"),
                ("description", "lab2"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(
        ui.t.state.config().network.static_routes[0].description,
        "lab2"
    );

    // Delete in dependency order
    assert_eq!(
        ui.post(&format!("/interfaces/routes/{rt_href}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    let gw_href_page = ui.get("/interfaces/gateways").await;
    let gw_id = first_id(
        &gw_href_page.body,
        "href=\"/interfaces/gateways/edit/",
        "\"",
    );
    assert_eq!(
        ui.post(&format!("/interfaces/gateways/{gw_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    let trunk_page = ui.get("/interfaces/trunks").await;
    let trunk_id = first_id(&trunk_page.body, "href=\"/interfaces/trunks/edit/", "\"");
    assert_eq!(
        ui.post(&format!("/interfaces/trunks/{trunk_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(&format!("/interfaces/vlans/{vlan_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    let cfg = ui.t.state.config();
    assert!(
        cfg.network.vlans.is_empty()
            && cfg.network.trunks.is_empty()
            && cfg.network.gateways.is_empty()
            && cfg.network.static_routes.is_empty()
    );
}

fn rule_form<'a>(interface: &'a str, src_alias: &'a str, port: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("action", "pass"),
        ("direction", "in"),
        ("interface", interface),
        ("family", "inet"),
        ("protocol", "tcp"),
        ("src_negate", ""),
        ("src_addr_type", "alias"),
        ("src_addr_value", src_alias),
        ("src_port_type", "any"),
        ("src_port_value", ""),
        ("dst_negate", ""),
        ("dst_addr_type", "any"),
        ("dst_addr_value", ""),
        ("dst_port_type", "port"),
        ("dst_port_value", port),
        ("icmp_type", ""),
        ("schedule", ""),
        ("label", "web"),
        ("description", "allow web"),
        ("use_flags", ""),
        ("flags_set", ""),
        ("flags_keep", ""),
        ("state", "keep"),
        ("enabled", "1"),
        ("log", "1"),
        ("quick", "1"),
    ]
}

#[tokio::test]
async fn ui_firewall_alias_rule_schedule_forms() {
    let ui = Ui::admin().await;
    assert_eq!(
        ui.post(
            "/interfaces/assignments",
            &iface_form("em0", "LAN", "static", "192.168.1.1", "24")
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );

    // Alias
    let alias = [
        ("name", "LAN_NET"),
        ("kind", "network"),
        ("content", "192.168.1.0/24"),
        ("description", "LAN"),
        ("enabled", "1"),
    ];
    let resp = ui.post("/firewall/aliases", &alias).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    let page = ui.get("/firewall/aliases").await;
    assert!(page.body.contains("LAN_NET"));
    assert!(page.body.contains("192.168.1.0/24"));
    let alias_id = first_id(&page.body, "href=\"/firewall/aliases/", "/edit\"");
    let edit = ui.get(&format!("/firewall/aliases/{alias_id}/edit")).await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit.body.contains("value=\"LAN_NET\""));

    // Schedule
    let sched = [
        ("name", "WORK"),
        ("description", "office"),
        ("start_time", "08:00"),
        ("end_time", "18:00"),
        ("mon", "1"),
        ("tue", "1"),
        ("wed", "1"),
        ("thu", "1"),
        ("fri", "1"),
    ];
    let resp = ui.post("/firewall/schedules", &sched).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    let page = ui.get("/firewall/schedules").await;
    assert!(page.body.contains("WORK"));

    // Rule referencing missing alias → validation error page
    let bad = ui
        .post(
            "/firewall/rules/new",
            &rule_form("em0", "NO_SUCH_ALIAS", "443"),
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(bad.body.contains("Error 422"));

    // Valid rule
    let resp = ui
        .post("/firewall/rules/new", &rule_form("em0", "LAN_NET", "443"))
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let rules = ui.get("/firewall/rules").await;
    assert!(rules.body.contains("LAN_NET"));
    assert!(rules.body.contains("port 443"));
    assert!(rules.body.contains("allow web"));
    let rule_id = first_id(&rules.body, "href=\"/firewall/rules/", "/edit\"");

    // Edit page renders current values
    let edit = ui.get(&format!("/firewall/rules/{rule_id}/edit")).await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit.body.contains("value=\"LAN_NET\""));
    assert!(edit.body.contains("value=\"443\""));
    assert!(edit.body.contains("selected"));

    // Toggle → disabled
    let resp = ui
        .post(&format!("/firewall/rules/{rule_id}/toggle"), &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(!ui.t.state.config().firewall.rules[0].enabled);

    // Second rule and move up
    let resp = ui
        .post("/firewall/rules/new", &rule_form("em0", "LAN_NET", "80"))
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    let rules = ui.t.state.config().firewall.rules;
    assert_eq!(rules.len(), 2);
    let second_id = rules[1].id.to_string();
    let resp = ui
        .post(&format!("/firewall/rules/{second_id}/move/up"), &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(
        ui.t.state.config().firewall.rules[0].id.to_string(),
        second_id
    );

    // Update rule via edit form to block + reject-on-match? Keep pass but change label
    let mut form = rule_form("em0", "LAN_NET", "8080");
    form.push(("label", "web-alt"));
    let resp = ui
        .post(&format!("/firewall/rules/{second_id}/edit"), &form)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let r = &ui.t.state.config().firewall.rules[0];
    assert_eq!(r.label, "web-alt");
    assert_eq!(r.destination.port, opnrs_pf::PortSpec::Port(8080));

    // Deleting alias while referenced fails validation
    assert_eq!(
        ui.post(&format!("/firewall/aliases/{alias_id}/delete"), &[])
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // Delete rules then alias
    assert_eq!(
        ui.post(&format!("/firewall/rules/{second_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(&format!("/firewall/rules/{rule_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(&format!("/firewall/aliases/{alias_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    let sched_page = ui.get("/firewall/schedules").await;
    let sched_id = first_id(&sched_page.body, "href=\"/firewall/schedules/", "/edit\"");
    assert_eq!(
        ui.post(&format!("/firewall/schedules/{sched_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert!(ui.t.state.config().firewall.aliases.is_empty());
    assert!(ui.t.state.config().firewall.rules.is_empty());
}

#[tokio::test]
async fn ui_rule_ddos_protection_fields_and_validation() {
    let ui = Ui::admin().await;
    assert_eq!(
        ui.post(
            "/interfaces/assignments",
            &iface_form("em0", "LAN", "static", "192.168.1.1", "24")
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(
            "/firewall/aliases",
            &[
                ("name", "LAN_NET"),
                ("kind", "network"),
                ("content", "192.168.1.0/24"),
                ("description", "LAN"),
                ("enabled", "1"),
            ]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );

    let mut form = rule_form("em0", "LAN_NET", "443");
    form.extend([
        ("max_src_states", "100"),
        ("max_src_nodes", "50"),
        ("max_src_conn", "10"),
        ("max_src_conn_rate_count", "5"),
        ("max_src_conn_rate_seconds", "30"),
        ("source_track", "rule"),
        ("overload_table", "ddos_overloaded"),
        ("overload_flush", "global"),
        ("no_sync", "1"),
    ]);
    let resp = ui.post("/firewall/rules/new", &form).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let rule = ui.t.state.config().firewall.rules[0].clone();
    assert_eq!(rule.max_src_states, Some(100));
    assert_eq!(rule.max_src_nodes, Some(50));
    assert_eq!(rule.max_src_conn, Some(10));
    assert_eq!(
        rule.max_src_conn_rate,
        Some(opnrs_pf::RateSpec {
            count: 5,
            seconds: 30
        })
    );
    assert_eq!(rule.source_track, Some(opnrs_pf::SourceTrack::Rule));
    assert_eq!(rule.overload_table.as_deref(), Some("ddos_overloaded"));
    assert_eq!(rule.overload_flush, opnrs_pf::OverloadFlush::Global);
    assert!(rule.no_sync);

    let edit = ui.get(&format!("/firewall/rules/{}/edit", rule.id)).await;
    assert_eq!(edit.status, StatusCode::OK);
    for needle in [
        "name=\"max_src_states\"",
        "value=\"100\"",
        "name=\"max_src_conn\"",
        "value=\"10\"",
        "name=\"max_src_conn_rate_count\"",
        "value=\"5\"",
        "name=\"max_src_conn_rate_seconds\"",
        "value=\"30\"",
        "name=\"overload_table\"",
        "value=\"ddos_overloaded\"",
        "name=\"no_sync\" value=\"1\" checked",
    ] {
        assert!(edit.body.contains(needle), "missing {needle}");
    }
    assert!(edit.body.contains("DDoS protection and connection limits"));
    assert!(edit.body.contains("value=\"rule\" selected"));
    assert!(edit.body.contains("value=\"global\" selected"));

    // One-sided connection rate is rejected as invalid input.
    for (count, seconds) in [("5", ""), ("", "30")] {
        let mut bad = rule_form("em0", "LAN_NET", "443");
        bad.push(("max_src_conn_rate_count", count));
        bad.push(("max_src_conn_rate_seconds", seconds));
        let resp = ui.post("/firewall/rules/new", &bad).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{count}/{seconds}");
    }

    // Invalid combinations fail validation through mutate_config.
    for (label, fields) in [
        (
            "overload without connection limit",
            vec![
                ("max_src_states", "50"),
                ("overload_table", "ddos_overloaded"),
            ],
        ),
        (
            "source-track global with max-src-conn",
            vec![("max_src_conn", "10"), ("source_track", "global")],
        ),
        (
            "overload flush without table",
            vec![("max_src_conn", "10"), ("overload_flush", "flush")],
        ),
    ] {
        let mut bad = rule_form("em0", "LAN_NET", "443");
        bad.extend(fields);
        let resp = ui.post("/firewall/rules/new", &bad).await;
        assert_eq!(
            resp.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{label}: {}",
            &resp.body[..resp.body.len().min(500)]
        );
    }
    assert_eq!(ui.t.state.config().firewall.rules.len(), 1);
}

#[tokio::test]
async fn ui_firewall_ddos_page_and_actions() {
    let ui = Ui::admin().await;
    assert_eq!(
        ui.post(
            "/interfaces/assignments",
            &iface_form("em0", "LAN", "static", "192.168.1.1", "24")
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(
            "/firewall/aliases",
            &[
                ("name", "LAN_NET"),
                ("kind", "network"),
                ("content", "192.168.1.0/24"),
                ("description", "LAN"),
                ("enabled", "1"),
            ]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    let mut protected = rule_form("em0", "LAN_NET", "443");
    protected.extend([
        ("max_src_states", "100"),
        ("max_src_conn", "5"),
        ("max_src_conn_rate_count", "10"),
        ("max_src_conn_rate_seconds", "60"),
        ("overload_table", "ddos_overloaded"),
        ("overload_flush", "global"),
        ("no_sync", "1"),
    ]);
    assert_eq!(
        ui.post("/firewall/rules/new", &protected).await.status,
        StatusCode::SEE_OTHER
    );
    let protected_id = ui.t.state.config().firewall.rules[0].id.to_string();

    // A disabled rule's overload table is not listed on the DDoS page.
    let mut disabled = rule_form("em0", "LAN_NET", "80");
    disabled.retain(|(key, _)| *key != "enabled");
    disabled.extend([
        ("max_src_conn", "2"),
        ("overload_table", "ignored_overload"),
    ]);
    assert_eq!(
        ui.post("/firewall/rules/new", &disabled).await.status,
        StatusCode::SEE_OTHER
    );
    assert!(!ui.t.state.config().firewall.rules[1].enabled);

    let settings = [
        ("enabled", "1"),
        ("skip_interfaces", "lo0"),
        ("block_policy", "drop"),
        ("state_policy", "floating"),
        ("optimization", "normal"),
        ("syncookies", "always"),
        ("state_defaults_pflow", "1"),
        ("reassemble", "yes"),
        ("limit_tables", "250"),
        ("timeouts", ""),
    ];
    assert_eq!(
        ui.post("/firewall/settings", &settings).await.status,
        StatusCode::SEE_OTHER
    );

    let info = "Status: Enabled for 1 days 00:00:00           Debug: Urgent\n\n\
State Table                          Total             Rate\n\
  current entries                        42\n\
Counters\n\
  state-limit                             1            0.0/s\n\
  src-limit                               2            0.0/s\n\
  synproxy                                3            0.0/s\n";
    ui.t.mock.push_stdout(info);
    ui.t.mock.push_stdout("203.0.113.9\n198.51.100.7\n");
    let page = ui.get("/firewall/ddos").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let body = &page.body;
    for needle in [
        "<title>DDoS Protection | OPNrs</title>",
        "DDoS Protection",
        "always",
        "Limit tables",
        "250",
        "pflow",
        "State table current entries",
        "42",
        "State limit hits (state-limit)",
        "Source limit hits (src-limit)",
        "Synproxy events (synproxy)",
        "ddos_overloaded",
        "&lt;ddos_overloaded&gt;",
        "203.0.113.9",
        "198.51.100.7",
        "max-src-states 100",
        "max-src-conn 5",
        "max-src-conn-rate 10/60",
        "overload ddos_overloaded flush global",
        "no-sync",
        &format!("/firewall/rules/{protected_id}/edit"),
        "/firewall/ddos/tables/ddos_overloaded/flush",
        "/firewall/ddos/tables/ddos_overloaded/entries/delete",
    ] {
        assert!(body.contains(needle), "DDoS page missing {needle}");
    }
    assert!(!body.contains("&lt;ignored_overload&gt;"));
    assert!(!ui
        .t
        .mock
        .calls()
        .iter()
        .any(|c| c.args.iter().any(|a| a == "ignored_overload")));

    // Flush action redirects with flash and audits success.
    ui.t.mock.push_stdout("");
    let flush = ui
        .post("/firewall/ddos/tables/ddos_overloaded/flush", &[])
        .await;
    assert_eq!(flush.status, StatusCode::SEE_OTHER);
    assert!(flush.location().starts_with("/firewall/ddos?"));
    assert!(flush.location().contains("kind=success"));
    assert!(flush.location().contains("flushed"));
    let call = ui.t.mock.calls().into_iter().last().unwrap();
    assert_eq!(call.program, "pfctl");
    assert_eq!(call.args, vec!["-t", "ddos_overloaded", "-T", "flush"]);

    // Entry delete action redirects with flash and audits success.
    ui.t.mock.push_stdout("");
    let delete = ui
        .post(
            "/firewall/ddos/tables/ddos_overloaded/entries/delete",
            &[("entry", "203.0.113.9")],
        )
        .await;
    assert_eq!(delete.status, StatusCode::SEE_OTHER);
    assert!(delete.location().starts_with("/firewall/ddos?"));
    assert!(delete.location().contains("kind=success"));
    let call = ui.t.mock.calls().into_iter().last().unwrap();
    assert_eq!(
        call.args,
        vec!["-t", "ddos_overloaded", "-T", "delete", "203.0.113.9"]
    );
    let events = ui.t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "firewall.table.flush"
        && e.target == "ddos_overloaded"
        && e.outcome == opnrs_core::AuditOutcome::Success));
    assert!(events.iter().any(|e| e.action == "firewall.table.delete"
        && e.target == "ddos_overloaded:203.0.113.9"
        && e.outcome == opnrs_core::AuditOutcome::Success));

    // Failure is audited as failure and rendered as an apply error page.
    ui.t.mock.push_output(1, "", "pfctl: table does not exist");
    let failed = ui
        .post("/firewall/ddos/tables/ddos_overloaded/flush", &[])
        .await;
    assert_eq!(failed.status, StatusCode::BAD_GATEWAY);
    assert!(failed.body.contains("Error 502"));
    let events = ui.t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "firewall.table.flush"
        && e.target == "ddos_overloaded"
        && e.outcome == opnrs_core::AuditOutcome::Failure));

    // Viewer can read the page but gets no action forms and cannot post.
    assert_eq!(
        ui.post(
            "/system/users",
            &[
                ("username", "viewer_ddos"),
                ("password", "Quiet-Strong-Passw0rd#5"),
                ("role", "viewer"),
                ("description", ""),
            ]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    let vc =
        ui.t.ui_login("viewer_ddos", "Quiet-Strong-Passw0rd#5")
            .await;
    let vcsrf = extract_meta_csrf(&ui.t.get_cookie("/", &vc).await.body).unwrap();
    ui.t.mock.push_stdout(info);
    ui.t.mock.push_stdout("");
    let viewer_page = ui.t.get_cookie("/firewall/ddos", &vc).await;
    assert_eq!(viewer_page.status, StatusCode::OK);
    assert!(viewer_page.body.contains("ddos_overloaded"));
    assert!(!viewer_page.body.contains("action=\"/firewall/ddos/tables/"));
    assert!(!viewer_page.body.contains(">Flush<"));
    let calls_before = ui.t.mock.call_count();
    let forbidden =
        ui.t.post_form(
            "/firewall/ddos/tables/ddos_overloaded/flush",
            Some(&vc),
            &[("_csrf", &vcsrf)],
        )
        .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert!(forbidden.body.contains("privileges"));
    assert_eq!(ui.t.mock.call_count(), calls_before);
    let forbidden_delete =
        ui.t.post_form(
            "/firewall/ddos/tables/ddos_overloaded/entries/delete",
            Some(&vc),
            &[("_csrf", &vcsrf), ("entry", "203.0.113.9")],
        )
        .await;
    assert_eq!(forbidden_delete.status, StatusCode::FORBIDDEN);
    assert_eq!(ui.t.mock.call_count(), calls_before);
}

#[tokio::test]
async fn ui_firewall_settings_form() {
    let ui = Ui::admin().await;
    let form = [
        ("enabled", "1"),
        ("skip_interfaces", "lo0\nem9"),
        ("log_interface", "em1"),
        ("block_policy", "return"),
        ("state_policy", "if-bound"),
        ("optimization", "aggressive"),
        ("syncookies", "always"),
        ("state_defaults_pflow", "1"),
        ("state_defaults_no_sync", "1"),
        ("reassemble", "yes_no_df"),
        ("limit_states", "5000"),
        ("limit_src_nodes", "1000"),
        ("limit_frags", ""),
        ("limit_tables", "200"),
        ("limit_table_entries", "2000"),
        ("limit_anchors", "50"),
        ("limit_pktdelay_pkts", "128"),
        ("timeouts", "tcp.established 3600\nudp.first 20"),
    ];
    let resp = ui.post("/firewall/settings", &form).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let s = ui.t.state.config().firewall.settings;
    assert_eq!(s.skip_interfaces, vec!["lo0", "em9"]);
    assert_eq!(s.block_policy, opnrs_pf::BlockPolicy::Return);
    assert_eq!(s.state_policy, opnrs_pf::StatePolicy::IfBound);
    assert_eq!(s.optimization, opnrs_pf::PfOptimization::Aggressive);
    assert_eq!(s.syncookies, opnrs_pf::Syncookies::Always);
    assert!(s.state_defaults.pflow);
    assert!(s.state_defaults.no_sync);
    assert_eq!(
        s.reassemble,
        Some(opnrs_pf::Reassembly {
            enabled: true,
            no_df: true
        })
    );
    assert_eq!(s.limit_states, Some(5000));
    assert_eq!(s.limit_src_nodes, Some(1000));
    assert_eq!(s.limit_frags, None);
    assert_eq!(s.limit_tables, Some(200));
    assert_eq!(s.limit_table_entries, Some(2000));
    assert_eq!(s.limit_anchors, Some(50));
    assert_eq!(s.limit_pktdelay_pkts, Some(128));
    assert_eq!(s.timeouts.get("tcp.established"), Some(&3600));
    assert_eq!(s.timeouts.get("udp.first"), Some(&20));
    let page = ui.get("/firewall/settings").await;
    assert!(page.body.contains("tcp.established 3600"));
    assert!(page.body.contains("value=\"em1\""));
    assert!(page.body.contains("value=\"always\" selected"));
    assert!(page.body.contains("value=\"yes_no_df\" selected"));
    assert!(page
        .body
        .contains("name=\"state_defaults_pflow\" value=\"1\" checked"));
    assert!(page
        .body
        .contains("name=\"state_defaults_no_sync\" value=\"1\" checked"));
    assert!(!page.body.contains("limit_src_states"));

    // Existing forms that omit the new fields still save with tolerant defaults.
    let minimal = ui
        .post(
            "/firewall/settings",
            &[
                ("enabled", "1"),
                ("skip_interfaces", "lo0"),
                ("block_policy", "drop"),
                ("state_policy", "floating"),
                ("optimization", "normal"),
                ("timeouts", ""),
            ],
        )
        .await;
    assert_eq!(minimal.status, StatusCode::SEE_OTHER);
    let s = ui.t.state.config().firewall.settings;
    assert_eq!(s.syncookies, opnrs_pf::Syncookies::Adaptive);
    assert_eq!(s.reassemble, None);
    assert!(!s.state_defaults.pflow);
    assert!(!s.state_defaults.no_sync);
    assert_eq!(s.limit_tables, None);

    let bad = ui
        .post(
            "/firewall/settings",
            &[
                ("enabled", "1"),
                ("skip_interfaces", "lo0"),
                ("block_policy", "drop"),
                ("state_policy", "floating"),
                ("optimization", "normal"),
                ("timeouts", "bogus.key 10"),
            ],
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    let zero_limit = ui
        .post(
            "/firewall/settings",
            &[
                ("enabled", "1"),
                ("skip_interfaces", "lo0"),
                ("block_policy", "drop"),
                ("state_policy", "floating"),
                ("optimization", "normal"),
                ("limit_tables", "0"),
                ("timeouts", ""),
            ],
        )
        .await;
    assert_eq!(zero_limit.status, StatusCode::UNPROCESSABLE_ENTITY);
    for (field, value) in [
        ("syncookies", "bogus"),
        ("reassemble", "sometimes"),
        ("limit_anchors", "many"),
    ] {
        let mut fields = vec![
            ("enabled", "1"),
            ("skip_interfaces", "lo0"),
            ("block_policy", "drop"),
            ("state_policy", "floating"),
            ("optimization", "normal"),
            ("timeouts", ""),
        ];
        fields.push((field, value));
        let bad = ui.post("/firewall/settings", &fields).await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{field}={value}");
    }
    let bad_line = ui
        .post(
            "/firewall/settings",
            &[
                ("enabled", "1"),
                ("skip_interfaces", "lo0"),
                ("block_policy", "drop"),
                ("state_policy", "floating"),
                ("optimization", "normal"),
                ("timeouts", "not a valid line here ok"),
            ],
        )
        .await;
    assert_eq!(bad_line.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn ui_nat_port_forward_and_outbound_forms() {
    let ui = Ui::admin().await;
    assert_eq!(
        ui.post(
            "/interfaces/assignments",
            &iface_form("em0", "LAN", "static", "192.168.1.1", "24")
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(
            "/interfaces/assignments",
            &iface_form("em1", "WAN", "static", "192.0.2.2", "24")
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );

    let pf = [
        ("interface", "em1"),
        ("family", "inet"),
        ("protocol", "tcp"),
        ("description", "web"),
        ("source_type", "any"),
        ("source_value", ""),
        ("destination_type", "interface"),
        ("destination_value", "em1"),
        ("destination_port", "443"),
        ("redirect_target", "192.168.1.10"),
        ("redirect_port", "8443"),
        ("enabled", "1"),
    ];
    let resp = ui.post("/firewall/nat/port_forward", &pf).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let page = ui.get("/firewall/nat/port_forward").await;
    assert!(page.body.contains("192.168.1.10:8443"));
    let pf_id = page
        .body
        .split("href=\"/firewall/nat/port_forward/")
        .nth(1)
        .unwrap()
        .split("/edit")
        .next()
        .unwrap()
        .to_string();
    let edit = ui
        .get(&format!("/firewall/nat/port_forward/{pf_id}/edit"))
        .await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit.body.contains("value=\"192.168.1.10\""));
    let bad = ui
        .post(
            "/firewall/nat/port_forward",
            &[
                ("interface", "em1"),
                ("family", "inet"),
                ("protocol", "tcp"),
                ("source_type", "any"),
                ("destination_type", "any"),
                ("destination_port", "0"),
                ("redirect_target", "192.168.1.10"),
                ("redirect_port", "80"),
            ],
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    let resp = ui
        .post(&format!("/firewall/nat/port_forward/{pf_id}/delete"), &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);

    let out = [
        ("interface", "em1"),
        ("family", "inet"),
        ("protocol", "any"),
        ("description", "LAN out"),
        ("src_addr_type", "network"),
        ("src_addr_value", "192.168.1.0/24"),
        ("src_port_type", "any"),
        ("src_port_value", ""),
        ("dst_addr_type", "any"),
        ("dst_addr_value", ""),
        ("dst_port_type", "any"),
        ("dst_port_value", ""),
        ("target_type", "interface_address"),
        ("target_value", "em1"),
        ("enabled", "1"),
    ];
    let resp = ui.post("/firewall/nat/outbound", &out).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let page = ui.get("/firewall/nat/outbound").await;
    assert!(page.body.contains("(em1)"));
    let oid = page
        .body
        .split("href=\"/firewall/nat/outbound/")
        .nth(1)
        .unwrap()
        .split("/edit")
        .next()
        .unwrap()
        .to_string();
    let edit = ui.get(&format!("/firewall/nat/outbound/{oid}/edit")).await;
    assert_eq!(edit.status, StatusCode::OK);
    assert_eq!(
        ui.post(&format!("/firewall/nat/outbound/{oid}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert!(
        ui.t.state.config().nat.port_forwards.is_empty()
            && ui.t.state.config().nat.outbound.is_empty()
    );
}

#[tokio::test]
async fn ui_user_management_forms() {
    let ui = Ui::admin().await;
    let resp = ui
        .post(
            "/system/users",
            &[
                ("username", "alice"),
                ("password", "Quiet-Strong-Passw0rd#5"),
                ("role", "operator"),
                ("description", "Ops"),
            ],
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let page = ui.get("/system/users").await;
    assert!(page.body.contains("alice"));
    assert!(page.body.contains("Ops"));
    let alice =
        ui.t.state
            .config()
            .users
            .iter()
            .find(|u| u.username == "alice")
            .unwrap()
            .clone();

    let edit = ui.get(&format!("/system/users/{}/edit", alice.id)).await;
    assert_eq!(edit.status, StatusCode::OK);
    assert!(edit.body.contains("value=\"alice\""));
    assert!(!edit.body.contains("$argon2"));

    let resp = ui
        .post(
            &format!("/system/users/{}/edit", alice.id),
            &[
                ("role", "viewer"),
                ("description", "Read only"),
                ("disabled", ""),
            ],
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let updated =
        ui.t.state
            .config()
            .users
            .iter()
            .find(|u| u.username == "alice")
            .unwrap()
            .clone();
    assert_eq!(updated.role, opnrs_auth::Role::Viewer);
    assert_eq!(updated.description, "Read only");

    // Invalid password (contains username) rejected via policy
    let resp = ui
        .post(
            &format!("/system/users/{}/edit", alice.id),
            &[
                ("role", "viewer"),
                ("description", ""),
                ("password", "alice-is-the-password"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Deleting the last admin is rejected with a 409 page.
    let admin_id =
        ui.t.state
            .config()
            .users
            .iter()
            .find(|u| u.username == "admin")
            .unwrap()
            .id
            .clone();
    let resp = ui
        .post(&format!("/system/users/{admin_id}/delete"), &[])
        .await;
    assert_eq!(resp.status, StatusCode::CONFLICT);
    assert!(resp.body.contains("last active administrator"));
    let resp = ui
        .post(
            &format!("/system/users/{}/edit", admin_id),
            &[("role", "viewer"), ("description", ""), ("disabled", "")],
        )
        .await;
    assert_eq!(resp.status, StatusCode::CONFLICT);

    // Delete alice
    let resp = ui
        .post(&format!("/system/users/{}/delete", alice.id), &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(!ui
        .t
        .state
        .config()
        .users
        .iter()
        .any(|u| u.username == "alice"));
}

#[tokio::test]
async fn ui_token_forms_show_secret_once_and_delete() {
    let ui = Ui::admin().await;
    let resp = ui
        .post(
            "/system/tokens",
            &[
                ("name", "automation"),
                ("role", "operator"),
                ("expires_days", "30"),
                ("description", "ci"),
            ],
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::CREATED,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    let marker = "data-copy=\"";
    let start = resp.body.find(marker).expect("secret box") + marker.len();
    let end = resp.body[start..].find('"').unwrap() + start;
    let secret = resp.body[start..end].to_string();
    assert!(secret.starts_with("opnrs_"));
    assert!(resp.body.contains("shown only once"));

    let page = ui.get("/system/tokens").await;
    assert!(page.body.contains("automation"));
    assert!(!page.body.contains(&secret));
    let token_id = ui.t.state.config().api_tokens[0].id.to_string();
    let resp = ui
        .post(&format!("/system/tokens/{token_id}/delete"), &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().api_tokens.is_empty());

    let bad_days = ui
        .post(
            "/system/tokens",
            &[("name", "bad"), ("role", "viewer"), ("expires_days", "0")],
        )
        .await;
    assert_eq!(bad_days.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn ui_plugin_toggle_forms_and_dependency_errors() {
    let ui = Ui::admin().await;
    let page = ui.get("/system/plugins").await;
    assert!(page.body.contains("DHCPv4 Server"));
    assert!(page.body.contains("built-in"));
    let resp = ui.post("/system/plugins/dhcp/disable", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(!ui
        .t
        .state
        .config()
        .plugins
        .enabled
        .contains(&"dhcp".to_string()));
    let page = ui.get("/system/plugins").await;
    assert!(
        page.body.contains("data-confirm") || page.body.contains("/system/plugins/dhcp/enable")
    );
    let resp = ui.post("/system/plugins/network/disable", &[]).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(resp.body.contains("Error 422"));
    let resp = ui.post("/system/plugins/dhcp/enable", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(ui
        .t
        .state
        .config()
        .plugins
        .enabled
        .contains(&"dhcp".to_string()));
    assert_eq!(
        ui.post("/system/plugins/ghost/enable", &[]).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn ui_backup_export_import_rollback_forms() {
    let ui = Ui::admin().await;
    assert_eq!(
        ui.post(
            "/system/general",
            &[
                ("hostname", "edge1"),
                ("domain", "lan"),
                ("timezone", "UTC"),
                ("theme", "opnsense"),
                ("dns_servers", "")
            ]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(
            "/system/general",
            &[
                ("hostname", "edge2"),
                ("domain", "lan"),
                ("timezone", "UTC"),
                ("theme", "opnsense"),
                ("dns_servers", "")
            ]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    let page = ui.get("/system/backup").await;
    assert_eq!(page.status, StatusCode::OK);
    let revisions = ui.t.state.store.list_revisions().unwrap();
    assert!(revisions.len() >= 3);
    let oldest = revisions.last().unwrap().id.clone();
    let resp = ui
        .post(&format!("/system/backup/rollback/{oldest}"), &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(ui.t.state.config().system.hostname, "opnrs");

    let export = ui.get("/system/backup/export").await;
    assert_eq!(export.status, StatusCode::OK);
    assert!(export
        .header("content-disposition")
        .unwrap()
        .contains("attachment"));
    let exported: serde_json::Value = serde_json::from_str(&export.body).unwrap();
    assert_eq!(exported["system"]["hostname"], "opnrs");
    let mut modified = exported.clone();
    modified["system"]["hostname"] = json!("imported");
    let resp = ui
        .post(
            "/system/backup/import",
            &[("config_json", &modified.to_string())],
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    assert_eq!(ui.t.state.config().system.hostname, "imported");

    let bad = ui
        .post("/system/backup/import", &[("config_json", "{not json")])
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let missing = ui.post("/system/backup/rollback/doesnotexist", &[]).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ui_audit_page_lists_events() {
    let ui = Ui::admin().await;
    let _ = ui.post("/system/plugins/dhcp/disable", &[]).await;
    let _ = ui.post("/system/plugins/dhcp/enable", &[]).await;
    let page = ui.get("/system/audit").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("plugin.disable"));
    assert!(page.body.contains("plugin.enable"));
    assert!(page.body.contains("login"));
    assert!(page.body.contains("admin"));
}

#[tokio::test]
async fn ui_password_change_form_flow() {
    let ui = Ui::admin().await;
    let mismatch = ui
        .post(
            "/system/password",
            &[
                ("current_password", ADMIN_PASSWORD),
                ("new_password", "Fresh-Strong-Passw0rd#9"),
                ("confirm_password", "Different-Passw0rd#9"),
            ],
        )
        .await;
    assert_eq!(mismatch.status, StatusCode::BAD_REQUEST);
    let wrong = ui
        .post(
            "/system/password",
            &[
                ("current_password", "wrong-password"),
                ("new_password", "Fresh-Strong-Passw0rd#9"),
                ("confirm_password", "Fresh-Strong-Passw0rd#9"),
            ],
        )
        .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);
    let ok = ui
        .post(
            "/system/password",
            &[
                ("current_password", ADMIN_PASSWORD),
                ("new_password", "Fresh-Strong-Passw0rd#9"),
                ("confirm_password", "Fresh-Strong-Passw0rd#9"),
            ],
        )
        .await;
    assert_eq!(
        ok.status,
        StatusCode::SEE_OTHER,
        "{}",
        &ok.body[..ok.body.len().min(400)]
    );
    assert_eq!(ok.location(), "/login");
    // Old session is revoked; old password no longer works; new one does.
    assert_eq!(ui.get("/").await.status, StatusCode::SEE_OTHER);
    let login = ui.t.ui_login("admin", "Fresh-Strong-Passw0rd#9").await;
    assert!(login.contains("opnrs_session="));
}

#[tokio::test]
async fn ui_csrf_required_on_post_forms() {
    let ui = Ui::admin().await;
    let before = ui.t.state.config();
    for (path, fields) in [
        (
            "/interfaces/assignments",
            iface_form("em0", "LAN", "none", "", "24"),
        ),
        (
            "/firewall/aliases",
            vec![
                ("name", "NET"),
                ("kind", "network"),
                ("content", "10.0.0.0/8"),
                ("enabled", "1"),
            ],
        ),
        (
            "/system/general",
            vec![
                ("hostname", "evil"),
                ("domain", "lan"),
                ("timezone", "UTC"),
                ("theme", "opnsense"),
                ("dns_servers", ""),
            ],
        ),
        ("/system/plugins/dhcp/disable", vec![]),
        ("/apply", vec![]),
        ("/system/backup/rollback/whatever", vec![]),
    ] {
        let resp = ui.t.post_form(path, Some(&ui.cookie), &fields).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}");
        assert!(
            resp.body.contains("missing or invalid CSRF token"),
            "{path}"
        );
    }
    assert_eq!(ui.t.state.config(), before);
    assert!(!ui.t.state.is_dirty());
}

#[tokio::test]
async fn ui_viewer_cannot_mutate_via_forms() {
    let ui = Ui::admin().await;
    assert_eq!(
        ui.post(
            "/system/users",
            &[
                ("username", "bob"),
                ("password", "Quiet-Strong-Passw0rd#5"),
                ("role", "viewer"),
                ("description", "")
            ]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    let vc = ui.t.ui_login("bob", "Quiet-Strong-Passw0rd#5").await;
    let vcsrf = extract_meta_csrf(&ui.t.get_cookie("/", &vc).await.body).unwrap();
    let before = ui.t.state.config();
    for (path, fields) in [
        (
            "/interfaces/assignments",
            iface_form("em0", "x", "none", "", "24"),
        ),
        (
            "/firewall/aliases",
            vec![
                ("name", "NET"),
                ("kind", "network"),
                ("content", "10.0.0.0/8"),
                ("enabled", "1"),
            ],
        ),
        (
            "/system/general",
            vec![
                ("hostname", "evil"),
                ("domain", "lan"),
                ("timezone", "UTC"),
                ("theme", "opnsense"),
                ("dns_servers", ""),
            ],
        ),
    ] {
        let mut form: Vec<(&str, &str)> = vec![("_csrf", &vcsrf)];
        form.extend_from_slice(&fields);
        let resp = ui.t.post_form(path, Some(&vc), &form).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}");
        assert!(resp.body.contains("privileges"), "{}", resp.body);
    }
    assert_eq!(ui.t.state.config(), before);
}

#[tokio::test]
async fn ui_dhcp_forms_flow() {
    let ui = Ui::admin().await;
    assert_eq!(
        ui.post(
            "/interfaces/assignments",
            &iface_form("em0", "LAN", "static", "192.168.1.1", "24")
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    // Enabling with no pools is rejected.
    let empty_enable = ui
        .post(
            "/services/dhcp/settings",
            &[
                ("enabled", "1"),
                ("authoritative", "1"),
                ("default_lease_time", "3600"),
                ("max_lease_time", "7200"),
            ],
        )
        .await;
    assert_eq!(empty_enable.status, StatusCode::UNPROCESSABLE_ENTITY);
    // Configure settings while disabled.
    let resp = ui
        .post(
            "/services/dhcp/settings",
            &[
                ("enabled", ""),
                ("authoritative", "1"),
                ("default_lease_time", "3600"),
                ("max_lease_time", "7200"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(ui.t.state.config().dhcp.default_lease_time, 3600);

    let pool = [
        ("interface", "em0"),
        ("subnet", "192.168.1.0"),
        ("subnet_bits", "24"),
        ("range_start", "192.168.1.100"),
        ("range_end", "192.168.1.200"),
        ("routers", "192.168.1.1"),
        ("dns_servers", "192.168.1.1"),
        ("domain", "home.arpa"),
        ("ntp_servers", "192.168.1.1"),
        ("description", "LAN pool"),
    ];
    let resp = ui.post("/services/dhcp/pools", &pool).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let resp = ui
        .post(
            "/services/dhcp/settings",
            &[
                ("enabled", "1"),
                ("authoritative", "1"),
                ("default_lease_time", "3600"),
                ("max_lease_time", "7200"),
            ],
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let page = ui.get("/services/dhcp").await;
    assert!(page.body.contains("192.168.1.100"));
    assert!(page.body.contains("LAN pool"));

    let res = [
        ("mac", "AA:BB:CC:DD:EE:FF"),
        ("ip", "192.168.1.10"),
        ("hostname", "printer"),
        ("description", "HP"),
    ];
    let resp = ui.post("/services/dhcp/pools/0/reservations", &res).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let page = ui.get("/services/dhcp").await;
    assert!(page.body.contains("aa:bb:cc:dd:ee:ff"));
    assert!(page.body.contains("192.168.1.10"));
    assert_eq!(ui.t.state.config().dhcp.interfaces[0].reservations.len(), 1);

    // Reservation inside dynamic range → validation error
    let bad_res = [
        ("mac", "AA:BB:CC:DD:EE:00"),
        ("ip", "192.168.1.150"),
        ("hostname", ""),
    ];
    let bad = ui
        .post("/services/dhcp/pools/0/reservations", &bad_res)
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Out-of-subnet pool → validation error
    let bad_pool = [
        ("interface", "em0"),
        ("subnet", "10.0.0.0"),
        ("subnet_bits", "24"),
        ("range_start", "10.0.0.10"),
        ("range_end", "10.0.0.20"),
        ("routers", ""),
        ("dns_servers", ""),
        ("domain", ""),
        ("ntp_servers", ""),
        ("description", ""),
    ];
    let resp = ui.post("/services/dhcp/pools", &bad_pool).await;
    assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY);

    assert_eq!(
        ui.post("/services/dhcp/pools/0/reservations/0/delete", &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    // Deleting the only pool while enabled is rejected; disable first.
    assert_eq!(
        ui.post("/services/dhcp/pools/0/delete", &[]).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        ui.post(
            "/services/dhcp/settings",
            &[
                ("enabled", ""),
                ("authoritative", "1"),
                ("default_lease_time", "3600"),
                ("max_lease_time", "7200")
            ]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post("/services/dhcp/pools/0/delete", &[]).await.status,
        StatusCode::SEE_OTHER
    );
    assert!(ui.t.state.config().dhcp.interfaces.is_empty());
    assert_eq!(
        ui.post("/services/dhcp/pools/5/delete", &[]).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn ui_dns_forms_flow() {
    let ui = Ui::admin().await;
    let settings = [
        ("enabled", "1"),
        ("port", "53"),
        ("interfaces", "127.0.0.1\n192.168.1.1"),
        ("access_control", "192.168.1.0/24"),
        ("dnssec", "1"),
        ("harden", "1"),
        ("hide_identity", "1"),
        ("hide_version", "1"),
        ("prefetch", "1"),
        ("qname_minimisation", "1"),
        ("num_threads", "2"),
        ("msg_cache_size", "8388608"),
        ("rrset_cache_size", "2097152"),
        ("cache_min_ttl", "60"),
        ("cache_max_ttl", "43200"),
        ("forwarders", "9.9.9.9@853\n1.1.1.1"),
    ];
    let resp = ui.post("/services/dns/settings", &settings).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let d = ui.t.state.config().dns;
    assert_eq!(d.num_threads, 2);
    assert_eq!(d.forwarders.len(), 2);
    assert_eq!(d.forwarders[0].port, Some(853));
    assert_eq!(d.forwarders[1].port, None);

    let host = [
        ("hostname", "nas"),
        ("domain", "home.arpa"),
        ("record_type", "a"),
        ("value", "192.168.1.20"),
        ("description", "NAS"),
    ];
    let resp = ui.post("/services/dns/overrides/host", &host).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    let domain = [
        ("domain", "corp.example"),
        ("servers", "10.99.0.53\n10.99.0.54"),
        ("description", "corp"),
    ];
    let resp = ui.post("/services/dns/overrides/domain", &domain).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    let page = ui.get("/services/dns").await;
    assert!(page.body.contains("nas"));
    assert!(page.body.contains("corp.example"));
    assert!(page.body.contains("9.9.9.9@853"));

    let bad = ui
        .post(
            "/services/dns/overrides/host",
            &[
                ("hostname", "bad"),
                ("domain", "home.arpa"),
                ("record_type", "a"),
                ("value", "not-an-ip"),
            ],
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);

    let host_id = ui.t.state.config().dns.host_overrides[0].id.to_string();
    let dom_id = ui.t.state.config().dns.domain_overrides[0].id.to_string();
    assert_eq!(
        ui.post(
            &format!("/services/dns/overrides/host/{host_id}/delete"),
            &[]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(
            &format!("/services/dns/overrides/domain/{dom_id}/delete"),
            &[]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert!(
        ui.t.state.config().dns.host_overrides.is_empty()
            && ui.t.state.config().dns.domain_overrides.is_empty()
    );
}

#[tokio::test]
async fn ui_rad_and_ntp_forms_flow() {
    let ui = Ui::admin().await;
    assert_eq!(
        ui.post(
            "/interfaces/assignments",
            &iface_form("em0", "LAN", "static", "192.168.1.1", "24")
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post("/services/rad/settings", &[("enabled", "1")])
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let rad = [
        ("interface", "em0"),
        ("prefixes", "2001:db8:1::/64"),
        ("rdnss", "2001:db8:1::1"),
        ("dnssl", "home.arpa"),
        ("router_lifetime", "1800"),
        ("managed", ""),
        ("other", ""),
        ("auto_prefix", ""),
    ];
    let resp = ui.post("/services/rad/interfaces", &rad).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    assert_eq!(
        ui.post("/services/rad/settings", &[("enabled", "1")])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    let page = ui.get("/services/rad").await;
    assert!(page.body.contains("2001:db8:1::/64"));
    let bad = ui
        .post(
            "/services/rad/interfaces",
            &[
                ("interface", "em0"),
                ("prefixes", "not-a-prefix"),
                ("router_lifetime", "1800"),
            ],
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        ui.post("/services/rad/interfaces/0/delete", &[])
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        ui.post("/services/rad/settings", &[("enabled", "")])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post("/services/rad/interfaces/0/delete", &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );

    let ntp = [
        ("enabled", "1"),
        ("servers", "0.pool.ntp.org\n1.pool.ntp.org"),
        ("listen", "*"),
        ("constraints", "https://www.google.com/"),
    ];
    let resp = ui.post("/services/ntp", &ntp).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    let n = ui.t.state.config().ntp;
    assert!(n.enabled);
    assert_eq!(n.servers.len(), 2);
    assert_eq!(n.constraints, vec!["https://www.google.com/"]);
    let page = ui.get("/services/ntp").await;
    assert!(page.body.contains("0.pool.ntp.org"));
    let bad = ui
        .post(
            "/services/ntp",
            &[
                ("enabled", "1"),
                ("servers", ""),
                ("listen", ""),
                ("constraints", ""),
            ],
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn ui_wireguard_forms_never_render_secrets() {
    let ui = Ui::admin().await;
    assert_eq!(
        ui.post("/vpn/wireguard/settings", &[("enabled", "1")])
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let iface = [
        ("name", "wg0"),
        ("description", "road warrior"),
        ("private_key", KEY1),
        ("listen_port", "51820"),
        ("addresses", "10.200.0.1/24"),
        ("enabled", "1"),
    ];
    let resp = ui.post("/vpn/wireguard/interfaces", &iface).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    assert_eq!(
        ui.post("/vpn/wireguard/settings", &[("enabled", "1")])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    let page = ui.get("/vpn/wireguard").await;
    assert!(page.body.contains("wg0"));
    assert!(page.body.contains("road warrior"));
    assert!(page.body.contains("configured, hidden"));
    assert!(!page.body.contains(KEY1), "private key leaked into HTML");
    let wg_id = ui.t.state.config().wireguard.interfaces[0].id.to_string();

    let peer = [
        ("interface_id", wg_id.as_str()),
        ("description", "laptop"),
        ("public_key", KEY2),
        ("preshared_key", KEY3),
        ("endpoint", "vpn.example.com:51820"),
        ("allowed_ips", "10.200.0.2/32"),
        ("persistent_keepalive", "25"),
        ("enabled", "1"),
    ];
    let resp = ui.post("/vpn/wireguard/peers", &peer).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let page = ui.get("/vpn/wireguard").await;
    assert!(page.body.contains("laptop"));
    assert!(page.body.contains(KEY2), "public key should be visible");
    assert!(page.body.contains(">set<"));
    assert!(!page.body.contains(KEY3), "preshared key leaked into HTML");
    assert!(!page.body.contains(KEY1));
    assert_eq!(
        ui.t.state.config().wireguard.interfaces[0].private_key,
        KEY1
    );

    // Invalid interface name (must be wg<digits>) rejected
    let bad = ui
        .post(
            "/vpn/wireguard/interfaces",
            &[
                ("name", "em9"),
                ("private_key", KEY1),
                ("addresses", "10.9.0.1/24"),
            ],
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);

    let peer_id = ui.t.state.config().wireguard.interfaces[0].peers[0]
        .id
        .to_string();
    assert_eq!(
        ui.post(&format!("/vpn/wireguard/peers/{peer_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(&format!("/vpn/wireguard/interfaces/{wg_id}/delete"), &[])
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        ui.post("/vpn/wireguard/settings", &[("enabled", "")])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post(&format!("/vpn/wireguard/interfaces/{wg_id}/delete"), &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert!(ui.t.state.config().wireguard.interfaces.is_empty());
}

#[tokio::test]
async fn ui_bgp_and_ospf_forms_flow() {
    let ui = Ui::admin().await;
    let bgp = [
        ("enabled", "1"),
        ("asn", "65001"),
        ("router_id", "192.0.2.1"),
        ("networks", "203.0.113.0/24"),
        ("log_updates", "1"),
    ];
    let resp = ui.post("/routing/bgp/settings", &bgp).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let neighbor = [
        ("address", "192.0.2.2"),
        ("remote_as", "65002"),
        ("description", "upstream"),
        ("multihop", "2"),
        ("password", "bgp-md5-secret"),
        ("enabled", "1"),
    ];
    let resp = ui.post("/routing/bgp/neighbors", &neighbor).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let page = ui.get("/routing/bgp").await;
    assert!(page.body.contains("192.0.2.2"));
    assert!(page.body.contains("upstream"));
    assert!(
        !page.body.contains("bgp-md5-secret"),
        "BGP password leaked into HTML"
    );
    assert_eq!(ui.t.state.config().bgp.neighbors[0].remote_as, 65002);
    assert_eq!(
        ui.post("/routing/bgp/neighbors/0/delete", &[]).await.status,
        StatusCode::SEE_OTHER
    );

    // OSPF
    assert_eq!(
        ui.post(
            "/interfaces/assignments",
            &iface_form("em0", "LAN", "static", "192.168.1.1", "24")
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    let ospf = [
        ("enabled", "1"),
        ("router_id", "192.0.2.3"),
        ("fib_update", "1"),
    ];
    // Enabling OSPF with no areas is rejected.
    assert_eq!(
        ui.post("/routing/ospf/settings", &ospf).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        ui.post(
            "/routing/ospf/settings",
            &[
                ("enabled", ""),
                ("router_id", "192.0.2.3"),
                ("fib_update", "1")
            ]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    let area = [("area_id", "0.0.0.0")];
    let resp = ui.post("/routing/ospf/areas", &area).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let resp = ui
        .post(
            "/routing/ospf/areas/0/interfaces",
            &[("name", "em0"), ("metric", "10"), ("passive", "")],
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    let resp = ui.post("/routing/ospf/settings", &ospf).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    assert!(ui.t.state.config().ospf.enabled);
    // Adding an empty area while enabled is rejected.
    let empty_area = ui
        .post("/routing/ospf/areas", &[("area_id", "0.0.0.1")])
        .await;
    assert_eq!(empty_area.status, StatusCode::UNPROCESSABLE_ENTITY);
    let page = ui.get("/routing/ospf").await;
    assert!(page.body.contains("0.0.0.0"));
    assert!(page.body.contains("em0"));
    // Must disable before removing the only interface/area.
    assert_eq!(
        ui.post("/routing/ospf/areas/0/interfaces/0/delete", &[])
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        ui.post(
            "/routing/ospf/settings",
            &[
                ("enabled", ""),
                ("router_id", "192.0.2.3"),
                ("fib_update", "1")
            ]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post("/routing/ospf/areas/0/interfaces/0/delete", &[])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        ui.post("/routing/ospf/areas/0/delete", &[]).await.status,
        StatusCode::SEE_OTHER
    );
}

fn queue_status(mock: &opnrs_core::testing::MockExecutor) {
    mock.push_output(0, "OpenBSD 8.0\n", "");
    mock.push_output(0, "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tlladdr 00:11:22:33:44:55\n\tdescription: LAN\n\tstatus: active\n\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255\n", "");
    mock.push_output(0, "Routing tables\n\nInternet:\nDestination        Gateway            Flags   Refs      Use   Mtu  Prio Iface\ndefault            192.168.1.254      UGS        3    12345      -     8 em0\n", "");
    mock.push_output(0, "Routing tables\n\nInternet6:\n", "");
    mock.push_output(0, "pf\nsshd\nunbound\n", "");
    mock.push_output(0, "Status: Enabled for 0 days 01:00:00           Debug: Urgent\n\nState Table   Total   Rate\n  current entries   17\n", "");
    mock.push_output(0, "Name    Mtu   Network     Address               Ibytes     Obytes\nem0     1500  <Link>      08:00:27:cc:9e:06   10273446     701500\n", "");
}

#[tokio::test]
async fn ui_status_pages_render_mocked_output() {
    let ui = Ui::admin().await;
    queue_status(&ui.t.mock);
    let page = ui.get("/status/interfaces").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("em0"));
    assert!(page.body.contains("192.168.1.1/24"));
    assert!(page.body.contains("00:11:22:33:44:55"));
    assert!(page.body.contains("active"));
    assert!(page.body.contains("UP, BROADCAST, RUNNING"));

    queue_status(&ui.t.mock);
    let page = ui.get("/status/routes").await;
    assert!(page.body.contains("default"));
    assert!(page.body.contains("192.168.1.254"));
    assert!(page.body.contains("UGS"));

    queue_status(&ui.t.mock);
    // Status services also lists managed/enabled services and checks each.
    ui.t.mock.push_output(0, "pf\nsshd\nunbound\n", "");
    for _ in 0..3 {
        ui.t.mock.push_output(0, "", "");
    }
    let page = ui.get("/status/services").await;
    assert!(page.body.contains("Enabled"));
    assert!(page.body.contains(">17<"));
    assert!(page.body.contains("unbound"));

    // Partial command failure shows warning but page still renders.
    ui.t.mock.push_output(1, "", "uname: boom");
    for _ in 0..7 {
        ui.t.mock.push_output(0, "", "");
    }
    let page = ui.get("/status/interfaces").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Some status commands failed"));
}

#[tokio::test]
async fn ui_diagnostics_pages_run_commands() {
    let ui = Ui::admin().await;
    ui.t.mock.push_stdout("PING 192.168.1.1 (192.168.1.1): 56 data bytes\n64 bytes from 192.168.1.1: icmp_seq=0 ttl=64 time=0.4 ms\n");
    let resp = ui
        .post(
            "/diagnostics/ping",
            &[("target", "192.168.1.1"), ("count", "2")],
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "{}",
        &resp.body[..resp.body.len().min(500)]
    );
    assert!(resp.body.contains("code-output"));
    assert!(resp.body.contains("ping -c 2 192.168.1.1"));
    assert!(resp.body.contains("64 bytes from 192.168.1.1"));
    assert!(resp.body.contains("exit 0"));

    let bad = ui
        .post(
            "/diagnostics/ping",
            &[("target", "-c 5 127.0.0.1"), ("count", "2")],
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert!(bad.body.contains("Error 400"));

    ui.t.mock.push_stdout(
        "traceroute to example.com (93.184.216.34), 16 hops max\n 1  192.168.1.254  1.1 ms\n",
    );
    let resp = ui
        .post("/diagnostics/traceroute", &[("target", "example.com")])
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert!(resp.body.contains("traceroute -n -m 16 -w 2 example.com"));
    assert!(resp.body.contains("hops max"));

    ui.t.mock.push_stdout("93.184.216.34\n");
    let resp = ui
        .post(
            "/diagnostics/dns",
            &[("name", "example.com"), ("record_type", "A")],
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK);
    assert!(resp
        .body
        .contains("dig +short +time=3 +tries=1 example.com A"));
    assert!(resp.body.contains("93.184.216.34"));

    let events = ui.t.state.audit.read_events().unwrap();
    assert!(events
        .iter()
        .any(|e| e.action == "diagnostics.ping" && e.outcome == opnrs_core::AuditOutcome::Success));
    assert!(events
        .iter()
        .any(|e| e.action == "diagnostics.dns" && e.outcome == opnrs_core::AuditOutcome::Success));
}

#[tokio::test]
async fn ui_viewer_cannot_run_diagnostics() {
    let ui = Ui::admin().await;
    assert_eq!(
        ui.post(
            "/system/users",
            &[
                ("username", "carol"),
                ("password", "Quiet-Strong-Passw0rd#5"),
                ("role", "viewer"),
                ("description", "")
            ]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    let vc = ui.t.ui_login("carol", "Quiet-Strong-Passw0rd#5").await;
    let vcsrf = extract_meta_csrf(&ui.t.get_cookie("/", &vc).await.body).unwrap();
    let calls_before = ui.t.mock.call_count();
    let resp =
        ui.t.post_form(
            "/diagnostics/ping",
            Some(&vc),
            &[("_csrf", &vcsrf), ("target", "192.168.1.1"), ("count", "1")],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    assert_eq!(ui.t.mock.call_count(), calls_before);
}
