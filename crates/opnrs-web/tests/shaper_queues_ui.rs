mod common;

use axum::http::{Method, StatusCode};
use common::{TestClient, ADMIN_PASSWORD};
use opnrs_core::Id;
use opnrs_pf::FilterRule;
use serde_json::{json, Value};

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

fn valid_shaping_payload() -> Value {
    json!({
        "enabled": true,
        "state_limiters": [],
        "source_limiters": [],
        "classes": [],
        "queues": [
            {
                "name": "lan_root",
                "interface": "em0",
                "parent": null,
                "bandwidth_kbit": 100000,
                "min_kbit": 10000,
                "max_kbit": 100000,
                "burst_kbit": 20000,
                "burst_ms": 50,
                "flows": 1000,
                "qlimit": 5000,
                "default": false,
                "description": "LAN root"
            },
            {
                "name": "lan_default",
                "interface": "",
                "parent": "lan_root",
                "bandwidth_kbit": 50000,
                "min_kbit": null,
                "max_kbit": null,
                "burst_kbit": null,
                "burst_ms": null,
                "flows": null,
                "qlimit": null,
                "default": true,
                "description": "LAN default leaf"
            }
        ],
        "policies": [
            {
                "name": "guests",
                "enabled": true,
                "scope": "group",
                "target": "guest",
                "sources": ["192.168.1.128/25"],
                "interface": "em0",
                "parent": "lan_root",
                "bandwidth_kbit": 20000,
                "min_kbit": 5000,
                "max_kbit": 30000,
                "burst_kbit": 5000,
                "burst_ms": 100,
                "priority": 3,
                "delay_ms": 10,
                "description": "Guest network"
            }
        ]
    })
}

fn assert_see_other(resp: &common::Resp) {
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "unexpected response: {}",
        &resp.body[..resp.body.len().min(600)]
    );
}

#[tokio::test]
async fn shaper_api_queues_policies_roundtrip_and_validation() {
    let t = TestClient::new();
    let admin = t.create_token("admin").await;
    let auth = format!("Bearer {admin}");
    let hdr = [("authorization", auth.as_str())];

    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/shaper",
            Some(valid_shaping_payload()),
            &hdr,
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    let data = &put.json()["data"];
    assert_eq!(data["enabled"], true);
    assert_eq!(data["queues"].as_array().unwrap().len(), 2);
    assert_eq!(data["queues"][0]["name"], "lan_root");
    assert_eq!(data["queues"][1]["parent"], "lan_root");
    assert_eq!(data["policies"][0]["name"], "guests");
    assert_eq!(data["policies"][0]["sources"][0], "192.168.1.128/25");
    assert_eq!(data["policies"][0]["scope"], "group");

    let get = t.get("/api/v1/shaper", &hdr).await;
    assert_eq!(get.status, StatusCode::OK, "{}", get.body);
    assert_eq!(get.json()["data"]["queues"][0]["bandwidth_kbit"], 100000);
    assert_eq!(get.json()["data"]["policies"][0]["priority"], 3);
    let stored = t.state.config().firewall.traffic_shaping;
    assert_eq!(stored.queues.len(), 2);
    assert_eq!(stored.policies.len(), 1);
    assert_eq!(stored.policies[0].queue_name(), "pol_guests");

    // Missing default queue on an interface with queues -> 422.
    let mut missing_default = valid_shaping_payload();
    missing_default["queues"][1]["default"] = json!(false);
    let resp = t
        .json_req(Method::PUT, "/api/v1/shaper", Some(missing_default), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert!(resp.body.contains("missing_default_queue"), "{}", resp.body);

    // Duplicate queue names -> 422.
    let mut duplicate = valid_shaping_payload();
    duplicate["queues"] = json!([
        {
            "name": "dup_q",
            "interface": "em0",
            "bandwidth_kbit": 1000,
            "default": true
        },
        {
            "name": "dup_q",
            "interface": "em1",
            "bandwidth_kbit": 1000,
            "default": true
        }
    ]);
    duplicate["policies"] = json!([]);
    let resp = t
        .json_req(Method::PUT, "/api/v1/shaper", Some(duplicate), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert!(resp.body.contains("duplicate_queue_name"), "{}", resp.body);

    // Non-Overall policy without sources -> 422.
    let mut no_sources = valid_shaping_payload();
    no_sources["policies"][0]["sources"] = json!([]);
    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/shaper",
            Some(no_sources.clone()),
            &hdr,
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert!(resp.body.contains("empty_shaping_sources"), "{}", resp.body);
    let mut no_sources_overall = no_sources.clone();
    no_sources_overall["policies"][0]["scope"] = json!("overall");
    let resp = t
        .json_req(
            Method::PUT,
            "/api/v1/shaper",
            Some(no_sources_overall),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);

    // Unknown parent queue -> 422.
    let mut bad_parent = valid_shaping_payload();
    bad_parent["policies"][0]["parent"] = json!("ghost_parent");
    let resp = t
        .json_req(Method::PUT, "/api/v1/shaper", Some(bad_parent), &hdr)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert!(resp.body.contains("unknown_queue_parent"), "{}", resp.body);

    // Unknown queue referenced by a firewall rule -> 422.
    let rule = FilterRule {
        id: Id::new(),
        interface: "em0".into(),
        queue: Some("ghost_queue".into()),
        ..FilterRule::default()
    };
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/rules",
            Some(serde_json::to_value(&rule).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert!(resp.body.contains("unknown_queue"), "{}", resp.body);

    // Failed writes did not replace the last valid configuration.
    let stored = t.state.config().firewall.traffic_shaping;
    assert_eq!(stored.queues.len(), 2);
    assert_eq!(stored.policies.len(), 1);
    assert_eq!(stored.policies[0].name, "guests");
    assert!(stored.policies[0].sources.is_empty());
}

fn iface_form<'a>() -> Vec<(&'a str, &'a str)> {
    vec![
        ("name", "em0"),
        ("description", "LAN"),
        ("enabled", "1"),
        ("ipv4_mode", "static"),
        ("ipv4_address", "192.168.1.1"),
        ("ipv4_subnet_bits", "24"),
        ("ipv6_mode", "none"),
        ("ipv6_address", ""),
        ("ipv6_prefix_len", "64"),
        ("mtu", ""),
    ]
}

fn seed_shaping() -> Value {
    json!({
        "enabled": true,
        "state_limiters": [],
        "source_limiters": [],
        "classes": [],
        "queues": [
            {
                "name": "lan_root",
                "interface": "em0",
                "parent": null,
                "bandwidth_kbit": 100000,
                "default": false,
                "description": "LAN root queue"
            },
            {
                "name": "lan_default",
                "interface": "",
                "parent": "lan_root",
                "bandwidth_kbit": 50000,
                "default": true,
                "description": "LAN default leaf"
            }
        ],
        "policies": []
    })
}

#[tokio::test]
async fn shaper_ui_queues_policies_rule_reference_and_delete() {
    let ui = Ui::admin().await;

    let iface = ui.post("/interfaces/assignments", &iface_form()).await;
    assert_see_other(&iface);

    let admin = ui.t.create_token("admin").await;
    let auth = format!("Bearer {admin}");
    let seeded =
        ui.t.json_req(
            Method::PUT,
            "/api/v1/shaper",
            Some(seed_shaping()),
            &[("authorization", auth.as_str())],
        )
        .await;
    assert_eq!(seeded.status, StatusCode::OK, "{}", seeded.body);

    let page = ui.get("/firewall/shaper").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Bandwidth Queues"));
    assert!(page.body.contains("Shaping Policies"));
    assert!(page.body.contains("lan_root"));
    assert!(page.body.contains("lan_default"));
    assert!(page.body.contains("egress-only"));
    assert!(page.body.contains("ALTQ"));
    assert!(page.body.contains("match out"));
    assert!(page.body.contains("pol_"));
    assert!(page.body.contains("exactly one default leaf queue"));
    assert!(page.body.contains("/firewall/shaper/queues"));
    assert!(page.body.contains("/firewall/shaper/policies"));

    // Add a child queue through the UI.
    let add_queue = ui
        .post(
            "/firewall/shaper/queues",
            &[
                ("name", "lan_voice"),
                ("interface", ""),
                ("parent", "lan_root"),
                ("bandwidth_kbit", "20000"),
                ("min_kbit", ""),
                ("max_kbit", "30000"),
                ("burst_kbit", ""),
                ("burst_ms", ""),
                ("flows", "200"),
                ("qlimit", "1000"),
                ("description", "Voice"),
            ],
        )
        .await;
    assert_see_other(&add_queue);
    assert!(add_queue.location().contains("/firewall/shaper"));
    let shaping = ui.t.state.config().firewall.traffic_shaping;
    assert_eq!(shaping.queues.len(), 3);
    let voice = shaping
        .queues
        .iter()
        .find(|q| q.name == "lan_voice")
        .expect("lan_voice queue");
    assert_eq!(voice.parent.as_deref(), Some("lan_root"));
    assert_eq!(voice.interface, "");
    assert_eq!(voice.bandwidth_kbit, 20000);
    assert_eq!(voice.max_kbit, Some(30000));
    assert_eq!(voice.flows, Some(200));
    assert_eq!(voice.qlimit, Some(1000));
    assert!(!voice.default);

    // Duplicate queue name is a 409 conflict.
    let dup_queue = ui
        .post(
            "/firewall/shaper/queues",
            &[
                ("name", "LAN_VOICE"),
                ("interface", ""),
                ("parent", "lan_root"),
                ("bandwidth_kbit", "20000"),
            ],
        )
        .await;
    assert_eq!(dup_queue.status, StatusCode::CONFLICT, "{}", dup_queue.body);
    assert_eq!(ui.t.state.config().firewall.traffic_shaping.queues.len(), 3);

    // A queue on a new interface without a default queue fails validation.
    let missing_default = ui
        .post(
            "/firewall/shaper/queues",
            &[
                ("name", "orphan_root"),
                ("interface", "em1"),
                ("parent", ""),
                ("bandwidth_kbit", "50000"),
            ],
        )
        .await;
    assert_eq!(
        missing_default.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        missing_default.body
    );
    assert_eq!(ui.t.state.config().firewall.traffic_shaping.queues.len(), 3);

    // Add a shaping policy through the UI.
    let add_policy = ui
        .post(
            "/firewall/shaper/policies",
            &[
                ("name", "guests"),
                ("enabled", "1"),
                ("scope", "group"),
                ("target", "guest"),
                ("sources", "192.168.1.128/25"),
                ("interface", "em0"),
                ("parent", "lan_root"),
                ("bandwidth_kbit", "20000"),
                ("min_kbit", "5000"),
                ("max_kbit", "30000"),
                ("burst_kbit", "5000"),
                ("burst_ms", "100"),
                ("priority", "3"),
                ("delay_ms", "10"),
                ("description", "Guest network"),
            ],
        )
        .await;
    assert_see_other(&add_policy);
    let shaping = ui.t.state.config().firewall.traffic_shaping;
    assert_eq!(shaping.policies.len(), 1);
    assert_eq!(shaping.policies[0].name, "guests");
    assert_eq!(shaping.policies[0].scope, opnrs_pf::ShapingScope::Group);
    assert_eq!(shaping.policies[0].sources, vec!["192.168.1.128/25"]);
    assert_eq!(shaping.policies[0].parent.as_deref(), Some("lan_root"));
    assert_eq!(shaping.policies[0].priority, Some(3));
    assert_eq!(shaping.policies[0].delay_ms, Some(10));
    assert!(shaping.policies[0].enabled);

    // Duplicate policy name conflict.
    let dup_policy = ui
        .post(
            "/firewall/shaper/policies",
            &[
                ("name", "GUESTS"),
                ("enabled", "1"),
                ("scope", "overall"),
                ("sources", ""),
                ("interface", "em0"),
                ("parent", "lan_root"),
                ("bandwidth_kbit", "10000"),
            ],
        )
        .await;
    assert_eq!(
        dup_policy.status,
        StatusCode::CONFLICT,
        "{}",
        dup_policy.body
    );

    // Non-Overall policy without sources fails validation.
    let policy_no_sources = ui
        .post(
            "/firewall/shaper/policies",
            &[
                ("name", "no_sources"),
                ("enabled", "1"),
                ("scope", "user"),
                ("sources", ""),
                ("interface", "em0"),
                ("parent", "lan_root"),
                ("bandwidth_kbit", "10000"),
            ],
        )
        .await;
    assert_eq!(
        policy_no_sources.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        policy_no_sources.body
    );

    // Rendering includes queues and generated policy match rules.
    let rendered =
        ui.t.state
            .registry
            .render_all(&ui.t.state.config())
            .unwrap();
    let pfconf = String::from_utf8_lossy(
        &rendered
            .artifacts
            .iter()
            .find(|a| a.path == "etc/pf.conf")
            .unwrap()
            .content,
    )
    .into_owned();
    assert!(
        pfconf.contains("queue lan_voice parent lan_root bandwidth 20000K"),
        "{pfconf}"
    );
    assert!(
        pfconf.contains("queue pol_guests parent lan_root bandwidth 20000K"),
        "{pfconf}"
    );
    let filter_anchor = String::from_utf8_lossy(
        &rendered
            .artifacts
            .iter()
            .find(|a| a.path.ends_with("opnrs-filter.anchor"))
            .unwrap()
            .content,
    )
    .into_owned();
    assert!(
        filter_anchor
            .contains("match out on em0 inet from 192.168.1.128/25 to any set queue pol_guests"),
        "{filter_anchor}"
    );

    // Shaper page shows the created queue and policy rows.
    let page = ui.get("/firewall/shaper").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("lan_voice"));
    assert!(page.body.contains("Voice"));
    assert!(page.body.contains("guests"));
    assert!(page.body.contains("pol_guests"));
    assert!(page.body.contains("Guest network"));
    assert!(page.body.contains("192.168.1.128/25"));

    // Rule editor exposes the queue selector with explicit and policy queues.
    let new_rule_page = ui.get("/firewall/rules/new").await;
    assert_eq!(new_rule_page.status, StatusCode::OK);
    assert!(new_rule_page.body.contains("name=\"queue\""));
    assert!(new_rule_page.body.contains("value=\"lan_root\""));
    assert!(new_rule_page.body.contains("value=\"lan_default\""));
    assert!(new_rule_page.body.contains("value=\"lan_voice\""));
    assert!(new_rule_page.body.contains("value=\"pol_guests\""));

    // Create a rule referencing an existing queue.
    let rule = [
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
        ("icmp_type", ""),
        ("schedule", ""),
        ("label", "shaped"),
        ("description", "queued web"),
        ("use_flags", ""),
        ("flags_set", ""),
        ("flags_keep", ""),
        ("state", "keep"),
        ("enabled", "1"),
        ("log", "1"),
        ("quick", "1"),
        ("queue", "lan_default"),
    ];
    let created = ui.post("/firewall/rules/new", &rule).await;
    assert_see_other(&created);
    let rules = ui.t.state.config().firewall.rules;
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].queue.as_deref(), Some("lan_default"));
    assert_eq!(rules[0].label, "shaped");

    let rule_id = rules[0].id.to_string();
    let edit_page = ui.get(&format!("/firewall/rules/{rule_id}/edit")).await;
    assert_eq!(edit_page.status, StatusCode::OK);
    assert!(edit_page.body.contains("value=\"lan_default\" selected"));

    // Unknown queue referenced by a rule fails validation.
    let mut bad_rule: Vec<(&str, &str)> = rule.to_vec();
    for pair in bad_rule.iter_mut() {
        if pair.0 == "queue" {
            pair.1 = "ghost_queue";
        }
    }
    let bad = ui.post("/firewall/rules/new", &bad_rule).await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", bad.body);
    assert_eq!(ui.t.state.config().firewall.rules.len(), 1);

    // Queue referenced by a rule cannot be deleted.
    let blocked = ui
        .post("/firewall/shaper/queues/lan_default/delete", &[])
        .await;
    assert_eq!(blocked.status, StatusCode::CONFLICT, "{}", blocked.body);
    assert!(ui
        .t
        .state
        .config()
        .firewall
        .traffic_shaping
        .queues
        .iter()
        .any(|q| q.name == "lan_default"));

    // Unreferenced queue and policy delete cleanly; missing names return 404.
    let deleted_queue = ui
        .post("/firewall/shaper/queues/lan_voice/delete", &[])
        .await;
    assert_see_other(&deleted_queue);
    assert!(!ui
        .t
        .state
        .config()
        .firewall
        .traffic_shaping
        .queues
        .iter()
        .any(|q| q.name == "lan_voice"));
    let deleted_policy = ui
        .post("/firewall/shaper/policies/guests/delete", &[])
        .await;
    assert_see_other(&deleted_policy);
    assert!(ui
        .t
        .state
        .config()
        .firewall
        .traffic_shaping
        .policies
        .is_empty());
    let missing_queue = ui
        .post("/firewall/shaper/queues/missing_queue/delete", &[])
        .await;
    assert_eq!(
        missing_queue.status,
        StatusCode::NOT_FOUND,
        "{}",
        missing_queue.body
    );
    let missing_policy = ui
        .post("/firewall/shaper/policies/missing_policy/delete", &[])
        .await;
    assert_eq!(
        missing_policy.status,
        StatusCode::NOT_FOUND,
        "{}",
        missing_policy.body
    );
}
