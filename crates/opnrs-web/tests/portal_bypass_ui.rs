mod common;

use axum::http::{Method, StatusCode};
use common::{make_user, TestClient, ADMIN_PASSWORD};
use opnrs_auth::{PasswordHasher, Role};
use serde_json::json;

fn assert_see_other(resp: &common::Resp) {
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "unexpected response: {}",
        &resp.body[..resp.body.len().min(600)]
    );
}

#[tokio::test]
async fn portal_bypass_api_create_validate_rbac_delete() {
    let t = TestClient::new();
    let admin = t.create_token("admin").await;
    let admin_hdr = format!("Bearer {admin}");
    let ah = [("authorization", admin_hdr.as_str())];

    let created = t
        .json_req(
            Method::POST,
            "/api/v1/captiveportal/bypass",
            Some(json!({
                "kind": "mac",
                "value": "aa:bb:cc:dd:ee:ff",
                "description": "printer",
                "expires_at": 1_800_000_000u64,
                "bandwidth_kbit": 5000
            })),
            &ah,
        )
        .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    let entry = &created.json()["data"];
    assert_eq!(entry["kind"], "mac");
    assert_eq!(entry["value"], "aa:bb:cc:dd:ee:ff");
    assert_eq!(entry["description"], "printer");
    assert_eq!(entry["enabled"], true);
    assert_eq!(entry["bandwidth_kbit"], 5000);
    let id = entry["id"].as_str().expect("entry id").to_string();
    assert!(!id.is_empty());
    let stored = t.state.config().captiveportal.bypass_entries;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].value, "aa:bb:cc:dd:ee:ff");
    assert!(stored[0].enabled);

    // Defaults: enabled true, empty description, optional fields unset.
    let defaulted = t
        .json_req(
            Method::POST,
            "/api/v1/captiveportal/bypass",
            Some(json!({ "kind": "ipv4", "value": "192.168.1.50" })),
            &ah,
        )
        .await;
    assert_eq!(defaulted.status, StatusCode::OK, "{}", defaulted.body);
    let defaulted_data = &defaulted.json()["data"];
    assert_eq!(defaulted_data["enabled"], true);
    assert_eq!(defaulted_data["description"], "");
    assert!(defaulted_data["expires_at"].is_null());
    assert_eq!(t.state.config().captiveportal.bypass_entries.len(), 2);

    // Invalid values and canonical duplicates are rejected by validation (422).
    for bad in [
        json!({ "kind": "mac", "value": "not-a-mac" }),
        json!({ "kind": "ipv4", "value": "999.1.1.1" }),
        json!({ "kind": "mac", "value": "AA:BB:CC:DD:EE:FF" }),
    ] {
        let resp = t
            .json_req(Method::POST, "/api/v1/captiveportal/bypass", Some(bad), &ah)
            .await;
        assert_eq!(
            resp.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            resp.body
        );
    }
    assert_eq!(t.state.config().captiveportal.bypass_entries.len(), 2);

    // Viewer can read config but cannot create or delete bypass entries.
    let viewer = t.create_token("viewer").await;
    let viewer_hdr = format!("Bearer {viewer}");
    let vh = [("authorization", viewer_hdr.as_str())];
    let get = t.get("/api/v1/captiveportal", &vh).await;
    assert_eq!(get.status, StatusCode::OK, "{}", get.body);
    assert!(
        get.body.contains("aa:bb:cc:dd:ee:ff"),
        "bypass entries should be visible in config GET"
    );
    let viewer_post = t
        .json_req(
            Method::POST,
            "/api/v1/captiveportal/bypass",
            Some(json!({ "kind": "ipv6", "value": "2001:db8::10" })),
            &vh,
        )
        .await;
    assert_eq!(
        viewer_post.status,
        StatusCode::FORBIDDEN,
        "{}",
        viewer_post.body
    );
    let viewer_delete = t
        .json_req(
            Method::DELETE,
            &format!("/api/v1/captiveportal/bypass/{id}"),
            None,
            &vh,
        )
        .await;
    assert_eq!(
        viewer_delete.status,
        StatusCode::FORBIDDEN,
        "{}",
        viewer_delete.body
    );

    // Operator (write without admin) may create and delete bypass entries.
    let operator = t.create_token("operator").await;
    let operator_hdr = format!("Bearer {operator}");
    let oh = [("authorization", operator_hdr.as_str())];
    let op_create = t
        .json_req(
            Method::POST,
            "/api/v1/captiveportal/bypass",
            Some(json!({ "kind": "ipv6", "value": "2001:db8::10" })),
            &oh,
        )
        .await;
    assert_eq!(op_create.status, StatusCode::OK, "{}", op_create.body);
    let op_id = op_create.json()["data"]["id"]
        .as_str()
        .expect("operator entry id")
        .to_string();
    let op_delete = t
        .json_req(
            Method::DELETE,
            &format!("/api/v1/captiveportal/bypass/{op_id}"),
            None,
            &oh,
        )
        .await;
    assert_eq!(op_delete.status, StatusCode::OK, "{}", op_delete.body);
    assert_eq!(op_delete.json()["data"]["deleted"], op_id);
    assert_eq!(t.state.config().captiveportal.bypass_entries.len(), 2);

    // Delete by id removes the entry; deleting again is 404.
    let deleted = t
        .json_req(
            Method::DELETE,
            &format!("/api/v1/captiveportal/bypass/{id}"),
            None,
            &ah,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.body);
    assert_eq!(deleted.json()["data"]["deleted"], id);
    assert_eq!(t.state.config().captiveportal.bypass_entries.len(), 1);
    let missing = t
        .json_req(
            Method::DELETE,
            &format!("/api/v1/captiveportal/bypass/{id}"),
            None,
            &ah,
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.body);
}

struct Session {
    cookie: String,
    csrf: String,
}

impl Session {
    async fn login(t: &TestClient, username: &str, password: &str) -> Self {
        let cookie = t.ui_login(username, password).await;
        let csrf = t.ui_csrf(&cookie).await;
        Session { cookie, csrf }
    }

    async fn post(&self, t: &TestClient, path: &str, fields: &[(&str, &str)]) -> common::Resp {
        let mut form: Vec<(&str, &str)> = vec![("_csrf", &self.csrf)];
        form.extend_from_slice(fields);
        t.post_form(path, Some(&self.cookie), &form).await
    }

    async fn get(&self, t: &TestClient, path: &str) -> common::Resp {
        t.get_cookie(path, &self.cookie).await
    }
}

#[tokio::test]
async fn portal_bypass_ui_page_add_display_delete_and_rbac() {
    let hasher = PasswordHasher::testing();
    let mut cfg = common::base_config(&hasher);
    cfg.users.push(make_user(
        &hasher,
        "operator",
        "Operator-Pass-2026",
        Role::Operator,
    ));
    cfg.users.push(make_user(
        &hasher,
        "viewer",
        "Viewer-Pass-2026",
        Role::Viewer,
    ));
    let t = TestClient::from_config(cfg, hasher);
    let admin = Session::login(&t, "admin", ADMIN_PASSWORD).await;

    let page = admin.get(&t, "/services/captiveportal").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Bypass Entries (MAC / IP / Subnet)"));
    assert!(page.body.contains("/services/captiveportal/bypass"));
    assert!(page.body.contains("opnrs_cp_bypass"));
    assert!(page.body.contains("spoofable"));
    assert!(page.body.contains("taken over"));
    assert!(page.body.contains("do not authenticate"));

    // Add an active MAC bypass entry through the form.
    let add_active = admin
        .post(
            &t,
            "/services/captiveportal/bypass",
            &[
                ("kind", "mac"),
                ("value", "aa:bb:cc:dd:ee:ff"),
                ("description", "Printer"),
                ("bandwidth_kbit", "2500"),
                ("expires_at", "1800000000"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_see_other(&add_active);
    assert!(add_active.location().contains("/services/captiveportal"));
    let cfg = t.state.config();
    assert_eq!(cfg.captiveportal.bypass_entries.len(), 1);
    let entry = &cfg.captiveportal.bypass_entries[0];
    assert_eq!(entry.kind, opnrs_services::captiveportal::BypassKind::Mac);
    assert_eq!(entry.value, "aa:bb:cc:dd:ee:ff");
    assert_eq!(entry.description, "Printer");
    assert_eq!(entry.bandwidth_kbit, Some(2500));
    assert_eq!(entry.expires_at, Some(1_800_000_000));
    assert!(entry.enabled);

    // Add an expired IPv4 entry and a disabled subnet entry.
    let add_expired = admin
        .post(
            &t,
            "/services/captiveportal/bypass",
            &[
                ("kind", "ipv4"),
                ("value", "192.168.1.77"),
                ("description", "Old laptop"),
                ("expires_at", "1600000000"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_see_other(&add_expired);
    let add_disabled = admin
        .post(
            &t,
            "/services/captiveportal/bypass",
            &[
                ("kind", "subnet"),
                ("value", "192.168.1.0/24"),
                ("description", "Guest subnet"),
            ],
        )
        .await;
    assert_see_other(&add_disabled);
    let cfg = t.state.config();
    assert_eq!(cfg.captiveportal.bypass_entries.len(), 3);
    assert!(
        !cfg.captiveportal
            .bypass_entries
            .iter()
            .find(|e| e.value == "192.168.1.0/24")
            .unwrap()
            .enabled
    );

    let page = admin.get(&t, "/services/captiveportal").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("aa:bb:cc:dd:ee:ff"));
    assert!(page.body.contains("Printer"));
    assert!(page.body.contains("badge-success\">active"));
    assert!(page.body.contains("192.168.1.77"));
    assert!(page.body.contains("badge-warning\">expired"));
    assert!(page.body.contains("192.168.1.0/24"));
    assert!(page.body.contains("badge-muted\">disabled"));
    assert!(page.body.contains("2500"));

    // Invalid value and duplicate return 422; invalid kind returns 400.
    let bad_value = admin
        .post(
            &t,
            "/services/captiveportal/bypass",
            &[("kind", "ipv4"), ("value", "999.1.1.1"), ("enabled", "1")],
        )
        .await;
    assert_eq!(
        bad_value.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        bad_value.body
    );
    let dup = admin
        .post(
            &t,
            "/services/captiveportal/bypass",
            &[
                ("kind", "mac"),
                ("value", "AA:BB:CC:DD:EE:FF"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(dup.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", dup.body);
    let bad_kind = admin
        .post(
            &t,
            "/services/captiveportal/bypass",
            &[("kind", "bogus"), ("value", "192.168.1.9")],
        )
        .await;
    assert_eq!(
        bad_kind.status,
        StatusCode::BAD_REQUEST,
        "{}",
        bad_kind.body
    );
    assert_eq!(t.state.config().captiveportal.bypass_entries.len(), 3);

    // Viewer is denied; operator may add and delete through the UI.
    let viewer = Session::login(&t, "viewer", "Viewer-Pass-2026").await;
    let viewer_post = viewer
        .post(
            &t,
            "/services/captiveportal/bypass",
            &[
                ("kind", "ipv6"),
                ("value", "2001:db8::20"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(
        viewer_post.status,
        StatusCode::FORBIDDEN,
        "{}",
        viewer_post.body
    );

    let operator = Session::login(&t, "operator", "Operator-Pass-2026").await;
    let op_add = operator
        .post(
            &t,
            "/services/captiveportal/bypass",
            &[
                ("kind", "ipv6"),
                ("value", "2001:db8::20"),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_see_other(&op_add);
    assert_eq!(t.state.config().captiveportal.bypass_entries.len(), 4);

    // Delete an entry through the form, then verify missing id is 404.
    let id = t.state.config().captiveportal.bypass_entries[0]
        .id
        .to_string();
    let delete = operator
        .post(
            &t,
            &format!("/services/captiveportal/bypass/{id}/delete"),
            &[],
        )
        .await;
    assert_see_other(&delete);
    assert_eq!(t.state.config().captiveportal.bypass_entries.len(), 3);
    let missing = operator
        .post(
            &t,
            &format!("/services/captiveportal/bypass/{id}/delete"),
            &[],
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.body);
}
