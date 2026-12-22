mod common;

use axum::http::{Method, StatusCode};
use common::{TestClient, ADMIN_PASSWORD};
use serde_json::json;

#[tokio::test]
async fn encrypted_backup_roundtrip_restores_config_and_audits() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let auth = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    // Short passphrases are rejected.
    let bad = t
        .json_req(
            Method::POST,
            "/api/v1/config/backup/encrypt",
            Some(json!({"passphrase": "short"})),
            &auth,
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    // Change hostname after taking the backup; restore should bring it back.
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/system",
            Some(json!({
                "hostname": "before-backup",
                "domain": "home.arpa",
                "timezone": "UTC",
                "dns_servers": []
            })),
            &auth,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    let enc = t
        .json_req(
            Method::POST,
            "/api/v1/config/backup/encrypt",
            Some(json!({"passphrase": "Backup-Passphrase-2026"})),
            &auth,
        )
        .await;
    assert_eq!(enc.status, StatusCode::OK, "{}", enc.body);
    let j = enc.json();
    assert_eq!(j["data"]["format"], "opnrs-backup-v1");
    let blob = j["data"]["data"].as_str().unwrap().to_string();
    assert!(!blob.contains("before-backup"));
    assert!(blob.len() > 80);

    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/system",
            Some(json!({
                "hostname": "after-backup",
                "domain": "home.arpa",
                "timezone": "UTC",
                "dns_servers": []
            })),
            &auth,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);

    // Wrong passphrase is rejected generically and does not change config.
    let wrong = t
        .json_req(
            Method::POST,
            "/api/v1/config/backup/decrypt-import",
            Some(json!({"passphrase": "Wrong-Passphrase-2026", "data": blob})),
            &auth,
        )
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert!(!wrong.body.contains("Wrong-Passphrase-2026"));
    let sys = t
        .get("/api/v1/system", &[("cookie", cookie.as_str())])
        .await;
    assert_eq!(sys.json()["data"]["hostname"], "after-backup");

    // Corrupt blob rejected.
    let corrupt = t
        .json_req(
            Method::POST,
            "/api/v1/config/backup/decrypt-import",
            Some(json!({"passphrase": "Backup-Passphrase-2026", "data": "not base64!!"})),
            &auth,
        )
        .await;
    assert_eq!(corrupt.status, StatusCode::BAD_REQUEST);

    let restored = t
        .json_req(
            Method::POST,
            "/api/v1/config/backup/decrypt-import",
            Some(json!({"passphrase": "Backup-Passphrase-2026", "data": blob})),
            &auth,
        )
        .await;
    assert_eq!(restored.status, StatusCode::OK, "{}", restored.body);
    let j = restored.json();
    assert_eq!(j["data"]["restored"], true);
    assert_eq!(j["data"]["applied"], false);
    let sys = t
        .get("/api/v1/system", &[("cookie", cookie.as_str())])
        .await;
    assert_eq!(sys.json()["data"]["hostname"], "before-backup");
    // Old password hash remains redacted in responses.
    let cfg = t
        .get("/api/v1/config", &[("cookie", cookie.as_str())])
        .await;
    assert!(!cfg.body.contains("$argon2"));

    let events = t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "config.backup.encrypt"));
    assert!(events.iter().any(|e| e.action == "config.backup.restore"));
    assert!(!events
        .iter()
        .any(|e| e.detail.as_deref().unwrap_or("").contains("Passphrase")));
}

#[tokio::test]
async fn encrypted_backup_requires_admin() {
    let t = TestClient::new();
    let op = t.create_token("operator").await;
    let auth = format!("Bearer {op}");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/config/backup/encrypt",
            Some(json!({"passphrase": "Backup-Passphrase-2026"})),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn power_endpoints_require_confirmation_and_admin() {
    let t = TestClient::new();
    let viewer = t.create_token("viewer").await;
    let viewer_auth = format!("Bearer {viewer}");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/system/reboot",
            Some(json!({"confirm": "CONFIRM"})),
            &[("authorization", &viewer_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(t.mock.calls().len(), 0);

    let admin = t.create_token("admin").await;
    let admin_auth = format!("Bearer {admin}");
    for body in [
        json!({}),
        json!({"confirm": "yes"}),
        json!({"confirm": "REBOOT"}),
    ] {
        let r = t
            .json_req(
                Method::POST,
                "/api/v1/system/reboot",
                Some(body),
                &[("authorization", &admin_auth)],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(t.mock.calls().len(), 0);

    t.mock.push_stdout("");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/system/reboot",
            Some(json!({"confirm": "CONFIRM"})),
            &[("authorization", &admin_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["data"]["requested"], true);
    let call = t
        .mock
        .calls()
        .into_iter()
        .find(|c| c.program == "shutdown")
        .unwrap();
    assert_eq!(call.args, vec!["-r", "now"]);
    let events = t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "system.reboot"));

    t.mock.push_stdout("");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/system/shutdown",
            Some(json!({"confirm": "CONFIRM"})),
            &[("authorization", &admin_auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let call = t
        .mock
        .calls()
        .into_iter()
        .find(|c| c.program == "shutdown" && c.args.contains(&"-p".to_string()))
        .unwrap();
    assert_eq!(call.args, vec!["-p", "now"]);
    let _ = ADMIN_PASSWORD;
}
