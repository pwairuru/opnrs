mod common;

use axum::http::{Method, StatusCode};
use common::TestClient;
use opnrs_config::BackupConfig;
use opnrs_core::Id;
use opnrs_services::ddns::{DdnsConfig, DdnsProvider, DdnsService, HttpMethod};
use opnrs_services::ha::{HaConfig, HaConfigSync};
use opnrs_services::monitor::{MonitorConfig, WebhookTarget};

#[tokio::test]
async fn api_and_ui_redact_secret_urls_and_preserve_them_on_roundtrip() {
    let t = TestClient::new();
    let admin = t.create_token("admin").await;
    let auth = format!("Bearer {admin}");
    let hdr = [("authorization", auth.as_str())];

    // Backup remote upload URL and token.
    let backup = BackupConfig {
        remote_url: Some(
            "https://backup-user:backup-pass@backup.example.test/upload?token=backup-secret".into(),
        ),
        remote_token: Some("BackupRemoteToken-Secret".into()),
        ..BackupConfig::default()
    };
    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/backup",
            Some(serde_json::to_value(&backup).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert!(!put.body.contains("backup-secret"));
    assert!(!put.body.contains("backup-pass"));
    assert!(!put.body.contains("BackupRemoteToken-Secret"));
    assert_eq!(
        put.json()["data"]["remote_url"],
        "https://backup.example.test/[redacted]"
    );
    assert_eq!(put.json()["data"]["remote_token"], "[redacted]");
    assert_eq!(t.state.config().backup.remote_url, backup.remote_url);
    let roundtrip = t
        .json_req(
            Method::PUT,
            "/api/v1/backup",
            Some(put.json()["data"].clone()),
            &hdr,
        )
        .await;
    assert_eq!(roundtrip.status, StatusCode::OK, "{}", roundtrip.body);
    assert_eq!(t.state.config().backup.remote_url, backup.remote_url);
    assert_eq!(
        t.state.config().backup.remote_token,
        Some("BackupRemoteToken-Secret".into())
    );
    let get_backup = t.get("/api/v1/backup", &hdr).await;
    assert!(!get_backup.body.contains("backup-secret"));
    assert!(!get_backup.body.contains("BackupRemoteToken-Secret"));

    // HA peer URL and dedicated peer token.
    let ha = HaConfig {
        config_sync: HaConfigSync {
            enabled: false,
            peer_url: "https://peer.example.test/sync?token=ha-secret".into(),
            peer_token: Some("HaPeerToken-Secret".into()),
            auto_push: false,
            verify_tls: true,
            timeout_secs: 5,
        },
        ..HaConfig::default()
    };
    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/ha",
            Some(serde_json::to_value(&ha).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert!(!put.body.contains("ha-secret"));
    assert!(!put.body.contains("HaPeerToken-Secret"));
    assert_eq!(
        put.json()["data"]["config_sync"]["peer_url"],
        "https://peer.example.test/[redacted]"
    );
    assert_eq!(
        put.json()["data"]["config_sync"]["peer_token"],
        "[redacted]"
    );
    assert_eq!(
        t.state.config().ha.config_sync.peer_url,
        ha.config_sync.peer_url
    );
    let roundtrip = t
        .json_req(
            Method::PUT,
            "/api/v1/ha",
            Some(put.json()["data"].clone()),
            &hdr,
        )
        .await;
    assert_eq!(roundtrip.status, StatusCode::OK, "{}", roundtrip.body);
    assert_eq!(
        t.state.config().ha.config_sync.peer_url,
        ha.config_sync.peer_url
    );
    assert_eq!(
        t.state.config().ha.config_sync.peer_token,
        Some("HaPeerToken-Secret".into())
    );
    let get_ha = t.get("/api/v1/ha", &hdr).await;
    assert!(!get_ha.body.contains("ha-secret"));
    assert!(!get_ha.body.contains("HaPeerToken-Secret"));

    // DDNS update URL query token and password.
    let ddns = DdnsConfig {
        enabled: false,
        update_interval_secs: 300,
        services: vec![DdnsService {
            id: Id::parse("ddns-http").unwrap(),
            name: "fw.example.test".into(),
            enabled: true,
            description: String::new(),
            provider: DdnsProvider::Http {
                update_url:
                    "https://dns.example.test/update?host={hostname}&ip={address}&token=ddns-secret"
                        .into(),
                method: HttpMethod::Get,
                username: Some("ddns-user".into()),
                password: Some("DdnsPassword-Secret".into()),
            },
        }],
    };
    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/ddns",
            Some(serde_json::to_value(&ddns).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert!(!put.body.contains("ddns-secret"));
    assert!(!put.body.contains("DdnsPassword-Secret"));
    assert_eq!(
        put.json()["data"]["services"][0]["provider"]["update_url"],
        "https://dns.example.test/[redacted]"
    );
    assert_eq!(
        put.json()["data"]["services"][0]["provider"]["password"],
        "[redacted]"
    );
    let roundtrip = t
        .json_req(
            Method::PUT,
            "/api/v1/ddns",
            Some(put.json()["data"].clone()),
            &hdr,
        )
        .await;
    assert_eq!(roundtrip.status, StatusCode::OK, "{}", roundtrip.body);
    assert_eq!(
        t.state.config().ddns.services[0].provider,
        ddns.services[0].provider
    );
    let get_ddns = t.get("/api/v1/ddns", &hdr).await;
    assert!(!get_ddns.body.contains("ddns-secret"));
    assert!(!get_ddns.body.contains("DdnsPassword-Secret"));

    // Monitoring webhook URL with token in path/query and SMTP/token secrets.
    let mut monitoring = MonitorConfig::default();
    monitoring.webhooks.push(WebhookTarget {
        id: Id::parse("hook-1").unwrap(),
        name: "ops".into(),
        url: "https://hooks.example.test/services/T/B/SECRET?token=hook-secret".into(),
        enabled: true,
    });
    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/monitoring",
            Some(serde_json::to_value(&monitoring).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert!(!put.body.contains("hook-secret"));
    assert!(!put.body.contains("SECRET"));
    assert_eq!(
        put.json()["data"]["webhooks"][0]["url"],
        "https://hooks.example.test/[redacted]"
    );
    let roundtrip = t
        .json_req(
            Method::PUT,
            "/api/v1/monitoring",
            Some(put.json()["data"].clone()),
            &hdr,
        )
        .await;
    assert_eq!(roundtrip.status, StatusCode::OK, "{}", roundtrip.body);
    assert_eq!(
        t.state.config().monitoring.webhooks[0].url,
        monitoring.webhooks[0].url
    );
    let get_mon = t.get("/api/v1/monitoring", &hdr).await;
    assert!(!get_mon.body.contains("hook-secret"));
    assert!(!get_mon.body.contains("SECRET"));

    // Full config response redacts all of these URLs and secrets.
    let config = t.get("/api/v1/config", &hdr).await;
    assert_eq!(config.status, StatusCode::OK, "{}", config.body);
    for secret in [
        "backup-secret",
        "backup-pass",
        "BackupRemoteToken-Secret",
        "ha-secret",
        "HaPeerToken-Secret",
        "ddns-secret",
        "DdnsPassword-Secret",
        "hook-secret",
        "SECRET",
    ] {
        assert!(!config.body.contains(secret), "leaked {secret} in /config");
    }
    assert_eq!(
        config.json()["data"]["backup"]["remote_url"],
        "https://backup.example.test/[redacted]"
    );
    assert_eq!(
        config.json()["data"]["ha"]["config_sync"]["peer_url"],
        "https://peer.example.test/[redacted]"
    );
    assert_eq!(
        config.json()["data"]["ddns"]["services"][0]["provider"]["update_url"],
        "https://dns.example.test/[redacted]"
    );
    assert_eq!(
        config.json()["data"]["monitoring"]["webhooks"][0]["url"],
        "https://hooks.example.test/[redacted]"
    );

    // Admin UI pages render only the redacted display forms.
    let cookie = t.ui_login("admin", common::ADMIN_PASSWORD).await;
    for (path, expected) in [
        (
            "/system/backup/auto",
            "https://backup.example.test/[redacted]",
        ),
        ("/interfaces/ha", "https://peer.example.test/[redacted]"),
        ("/services/ddns", "https://dns.example.test/[redacted]"),
        (
            "/status/monitoring",
            "https://hooks.example.test/[redacted]",
        ),
    ] {
        let page = t.get_cookie(path, &cookie).await;
        assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
        assert!(page.body.contains(expected), "{path} missing {expected}");
        for secret in [
            "backup-secret",
            "backup-pass",
            "BackupRemoteToken-Secret",
            "ha-secret",
            "HaPeerToken-Secret",
            "ddns-secret",
            "DdnsPassword-Secret",
            "hook-secret",
            "SECRET",
        ] {
            assert!(!page.body.contains(secret), "{path} leaked {secret}");
        }
    }
}
