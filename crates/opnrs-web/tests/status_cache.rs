mod common;

use axum::http::StatusCode;
use common::TestClient;
use opnrs_web::state::MetricSample;
use opnrs_web::status::{InterfaceTraffic, PfInfo, SystemStatus};

fn cached_status() -> SystemStatus {
    SystemStatus {
        hostname: "cached-host".into(),
        domain: "lab.test".into(),
        platform: "CachedOS 9.9".into(),
        services: vec!["pf".into(), "sshd".into()],
        pf: PfInfo {
            enabled: Some(true),
            current_entries: Some(42),
            ..PfInfo::default()
        },
        traffic: vec![InterfaceTraffic {
            name: "em0".into(),
            in_bytes: 1024,
            out_bytes: 512,
        }],
        ..SystemStatus::default()
    }
}

#[tokio::test]
async fn dashboard_uses_cached_status_snapshot_without_running_commands() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", common::ADMIN_PASSWORD).await;
    t.state.store_status_snapshot(cached_status());
    let resp = t.get_cookie("/", &cookie).await;
    assert_eq!(resp.status, StatusCode::OK);
    assert!(
        resp.body.contains("CachedOS 9.9"),
        "dashboard must render cached snapshot"
    );
    assert!(resp.body.contains(">42<"));
    assert_eq!(
        t.mock.call_count(),
        0,
        "cached dashboard must not run status commands"
    );

    // Live chart hooks are present for progressive enhancement.
    assert!(resp.body.contains("data-live-charts"));
    assert!(resp
        .body
        .contains("data-charts-url=\"/api/v1/status/charts\""));
    assert!(resp.body.contains("data-chart-card=\"traffic\""));
    assert!(resp.body.contains("data-chart-card=\"pf\""));
    assert!(resp.body.contains("data-chart-line=\"rx\""));
    assert!(resp.body.contains("data-chart-line=\"tx\""));
    assert!(resp.body.contains("data-chart-line=\"pf\""));
    assert!(resp.body.contains("data-iface-bars"));
}

#[tokio::test]
async fn status_pages_and_api_use_cached_status_without_running_commands() {
    let t = TestClient::new();
    let (cookie, _) = t.admin_session().await;
    t.state.store_status_snapshot(cached_status());

    let page = t.get_cookie("/status/routes", &cookie).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("No routes available"));

    let api = t.get("/api/v1/status", &[("cookie", &cookie)]).await;
    assert_eq!(api.status, StatusCode::OK);
    assert_eq!(api.json()["data"]["platform"], "CachedOS 9.9");
    assert_eq!(
        t.mock.call_count(),
        0,
        "cached status handlers must not run commands"
    );
}

#[tokio::test]
async fn refresh_status_snapshot_reuses_cached_services_and_records_snapshot() {
    let t = TestClient::new();
    t.state.set_services_cache(vec!["pf".into(), "sshd".into()]);

    t.mock.push_output(0, "OpenBSD 8.0\n", "");
    t.mock.push_output(0, "em0: flags=8843<UP,RUNNING> mtu 1500\n\tlladdr 00:11:22:33:44:55\n\tstatus: active\n\tinet 192.168.1.1 netmask 0xffffff00\n", "");
    t.mock.push_output(
        0,
        "Routing tables\n\nInternet:\ndefault 192.168.1.254 UGS 0 0 - 8 em0\n",
        "",
    );
    t.mock.push_output(0, "Routing tables\n\nInternet6:\n", "");
    t.mock.push_output(
        0,
        "Status: Enabled\n\nState Table Total Rate\n  current entries 17\n",
        "",
    );
    t.mock.push_output(
        0,
        "Name Mtu Network Address Ibytes Obytes\nem0 1500 <Link> 08:00:27:cc:9e:06 1024 512\n",
        "",
    );
    t.mock.push_output(
        0,
        "11:10PM  up 1 day, 1:51, 2 users, load averages: 0.12, 0.18, 0.21\n",
        "",
    );
    t.mock.push_output(0, " procs memory page disks traps cpu\n r s avm fre flt re pi po fr sr wd0 cd0 int sys cs us sy id\n 0 12 120M 512M 100 0 0 0 0 0 10 0 50 1000 500 5 10 85\n", "");
    t.mock.push_output(
        0,
        "Filesystem Size Used Avail Capacity Mounted on\n/dev/wd0a 986M 246M 690M 27% /\n",
        "",
    );

    let status = opnrs_web::status::refresh_status_snapshot(&t.state);
    assert_eq!(status.platform, "OpenBSD 8.0");
    assert_eq!(status.services, vec!["pf", "sshd"]);
    assert_eq!(
        t.mock.call_count(),
        9,
        "cached services must skip rcctl ls on"
    );
    assert!(!t.mock.calls().iter().any(|c| c.program == "rcctl"));
    assert_eq!(
        t.state.status_snapshot().map(|s| s.platform),
        Some("OpenBSD 8.0".into())
    );
    assert_eq!(t.state.history().len(), 1);
    let load = status.metrics.load.as_ref().expect("load metrics");
    assert_eq!((load.one, load.five, load.fifteen), (0.12, 0.18, 0.21));
    let cpu = status.metrics.cpu.as_ref().expect("cpu metrics");
    assert_eq!(cpu.busy_pct(), 15.0);
    assert_eq!(
        status.metrics.memory_used_pct(),
        Some(120.0 / 632.0 * 100.0)
    );
    assert_eq!(status.metrics.disk.as_ref().map(|d| d.percent), Some(27.0));
}

#[tokio::test]
async fn refresh_services_cache_runs_rcctl_once_and_feeds_status_refresh() {
    let t = TestClient::new();
    t.mock.push_output(0, "pf\nsshd\n", "");
    assert!(opnrs_web::status::refresh_services_cache(&t.state));
    assert_eq!(
        t.state.services_cache(),
        Some(vec!["pf".into(), "sshd".into()])
    );

    t.mock.push_output(0, "OpenBSD 8.0\n", "");
    t.mock.push_output(0, "", "");
    t.mock.push_output(0, "", "");
    t.mock.push_output(0, "", "");
    t.mock.push_output(0, "Status: Disabled\n", "");
    t.mock.push_output(0, "", "");
    let status = opnrs_web::status::refresh_status_snapshot(&t.state);
    assert_eq!(status.services, vec!["pf", "sshd"]);
    assert_eq!(t.mock.call_count(), 10);
    assert_eq!(
        t.mock
            .calls()
            .iter()
            .filter(|c| c.program == "rcctl" && c.args == ["ls", "on"])
            .count(),
        1
    );
}

#[tokio::test]
async fn live_charts_endpoint_returns_history_and_interface_bars() {
    let t = TestClient::with_clock();
    let (cookie, _) = t.admin_session().await;
    t.state.push_history_sample(MetricSample {
        at: 1_699_999_980,
        pf_entries: Some(10),
        rx_bytes: 1_000,
        tx_bytes: 500,
        dirty: false,
    });
    t.state.push_history_sample(MetricSample {
        at: 1_699_999_990,
        pf_entries: Some(25),
        rx_bytes: 3_048,
        tx_bytes: 1_524,
        dirty: false,
    });
    t.state.push_history_sample(MetricSample {
        at: 1_700_000_000,
        pf_entries: Some(40),
        rx_bytes: 5_096,
        tx_bytes: 2_548,
        dirty: false,
    });
    let mut snap = cached_status();
    snap.traffic = vec![InterfaceTraffic {
        name: "em0".into(),
        in_bytes: 1024,
        out_bytes: 512,
    }];
    t.state.store_status_snapshot(snap);

    let resp = t.get("/api/v1/status/charts", &[("cookie", &cookie)]).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let j = resp.json();
    let d = &j["data"];
    assert_eq!(d["traffic_chart"]["has_data"], true);
    assert!(d["traffic_chart"]["rx_points"]
        .as_str()
        .unwrap()
        .contains(','));
    assert!(d["traffic_chart"]["tx_points"]
        .as_str()
        .unwrap()
        .contains(','));
    assert_eq!(d["traffic_chart"]["sample_label"], "3 samples over 20s");
    assert_eq!(d["traffic_chart"]["y_ticks"].as_array().unwrap().len(), 5);
    assert_eq!(d["traffic_chart"]["x_ticks"].as_array().unwrap().len(), 2);
    assert!(d["traffic_chart"]["y_ticks"][0]["label"]
        .as_str()
        .unwrap()
        .ends_with("/s"));
    assert_eq!(
        d["traffic_chart"]["x_ticks"][0]["label"]
            .as_str()
            .unwrap()
            .len(),
        8
    );
    assert_eq!(d["pf_chart"]["has_data"], true);
    assert_eq!(d["pf_chart"]["current"], "40");
    assert_eq!(d["pf_chart"]["y_ticks"].as_array().unwrap().len(), 5);
    assert_eq!(d["pf_chart"]["x_ticks"].as_array().unwrap().len(), 3);
    assert_eq!(d["iface_bars"][0]["name"], "em0");
    assert_eq!(d["iface_bars"][0]["rx_human"], "1.0 KiB");
    assert_eq!(
        t.mock.call_count(),
        0,
        "charts endpoint must read cached state only"
    );
}

#[tokio::test]
async fn live_charts_endpoint_requires_authentication() {
    let t = TestClient::new();
    let resp = t.get("/api/v1/status/charts", &[]).await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn services_page_and_api_reuse_cached_enabled_services() {
    let t = TestClient::new();
    let (cookie, _) = t.admin_session().await;
    let mut snap = cached_status();
    snap.services = vec!["pf".into(), "sshd".into()];
    t.state.store_status_snapshot(snap);

    // Managed pf + enabled sshd -> only two rcctl check calls, no rcctl ls on.
    t.mock.push_output(0, "", "");
    t.mock.push_output(0, "", "");
    let page = t.get_cookie("/status/services", &cookie).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("pf(4) Status"));
    assert_eq!(
        t.mock.call_count(),
        2,
        "service page must skip rcctl ls on when cached"
    );
    assert!(t
        .mock
        .calls()
        .iter()
        .all(|c| c.program == "rcctl" && c.args.first().map(String::as_str) == Some("check")));

    t.mock.clear();
    t.mock.push_output(0, "", "");
    t.mock.push_output(0, "", "");
    let api = t.get("/api/v1/services", &[("cookie", &cookie)]).await;
    assert_eq!(api.status, StatusCode::OK, "{}", api.body);
    assert_eq!(
        api.json()["meta"]["enabled"],
        serde_json::json!(["pf", "sshd"])
    );
    assert_eq!(
        t.mock.call_count(),
        2,
        "services API must skip rcctl ls on when cached"
    );
}
