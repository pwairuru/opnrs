mod common;

use axum::http::StatusCode;
use common::{TestClient, ADMIN_PASSWORD};

const IFCONFIG: &str = "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tlladdr 00:11:22:33:44:55\n\tstatus: active\n\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255\n";

const ROUTES4: &str = "Routing tables\n\nInternet:\nDestination        Gateway            Flags   Refs      Use   Mtu  Prio Iface\ndefault            192.168.1.254      UGS        3    12345      -     8 em0\n";

const ROUTES6: &str = "Routing tables\n\nInternet6:\nDestination                       Gateway                       Flags   Refs      Use   Mtu  Prio Iface\n::1                               ::1                           UHl        0        0  32768     1 lo0\n";

fn queue_status(mock: &opnrs_core::testing::MockExecutor) {
    mock.push_output(0, "OpenBSD 8.0\n", "");
    mock.push_output(0, IFCONFIG, "");
    mock.push_output(0, ROUTES4, "");
    mock.push_output(0, ROUTES6, "");
    mock.push_output(0, "pf\nsshd\n", "");
    mock.push_output(0, "Status: Enabled for 0 days 01:00:00           Debug: Urgent\n\nState Table   Total   Rate\n  current entries   17\n", "");
    mock.push_output(0, "Name    Mtu   Network     Address               Ibytes     Obytes\nem0     1500  <Link>      08:00:27:cc:9e:06   10273446     701500\n", "");
}

#[tokio::test]
async fn health_and_status_report_simulated_flag() {
    let t = TestClient::new();
    assert!(!t.state.is_simulated());

    let health = t.get("/api/v1/health", &[]).await;
    assert_eq!(health.status, StatusCode::OK);
    assert_eq!(health.json()["data"]["simulated"], false);

    let (cookie, _) = t.admin_session().await;
    queue_status(&t.mock);
    let status = t.get("/api/v1/status", &[("cookie", &cookie)]).await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.json()["data"]["simulated"], false);

    t.state.set_simulated(true);
    assert!(t.state.is_simulated());
    let health = t.get("/api/v1/health", &[]).await;
    assert_eq!(health.status, StatusCode::OK);
    assert_eq!(health.json()["data"]["simulated"], true);
    assert_eq!(health.json()["data"]["status"], "ok");

    queue_status(&t.mock);
    let status = t.get("/api/v1/status", &[("cookie", &cookie)]).await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.json()["data"]["simulated"], true);
    assert_eq!(status.json()["data"]["platform"], "OpenBSD 8.0");

    t.state.set_simulated(false);
    assert!(!t.state.is_simulated());
    let health = t.get("/api/v1/health", &[]).await;
    assert_eq!(health.json()["data"]["simulated"], false);
}

#[tokio::test]
async fn ui_shows_simulation_banner_only_when_simulated() {
    let t = TestClient::new();
    let marker = "class=\"simulation-banner\"";
    let text = "SIMULATION MODE: interfaces, routes, pf states and traffic counters are mocked";

    let login = t.get("/login", &[]).await;
    assert_eq!(login.status, StatusCode::OK);
    assert!(!login.body.contains(marker));
    assert!(!login.body.contains("SIMULATION MODE"));

    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    for path in [
        "/",
        "/status/interfaces",
        "/status/routes",
        "/system/general",
    ] {
        let page = t.get_cookie(path, &cookie).await;
        assert_eq!(page.status, StatusCode::OK, "GET {path}");
        assert!(
            !page.body.contains(marker),
            "{path} must not show simulation banner by default"
        );
        assert!(
            !page.body.contains("SIMULATION MODE"),
            "{path} must not mention simulation by default"
        );
    }

    t.state.set_simulated(true);

    let login = t.get("/login", &[]).await;
    assert_eq!(login.status, StatusCode::OK);
    assert!(login.body.contains(marker));
    assert!(login.body.contains(text));
    assert!(login.body.contains("role=\"alert\""));

    for path in ["/", "/status/interfaces"] {
        let page = t.get_cookie(path, &cookie).await;
        assert_eq!(page.status, StatusCode::OK, "GET {path}");
        assert!(
            page.body.contains(marker),
            "{path} should show simulation banner"
        );
        assert!(page.body.contains(text), "{path} banner text");
        assert!(
            page.body.contains("id=\"simulation-banner\""),
            "{path} banner id"
        );
        let banner_at = page.body.find(marker).unwrap();
        let main_at = page.body.find("class=\"page-content").unwrap();
        let content_at = page.body.find("class=\"page-content-head\"").unwrap();
        assert!(
            banner_at > main_at && banner_at < content_at,
            "{path} banner placed above page content"
        );
        // The banner must not collide with the flash alert selector used by UI tests.
        assert!(!page.body.contains("class=\"alert simulation-banner\""));
        assert_eq!(
            page.body.matches(marker).count(),
            1,
            "{path} exactly one warning banner"
        );
    }
}
