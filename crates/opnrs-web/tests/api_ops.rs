mod common;

use axum::http::{Method, StatusCode};
use common::TestClient;
use serde_json::json;

const IFCONFIG: &str = "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tlladdr 00:11:22:33:44:55\n\tdescription: LAN\n\tmedia: Ethernet autoselect (1000baseT full-duplex)\n\tstatus: active\n\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255\n\tinet6 fe80::211:22ff:fe33:4455%em0 prefixlen 64 scopeid 0x1\n";

const ROUTES4: &str = "Routing tables\n\nInternet:\nDestination        Gateway            Flags   Refs      Use   Mtu  Prio Iface\ndefault            192.168.1.254      UGS        3    12345      -     8 em0\n127.0.0.1          127.0.0.1          UHl        0        0  32768     1 lo0\n192.168.1.0/24     link#1             UC         1        0      -     4 em0\n";

const ROUTES6: &str = "Routing tables\n\nInternet6:\nDestination                       Gateway                       Flags   Refs      Use   Mtu  Prio Iface\n::/0                              fe80::1%em0                   UGS        2       10      -     8 em0\n::1                               ::1                           UHl        0        0  32768     1 lo0\n";

fn queue_status(mock: &opnrs_core::testing::MockExecutor) {
    mock.push_output(0, "OpenBSD 8.0\n", "");
    mock.push_output(0, IFCONFIG, "");
    mock.push_output(0, ROUTES4, "");
    mock.push_output(0, ROUTES6, "");
    mock.push_output(0, "pf\nsshd\nunbound\n", "");
    mock.push_output(0, "Status: Enabled for 0 days 01:00:00           Debug: Urgent\n\nState Table   Total   Rate\n  current entries   17\n", "");
    mock.push_output(0, "Name    Mtu   Network     Address               Ibytes     Obytes\nem0     1500  <Link>      08:00:27:cc:9e:06   10273446     701500\n", "");
    mock.push_output(
        0,
        "11:10PM  up 3 days,  4:05, 1 user, load averages: 0.12, 0.18, 0.21\n",
        "",
    );
    mock.push_output(0, " procs    memory       page                    disks    traps          cpu\n r   s   avm     fre  flt  re  pi  po  fr  sr wd0 cd0  int   sys   cs us sy id\n 0  12   120M    512M  100   0   0   0   0   0  10   0   50  1000  500  5 10 85\n", "");
    mock.push_output(0, "Filesystem     Size    Used   Avail Capacity  Mounted on\n/dev/wd0a      986M    246M    690M    27%    /\n", "");
}

#[tokio::test]
async fn status_endpoint_parses_live_command_output() {
    let t = TestClient::new();
    let (cookie, _) = t.admin_session().await;
    queue_status(&t.mock);
    let resp = t.get("/api/v1/status", &[("cookie", &cookie)]).await;
    assert_eq!(resp.status, StatusCode::OK);
    let j = resp.json();
    let d = &j["data"];
    assert_eq!(d["platform"], "OpenBSD 8.0");
    assert_eq!(d["hostname"], "opnrs");
    assert_eq!(d["interfaces"][0]["name"], "em0");
    assert_eq!(d["interfaces"][0]["status"], "active");
    assert_eq!(d["interfaces"][0]["addresses"][0]["address"], "192.168.1.1");
    assert_eq!(d["routes"].as_array().unwrap().len(), 5);
    assert!(d["routes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["family"] == "inet6"));
    assert_eq!(d["services"], json!(["pf", "sshd", "unbound"]));
    assert_eq!(d["pf"]["enabled"], true);
    assert_eq!(d["pf"]["current_entries"], 17);
    assert_eq!(d["config_dirty"], false);
    assert_eq!(d["command_errors"].as_array().unwrap().len(), 0);
    assert_eq!(d["traffic"][0]["name"], "em0");
    assert_eq!(d["traffic"][0]["in_bytes"], 10273446u64);
    assert_eq!(d["metrics"]["load"]["one"], 0.12);
    assert_eq!(d["metrics"]["load"]["fifteen"], 0.21);
    assert_eq!(d["metrics"]["cpu"]["sys_pct"], 10.0);
    assert_eq!(d["metrics"]["memory_used_mb"], 120.0);
    assert_eq!(d["metrics"]["disk"]["percent"], 27.0);
    assert_eq!(t.mock.call_count(), 10);
}

#[tokio::test]
async fn status_endpoint_reports_command_failures_without_failing() {
    let t = TestClient::new();
    let (cookie, _) = t.admin_session().await;
    t.mock.push_output(1, "", "uname: boom");
    // ifconfig empty ok
    t.mock.push_output(0, "", "");
    t.mock.push_output(0, "", "");
    t.mock.push_output(0, "", "");
    t.mock.push_output(0, "", "");
    t.mock
        .push_output(1, "", "pfctl: /dev/pf: Device not configured");
    let resp = t.get("/api/v1/status", &[("cookie", &cookie)]).await;
    assert_eq!(resp.status, StatusCode::OK);
    let d = resp.json()["data"].clone();
    assert_eq!(d["platform"], "unknown");
    assert_eq!(d["pf"]["enabled"], false);
    let errors = d["command_errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].as_str().unwrap().contains("uname"));
}

#[tokio::test]
async fn status_subresources_return_filtered_data() {
    let t = TestClient::new();
    let (cookie, _) = t.admin_session().await;
    queue_status(&t.mock);
    let r = t
        .get("/api/v1/status/interfaces", &[("cookie", &cookie)])
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["data"][0]["name"], "em0");
    assert_eq!(r.json()["meta"]["errors"], json!([]));

    queue_status(&t.mock);
    let r = t
        .get("/api/v1/status/services", &[("cookie", &cookie)])
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["data"], json!(["pf", "sshd", "unbound"]));

    queue_status(&t.mock);
    let r = t.get("/api/v1/status/routes", &[("cookie", &cookie)]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.json()["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["destination"] == "default"));
}

#[tokio::test]
async fn viewer_can_read_status_but_not_run_diagnostics() {
    let t = TestClient::new();
    let viewer = t.create_token("viewer").await;
    let auth = format!("Bearer {viewer}");
    queue_status(&t.mock);
    let r = t.get("/api/v1/status", &[("authorization", &auth)]).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/diagnostics/ping",
            Some(json!({ "target": "192.168.1.1" })),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        t.mock
            .calls()
            .iter()
            .filter(|c| c.program == "ping")
            .count(),
        0
    );
}

#[tokio::test]
async fn diagnostics_ping_runs_validated_command_and_audits() {
    let t = TestClient::new();
    let op = t.create_token("operator").await;
    let auth = format!("Bearer {op}");
    t.mock.push_stdout("PING 192.168.1.1 (192.168.1.1): 56 data bytes\n64 bytes from 192.168.1.1: icmp_seq=0 ttl=64 time=0.3 ms\n");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/diagnostics/ping",
            Some(json!({ "target": " 192.168.1.1 ", "count": 2 })),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let d = r.json()["data"].clone();
    assert_eq!(d["command"], "ping -c 2 192.168.1.1");
    assert_eq!(d["status"], 0);
    assert!(d["stdout"].as_str().unwrap().contains("64 bytes from"));
    let calls = t.mock.calls();
    let call = calls
        .iter()
        .find(|c| c.program == "ping")
        .expect("ping called");
    assert_eq!(call.args, vec!["-c", "2", "192.168.1.1"]);
    let events = t.state.audit.read_events().unwrap();
    assert!(events.iter().any(|e| e.action == "diagnostics.ping"
        && e.target == "192.168.1.1"
        && e.outcome == opnrs_core::AuditOutcome::Success));
}

#[tokio::test]
async fn diagnostics_ping_defaults_count_and_returns_nonzero_output() {
    let t = TestClient::new();
    let op = t.create_token("operator").await;
    let auth = format!("Bearer {op}");
    t.mock
        .push_output(1, "ping: sendto: No route to host\n", "");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/diagnostics/ping",
            Some(json!({ "target": "203.0.113.1" })),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let d = r.json()["data"].clone();
    assert_eq!(d["command"], "ping -c 4 203.0.113.1");
    assert_eq!(d["status"], 1);
    assert!(d["stdout"].as_str().unwrap().contains("No route to host"));
}

#[tokio::test]
async fn diagnostics_reject_injection_and_bad_parameters() {
    let t = TestClient::new();
    let op = t.create_token("operator").await;
    let auth = format!("Bearer {op}");
    for body in [
        json!({ "target": "-c 100 127.0.0.1" }),
        json!({ "target": "127.0.0.1; id" }),
        json!({ "target": "127.0.0.1 && cat /etc/passwd" }),
        json!({ "target": "$(reboot)" }),
        json!({ "target": "" }),
        json!({ "target": "a b" }),
        json!({ "target": "192.168.1.1", "count": 0 }),
        json!({ "target": "192.168.1.1", "count": 11 }),
    ] {
        let r = t
            .json_req(
                Method::POST,
                "/api/v1/diagnostics/ping",
                Some(body.clone()),
                &[("authorization", &auth)],
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::BAD_REQUEST,
            "body {body} → {}",
            r.body
        );
        assert_eq!(r.json()["error"]["code"], "invalid_input");
    }
    assert_eq!(
        t.mock.calls().len(),
        0,
        "no diagnostic command may run for rejected input"
    );
}

#[tokio::test]
async fn diagnostics_traceroute_and_dns_run_and_validate() {
    let t = TestClient::new();
    let op = t.create_token("operator").await;
    let auth = format!("Bearer {op}");
    t.mock.push_stdout(
        "traceroute to example.com (93.184.216.34), 16 hops max\n 1  192.168.1.254  1.2 ms\n",
    );
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/diagnostics/traceroute",
            Some(json!({ "target": "example.com" })),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        r.json()["data"]["command"],
        "traceroute -n -m 16 -w 2 example.com"
    );
    assert!(r.json()["data"]["stdout"]
        .as_str()
        .unwrap()
        .contains("hops max"));

    t.mock.push_stdout("93.184.216.34\n");
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/diagnostics/dns",
            Some(json!({ "name": "Example.COM", "record_type": "aaaa" })),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        r.json()["data"]["command"],
        "dig +short +time=3 +tries=1 example.com AAAA"
    );
    let calls = t.mock.calls();
    assert!(calls.iter().any(|c| c.program == "dig"
        && c.args == vec!["+short", "+time=3", "+tries=1", "example.com", "AAAA"]));

    for body in [
        json!({ "name": "example.com", "record_type": "AXFR" }),
        json!({ "name": "-x", "record_type": "A" }),
        json!({ "name": "example.com;id", "record_type": "A" }),
    ] {
        let r = t
            .json_req(
                Method::POST,
                "/api/v1/diagnostics/dns",
                Some(body),
                &[("authorization", &auth)],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    }
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/diagnostics/traceroute",
            Some(json!({ "target": "--help" })),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn diagnostics_executor_failure_returns_502_and_audits_failure() {
    let t = TestClient::new();
    let op = t.create_token("operator").await;
    let auth = format!("Bearer {op}");
    t.mock
        .push_error(opnrs_core::Error::Exec("spawn failed".into()));
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/diagnostics/ping",
            Some(json!({ "target": "192.168.1.1" })),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    assert_eq!(r.json()["error"]["code"], "apply_failed");
    let events = t.state.audit.read_events().unwrap();
    assert!(events
        .iter()
        .any(|e| e.action == "diagnostics.ping" && e.outcome == opnrs_core::AuditOutcome::Failure));
}

#[tokio::test]
async fn audit_endpoint_returns_recent_events_with_limit() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    // Produce several distinct audit events.
    for i in 0..4 {
        let alias = json!({ "id": format!("a{i}"), "name": format!("NET_{i}"), "kind": "network", "content": [format!("10.{i}.0.0/16")] });
        let r = t
            .json_req(Method::POST, "/api/v1/firewall/aliases", Some(alias), &hdr)
            .await;
        assert_eq!(r.status, StatusCode::CREATED);
    }
    let all = t
        .get("/api/v1/audit?limit=100", &[("cookie", &cookie)])
        .await;
    assert_eq!(all.status, StatusCode::OK);
    let total = all.json()["meta"]["total"].as_u64().unwrap();
    assert!(total >= 5);
    let limited = t.get("/api/v1/audit?limit=2", &[("cookie", &cookie)]).await;
    let arr = limited.json()["data"].as_array().unwrap().clone();
    assert_eq!(arr.len(), 2);
    assert_eq!(limited.json()["meta"]["count"], 2);
    assert_eq!(arr[1]["action"], "alias.create");
    assert_eq!(arr[1]["target"], "a3");
    assert_eq!(arr[1]["outcome"], "success");
    // limit=0 clamps to 1 rather than returning everything.
    let one = t.get("/api/v1/audit?limit=0", &[("cookie", &cookie)]).await;
    assert_eq!(one.json()["data"].as_array().unwrap().len(), 1);
}
