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

#[tokio::test]
async fn ui_edge_pages_render_forms() {
    let ui = Ui::admin().await;

    let page = ui.get("/services/relayd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("action=\"/services/relayd/settings\""));
    assert!(page.body.contains("action=\"/services/relayd/relays\""));
    assert!(page.body.contains("relayctl"));
    assert!(
        page.body.contains("real live HTTP relay test")
            || page.body.contains("Real live HTTP relay test")
    );

    let page = ui.get("/services/nsd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("action=\"/services/nsd/settings\""));
    assert!(page.body.contains("action=\"/services/nsd/zones\""));
    assert!(page.body.contains("SOA"));

    let page = ui.get("/services/inetd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("action=\"/services/inetd/settings\""));
    assert!(page.body.contains("action=\"/services/inetd/services\""));
    assert!(page.body.contains("/etc/services"));

    let page = ui.get("/services/ifstated").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("action=\"/services/ifstated/settings\""));
    assert!(page.body.contains("action=\"/services/ifstated/states\""));
    assert!(page.body.contains("shell"));
}

#[tokio::test]
async fn ui_relayd_flow() {
    let ui = Ui::admin().await;

    // Add a relay before enabling; disabled settings save succeeds.
    let resp = ui
        .post("/services/relayd/settings", &[("enabled", "")])
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );

    let relay = [
        ("name", "web"),
        ("listen_address", "127.0.0.1"),
        ("listen_port", "8080"),
        ("protocol", "http"),
        ("backends", "127.0.0.1:8081\n127.0.0.1:8082"),
        ("check_path", "/health"),
    ];
    let resp = ui.post("/services/relayd/relays", &relay).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    let cfg = ui.t.state.config();
    assert_eq!(cfg.relayd.relays.len(), 1);
    let r = &cfg.relayd.relays[0];
    assert_eq!(r.name, "web");
    assert_eq!(
        r.listen_address,
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(r.listen_port, 8080);
    assert_eq!(r.protocol, opnrs_services::relayd::RelaydProtocol::Http);
    assert_eq!(r.backends.len(), 2);
    assert_eq!(
        r.backends[1].address,
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(r.backends[1].port, 8082);
    assert_eq!(r.check_path.as_deref(), Some("/health"));

    let resp = ui
        .post("/services/relayd/settings", &[("enabled", "1")])
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    assert!(ui.t.state.config().relayd.enabled);

    let page = ui.get("/services/relayd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("web"));
    assert!(page.body.contains("127.0.0.1:8080"));
    assert!(page.body.contains("127.0.0.1:8081"));
    assert!(page.body.contains("127.0.0.1:8082"));
    assert!(page.body.contains("/health"));
    assert!(page.body.contains("/services/relayd/relays/0/delete"));

    // Malformed input is rejected with 400 before mutation.
    let bad_backend = [
        ("name", "bad"),
        ("listen_address", "127.0.0.1"),
        ("listen_port", "8080"),
        ("protocol", "http"),
        ("backends", "not-a-backend"),
        ("check_path", ""),
    ];
    assert_eq!(
        ui.post("/services/relayd/relays", &bad_backend)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let bad_ip = [
        ("name", "bad"),
        ("listen_address", "999.1.1.1"),
        ("listen_port", "8080"),
        ("protocol", "http"),
        ("backends", "127.0.0.1:8081"),
        ("check_path", ""),
    ];
    assert_eq!(
        ui.post("/services/relayd/relays", &bad_ip).await.status,
        StatusCode::BAD_REQUEST
    );
    let bad_port = [
        ("name", "bad"),
        ("listen_address", "127.0.0.1"),
        ("listen_port", "99999"),
        ("protocol", "http"),
        ("backends", "127.0.0.1:8081"),
        ("check_path", ""),
    ];
    assert_eq!(
        ui.post("/services/relayd/relays", &bad_port).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(ui.t.state.config().relayd.relays.len(), 1);

    // Disable before deleting so the enabled configuration stays valid.
    assert_eq!(
        ui.post("/services/relayd/settings", &[("enabled", "")])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    let resp = ui.post("/services/relayd/relays/0/delete", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().relayd.relays.is_empty());
    assert_eq!(
        ui.post("/services/relayd/relays/9/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn ui_nsd_flow() {
    let ui = Ui::admin().await;

    let settings = [
        ("enabled", ""),
        ("listen", "127.0.0.1\n::1"),
        ("port", "5353"),
    ];
    let resp = ui.post("/services/nsd/settings", &settings).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    {
        let nsd = ui.t.state.config().nsd;
        assert!(!nsd.enabled);
        assert_eq!(nsd.port, 5353);
        assert_eq!(nsd.listen.len(), 2);
        assert_eq!(
            nsd.listen[0],
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(nsd.listen[1], "::1".parse::<std::net::IpAddr>().unwrap());
    }

    let zone = [("name", "example.test"), ("default_ttl", "")];
    let resp = ui.post("/services/nsd/zones", &zone).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    {
        let nsd = ui.t.state.config().nsd;
        assert_eq!(nsd.zones.len(), 1);
        assert_eq!(nsd.zones[0].name, "example.test");
        assert_eq!(nsd.zones[0].default_ttl, 3600);
        assert!(nsd.zones[0].records.is_empty());
    }

    let record_a = [
        ("name", "www"),
        ("record_type", "A"),
        ("value", "192.0.2.10"),
        ("ttl", ""),
    ];
    let resp = ui.post("/services/nsd/zones/0/records", &record_a).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    let record_aaaa = [
        ("name", "v6"),
        ("record_type", "AAAA"),
        ("value", "2001:db8::1"),
        ("ttl", "300"),
    ];
    let resp = ui.post("/services/nsd/zones/0/records", &record_aaaa).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    {
        let nsd = ui.t.state.config().nsd;
        let records = &nsd.zones[0].records;
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].name, "www");
        assert_eq!(
            records[0].record_type,
            opnrs_services::nsd::NsdRecordType::A
        );
        assert_eq!(records[0].value, "192.0.2.10");
        assert_eq!(records[0].ttl, None);
        assert_eq!(
            records[1].record_type,
            opnrs_services::nsd::NsdRecordType::Aaaa
        );
        assert_eq!(records[1].ttl, Some(300));
    }

    // Add other record types and verify display.
    let txt = [
        ("name", "txt"),
        ("record_type", "TXT"),
        ("value", "v=spf1 -all"),
        ("ttl", ""),
    ];
    let resp = ui.post("/services/nsd/zones/0/records", &txt).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );

    let resp = ui
        .post(
            "/services/nsd/settings",
            &[
                ("enabled", "1"),
                ("listen", "127.0.0.1\n::1"),
                ("port", "5353"),
            ],
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    assert!(ui.t.state.config().nsd.enabled);

    let page = ui.get("/services/nsd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("example.test"));
    assert!(page.body.contains("www"));
    assert!(page.body.contains("192.0.2.10"));
    assert!(page.body.contains("2001:db8::1"));
    assert!(page.body.contains("AAAA"));
    assert!(page.body.contains("TXT"));
    assert!(page.body.contains("/services/nsd/zones/0/records"));
    assert!(page.body.contains("/services/nsd/zones/0/records/0/delete"));
    assert!(page.body.contains("/services/nsd/zones/0/delete"));
    assert!(page.body.contains("SOA"));

    // Bad listen IP, port and record inputs return 400.
    assert_eq!(
        ui.post(
            "/services/nsd/settings",
            &[("enabled", ""), ("listen", "not-an-ip"), ("port", "5353")]
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        ui.post(
            "/services/nsd/settings",
            &[("enabled", ""), ("listen", "127.0.0.1"), ("port", "abc")]
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        ui.post(
            "/services/nsd/zones/0/records",
            &[
                ("name", "bad"),
                ("record_type", "BOGUS"),
                ("value", "x"),
                ("ttl", "")
            ]
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        ui.post(
            "/services/nsd/zones/0/records",
            &[
                ("name", "bad"),
                ("record_type", "A"),
                ("value", "192.0.2.11"),
                ("ttl", "nope")
            ]
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        ui.post(
            "/services/nsd/zones/9/records",
            &[
                ("name", "bad"),
                ("record_type", "A"),
                ("value", "192.0.2.11"),
                ("ttl", "")
            ]
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );

    // Disable, then delete records and zone.
    assert_eq!(
        ui.post(
            "/services/nsd/settings",
            &[
                ("enabled", ""),
                ("listen", "127.0.0.1\n::1"),
                ("port", "5353")
            ]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    let resp = ui.post("/services/nsd/zones/0/records/0/delete", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(ui.t.state.config().nsd.zones[0].records.len(), 2);
    let resp = ui.post("/services/nsd/zones/0/delete", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().nsd.zones.is_empty());
    assert_eq!(
        ui.post("/services/nsd/zones/0/delete", &[]).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn ui_inetd_flow() {
    let ui = Ui::admin().await;

    assert_eq!(
        ui.post("/services/inetd/settings", &[("enabled", "")])
            .await
            .status,
        StatusCode::SEE_OTHER
    );

    let echo = [
        ("service", "echo"),
        ("bind_address", "127.0.0.1"),
        ("socket_type", "stream"),
        ("protocol", "tcp"),
        ("wait", "1"),
        ("max_instances", "3"),
        ("user", "nobody"),
        ("internal", "1"),
        ("program", ""),
        ("args", ""),
    ];
    let resp = ui.post("/services/inetd/services", &echo).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );

    let daytime = [
        ("service", "daytime"),
        ("bind_address", "127.0.0.2"),
        ("socket_type", "dgram"),
        ("protocol", "udp"),
        ("wait", ""),
        ("max_instances", ""),
        ("user", ""),
        ("internal", ""),
        ("program", "/usr/libexec/daytime"),
        ("args", "-n"),
    ];
    let resp = ui.post("/services/inetd/services", &daytime).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    {
        let cfg = ui.t.state.config();
        assert_eq!(cfg.inetd.services.len(), 2);
        let s = &cfg.inetd.services[0];
        assert_eq!(s.service, "echo");
        assert_eq!(
            s.bind_address,
            Some("127.0.0.1".parse::<std::net::IpAddr>().unwrap())
        );
        assert_eq!(
            s.socket_type,
            opnrs_services::inetd::InetdSocketType::Stream
        );
        assert_eq!(s.protocol, opnrs_services::inetd::InetdProtocol::Tcp);
        assert!(s.wait);
        assert_eq!(s.max_instances, Some(3));
        assert_eq!(s.user, "nobody");
        assert!(s.internal);
        assert!(s.program.is_empty());
        let d = &cfg.inetd.services[1];
        assert_eq!(d.service, "daytime");
        assert_eq!(
            d.bind_address,
            Some("127.0.0.2".parse::<std::net::IpAddr>().unwrap())
        );
        assert_eq!(d.socket_type, opnrs_services::inetd::InetdSocketType::Dgram);
        assert_eq!(d.protocol, opnrs_services::inetd::InetdProtocol::Udp);
        assert!(!d.wait);
        assert_eq!(d.max_instances, None);
        assert_eq!(d.user, "nobody");
        assert!(!d.internal);
        assert_eq!(d.program, "/usr/libexec/daytime");
        assert_eq!(d.args, vec!["-n".to_string()]);
    }

    // External service without program fails model validation (422).
    let external_no_program = [
        ("service", "time"),
        ("bind_address", "127.0.0.1"),
        ("socket_type", "stream"),
        ("protocol", "tcp"),
        ("wait", ""),
        ("max_instances", ""),
        ("user", "nobody"),
        ("internal", ""),
        ("program", ""),
        ("args", ""),
    ];
    let bad = ui
        .post("/services/inetd/services", &external_no_program)
        .await;
    assert_eq!(
        bad.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        &bad.body[..bad.body.len().min(400)]
    );
    // Invalid bind address and max instances fail parsing (400).
    let bad_bind = [
        ("service", "echo2"),
        ("bind_address", "not-an-ip"),
        ("socket_type", "stream"),
        ("protocol", "tcp"),
        ("wait", ""),
        ("max_instances", ""),
        ("user", "nobody"),
        ("internal", "1"),
        ("program", ""),
        ("args", ""),
    ];
    assert_eq!(
        ui.post("/services/inetd/services", &bad_bind).await.status,
        StatusCode::BAD_REQUEST
    );
    let bad_max = [
        ("service", "echo2"),
        ("bind_address", "127.0.0.1"),
        ("socket_type", "stream"),
        ("protocol", "tcp"),
        ("wait", ""),
        ("max_instances", "300"),
        ("user", "nobody"),
        ("internal", "1"),
        ("program", ""),
        ("args", ""),
    ];
    assert_eq!(
        ui.post("/services/inetd/services", &bad_max).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(ui.t.state.config().inetd.services.len(), 2);

    let resp = ui
        .post("/services/inetd/settings", &[("enabled", "1")])
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    assert!(ui.t.state.config().inetd.enabled);

    let page = ui.get("/services/inetd").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("echo"));
    assert!(page.body.contains("daytime"));
    assert!(page.body.contains("internal"));
    assert!(page.body.contains("/usr/libexec/daytime"));
    assert!(page.body.contains("-n"));
    assert!(page.body.contains("/services/inetd/services/0/delete"));
    assert!(page.body.contains("127.0.0.1"));

    assert_eq!(
        ui.post("/services/inetd/settings", &[("enabled", "")])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    let resp = ui.post("/services/inetd/services/0/delete", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(ui.t.state.config().inetd.services.len(), 1);
    assert_eq!(ui.t.state.config().inetd.services[0].service, "daytime");
    let resp = ui.post("/services/inetd/services/0/delete", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().inetd.services.is_empty());
    assert_eq!(
        ui.post("/services/inetd/services/0/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn ui_ifstated_flow_and_escaping() {
    let ui = Ui::admin().await;

    assert_eq!(
        ui.post(
            "/services/ifstated/settings",
            &[("enabled", ""), ("init_state", "")]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );

    let state_up = [("name", "up"), ("init_commands", "echo up\ntouch /tmp/up")];
    let resp = ui.post("/services/ifstated/states", &state_up).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    {
        let cfg = ui.t.state.config();
        assert_eq!(cfg.ifstated.states.len(), 1);
        assert_eq!(cfg.ifstated.states[0].name, "up");
        assert_eq!(
            cfg.ifstated.states[0].init_commands,
            vec!["echo up", "touch /tmp/up"]
        );
    }

    let transition = [
        ("expression", "link up"),
        ("commands", "echo link-up\ntouch /tmp/linked"),
        ("set_state", "up"),
    ];
    let resp = ui
        .post("/services/ifstated/states/0/transitions", &transition)
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    {
        let cfg = ui.t.state.config();
        let t = &cfg.ifstated.states[0].transitions[0];
        assert_eq!(t.expression, "link up");
        assert_eq!(t.commands, vec!["echo link-up", "touch /tmp/linked"]);
        assert_eq!(t.set_state.as_deref(), Some("up"));
    }

    // Enable and set init_state to an existing state.
    let resp = ui
        .post(
            "/services/ifstated/settings",
            &[("enabled", "1"), ("init_state", "up")],
        )
        .await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );
    {
        let cfg = ui.t.state.config();
        assert!(cfg.ifstated.enabled);
        assert_eq!(cfg.ifstated.init_state.as_deref(), Some("up"));
    }

    // Escaping test: a free-text command with angle brackets is HTML escaped.
    let escape_state = [("name", "escape"), ("init_commands", "echo <b>bold</b>")];
    let resp = ui.post("/services/ifstated/states", &escape_state).await;
    assert_eq!(
        resp.status,
        StatusCode::SEE_OTHER,
        "{}",
        &resp.body[..resp.body.len().min(400)]
    );

    let page = ui.get("/services/ifstated").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("up"));
    assert!(page.body.contains("link up"));
    assert!(page.body.contains("echo up"));
    assert!(page.body.contains("touch /tmp/linked"));
    assert!(page.body.contains("/services/ifstated/states/0/delete"));
    assert!(page
        .body
        .contains("/services/ifstated/states/0/transitions"));
    assert!(page
        .body
        .contains("/services/ifstated/states/0/transitions/0/delete"));
    assert!(page.body.contains("value=\"up\""));
    assert!(page.body.contains("&lt;b&gt;bold&lt;/b&gt;"));
    assert!(!page.body.contains("echo <b>bold</b>"));

    // Model validation rejects unknown set_state and brace injection (422).
    let bad_transition = [
        ("expression", "link down"),
        ("commands", "echo down"),
        ("set_state", "missing_state"),
    ];
    let bad = ui
        .post("/services/ifstated/states/0/transitions", &bad_transition)
        .await;
    assert_eq!(
        bad.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        &bad.body[..bad.body.len().min(400)]
    );
    let inject = [
        ("expression", "link { down }"),
        ("commands", "echo down"),
        ("set_state", "up"),
    ];
    let bad = ui
        .post("/services/ifstated/states/0/transitions", &inject)
        .await;
    assert_eq!(
        bad.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        &bad.body[..bad.body.len().min(400)]
    );
    let bad_state = [("name", "bad name"), ("init_commands", "echo x")];
    let bad = ui.post("/services/ifstated/states", &bad_state).await;
    assert_eq!(
        bad.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        &bad.body[..bad.body.len().min(400)]
    );
    assert_eq!(
        ui.post(
            "/services/ifstated/states/0/transitions",
            &[("expression", ""), ("commands", ""), ("set_state", "")]
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    let missing = [
        ("expression", "x"),
        ("commands", "echo x"),
        ("set_state", "up"),
    ];
    assert_eq!(
        ui.post("/services/ifstated/states/9/transitions", &missing)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(ui.t.state.config().ifstated.states.len(), 2);
    assert_eq!(ui.t.state.config().ifstated.states[0].transitions.len(), 1);

    // Clear init_state and disable before deleting states.
    assert_eq!(
        ui.post(
            "/services/ifstated/settings",
            &[("enabled", ""), ("init_state", "")]
        )
        .await
        .status,
        StatusCode::SEE_OTHER
    );
    let resp = ui
        .post("/services/ifstated/states/0/transitions/0/delete", &[])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().ifstated.states[0]
        .transitions
        .is_empty());
    assert_eq!(
        ui.post("/services/ifstated/states/0/transitions/0/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let resp = ui.post("/services/ifstated/states/1/delete", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    let resp = ui.post("/services/ifstated/states/0/delete", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(ui.t.state.config().ifstated.states.is_empty());
    assert_eq!(
        ui.post("/services/ifstated/states/0/delete", &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn ui_edge_csrf_required() {
    let ui = Ui::admin().await;
    let before = ui.t.state.config();
    for (path, fields) in [
        ("/services/relayd/settings", vec![("enabled", "1")]),
        (
            "/services/relayd/relays",
            vec![
                ("name", "evil"),
                ("listen_address", "127.0.0.1"),
                ("listen_port", "8080"),
                ("protocol", "http"),
                ("backends", "127.0.0.1:8081"),
                ("check_path", ""),
            ],
        ),
        (
            "/services/nsd/settings",
            vec![("enabled", "1"), ("listen", "127.0.0.1"), ("port", "53")],
        ),
        (
            "/services/nsd/zones",
            vec![("name", "evil.test"), ("default_ttl", "")],
        ),
        ("/services/inetd/settings", vec![("enabled", "1")]),
        (
            "/services/inetd/services",
            vec![
                ("service", "echo"),
                ("bind_address", ""),
                ("socket_type", "stream"),
                ("protocol", "tcp"),
                ("wait", ""),
                ("max_instances", ""),
                ("user", "root"),
                ("internal", "1"),
                ("program", ""),
                ("args", ""),
            ],
        ),
        (
            "/services/ifstated/settings",
            vec![("enabled", "1"), ("init_state", "")],
        ),
        (
            "/services/ifstated/states",
            vec![("name", "up"), ("init_commands", "echo up")],
        ),
        (
            "/services/ifstated/states/0/transitions",
            vec![("expression", "x"), ("commands", ""), ("set_state", "")],
        ),
    ] {
        let resp = ui.t.post_form(path, Some(&ui.cookie), &fields).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}");
        assert!(
            resp.body.contains("missing or invalid CSRF token"),
            "{path}"
        );
    }
    // Delete forms also require CSRF.
    for path in [
        "/services/relayd/relays/0/delete",
        "/services/nsd/zones/0/delete",
        "/services/nsd/zones/0/records/0/delete",
        "/services/inetd/services/0/delete",
        "/services/ifstated/states/0/delete",
        "/services/ifstated/states/0/transitions/0/delete",
    ] {
        let resp = ui.t.post_form(path, Some(&ui.cookie), &[]).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(ui.t.state.config(), before);
    assert!(!ui.t.state.is_dirty());
}
