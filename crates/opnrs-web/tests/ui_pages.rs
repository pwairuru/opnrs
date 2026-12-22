mod common;

use axum::http::{Method, StatusCode};
use common::{extract_meta_csrf, TestClient, ADMIN_PASSWORD};
use serde_json::json;

#[tokio::test]
async fn login_page_renders_form_and_csrf_cookie() {
    let t = TestClient::new();
    let resp = t.get("/login", &[]).await;
    assert_eq!(resp.status, StatusCode::OK);
    assert!(resp
        .header("content-type")
        .unwrap()
        .starts_with("text/html"));
    assert!(resp.body.contains("<!doctype html>"));
    assert!(resp.body.contains("<title>Login | OPNrs</title>"));
    assert!(resp.body.contains("action=\"/login\""));
    assert!(resp.body.contains("name=\"username\""));
    assert!(resp.body.contains("name=\"password\""));
    assert!(resp.body.contains("class=\"login-card\""));
    let csrf = resp.cookie_value("opnrs_csrf").expect("login csrf cookie");
    assert!(resp
        .body
        .contains(&format!("name=\"_csrf\" value=\"{csrf}\"")));
    let set_cookie = resp.set_cookies().join("\n");
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert_eq!(resp.header("cache-control").as_deref(), Some("no-store"));
}

#[tokio::test]
async fn login_page_redirects_authenticated_users() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let resp = t.get_cookie("/login", &cookie).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(resp.location(), "/");
}

#[tokio::test]
async fn unauthenticated_pages_redirect_to_login_with_next() {
    let t = TestClient::new();
    let resp = t.get("/", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(resp.location(), "/login");
    let resp = t.get("/firewall/rules", &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(resp.location(), "/login?next=%2Ffirewall%2Frules");
    let resp = t.get("/static/app.css", &[]).await;
    assert_eq!(resp.status, StatusCode::OK, "static assets must be public");
}

#[tokio::test]
async fn ui_login_rejects_missing_or_wrong_csrf() {
    let t = TestClient::new();
    let login = t.get("/login", &[]).await;
    let csrf = login.cookie_value("opnrs_csrf").unwrap();
    // Wrong form token
    let resp = t
        .post_form(
            "/login",
            Some(&format!("opnrs_csrf={csrf}")),
            &[
                ("_csrf", "wrong"),
                ("username", "admin"),
                ("password", ADMIN_PASSWORD),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);
    assert!(resp.body.contains("expired or was invalid"));
    assert!(resp.cookie_value("opnrs_session").is_none());
    // Missing cookie
    let resp = t
        .post_form(
            "/login",
            None,
            &[
                ("_csrf", &csrf),
                ("username", "admin"),
                ("password", ADMIN_PASSWORD),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST);
    assert_eq!(t.state.sessions.count(), 0);
}

#[tokio::test]
async fn ui_login_shows_generic_error_and_rate_limits() {
    let t = TestClient::new();
    let login = t.get("/login", &[]).await;
    let csrf = login.cookie_value("opnrs_csrf").unwrap();
    let cookie = format!("opnrs_csrf={csrf}");
    let resp = t
        .post_form(
            "/login",
            Some(&cookie),
            &[
                ("_csrf", &csrf),
                ("username", "admin"),
                ("password", "Wrong-Password-999"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    assert!(resp.body.contains("Invalid username or password."));
    assert!(!resp.body.contains("no such user"));
    assert!(resp.cookie_value("opnrs_session").is_none());

    // Lockout after configured attempts (default 5 total; this was attempt 1).
    for _ in 0..4 {
        let r = t
            .post_form(
                "/login",
                Some(&cookie),
                &[
                    ("_csrf", &csrf),
                    ("username", "admin"),
                    ("password", "Wrong-Password-999"),
                ],
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let locked = t
        .post_form(
            "/login",
            Some(&cookie),
            &[
                ("_csrf", &csrf),
                ("username", "admin"),
                ("password", ADMIN_PASSWORD),
            ],
        )
        .await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(locked.header("retry-after").is_some());
    assert!(locked.body.contains("Too many failed login attempts"));
}

#[tokio::test]
async fn ui_login_success_sets_session_and_honours_safe_next() {
    let t = TestClient::new();
    let login = t.get("/login?next=%2Ffirewall%2Frules", &[]).await;
    let csrf = login.cookie_value("opnrs_csrf").unwrap();
    let resp = t
        .post_form(
            "/login",
            Some(&format!("opnrs_csrf={csrf}")),
            &[
                ("_csrf", &csrf),
                ("username", "admin"),
                ("password", ADMIN_PASSWORD),
                ("next", "/firewall/rules"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(resp.location(), "/firewall/rules");
    let set_cookie = resp.set_cookies().join("\n");
    assert!(set_cookie.contains("opnrs_session="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("opnrs_csrf=;"));
    assert_eq!(t.state.sessions.count(), 1);

    // Open redirect attempts are neutralised to "/".
    for evil in [
        "https://evil.example/",
        "//evil.example/",
        "javascript:alert(1)",
        "http://x",
    ] {
        let login = t.get("/login", &[]).await;
        let csrf = login.cookie_value("opnrs_csrf").unwrap();
        let resp = t
            .post_form(
                "/login",
                Some(&format!("opnrs_csrf={csrf}")),
                &[
                    ("_csrf", &csrf),
                    ("username", "admin"),
                    ("password", ADMIN_PASSWORD),
                    ("next", evil),
                ],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER);
        assert_eq!(
            resp.location(),
            "/",
            "evil next {evil:?} must not redirect off-site"
        );
    }
}

#[tokio::test]
async fn dashboard_renders_widgets_with_live_status_outputs() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    t.mock.push_output(0, "OpenBSD 8.0\n", "");
    t.mock.push_output(0, "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tlladdr 00:11:22:33:44:55\n\tdescription: LAN\n\tstatus: active\n\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255\n", "");
    t.mock.push_output(0, "Routing tables\n\nInternet:\nDestination        Gateway            Flags   Refs      Use   Mtu  Prio Iface\ndefault            192.168.1.254      UGS        3    12345      -     8 em0\n", "");
    t.mock.push_output(0, "Routing tables\n\nInternet6:\nDestination                       Gateway                       Flags   Refs      Use   Mtu  Prio Iface\n::1                               ::1                           UHl        0        0  32768     1 lo0\n", "");
    t.mock.push_output(0, "pf\nsshd\nunbound\n", "");
    t.mock.push_output(0, "Status: Enabled for 0 days 01:00:00           Debug: Urgent\n\nState Table   Total   Rate\n  current entries   17\n  searches        91234          12.4/s\n", "");
    t.mock.push_output(0, "Name    Mtu   Network     Address               Ibytes     Obytes\nem0     1500  <Link>      08:00:27:cc:9e:06   10273446     701500\n", "");
    t.mock.push_output(
        0,
        "11:10PM  up 3 days,  4:05, 1 user, load averages: 0.12, 0.18, 0.21\n",
        "",
    );
    t.mock.push_output(0, " procs    memory       page                    disks    traps          cpu\n r   s   avm     fre  flt  re  pi  po  fr  sr wd0 cd0  int   sys   cs us sy id\n 0  12   120M    512M  100   0   0   0   0   0  10   0   50  1000  500  5 10 85\n", "");
    t.mock.push_output(0, "Filesystem     Size    Used   Avail Capacity  Mounted on\n/dev/wd0a      986M    246M    690M    27%    /\n", "");
    let resp = t.get_cookie("/", &cookie).await;
    assert_eq!(resp.status, StatusCode::OK);
    let body = &resp.body;
    assert!(body.contains("<title>Dashboard | OPNrs</title>"));
    assert!(body.contains("System Information"));
    assert!(body.contains("opnrs.lan"));
    assert!(body.contains("OpenBSD 8.0"));
    assert!(body.contains("Interfaces"));
    assert!(body.contains(">em0<"));
    assert!(body.contains("192.168.1.1/24"));
    assert!(body.contains("Routing Table"));
    assert!(body.contains("192.168.1.254"));
    assert!(body.contains("unbound"));
    assert!(body.contains("Firewall (pf)"));
    assert!(body.contains("Enabled"));
    assert!(body.contains(">17<"));
    // Sidebar + navbar chrome
    assert!(body.contains("admin@opnrs.lan"));
    assert!(body.contains("action=\"/logout\""));
    assert!(body.contains("Search menu"));
    assert!(body.contains("data-section=\"firewall\""));
    assert!(body.contains("href=\"/firewall/ddos\""));
    assert!(body.contains("class=\"menu-item active\" href=\"/\""));
    assert!(body.contains("OPNrs 0.1.0"));
    // Charts: volume bars render from live counters; rate charts show placeholder with one sample.
    assert!(body.contains("Interface Traffic"));
    assert!(body.contains("PF State Table"));
    assert!(body.contains("Interface Traffic Volume"));
    assert!(body.contains("bar-svg"));
    assert!(body.contains("9.8 MiB"));
    assert!(body.contains("Collecting traffic samples"));
    // Overview hero, metric tiles and richer widgets.
    assert!(body.contains("dashboard-hero"));
    assert!(body.contains("Key metrics"));
    assert!(body.contains("System load"));
    assert!(body.contains("Services"));
    assert!(body.contains("Configured features"));
    assert!(body.contains("data-metric=\"firewall\""));
    assert!(body.contains("data-metric=\"interfaces\""));
    // Host metrics and pf counters appear in tiles and detail widgets.
    assert!(body.contains("0.12 / 0.18 / 0.21"));
    assert!(body.contains("15% busy"));
    assert!(body.contains("120.0 MiB used of 632.0 MiB (19.0%)"));
    assert!(body.contains("246M used, 690M available on / (27%)"));
    assert!(body.contains("91,234 total · 12.4/s"));
}

#[tokio::test]
async fn dashboard_renders_svg_line_charts_from_metric_history() {
    use opnrs_web::state::MetricSample;
    let t = TestClient::with_clock();
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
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
    // collect_status will record a sample at clock=1700000000, replacing the last one.
    for _ in 0..7 {
        t.mock.push_output(0, "", "");
    }
    let resp = t.get_cookie("/", &cookie).await;
    assert_eq!(resp.status, StatusCode::OK);
    let body = &resp.body;
    assert!(body.contains("polyline class=\"chart-line tx\" points=\""));
    assert!(body.contains("polyline class=\"chart-line rx\" points=\""));
    assert!(body.contains("polyline class=\"chart-line pf\" points=\""));
    assert!(body.contains("Peak"));
    assert!(body.contains("/s"));
    assert!(!body.contains("Collecting traffic samples"));
    assert!(body.contains("3 samples over 20s"));
    assert_eq!(t.state.history().len(), 3);
    // Labeled axes: 5 Y ticks and at least 2 X time labels per chart.
    assert!(body.contains("data-chart-y-ticks=\"traffic\""));
    assert!(body.contains("data-chart-y-ticks=\"pf\""));
    assert!(body.contains("data-chart-x-ticks=\"traffic\""));
    assert!(body.contains("data-chart-x-ticks=\"pf\""));
    assert!(body.contains("chart-tick-label"));
    assert!(body.contains("0 B/s"));
    assert!(body.contains("data-chart-dot=\"rx\""));
    assert!(body.contains("data-chart-dot=\"pf\""));
}

#[tokio::test]
async fn dashboard_handles_missing_tools_gracefully() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    // Mock queue is empty → every command "succeeds" with empty output.
    let resp = t.get_cookie("/", &cookie).await;
    assert_eq!(resp.status, StatusCode::OK);
    assert!(resp.body.contains("No interface status available"));
    assert!(resp.body.contains("No routes available"));
    assert!(resp.body.contains("No rc.d services reported"));
}

const PAGE_EXPECTATIONS: &[(&str, &str)] = &[
    ("/system/general", "General Settings"),
    ("/system/users", "Users"),
    ("/system/tokens", "API Tokens"),
    ("/system/plugins", "Plugins"),
    ("/system/backup", "Backups"),
    ("/system/audit", "Audit Log"),
    ("/system/password", "Change Password"),
    ("/interfaces/assignments", "Interfaces"),
    ("/interfaces/vlans", "VLANs"),
    ("/interfaces/bridges", "Bridges"),
    ("/interfaces/trunks", "Trunks"),
    ("/interfaces/aggr", "Link Aggregation (LACP)"),
    ("/interfaces/mpls", "MPLS"),
    ("/interfaces/rdomains", "Routing Domains"),
    ("/interfaces/gateways", "Gateways"),
    ("/interfaces/routes", "Static Routes"),
    ("/interfaces/settings", "Interface Settings"),
    ("/firewall/rules", "Rules"),
    ("/firewall/rules/new", "Add Firewall Rule"),
    ("/firewall/aliases", "Aliases"),
    ("/firewall/schedules", "Schedules"),
    ("/firewall/ddos", "DDoS Protection"),
    ("/firewall/settings", "Firewall Settings"),
    ("/firewall/nat/port_forward", "Port Forward"),
    ("/firewall/nat/outbound", "Outbound NAT"),
    ("/services/dhcp", "DHCPv4 Server"),
    ("/services/dns", "Unbound DNS"),
    ("/services/rad", "Router Advertisements"),
    ("/services/ntp", "NTP"),
    ("/services/relayd", "relayd"),
    ("/services/nsd", "NSD"),
    ("/services/inetd", "inetd"),
    ("/services/ifstated", "ifstated"),
    ("/services/dhcpclient", "DHCP/SLAAC Clients"),
    ("/services/dhcrelay", "DHCP Relay"),
    ("/services/httpd", "HTTP Server"),
    ("/services/unwind", "Unwind Resolver"),
    ("/services/snmpd", "SNMP Agent"),
    ("/services/lldpd", "LLDP"),
    ("/services/smtpd", "SMTP Server"),
    ("/services/proxies", "FTP/TFTP Proxies"),
    ("/vpn/wireguard", "WireGuard"),
    ("/vpn/ipsec", "IPsec"),
    ("/vpn/npppd", "PPTP/L2TP (NPPPD)"),
    ("/routing/bgp", "BGP"),
    ("/routing/ospf", "OSPF"),
    ("/routing/rip", "RIP"),
    ("/routing/eigrp", "EIGRP"),
    ("/routing/ldp", "LDP"),
    ("/routing/dvmrp", "DVMRP"),
    ("/routing/mrouted", "mrouted"),
    ("/status/interfaces", "Interfaces"),
    ("/status/routes", "Routes"),
    ("/status/services", "Services"),
    ("/diagnostics/ping", "Ping"),
    ("/diagnostics/traceroute", "Traceroute"),
    ("/diagnostics/dns", "DNS Lookup"),
];

#[tokio::test]
async fn every_ui_page_renders_with_chrome_and_expected_title() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let csrf = t.ui_csrf(&cookie).await;
    for (path, needle) in PAGE_EXPECTATIONS {
        let resp = t.get_cookie(path, &cookie).await;
        assert_eq!(resp.status, StatusCode::OK, "GET {path}");
        let body = &resp.body;
        assert!(body.contains("<!doctype html>"), "{path} doctype");
        assert!(body.contains(needle), "{path} should contain {needle:?}");
        assert!(
            body.contains(&format!("value=\"{csrf}\"")),
            "{path} should embed csrf token in forms/meta"
        );
        assert!(body.contains("class=\"page-head\""), "{path} header");
        assert!(body.contains("class=\"page-side\""), "{path} sidebar");
        assert!(body.contains("class=\"page-foot\""), "{path} footer");
        assert!(body.contains("class=\"breadcrumb\""), "{path} breadcrumb");
        assert!(body.contains("admin@opnrs.lan"), "{path} user identity");
        assert!(
            body.contains("id=\"account-toggle\""),
            "{path} account trigger"
        );
        assert!(body.contains("id=\"account-menu\""), "{path} account menu");
        assert!(
            body.contains("data-theme-option=\"system\""),
            "{path} system theme option"
        );
        assert!(
            body.contains("id=\"density-compact\""),
            "{path} compact density switch"
        );
        assert!(
            body.contains("data-accent=\"#C03E14\""),
            "{path} accent preset"
        );
        assert!(
            !body.contains("id=\"theme-toggle\""),
            "{path} old theme toggle removed"
        );
        assert_eq!(resp.header("cache-control").as_deref(), Some("no-store"));
    }
}

#[tokio::test]
async fn static_assets_are_served_with_correct_types_and_cache_headers() {
    let t = TestClient::new();
    for (path, ct, marker) in [
        ("/static/app.css", "text/css", "--"),
        ("/static/app.js", "application/javascript", "opnrsApi"),
        ("/static/theme.js", "application/javascript", "opnrs.theme"),
        ("/static/logo.svg", "image/svg+xml", "<svg"),
        ("/static/favicon.svg", "image/svg+xml", "<svg"),
        ("/favicon.ico", "image/svg+xml", "<svg"),
    ] {
        let resp = t.get(path, &[]).await;
        assert_eq!(resp.status, StatusCode::OK, "{path}");
        assert!(
            resp.header("content-type").unwrap().starts_with(ct),
            "{path} ct {:?}",
            resp.header("content-type")
        );
        assert!(resp.header("cache-control").unwrap().contains("max-age"));
        assert!(resp.body.contains(marker), "{path} marker");
        assert!(resp.header("content-security-policy").is_some());
    }
    let theme_js = t.get("/static/theme.js", &[]).await;
    assert!(theme_js.body.contains("opnrsAppearance"));
    assert!(theme_js.body.contains("opnrs.accent"));
    assert!(theme_js.body.contains("opnrs.density"));
}

#[tokio::test]
async fn security_headers_present_on_html_pages() {
    let t = TestClient::new();
    let resp = t.get("/login", &[]).await;
    let csp = resp.header("content-security-policy").unwrap();
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("script-src 'self'"));
    assert!(!csp.contains("unsafe-inline"));
    assert_eq!(resp.header("x-frame-options").as_deref(), Some("DENY"));
    assert_eq!(
        resp.header("x-content-type-options").as_deref(),
        Some("nosniff")
    );
    assert_eq!(
        resp.header("referrer-policy").as_deref(),
        Some("no-referrer")
    );
    assert!(resp.header("cross-origin-opener-policy").is_some());
    assert!(resp.header("cross-origin-resource-policy").is_some());
    assert!(resp.header("permissions-policy").is_some());
    assert!(
        resp.header("strict-transport-security").is_none(),
        "HSTS only with TLS"
    );
    // No inline scripts or styles are needed.
    let body = &resp.body;
    assert!(!body.contains("<script>"));
    assert!(!body.contains("style=\""));
    assert!(!body.contains("onclick="));
}

#[tokio::test]
async fn unknown_pages_return_html_404_and_unknown_api_returns_json_404() {
    let t = TestClient::new();
    let resp = t.get("/does-not-exist", &[]).await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
    assert!(resp
        .header("content-type")
        .unwrap()
        .starts_with("text/html"));
    assert!(resp.body.contains("404"));
    assert!(resp.header("content-security-policy").is_some());
    let resp = t.get("/api/v1/does-not-exist", &[]).await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
    assert!(resp
        .header("content-type")
        .unwrap()
        .starts_with("application/json"));
}

#[tokio::test]
async fn dark_theme_is_reflected_in_html() {
    let hasher = opnrs_auth::PasswordHasher::testing();
    let mut cfg = common::base_config(&hasher);
    cfg.web.theme = opnrs_config::Theme::OpnsenseDark;
    let t = TestClient::from_config(cfg, hasher);
    let resp = t.get("/login", &[]).await;
    assert!(resp.body.contains("data-theme=\"opnsense-dark\""));
    assert!(resp.body.contains("/static/theme.js"));
}

#[tokio::test]
async fn html_output_is_escaped_against_xss() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/aliases",
            Some(
                json!({ "id": "x1", "name": "XSS_NET", "kind": "network", "content": ["10.0.0.0/8"],
                "description": "<script>alert('xss')</script>", "enabled": true }),
            ),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let ui_cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let page = t.get_cookie("/firewall/aliases", &ui_cookie).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains("<script>alert('xss')</script>"));
    assert!(page.body.contains("&lt;script&gt;alert") || page.body.contains("&#60;script&#62;"));
    // Also through the user-visible dashboard flash parameter.
    let flash = t
        .get_cookie(
            "/?flash=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E&kind=info",
            &ui_cookie,
        )
        .await;
    assert!(!flash.body.contains("<img src=x onerror=alert(1)>"));
    assert!(flash.body.contains("&lt;img") || flash.body.contains("&#60;img"));
}

#[tokio::test]
async fn viewer_cannot_open_admin_pages() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/users",
            Some(
                json!({ "username": "viewer1", "password": "Quiet-Passw0rd#77", "role": "viewer" }),
            ),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let viewer_cookie = t.ui_login("viewer1", "Quiet-Passw0rd#77").await;
    assert_eq!(
        t.get_cookie("/", &viewer_cookie).await.status,
        StatusCode::OK
    );
    assert_eq!(
        t.get_cookie("/firewall/rules", &viewer_cookie).await.status,
        StatusCode::OK
    );
    for path in [
        "/system/users",
        "/system/tokens",
        "/system/backup",
        "/system/audit",
    ] {
        let resp = t.get_cookie(path, &viewer_cookie).await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{path}");
        assert!(resp.body.contains("Error 403"), "{path} error page");
        assert!(resp.body.contains("administrator privileges required"));
    }
    // The users page is hidden from a viewer only by authorization (menu still links it).
    let dash = t.get_cookie("/", &viewer_cookie).await;
    assert!(dash.body.contains("viewer1@opnrs.lan"));
    assert!(dash.body.contains("viewer"));
}

#[tokio::test]
async fn logout_form_requires_csrf_and_revokes_session() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let csrf = t.ui_csrf(&cookie).await;
    let missing = t.post_form("/logout", Some(&cookie), &[]).await;
    assert_eq!(missing.status, StatusCode::FORBIDDEN);
    let ok = t
        .post_form("/logout", Some(&cookie), &[("_csrf", &csrf)])
        .await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER);
    assert_eq!(ok.location(), "/login");
    assert!(ok.set_cookies().join("\n").contains("Max-Age=0"));
    assert_eq!(t.state.sessions.count(), 0);
    let after = t.get_cookie("/", &cookie).await;
    assert_eq!(after.status, StatusCode::SEE_OTHER);
    assert_eq!(after.location(), "/login");
}

#[tokio::test]
async fn apply_button_posts_form_and_reports_result() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let csrf = t.ui_csrf(&cookie).await;
    // Make a change so the pending banner appears.
    let saved = t
        .post_form(
            "/system/general",
            Some(&cookie),
            &[
                ("_csrf", &csrf),
                ("hostname", "fw-ui"),
                ("domain", "lan"),
                ("timezone", "UTC"),
                ("theme", "opnsense"),
                ("dns_servers", ""),
            ],
        )
        .await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER);
    let dash = t.get_cookie("/", &cookie).await;
    assert!(dash.body.contains("Pending changes"));
    assert!(dash.body.contains("Apply changes"));
    assert!(t.state.is_dirty());

    // Successful apply (mock executor queue empty → all commands succeed).
    let resp = t
        .post_form("/apply", Some(&cookie), &[("_csrf", &csrf)])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(
        resp.location().starts_with("/?flash="),
        "{}",
        resp.location()
    );
    assert!(resp.location().contains("kind=success"));
    assert!(!t.state.is_dirty());
    assert!(t.deploy_root().join("etc/pf.conf").exists());
    let dash = t.get_cookie("/", &cookie).await;
    assert!(!dash.body.contains("Pending changes"));
    let flash_page = t.get_cookie(&resp.location(), &cookie).await;
    assert_eq!(flash_page.status, StatusCode::OK);
    assert!(flash_page.body.contains("Configuration applied"));
}

#[tokio::test]
async fn apply_failure_flash_reports_rollback() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let csrf = t.ui_csrf(&cookie).await;
    let saved = t
        .post_form(
            "/system/general",
            Some(&cookie),
            &[
                ("_csrf", &csrf),
                ("hostname", "fw-fail"),
                ("domain", "lan"),
                ("timezone", "UTC"),
                ("theme", "opnsense"),
                ("dns_servers", ""),
            ],
        )
        .await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER);
    assert!(t.state.is_dirty());
    t.mock.push_output(1, "", "pfctl: syntax error");
    let resp = t
        .post_form("/apply", Some(&cookie), &[("_csrf", &csrf)])
        .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(resp.location().contains("kind=danger"));
    assert!(resp.location().contains("Apply+failed"));
    assert!(t.state.is_dirty());
    let dash = t.get_cookie(&resp.location(), &cookie).await;
    assert_eq!(dash.status, StatusCode::OK);
    assert!(dash.body.contains("Apply failed"));
    assert!(!t.deploy_root().join("etc/pf.conf").exists());
}

#[tokio::test]
async fn apply_form_forbidden_for_viewer() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let _ = t
        .json_req(
            Method::POST,
            "/api/v1/users",
            Some(
                json!({ "username": "viewer1", "password": "Quiet-Passw0rd#77", "role": "viewer" }),
            ),
            &hdr,
        )
        .await;
    let vc = t.ui_login("viewer1", "Quiet-Passw0rd#77").await;
    let vcsrf = extract_meta_csrf(&t.get_cookie("/", &vc).await.body).unwrap();
    let calls_before = t.mock.call_count();
    let resp = t.post_form("/apply", Some(&vc), &[("_csrf", &vcsrf)]).await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
    assert!(resp.body.contains("insufficient privileges"));
    assert_eq!(t.mock.call_count(), calls_before);
}
