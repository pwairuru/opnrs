mod common;

use axum::http::StatusCode;
use common::{TestClient, ADMIN_PASSWORD};
use opnrs_web::ui::docs;
use serde_json::Value;

#[tokio::test]
async fn trunk_page_shows_plugin_docs_drawer() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let resp = t.get_cookie("/interfaces/trunks", &cookie).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let body = &resp.body;
    for needle in [
        "data-docs-open",
        "id=\"docs-drawer\"",
        "data-doc-label=\"trunk(4)\"",
        "data-doc-source=\"internal\"",
        "data-doc-endpoint=\"/help/man/network/trunk/4\"",
        "ifconfig(8)",
        "hostname.if(5)",
    ] {
        assert!(body.contains(needle), "trunk page missing {needle}");
    }
    assert!(
        !body.contains("bgpd(8)"),
        "trunk page should not include BGP docs"
    );
}

#[tokio::test]
async fn docs_are_filtered_per_page() {
    let t = TestClient::new();
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;

    let bgp = t.get_cookie("/routing/bgp", &cookie).await;
    assert_eq!(bgp.status, StatusCode::OK, "{}", bgp.body);
    assert!(bgp.body.contains("bgpd(8)"));
    assert!(bgp.body.contains("bgpd.conf(5)"));
    assert!(!bgp.body.contains("eigrpd(8)"));

    let dns = t.get_cookie("/services/dns", &cookie).await;
    assert_eq!(dns.status, StatusCode::OK, "{}", dns.body);
    assert!(dns.body.contains("unbound(8)"));
    assert!(dns.body.contains("unbound.conf(5)"));

    let nat = t.get_cookie("/firewall/nat/outbound", &cookie).await;
    assert_eq!(nat.status, StatusCode::OK, "{}", nat.body);
    assert!(nat.body.contains("pf.conf(5)"));
}

#[tokio::test]
async fn every_builtin_plugin_menu_path_has_docs() {
    let t = TestClient::new();
    for descriptor in t.state.registry.descriptors() {
        assert!(
            !descriptor.manpages.is_empty(),
            "{} declares no manpages",
            descriptor.id
        );
        for entry in &descriptor.menu {
            let links = docs::for_path(&t.state, &entry.path);
            assert!(
                !links.is_empty(),
                "{} menu path {} produced no docs",
                descriptor.id,
                entry.path
            );
            for link in &links {
                assert!(!link.label.is_empty());
                if link.source_kind == "internal" {
                    assert_eq!(link.source_label, "local");
                    assert!(link
                        .endpoint
                        .starts_with(&format!("/help/man/{}/", descriptor.id)));
                    assert!(link.href.starts_with("https://"));
                } else {
                    assert_eq!(link.source_kind, "external");
                    assert_eq!(link.source_label, "external");
                    assert!(link.endpoint.is_empty());
                    assert!(link.href.starts_with("https://"));
                }
            }
        }
    }

    let squid = docs::for_path(&t.state, "/services/squid");
    assert!(
        squid
            .iter()
            .any(|link| link.source_kind == "external" && link.href.starts_with("https://")),
        "squid docs missing external link: {squid:?}"
    );
}

#[tokio::test]
async fn internal_man_page_renders_sanitized_mandoc_html() {
    let t = TestClient::new();
    let source_path = t.deploy_root().join("usr/share/man/man4/trunk.4");
    std::fs::create_dir_all(source_path.parent().unwrap()).unwrap();
    std::fs::write(&source_path, "trunk(4) manual source\n").unwrap();

    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let sample = concat!(
        "<!DOCTYPE html>\n",
        "<html><head><title>TRUNK(4)</title></head><body>\n",
        "<script>alert(1)</script>\n",
        "<img src=x onerror=alert(1)>\n",
        "<a href=\"javascript:alert(1)\">bad</a>\n",
        "<h1 class=\"Sh\" id=\"NAME\">NAME</h1>\n",
        "<p>trunk is a link aggregation interface.</p>\n",
        "<h1 class=\"Sh\" id=\"SYNOPSIS\">SYNOPSIS</h1>\n",
        "</body></html>"
    );
    t.mock.push_stdout(sample);
    let resp = t.get_cookie("/help/man/network/trunk/4", &cookie).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let value: Value = resp.json();
    let data = &value["data"];
    assert_eq!(data["source"], "internal");
    assert_eq!(data["label"], "trunk(4)");
    assert_eq!(data["simulated"], false);
    let html = data["html"].as_str().expect("html string");
    assert!(html.contains("NAME"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("onerror"));
    assert!(!html.contains("javascript:"));
    let sections = data["sections"].as_array().expect("sections array");
    assert!(
        sections
            .iter()
            .any(|section| section["id"] == "NAME" && section["label"] == "NAME"),
        "missing NAME section: {sections:?}"
    );
    assert!(
        sections.iter().any(|section| section["id"] == "SYNOPSIS"),
        "missing SYNOPSIS section: {sections:?}"
    );

    let path_arg = source_path.to_string_lossy().into_owned();
    let expected_args = ["-T", "html", path_arg.as_str()];
    assert!(
        t.mock.was_called("mandoc", &expected_args),
        "mandoc was not called as expected: {:?}",
        t.mock.calls()
    );

    for path in [
        "/help/man/network/trunk/9",
        "/help/man/network/nope/4",
        "/help/man/ghost/x/1",
    ] {
        let missing = t.get_cookie(path, &cookie).await;
        assert_eq!(
            missing.status,
            StatusCode::NOT_FOUND,
            "{path} returned {}: {}",
            missing.status,
            missing.body
        );
    }

    let unauth = t.get("/help/man/network/trunk/4", &[]).await;
    assert_eq!(unauth.status, StatusCode::SEE_OTHER);
    assert!(
        unauth.location().starts_with("/login"),
        "unexpected redirect: {}",
        unauth.location()
    );
}

#[tokio::test]
async fn simulated_man_page_returns_sample_sections() {
    let t = TestClient::new();
    t.state.set_simulated(true);
    let cookie = t.ui_login("admin", ADMIN_PASSWORD).await;
    let resp = t.get_cookie("/help/man/network/trunk/4", &cookie).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let value: Value = resp.json();
    let data = &value["data"];
    assert_eq!(data["simulated"], true);
    assert_eq!(data["source"], "internal");
    assert_eq!(data["label"], "trunk(4)");
    let html = data["html"].as_str().expect("html string");
    assert!(
        html.contains("Simulation mode"),
        "simulation note missing: {html}"
    );
    let sections = data["sections"].as_array().expect("sections array");
    for id in ["NAME", "SYNOPSIS", "DESCRIPTION", "EXAMPLES"] {
        assert!(
            sections.iter().any(|section| section["id"] == id),
            "missing section {id}: {sections:?}"
        );
    }
    assert!(
        t.mock.calls().is_empty(),
        "simulation must not execute commands: {:?}",
        t.mock.calls()
    );
}

#[tokio::test]
async fn plugins_api_exposes_manpage_metadata() {
    let t = TestClient::new();
    let (cookie, _) = t.admin_session().await;
    let resp = t
        .get("/api/v1/plugins", &[("cookie", cookie.as_str())])
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let value: Value = resp.json();
    let plugins = value["data"].as_array().expect("plugins array");

    let network = plugins
        .iter()
        .find(|plugin| plugin["id"] == "network")
        .expect("network plugin in API");
    let network_pages = network["manpages"].as_array().expect("network manpages");
    let trunk = network_pages
        .iter()
        .find(|page| page["name"] == "trunk" && page["section"] == 4)
        .expect("network trunk(4) metadata");
    assert_eq!(trunk["source"], "internal");

    let squid = plugins
        .iter()
        .find(|plugin| plugin["id"] == "squid")
        .expect("squid plugin in API");
    let squid_pages = squid["manpages"].as_array().expect("squid manpages");
    assert!(
        squid_pages.iter().any(|page| {
            page["source"] == "external"
                && page["url"]
                    .as_str()
                    .is_some_and(|url| url.starts_with("https://"))
        }),
        "squid metadata missing external URL: {squid_pages:?}"
    );
}
