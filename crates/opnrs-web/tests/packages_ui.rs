mod common;

use axum::http::{Method, StatusCode};
use common::TestClient;

struct Ui {
    t: TestClient,
    cookie: String,
    csrf: String,
}

impl Ui {
    async fn admin() -> Self {
        let t = TestClient::new();
        let cookie = t.ui_login("admin", common::ADMIN_PASSWORD).await;
        let csrf = t.ui_csrf(&cookie).await;
        Ui { t, cookie, csrf }
    }

    async fn get(&self, path: &str) -> common::Resp {
        self.t.get_cookie(path, &self.cookie).await
    }

    async fn post(&self, path: &str) -> common::Resp {
        self.t
            .post_form(path, Some(&self.cookie), &[("_csrf", self.csrf.as_str())])
            .await
    }
}

fn disable_plugin_package(t: &TestClient, plugin: &str) {
    t.state
        .mutate_config("admin", "plugin.disable", plugin, None, |cfg| {
            cfg.plugins.enabled.retain(|p| p.as_str() != plugin);
            Ok(())
        })
        .unwrap();
}

fn enable_plugin_config(t: &TestClient, plugin: &str) {
    t.state
        .mutate_config("admin", "plugin.enable", plugin, None, |cfg| {
            if !cfg.plugins.enabled.iter().any(|p| p == plugin) {
                cfg.plugins.enabled.push(plugin.to_string());
            }
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn ui_package_manager_lists_installs_and_removes() {
    let ui = Ui::admin().await;
    enable_plugin_config(&ui.t, "squid");
    // Simulate none of the catalog packages being installed so Install actions render.
    for _ in 0..3 {
        ui.t.mock.push_output(1, "", "");
    }
    let page = ui.get("/system/packages").await;
    assert_eq!(page.status, StatusCode::OK);
    for name in ["squid", "suricata", "openvpn"] {
        assert!(page.body.contains(name), "missing package {name}");
        assert!(page
            .body
            .contains(&format!("/system/packages/{name}/install")));
    }
    assert!(page.body.contains("offline ISO bundle"));
    assert!(page.body.contains("Install"));

    let resp = ui.post("/system/packages/squid/install").await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(resp.location().contains("/system/packages"));
    assert!(resp.location().contains("kind=success"));
    assert!(ui.t.mock.was_called("pkg_add", &["-I", "squid"]));

    // Squid plugin is enabled, so removal must conflict until the plugin is disabled.
    let resp = ui.post("/system/packages/squid/remove").await;
    assert_eq!(resp.status, StatusCode::CONFLICT, "{}", resp.body);
    assert!(resp.body.contains("required by enabled plugin"));

    disable_plugin_package(&ui.t, "squid");
    let resp = ui.post("/system/packages/squid/remove").await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(resp.location().contains("kind=success"));
    assert!(ui.t.mock.was_called("pkg_delete", &["squid"]));

    let resp = ui.post("/system/packages/ghost/install").await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);

    ui.t.mock.push_output(1, "", "pkg_add: no such package");
    let resp = ui.post("/system/packages/suricata/install").await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(resp.location().contains("kind=danger"));

    let resp =
        ui.t.post_form("/system/packages/squid/install", Some(&ui.cookie), &[])
            .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ui_firmware_check_and_update_redirect_with_output_summary() {
    let ui = Ui::admin().await;
    let page = ui.get("/system/firmware").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("fw_update -n"));
    assert!(page.body.contains("fw_update -a"));
    assert!(page.body.contains("/system/firmware/check"));
    assert!(page.body.contains("/system/firmware/update"));
    assert!(page.body.contains("Check for updates"));
    assert!(page.body.contains("Update firmware"));
    assert!(page.body.contains("base userland"));

    ui.t.mock.push_output(0, "No firmware updates needed\n", "");
    let resp = ui.post("/system/firmware/check").await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let location = resp.location();
    assert!(location.contains("/system/firmware"));
    assert!(location.contains("kind=success"));
    assert!(ui.t.mock.was_called("fw_update", &["-n"]));
    let followed = ui.get(&location).await;
    assert_eq!(followed.status, StatusCode::OK);
    assert!(followed.body.contains("No firmware updates needed"));

    ui.t.mock.push_output(0, "Installed firmware\n", "");
    let resp = ui.post("/system/firmware/update").await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert!(resp.location().contains("kind=success"));
    assert!(ui.t.mock.was_called("fw_update", &["-a"]));

    ui.t.mock.push_output(1, "", "network unreachable");
    let resp = ui.post("/system/firmware/check").await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert!(resp.location().contains("kind=danger"));
}

#[tokio::test]
async fn api_packages_and_firmware_actions() {
    let t = TestClient::new();
    enable_plugin_config(&t, "squid");
    let (cookie, csrf) = t.admin_session().await;
    let auth = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let get_auth = [("cookie", cookie.as_str())];

    let resp = t.get("/api/v1/packages", &get_auth).await;
    assert_eq!(resp.status, StatusCode::OK);
    let body = resp.json();
    let packages = body["data"].as_array().unwrap();
    assert_eq!(packages.len(), 3);
    assert_eq!(body["meta"]["count"], 3);
    let squid = packages.iter().find(|p| p["name"] == "squid").unwrap();
    assert_eq!(squid["binary"], "/usr/local/sbin/squid");
    assert_eq!(squid["service"], "squid");
    assert!(squid["required_by"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "squid"));

    let resp = t
        .json_req(Method::POST, "/api/v1/packages/squid/install", None, &auth)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let body = resp.json();
    assert_eq!(body["data"]["name"], "squid");
    assert_eq!(body["data"]["installed"], true);
    assert!(t.mock.was_called("pkg_add", &["-I", "squid"]));
    assert!(t.mock.was_called("pkg_info", &["-e", "squid-*"]));

    let resp = t
        .json_req(Method::POST, "/api/v1/packages/squid/remove", None, &auth)
        .await;
    assert_eq!(resp.status, StatusCode::CONFLICT, "{}", resp.body);
    assert!(resp.json()["error"]["message"]
        .as_str()
        .unwrap()
        .contains("required by enabled plugin"));

    disable_plugin_package(&t, "squid");
    let resp = t
        .json_req(Method::POST, "/api/v1/packages/squid/remove", None, &auth)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let body = resp.json();
    assert_eq!(body["data"]["name"], "squid");
    assert_eq!(body["data"]["removed"], true);
    assert!(t.mock.was_called("pkg_delete", &["squid"]));

    let resp = t
        .json_req(Method::POST, "/api/v1/packages/ghost/install", None, &auth)
        .await;
    assert_eq!(resp.status, StatusCode::NOT_FOUND);

    let resp = t.get("/api/v1/firmware", &get_auth).await;
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.json()["data"]["check_command"], "fw_update -n");
    assert_eq!(resp.json()["data"]["update_command"], "fw_update -a");

    t.mock.push_output(0, "No firmware updates needed\n", "");
    let resp = t
        .json_req(Method::POST, "/api/v1/firmware/check", None, &auth)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let data = resp.json()["data"].clone();
    assert_eq!(data["status"], 0);
    assert_eq!(data["stdout"], "No firmware updates needed\n");
    assert_eq!(data["stderr"], "");
    assert!(t.mock.was_called("fw_update", &["-n"]));

    t.mock.push_output(0, "Installed firmware\n", "");
    let resp = t
        .json_req(Method::POST, "/api/v1/firmware/update", None, &auth)
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    assert_eq!(resp.json()["data"]["stdout"], "Installed firmware\n");
    assert!(t.mock.was_called("fw_update", &["-a"]));
}
