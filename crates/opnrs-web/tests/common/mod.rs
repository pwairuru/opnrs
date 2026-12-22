#![allow(dead_code)]

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use opnrs_auth::{ManualClock, PasswordHasher, PasswordPolicy, Role, User};
use opnrs_config::{Config, SystemConfig, Theme, TlsConfig, WebConfig};
use opnrs_core::exec::CommandExecutor;
use opnrs_core::testing::MockExecutor;
use opnrs_core::Id;
use opnrs_plugins::PluginRegistry;
use opnrs_web::{router, AppPaths, AppState};
use serde_json::Value;
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

pub const ADMIN_PASSWORD: &str = "Admin-Password-2026";

pub fn base_config(hasher: &PasswordHasher) -> Config {
    let mut cfg = Config::default();
    cfg.users.push(User {
        id: Id::parse("admin-id").unwrap(),
        username: "admin".into(),
        password_hash: hasher.hash(ADMIN_PASSWORD).unwrap(),
        role: Role::Admin,
        description: "Test administrator".into(),
        disabled: false,
        totp_secret: None,
        totp_enabled: false,
        permissions: Vec::new(),
    });
    cfg
}

pub fn make_user(hasher: &PasswordHasher, username: &str, password: &str, role: Role) -> User {
    User {
        id: Id::new(),
        username: username.into(),
        password_hash: hasher.hash(password).unwrap(),
        role,
        description: String::new(),
        disabled: false,
        totp_secret: None,
        totp_enabled: false,
        permissions: Vec::new(),
    }
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| {
            panic!(
                "invalid JSON ({e}): {}",
                &self.body[..self.body.len().min(400)]
            )
        })
    }

    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_string)
            .collect()
    }

    pub fn cookie_value(&self, name: &str) -> Option<String> {
        for c in self.set_cookies() {
            let first = c.split(';').next().unwrap_or("");
            if let Some((k, v)) = first.split_once('=') {
                if k == name {
                    return Some(v.to_string());
                }
            }
        }
        None
    }

    pub fn session_cookie(&self) -> String {
        let raw = self
            .cookie_value("opnrs_session")
            .expect("opnrs_session cookie in response");
        format!("opnrs_session={raw}")
    }

    pub fn location(&self) -> String {
        self.header("location").unwrap_or_default()
    }
}

pub struct TestClient {
    pub app: Router,
    pub portal_app: Router,
    pub state: Arc<AppState>,
    pub mock: Arc<MockExecutor>,
    pub clock: Arc<ManualClock>,
    pub hasher: PasswordHasher,
    pub root: TempDir,
}

impl TestClient {
    pub fn new() -> Self {
        let hasher = PasswordHasher::testing();
        let cfg = base_config(&hasher);
        Self::from_config(cfg, hasher)
    }

    pub fn with_clock() -> Self {
        let hasher = PasswordHasher::testing();
        let cfg = base_config(&hasher);
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let root = tempfile::tempdir().unwrap();
        let paths = AppPaths::under(root.path());
        let registry = Arc::new(PluginRegistry::with_builtins());
        let mock = Arc::new(MockExecutor::new());
        let executor: Arc<dyn CommandExecutor> = mock.clone();
        let state = AppState::new(
            cfg,
            paths,
            registry,
            executor,
            hasher.clone(),
            clock.clone(),
        )
        .unwrap();
        let app = router(state.clone());
        let portal_app = opnrs_web::ui::portal::portal_listener_router(state.clone());
        TestClient {
            app,
            portal_app,
            state,
            mock,
            clock,
            hasher,
            root,
        }
    }

    pub fn from_config(cfg: Config, hasher: PasswordHasher) -> Self {
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        Self::from_config_clock(cfg, hasher, clock)
    }

    pub fn from_config_clock(cfg: Config, hasher: PasswordHasher, clock: Arc<ManualClock>) -> Self {
        let root = tempfile::tempdir().unwrap();
        Self::from_config_with_root(cfg, hasher, clock, root)
    }

    pub fn from_config_with_root(
        cfg: Config,
        hasher: PasswordHasher,
        clock: Arc<ManualClock>,
        root: TempDir,
    ) -> Self {
        let paths = AppPaths::under(root.path());
        let registry = Arc::new(PluginRegistry::with_builtins());
        let mock = Arc::new(MockExecutor::new());
        let executor: Arc<dyn CommandExecutor> = mock.clone();
        let state = AppState::new(
            cfg,
            paths,
            registry,
            executor,
            hasher.clone(),
            clock.clone(),
        )
        .unwrap();
        let app = router(state.clone());
        let portal_app = opnrs_web::ui::portal::portal_listener_router(state.clone());
        TestClient {
            app,
            portal_app,
            state,
            mock,
            clock,
            hasher,
            root,
        }
    }

    pub fn deploy_root(&self) -> &std::path::Path {
        self.root.path()
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
        content_type: Option<&str>,
        headers: &[(&str, &str)],
    ) -> Resp {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(ct) = content_type {
            builder = builder.header("content-type", ct);
        }
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let req = builder
            .body(body.map(Body::from).unwrap_or_else(Body::empty))
            .unwrap();
        let response = self.app.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Resp {
            status,
            headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    /// Request with a synthetic TCP peer address so ConnectInfo/PeerAddr
    /// extension handling can be exercised by captive portal tests.
    pub async fn request_with_peer(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
        content_type: Option<&str>,
        headers: &[(&str, &str)],
        peer: &str,
    ) -> Resp {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(ct) = content_type {
            builder = builder.header("content-type", ct);
        }
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let mut req = builder
            .body(body.map(Body::from).unwrap_or_else(Body::empty))
            .unwrap();
        let addr: std::net::SocketAddr = peer.parse().unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));
        let app = if path.starts_with("/portal") {
            self.portal_app.clone()
        } else {
            self.app.clone()
        };
        let response = app.oneshot(req).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Resp {
            status,
            headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    pub async fn get(&self, path: &str, headers: &[(&str, &str)]) -> Resp {
        self.request(Method::GET, path, None, None, headers).await
    }

    pub async fn get_cookie(&self, path: &str, cookie: &str) -> Resp {
        self.get(path, &[("cookie", cookie)]).await
    }

    pub async fn post_form(&self, path: &str, cookie: Option<&str>, form: &[(&str, &str)]) -> Resp {
        let body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let cookie_header = cookie.map(|c| c.to_string());
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(h) = &cookie_header {
            headers.push(("cookie", h));
        }
        self.request(
            Method::POST,
            path,
            Some(body),
            Some("application/x-www-form-urlencoded"),
            &headers,
        )
        .await
    }

    pub async fn json_req(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> Resp {
        self.request(
            method,
            path,
            body.map(|v| v.to_string()),
            Some("application/json"),
            headers,
        )
        .await
    }

    pub async fn api_login(&self, username: &str, password: &str) -> Resp {
        self.json_req(
            Method::POST,
            "/api/v1/auth/login",
            Some(serde_json::json!({ "username": username, "password": password })),
            &[],
        )
        .await
    }

    /// Log in as admin through the API; returns (cookie header, csrf token).
    pub async fn admin_session(&self) -> (String, String) {
        let resp = self.api_login("admin", ADMIN_PASSWORD).await;
        assert_eq!(
            resp.status,
            StatusCode::OK,
            "admin login failed: {}",
            resp.body
        );
        let cookie = resp.session_cookie();
        let json = resp.json();
        let csrf = json["data"]["csrf_token"].as_str().unwrap().to_string();
        (cookie, csrf)
    }

    /// Create an API token as admin and return the raw token secret.
    pub async fn create_token(&self, role: &str) -> String {
        let (cookie, csrf) = self.admin_session().await;
        let resp = self
            .json_req(
                Method::POST,
                "/api/v1/tokens",
                Some(serde_json::json!({ "name": format!("test-{role}-token"), "role": role })),
                &[("cookie", &cookie), ("x-csrf-token", &csrf)],
            )
            .await;
        assert_eq!(
            resp.status,
            StatusCode::CREATED,
            "token create failed: {}",
            resp.body
        );
        resp.json()["data"]["secret"].as_str().unwrap().to_string()
    }

    /// Log in through the HTML form; returns the session cookie header.
    pub async fn ui_login(&self, username: &str, password: &str) -> String {
        let login = self.get("/login", &[]).await;
        assert_eq!(login.status, StatusCode::OK);
        let csrf = login.cookie_value("opnrs_csrf").expect("login csrf cookie");
        let resp = self
            .post_form(
                "/login",
                Some(&format!("opnrs_csrf={csrf}")),
                &[
                    ("_csrf", &csrf),
                    ("username", username),
                    ("password", password),
                    ("next", "/"),
                ],
            )
            .await;
        assert_eq!(
            resp.status,
            StatusCode::SEE_OTHER,
            "login failed: {}",
            &resp.body[..resp.body.len().min(300)]
        );
        resp.session_cookie()
    }

    /// Fetch the CSRF meta token for an authenticated HTML page.
    pub async fn ui_csrf(&self, cookie: &str) -> String {
        let page = self.get_cookie("/", cookie).await;
        assert_eq!(page.status, StatusCode::OK);
        extract_meta_csrf(&page.body).expect("csrf meta token")
    }
}

pub fn extract_meta_csrf(html: &str) -> Option<String> {
    let marker = "name=\"csrf-token\" content=\"";
    let start = html.find(marker)? + marker.len();
    let end = html[start..].find('"')? + start;
    Some(html[start..end].to_string())
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn with_web_change(mut cfg: Config, f: impl FnOnce(&mut WebConfig)) -> Config {
    f(&mut cfg.web);
    cfg
}

pub fn tls_web() -> WebConfig {
    WebConfig {
        listen: "0.0.0.0:8443".into(),
        tls: TlsConfig {
            cert_path: Some("/etc/ssl/opnrs/cert.pem".into()),
            key_path: Some("/etc/ssl/opnrs/key.pem".into()),
            ..TlsConfig::default()
        },
        theme: Theme::Opnsense,
        secure_cookies: true,
        ..WebConfig::default()
    }
}

pub fn system_config(hostname: &str) -> SystemConfig {
    SystemConfig {
        hostname: hostname.into(),
        ..SystemConfig::default()
    }
}

pub fn default_policy() -> PasswordPolicy {
    PasswordPolicy::default()
}
