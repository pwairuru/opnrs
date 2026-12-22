use serde_json::Value;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_opnrsd")
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .env_remove("OPNRS_ADMIN_PASSWORD")
        .env_remove("OPNRS_THREADS")
        .env_remove("OPNRS_BLOCKING_THREADS")
        .env_remove("OPNRS_LOG_FILE")
        .env_remove("OPNRS_LOG_FORMAT")
        .env_remove("OPNRS_LOG_COLOR")
        .env_remove("NO_COLOR")
        .env("OPNRS_LOG", "error")
        .output()
        .expect("run opnrsd")
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn version_and_sandbox_check() {
    let out = run(&["version"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("opnrsd"));
    assert!(text.contains(env!("CARGO_PKG_VERSION")));

    let dir = tempfile::tempdir().unwrap();
    let out = run(&["sandbox-check", "--root", s(dir.path())]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(j["promises"].as_str().unwrap().contains("unveil"));
    let unveil = j["unveil"].as_array().unwrap();
    assert!(unveil
        .iter()
        .any(|u| u["path"].as_str().unwrap().ends_with("/etc/opnrs") && u["perms"] == "rwc"));
    assert!(j["promises"].as_str().unwrap().contains("exec"));
}

#[test]
fn init_validate_render_and_apply_dry_run() {
    let root = tempfile::tempdir().unwrap();
    let outdir = tempfile::tempdir().unwrap();
    let root_str = s(root.path());

    let out = run(&[
        "init",
        "--root",
        root_str,
        "--admin-password",
        "Initial-Passw0rd!2026",
        "--hostname",
        "edge",
        "--domain",
        "example.lan",
        "--listen",
        "127.0.0.1:18099",
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cfg_path = root.path().join("etc/opnrs/config.toml");
    assert!(cfg_path.exists());
    let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let cfg_text = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(cfg_text.contains("hostname = \"edge\""));
    assert!(cfg_text.contains("127.0.0.1:18099"));
    assert!(
        !cfg_text.contains("Initial-Passw0rd!2026"),
        "plaintext password must never be stored"
    );
    assert!(cfg_text.contains("$argon2id$"));

    // Re-init without force fails.
    let out = run(&[
        "init",
        "--root",
        root_str,
        "--admin-password",
        "Another-Passw0rd!9",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));

    // Validate
    let out = run(&["validate", "--root", root_str]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("configuration is valid"));

    // Render into a directory writes artifacts and prints a JSON plan.
    let out = run(&[
        "render",
        "--root",
        root_str,
        "--output-dir",
        s(outdir.path()),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: Value = serde_json::from_slice(&out.stdout).unwrap();
    let artifacts = plan["artifacts"].as_array().unwrap();
    assert!(artifacts.iter().any(|a| a["path"] == "etc/pf.conf"));
    assert!(artifacts
        .iter()
        .any(|a| a["path"] == "etc/opnrs/pf/opnrs-filter.anchor"));
    assert!(artifacts.iter().any(|a| a["path"] == "etc/rc.conf.local"));
    assert!(artifacts.iter().any(|a| a["path"] == "etc/sysctl.conf"));
    assert!(artifacts.iter().all(|a| a.get("content").is_none()));
    assert!(plan["validators"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().unwrap().contains("pfctl -nf")));
    let pf = std::fs::read_to_string(outdir.path().join("etc/pf.conf")).unwrap();
    assert!(pf.contains("anchor \"opnrs-filter\""));
    let expected_anchor = format!(
        "load anchor \"opnrs-filter\" from \"{}/etc/opnrs/pf/opnrs-filter.anchor\"",
        outdir.path().display()
    );
    assert!(pf.contains(&expected_anchor), "{pf}");
    let filter =
        std::fs::read_to_string(outdir.path().join("etc/opnrs/pf/opnrs-filter.anchor")).unwrap();
    assert!(filter.contains("block drop log quick all label \"opnrs-default-deny\""));
    let rc = std::fs::read_to_string(outdir.path().join("etc/rc.conf.local")).unwrap();
    assert!(rc.contains("pf=YES"));
    assert!(rc.contains("opnrsd_flags=\"\""));
    let sysctl = std::fs::read_to_string(outdir.path().join("etc/sysctl.conf")).unwrap();
    assert!(sysctl.contains("net.inet.ip.forwarding=1"));

    // Render without output-dir must not write deployment files.
    let out = run(&["render", "--root", root_str]);
    assert!(out.status.success());
    assert!(!root.path().join("etc/pf.conf").exists());

    // Apply dry run touches nothing.
    let out = run(&["apply", "--root", root_str, "--dry-run"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["applied"], false);
    assert_eq!(report["artifacts_written"], 0);
    assert!(!root.path().join("etc/pf.conf").exists());
    assert!(!root.path().join("var/db/opnrs/backups").exists());
}

#[test]
fn init_generates_password_when_omitted_and_force_overwrites() {
    let root = tempfile::tempdir().unwrap();
    let root_str = s(root.path());
    let out = run(&["init", "--root", root_str, "--listen", "127.0.0.1:18098"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("generated password"), "stderr: {err}");
    assert!(err.contains("admin"));
    // The generated password is printed on the line after "generated password:".
    let lines: Vec<&str> = err.lines().collect();
    let idx = lines
        .iter()
        .position(|l| l.contains("generated password"))
        .unwrap();
    let generated = lines[idx + 1].trim();
    assert!(generated.len() >= 12, "generated password: {generated:?}");
    // Force overwrite
    let out = run(&[
        "init",
        "--root",
        root_str,
        "--force",
        "--admin-password",
        "Replacement-Passw0rd#2",
        "--hostname",
        "newfw",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cfg = std::fs::read_to_string(root.path().join("etc/opnrs/config.toml")).unwrap();
    assert!(cfg.contains("hostname = \"newfw\""));
}

#[test]
fn init_rejects_weak_password_and_invalid_hostname() {
    let root = tempfile::tempdir().unwrap();
    let root_str = s(root.path());
    let out = run(&["init", "--root", root_str, "--admin-password", "short"]);
    assert!(!out.status.success());
    assert!(!root.path().join("etc/opnrs/config.toml").exists());
    let out = run(&[
        "init",
        "--root",
        root_str,
        "--admin-password",
        "Valid-Passw0rd#2026",
        "--hostname",
        "BAD HOST",
    ]);
    assert!(!out.status.success());
    assert!(!root.path().join("etc/opnrs/config.toml").exists());
}

#[test]
fn validate_reports_errors_for_broken_configuration() {
    let root = tempfile::tempdir().unwrap();
    let root_str = s(root.path());
    let out = run(&[
        "init",
        "--root",
        root_str,
        "--admin-password",
        "Valid-Passw0rd#2026",
    ]);
    assert!(out.status.success());
    let cfg_path = root.path().join("etc/opnrs/config.toml");
    let text = std::fs::read_to_string(&cfg_path).unwrap();
    std::fs::write(
        &cfg_path,
        text.replace("hostname = \"opnrs\"", "hostname = \"INVALID HOST\""),
    )
    .unwrap();
    let out = run(&["validate", "--root", root_str]);
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(combined.contains("invalid_hostname"), "{combined}");
    // Missing config gives a clear error.
    let empty = tempfile::tempdir().unwrap();
    let out = run(&["validate", "--root", s(empty.path())]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot load configuration"));
}

#[test]
fn apply_without_simulate_fails_cleanly_when_pfctl_is_missing_on_linux() {
    if cfg!(target_os = "openbsd") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let root_str = s(root.path());
    assert!(run(&[
        "init",
        "--root",
        root_str,
        "--admin-password",
        "Valid-Passw0rd#2026"
    ])
    .status
    .success());
    let out = run(&["apply", "--root", root_str]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("validator") || err.contains("pfctl"), "{err}");
    // Transactional rollback: no partial generated files remain.
    assert!(!root.path().join("etc/pf.conf").exists());
    assert!(!root.path().join("etc/rc.conf.local").exists());
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn http(
    method: &str,
    addr: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> Option<(String, String)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    if let Some(b) = body {
        req.push_str(b);
    }
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf).ok()?;
    let (head, body) = buf.split_once("\r\n\r\n").unwrap_or((&buf, ""));
    Some((head.to_string(), body.to_string()))
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn serve_simulate_mode_serves_health_login_and_dashboard() {
    let root = tempfile::tempdir().unwrap();
    let root_str = s(root.path());
    let out = run(&[
        "init",
        "--root",
        root_str,
        "--admin-password",
        "Serve-Passw0rd#2026",
        "--hostname",
        "simfw",
        "--domain",
        "lan",
        "--listen",
        "127.0.0.1:1",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let port = free_port();
    let listen = format!("127.0.0.1:{port}");
    let child = Command::new(bin())
        .args([
            "serve",
            "--root",
            root_str,
            "--simulate",
            "--no-sandbox",
            "--listen",
            &listen,
        ])
        .env_remove("OPNRS_ADMIN_PASSWORD")
        .env_remove("OPNRS_THREADS")
        .env_remove("OPNRS_BLOCKING_THREADS")
        .env_remove("OPNRS_LOG_FILE")
        .env_remove("OPNRS_LOG_FORMAT")
        .env_remove("OPNRS_LOG_COLOR")
        .env_remove("NO_COLOR")
        .env("OPNRS_LOG", "error")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn opnrsd serve");
    let _guard = ChildGuard(child);
    let addr = listen.clone();
    let mut healthy = false;
    for _ in 0..80 {
        if let Some((head, body)) = http("GET", &addr, "/api/v1/health", None, &[]) {
            if head.starts_with("HTTP/1.1 200") && body.contains("\"status\":\"ok\"") {
                healthy = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(healthy, "server did not become healthy on {addr}");
    assert!(
        root.path().join("var/log/opnrs/opnrsd.log").exists(),
        "default serve log file must be created"
    );

    // Source IP of the CLI listener override took effect without saving config:
    let cfg = std::fs::read_to_string(root.path().join("etc/opnrs/config.toml")).unwrap();
    assert!(
        cfg.contains("127.0.0.1:1"),
        "CLI --listen override must not rewrite config"
    );

    // Login via the API and fetch the dashboard with the resulting cookie.
    let login_body = r#"{"username":"admin","password":"Serve-Passw0rd#2026"}"#;
    let (head, body) =
        http("POST", &addr, "/api/v1/auth/login", Some(login_body), &[]).expect("login request");
    assert!(head.starts_with("HTTP/1.1 200"), "login head: {head}");
    assert!(body.contains("\"username\":\"admin\""));
    let cookie = head
        .lines()
        .find(|l| {
            l.to_ascii_lowercase()
                .starts_with("set-cookie: opnrs_session=")
        })
        .and_then(|l| l.split(':').nth(1))
        .and_then(|v| v.trim().split(';').next())
        .expect("session cookie header")
        .to_string();
    let (head, body) =
        http("GET", &addr, "/", None, &[("Cookie", &cookie)]).expect("dashboard request");
    assert!(head.starts_with("HTTP/1.1 200"), "dashboard head: {head}");
    assert!(body.contains("<title>Dashboard | OPNrs</title>"));
    assert!(body.contains("simfw.lan"));
    // Security headers present on live server.
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("content-security-policy:"));
    assert!(lower.contains("x-frame-options: deny"));
    assert!(!lower.contains("\r\nserver:"));
}

#[test]
fn validate_recovers_corrupt_config_from_last_good() {
    let root = tempfile::tempdir().unwrap();
    let root_str = s(root.path());
    let out = run(&[
        "init",
        "--root",
        root_str,
        "--admin-password",
        "Recover-Passw0rd#2026",
    ]);
    assert!(out.status.success());
    let cfg_path = root.path().join("etc/opnrs/config.toml");
    let original = std::fs::read_to_string(&cfg_path).unwrap();
    std::fs::write(&cfg_path, "this is [not toml").unwrap();

    let out = run(&["validate", "--root", root_str]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), original);
}

#[test]
fn serve_recovers_corrupt_config_from_last_good_and_keeps_admin_login() {
    let root = tempfile::tempdir().unwrap();
    let root_str = s(root.path());
    let out = run(&[
        "init",
        "--root",
        root_str,
        "--admin-password",
        "Recover-Serve-Passw0rd#2026",
        "--hostname",
        "recoverfw",
        "--listen",
        "127.0.0.1:1",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cfg_path = root.path().join("etc/opnrs/config.toml");
    let original = std::fs::read_to_string(&cfg_path).unwrap();
    let last_good = root.path().join("etc/opnrs/config.toml.last-good");
    assert!(last_good.exists());
    std::fs::write(&cfg_path, "this is [not toml").unwrap();

    let port = free_port();
    let listen = format!("127.0.0.1:{port}");
    {
        let child = Command::new(bin())
            .args([
                "serve",
                "--root",
                root_str,
                "--simulate",
                "--no-sandbox",
                "--listen",
                &listen,
            ])
            .env_remove("OPNRS_ADMIN_PASSWORD")
            .env_remove("OPNRS_THREADS")
            .env_remove("OPNRS_BLOCKING_THREADS")
            .env_remove("OPNRS_LOG_FILE")
            .env_remove("OPNRS_LOG_FORMAT")
            .env_remove("OPNRS_LOG_COLOR")
            .env_remove("NO_COLOR")
            .env("OPNRS_LOG", "info")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn opnrsd serve");
        let _guard = ChildGuard(child);
        let mut healthy = false;
        for _ in 0..80 {
            if let Some((head, body)) = http("GET", &listen, "/api/v1/health", None, &[]) {
                if head.starts_with("HTTP/1.1 200") && body.contains("\"status\":\"ok\"") {
                    healthy = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        assert!(
            healthy,
            "recovered server did not become healthy on {listen}"
        );
        let login_body = r#"{"username":"admin","password":"Recover-Serve-Passw0rd#2026"}"#;
        let (head, body) = http("POST", &listen, "/api/v1/auth/login", Some(login_body), &[])
            .expect("login request");
        assert!(head.starts_with("HTTP/1.1 200"), "login head: {head}");
        assert!(
            body.contains("\"username\":\"admin\""),
            "login body: {body}"
        );
    }
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), original);
    let log = std::fs::read_to_string(root.path().join("var/log/opnrs/opnrsd.log")).unwrap();
    assert!(
        log.contains("config.recovered") || log.contains("last-known-good"),
        "recovery was not logged: {log}"
    );
}

#[test]
fn serve_missing_config_bootstraps_credentials_in_root_only_file() {
    let root = tempfile::tempdir().unwrap();
    let root_str = s(root.path());
    let port = free_port();
    let listen = format!("127.0.0.1:{port}");
    let stderr_path = root.path().join("serve.stderr");
    let stderr_file = std::fs::File::create(&stderr_path).unwrap();
    let child = Command::new(bin())
        .args([
            "serve",
            "--root",
            root_str,
            "--simulate",
            "--no-sandbox",
            "--listen",
            &listen,
        ])
        .env_remove("OPNRS_ADMIN_PASSWORD")
        .env_remove("OPNRS_THREADS")
        .env_remove("OPNRS_BLOCKING_THREADS")
        .env_remove("OPNRS_LOG_FILE")
        .env_remove("OPNRS_LOG_FORMAT")
        .env_remove("OPNRS_LOG_COLOR")
        .env_remove("NO_COLOR")
        .env("OPNRS_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn opnrsd serve");
    let guard = ChildGuard(child);
    let mut healthy = false;
    for _ in 0..80 {
        if let Some((head, body)) = http("GET", &listen, "/api/v1/health", None, &[]) {
            if head.starts_with("HTTP/1.1 200") && body.contains("\"status\":\"ok\"") {
                healthy = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(
        healthy,
        "bootstrapped server did not become healthy on {listen}"
    );
    let login_body = r#"{"username":"admin","password":"not-the-generated-password"}"#;
    let (head, _) =
        http("POST", &listen, "/api/v1/auth/login", Some(login_body), &[]).expect("login request");
    assert!(head.starts_with("HTTP/1.1 401"), "login head: {head}");

    let creds_path = root.path().join("root/opnrs-initial-admin.txt");
    assert!(creds_path.exists(), "credentials file missing");
    assert_eq!(
        std::fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let creds = std::fs::read_to_string(&creds_path).unwrap();
    let password = creds
        .lines()
        .find_map(|line| line.strip_prefix("password: "))
        .expect("password line in credentials file")
        .trim()
        .to_string();
    assert!(password.len() >= 12);
    let good_login = format!(r#"{{"username":"admin","password":"{password}"}}"#);
    let (head, body) = http(
        "POST",
        &listen,
        "/api/v1/auth/login",
        Some(&good_login),
        &[],
    )
    .expect("login with generated password");
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "generated login head: {head}"
    );
    assert!(
        body.contains("\"username\":\"admin\""),
        "login body: {body}"
    );
    drop(guard);

    let log = std::fs::read_to_string(root.path().join("var/log/opnrs/opnrsd.log")).unwrap();
    let stderr = std::fs::read_to_string(&stderr_path).unwrap();
    assert!(
        !log.contains(&password),
        "generated password leaked into opnrsd.log"
    );
    assert!(
        !stderr.contains(&password),
        "generated password leaked into stderr"
    );
    assert!(root.path().join("etc/opnrs/config.toml").exists());
    assert!(root.path().join("etc/opnrs/config.toml.last-good").exists());
}

#[test]
fn render_rejects_symlinked_output_directory_and_artifact_parents() {
    let root = tempfile::tempdir().unwrap();
    let out = run(&[
        "init",
        "--root",
        s(root.path()),
        "--admin-password",
        "Initial-Passw0rd!2026",
        "--listen",
        "127.0.0.1:18099",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Symlinked output root must be rejected before writing anything.
    let outside = tempfile::tempdir().unwrap();
    let link = tempfile::tempdir().unwrap();
    let link_path = link.path().join("out");
    std::os::unix::fs::symlink(outside.path(), &link_path).unwrap();
    let out = run(&[
        "render",
        "--root",
        s(root.path()),
        "--output-dir",
        s(&link_path),
    ]);
    assert!(!out.status.success(), "symlinked output root accepted");
    assert!(!outside.path().join("etc/pf.conf").exists());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("symlink"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A symlinked artifact parent below the output directory must also be
    // rejected before any artifact is written.
    let outdir = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), outdir.path().join("etc")).unwrap();
    let out = run(&[
        "render",
        "--root",
        s(root.path()),
        "--output-dir",
        s(outdir.path()),
    ]);
    assert!(!out.status.success(), "symlinked artifact parent accepted");
    assert!(!outside.path().join("rc.conf.local").exists());
    // Earlier artifacts must not have been written before the rejection.
    assert!(!outdir.path().join("etc/rc.conf.local").exists());

    // A non-symlinked private output directory works and pf.conf references
    // anchors below that render directory.
    let okdir = tempfile::tempdir().unwrap();
    let out = run(&[
        "render",
        "--root",
        s(root.path()),
        "--output-dir",
        s(okdir.path()),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pf = std::fs::read_to_string(okdir.path().join("etc/pf.conf")).unwrap();
    let expected = format!(
        "load anchor \"opnrs-filter\" from \"{}/etc/opnrs/pf/opnrs-filter.anchor\"",
        okdir.path().display()
    );
    assert!(pf.contains(&expected), "{pf}");
}
