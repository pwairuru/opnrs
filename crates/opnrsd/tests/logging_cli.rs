use serde_json::Value;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_opnrsd")
}

fn clean_command(args: &[&str]) -> Command {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env_remove("OPNRS_ADMIN_PASSWORD")
        .env_remove("OPNRS_THREADS")
        .env_remove("OPNRS_BLOCKING_THREADS")
        .env_remove("OPNRS_LOG")
        .env_remove("OPNRS_LOG_FORMAT")
        .env_remove("OPNRS_LOG_COLOR")
        .env_remove("OPNRS_LOG_FILE")
        .env_remove("NO_COLOR");
    cmd
}

fn run_clean(args: &[&str]) -> std::process::Output {
    clean_command(args).output().expect("run opnrsd")
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn init_root(root: &Path) {
    let out = run_clean(&[
        "init",
        "--root",
        s(root),
        "--admin-password",
        "Initial-Passw0rd!2026",
        "--hostname",
        "logfw",
        "--domain",
        "lan",
        "--listen",
        "127.0.0.1:1",
    ]);
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn output_mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn health_ok(addr: &str) -> bool {
    let Ok(mut stream) = TcpStream::connect(addr) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let request =
        format!("GET /api/v1/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut response = String::new();
    if stream.read_to_string(&mut response).is_err() {
        return false;
    }
    response.starts_with("HTTP/1.1 200")
}

struct ChildGuard {
    child: Child,
    stderr_path: std::path::PathBuf,
}

impl ChildGuard {
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.child.try_wait()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn serve_writes_banner_and_default_log_file_without_leaking_secrets() {
    let root = tempfile::tempdir().unwrap();
    let root_str = s(root.path());
    init_root(root.path());

    let capture_dir = tempfile::tempdir().unwrap();
    let stderr_path = capture_dir.path().join("stderr.log");
    let stdout_path = capture_dir.path().join("stdout.log");
    let stderr_file = File::create(&stderr_path).unwrap();
    let stdout_file = File::create(&stdout_path).unwrap();

    let port = free_port();
    let listen = format!("127.0.0.1:{port}");
    let flag_secret = "Leak-Check#2026";
    let env_secret = "Env-Leak#2026";

    let child = clean_command(&[
        "serve",
        "--root",
        root_str,
        "--simulate",
        "--no-sandbox",
        "--listen",
        &listen,
        "--admin-password",
        flag_secret,
    ])
    .env("OPNRS_ADMIN_PASSWORD", env_secret)
    .stdin(Stdio::null())
    .stdout(Stdio::from(stdout_file))
    .stderr(Stdio::from(stderr_file))
    .spawn()
    .expect("spawn opnrsd serve");
    let mut guard = ChildGuard {
        child,
        stderr_path: stderr_path.clone(),
    };

    let addr = listen.clone();
    let mut healthy = false;
    for _ in 0..100 {
        if health_ok(&addr) {
            healthy = true;
            break;
        }
        if let Ok(Some(status)) = guard.try_wait() {
            panic!(
                "opnrsd exited early with {status}: {}",
                std::fs::read_to_string(&guard.stderr_path).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(healthy, "server did not become healthy on {addr}");

    let log_path = root.path().join("var/log/opnrs/opnrsd.log");
    let log_text = std::fs::read_to_string(&log_path)
        .unwrap_or_else(|e| panic!("read log file {}: {e}", log_path.display()));
    let stderr_text = std::fs::read_to_string(&stderr_path).unwrap();
    let stdout_text = std::fs::read_to_string(&stdout_path).unwrap();
    drop(guard);

    assert_eq!(output_mode(&log_path), 0o600);

    let expected_log = vec![
        format!("OPNrs {}", env!("CARGO_PKG_VERSION")),
        "Startup arguments:".to_string(),
        "command = serve".to_string(),
        format!("root = {root_str}"),
        format!("config = {root_str}/etc/opnrs/config.toml"),
        format!("listen = {listen}"),
        "admin_user = admin".to_string(),
        "admin_password = <redacted>".to_string(),
        "no_sandbox = true".to_string(),
        "simulate = true".to_string(),
        "log_level = info".to_string(),
        "log_format = text".to_string(),
        "log_color = auto".to_string(),
        format!("log_file = {root_str}/var/log/opnrs/opnrsd.log"),
        "log_console = on".to_string(),
        "Environment:".to_string(),
        "OPNRS_LOG = <unset>".to_string(),
        "OPNRS_LOG_FORMAT = <unset>".to_string(),
        "OPNRS_LOG_COLOR = <unset>".to_string(),
        "OPNRS_LOG_FILE = <unset>".to_string(),
        "OPNRS_ADMIN_PASSWORD = <redacted>".to_string(),
        "NO_COLOR = <unset>".to_string(),
        "Logging:".to_string(),
        "console = on (stderr)".to_string(),
        format!("file = {root_str}/var/log/opnrs/opnrsd.log"),
        "format = text".to_string(),
        "color = auto".to_string(),
        "filter = info".to_string(),
        "opnrsd listening".to_string(),
        format!("address={listen}"),
    ];
    for expected in &expected_log {
        assert!(
            log_text.contains(expected),
            "log file missing {expected:?}\n{log_text}"
        );
    }

    assert!(
        stderr_text.contains("Startup arguments:"),
        "stderr missing banner: {stderr_text}"
    );
    assert!(
        stderr_text.contains("opnrsd listening"),
        "stderr missing listening event: {stderr_text}"
    );
    assert!(
        stderr_text.contains(&format!("address={listen}")),
        "stderr missing listen address: {stderr_text}"
    );

    for secret in [flag_secret, env_secret] {
        assert!(!log_text.contains(secret), "log file leaked {secret}");
        assert!(!stderr_text.contains(secret), "stderr leaked {secret}");
        assert!(!stdout_text.contains(secret), "stdout leaked {secret}");
    }
}

#[test]
fn json_log_file_for_validate_keeps_human_stdout() {
    let root = tempfile::tempdir().unwrap();
    init_root(root.path());
    let log_dir = tempfile::tempdir().unwrap();
    let log_path = log_dir.path().join("nested/validate.jsonl");

    let out = run_clean(&[
        "validate",
        "--root",
        s(root.path()),
        "--log-file",
        s(&log_path),
        "--log-format",
        "json",
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("configuration is valid"),
        "stdout: {stdout}"
    );

    let text = std::fs::read_to_string(&log_path).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert!(!lines.is_empty(), "log file is empty");
    let mut found_validate_event = false;
    for line in &lines {
        let _: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("line is not valid JSON: {e}: {line}"));
        if line.contains("configuration validation passed") {
            found_validate_event = true;
        }
    }
    assert!(
        found_validate_event,
        "missing validate event in log file: {text}"
    );
    assert_eq!(output_mode(&log_path), 0o600);
}

#[test]
fn env_log_file_enables_file_logging_for_validate() {
    let root = tempfile::tempdir().unwrap();
    init_root(root.path());
    let log_dir = tempfile::tempdir().unwrap();
    let log_path = log_dir.path().join("env-validate.log");

    let out = clean_command(&["validate", "--root", s(root.path())])
        .env("OPNRS_LOG_FILE", s(&log_path))
        .output()
        .expect("run opnrsd");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&log_path).unwrap();
    assert!(
        text.contains("configuration validation passed"),
        "log file: {text}"
    );
    assert_eq!(output_mode(&log_path), 0o600);
}

#[test]
fn logging_init_failures_exit_nonzero_with_clear_stderr() {
    let root = tempfile::tempdir().unwrap();
    init_root(root.path());

    let out = run_clean(&["validate", "--root", s(root.path()), "--no-log-console"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("logging error"), "stderr: {stderr}");
    assert!(stderr.contains("no log sink"), "stderr: {stderr}");

    let out = run_clean(&[
        "validate",
        "--root",
        s(root.path()),
        "--log-level",
        "opnrsd=verbose",
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("logging error"), "stderr: {stderr}");
    assert!(stderr.contains("invalid log filter"), "stderr: {stderr}");
}
