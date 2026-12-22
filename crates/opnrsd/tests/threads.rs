use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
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
        "Threads-Passw0rd#2026",
        "--hostname",
        "threadfw",
        "--listen",
        "127.0.0.1:1",
    ]);
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn insert_web_threads(text: &str, worker: Option<u16>, blocking: Option<u16>) -> String {
    let mut insert = String::new();
    if let Some(worker) = worker {
        insert.push_str(&format!("worker_threads = {worker}\n"));
    }
    if let Some(blocking) = blocking {
        insert.push_str(&format!("blocking_threads = {blocking}\n"));
    }
    let updated = text.replacen("[web]\n", &format!("[web]\n{insert}"), 1);
    assert_ne!(updated, text, "config has no [web] section:\n{text}");
    updated
}

fn write_web_threads(root: &Path, worker: Option<u16>, blocking: Option<u16>) {
    let path = root.join("etc/opnrs/config.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, insert_web_threads(&text, worker, blocking)).unwrap();
}

#[test]
fn cli_thread_flags_validate_before_runtime_start() {
    let out = run_clean(&["--threads", "0", "version"]);
    assert!(!out.status.success(), "zero worker threads accepted");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--threads"), "stderr: {stderr}");
    assert!(stderr.contains("1 and 256"), "stderr: {stderr}");

    let out = run_clean(&["version", "--threads", "257"]);
    assert!(!out.status.success(), "257 worker threads accepted");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("1 and 256"), "stderr: {stderr}");

    let out = run_clean(&["--blocking-threads", "0", "version"]);
    assert!(!out.status.success(), "zero blocking threads accepted");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--blocking-threads"), "stderr: {stderr}");
    assert!(stderr.contains("1 and 1024"), "stderr: {stderr}");

    let out = run_clean(&["version", "--blocking-threads", "1025"]);
    assert!(!out.status.success(), "1025 blocking threads accepted");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("1 and 1024"), "stderr: {stderr}");

    for args in [
        vec!["--threads", "1", "version"],
        vec!["version", "--threads", "256", "--blocking-threads", "1024"],
        vec!["--threads", "1", "--blocking-threads", "4", "version"],
    ] {
        let out = run_clean(&args);
        assert!(
            out.status.success(),
            "args {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("opnrsd"));
    }
}

#[test]
fn env_thread_settings_are_validated_and_cli_overrides_env() {
    let out = clean_command(&["version"])
        .env("OPNRS_THREADS", "1")
        .output()
        .expect("run opnrsd");
    assert!(
        out.status.success(),
        "OPNRS_THREADS=1 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = clean_command(&["version"])
        .env("OPNRS_THREADS", "999")
        .output()
        .expect("run opnrsd");
    assert!(!out.status.success(), "OPNRS_THREADS=999 accepted");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("1 and 256"), "stderr: {stderr}");

    let out = clean_command(&["version"])
        .env("OPNRS_BLOCKING_THREADS", "0")
        .output()
        .expect("run opnrsd");
    assert!(!out.status.success(), "OPNRS_BLOCKING_THREADS=0 accepted");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("1 and 1024"), "stderr: {stderr}");

    let out = clean_command(&["version"])
        .env("OPNRS_BLOCKING_THREADS", "8")
        .output()
        .expect("run opnrsd");
    assert!(
        out.status.success(),
        "OPNRS_BLOCKING_THREADS=8 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A CLI flag takes precedence over the environment value.
    let out = clean_command(&["--threads", "3", "version"])
        .env("OPNRS_THREADS", "2")
        .output()
        .expect("run opnrsd");
    assert!(
        out.status.success(),
        "CLI did not override OPNRS_THREADS: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("worker_threads=3"), "stderr: {stderr}");
    assert!(stderr.contains("blocking_threads=12"), "stderr: {stderr}");
}

#[test]
fn config_thread_settings_are_used_by_runtime_and_validated() {
    let root = tempfile::tempdir().unwrap();
    let root_str = s(root.path());
    init_root(root.path());
    write_web_threads(root.path(), Some(1), Some(4));

    let out = run_clean(&["validate", "--root", root_str]);
    assert!(
        out.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("configured Tokio runtime"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("worker_threads=1"), "stderr: {stderr}");
    assert!(stderr.contains("blocking_threads=4"), "stderr: {stderr}");

    // CLI worker threads override the config; blocking threads still come from it.
    let out = run_clean(&["validate", "--root", root_str, "--threads", "3"]);
    assert!(
        out.status.success(),
        "validate with --threads failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("worker_threads=3"), "stderr: {stderr}");
    assert!(stderr.contains("blocking_threads=4"), "stderr: {stderr}");

    // Environment worker threads override the config too.
    let out = clean_command(&["validate", "--root", root_str])
        .env("OPNRS_THREADS", "2")
        .output()
        .expect("run opnrsd");
    assert!(
        out.status.success(),
        "validate with OPNRS_THREADS failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("worker_threads=2"), "stderr: {stderr}");
    assert!(stderr.contains("blocking_threads=4"), "stderr: {stderr}");
}

#[test]
fn config_override_path_supplies_thread_settings() {
    let root = tempfile::tempdir().unwrap();
    init_root(root.path());
    let default_text = std::fs::read_to_string(root.path().join("etc/opnrs/config.toml")).unwrap();
    let custom_dir = tempfile::tempdir().unwrap();
    let custom_path = custom_dir.path().join("custom.toml");
    std::fs::write(
        &custom_path,
        insert_web_threads(&default_text, Some(1), Some(4)),
    )
    .unwrap();
    write_web_threads(root.path(), Some(2), Some(8));

    let out = run_clean(&[
        "validate",
        "--root",
        s(root.path()),
        "--config",
        s(&custom_path),
    ]);
    assert!(
        out.status.success(),
        "validate with --config failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("worker_threads=1"), "stderr: {stderr}");
    assert!(stderr.contains("blocking_threads=4"), "stderr: {stderr}");
}

#[test]
fn invalid_config_thread_settings_fail_validation() {
    for (worker, blocking, expected_path) in [
        (Some(0u16), Some(4u16), "web.worker_threads"),
        (Some(1u16), Some(1025u16), "web.blocking_threads"),
    ] {
        let root = tempfile::tempdir().unwrap();
        init_root(root.path());
        write_web_threads(root.path(), worker, blocking);
        let out = run_clean(&["validate", "--root", s(root.path())]);
        assert!(
            !out.status.success(),
            "config worker={worker:?} blocking={blocking:?} accepted"
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains(expected_path),
            "missing {expected_path} in: {combined}"
        );
        assert!(
            combined.contains("out_of_range"),
            "missing out_of_range in: {combined}"
        );
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn health_ok(addr: &str) -> bool {
    let Ok(mut stream) = TcpStream::connect(addr) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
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

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn serve_simulate_runs_with_single_worker_thread() {
    let root = tempfile::tempdir().unwrap();
    init_root(root.path());
    let port = free_port();
    let listen = format!("127.0.0.1:{port}");
    let child = clean_command(&[
        "serve",
        "--root",
        s(root.path()),
        "--simulate",
        "--no-sandbox",
        "--listen",
        &listen,
        "--threads",
        "1",
        "--blocking-threads",
        "4",
    ])
    .env("OPNRS_LOG", "info")
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .spawn()
    .expect("spawn opnrsd serve");
    let _guard = ChildGuard(child);

    let mut healthy = false;
    for _ in 0..80 {
        if health_ok(&listen) {
            healthy = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(healthy, "server did not become healthy on {listen}");

    let log = std::fs::read_to_string(root.path().join("var/log/opnrs/opnrsd.log")).unwrap();
    assert!(log.contains("worker_threads=1"), "log: {log}");
    assert!(log.contains("blocking_threads=4"), "log: {log}");
}
