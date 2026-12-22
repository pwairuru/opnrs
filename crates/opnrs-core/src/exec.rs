//! Shell-less command execution.
//!
//! OPNrs never invokes a shell: every command is a program plus an argument
//! vector. This removes an entire class of injection vulnerabilities. The
//! [`CommandExecutor`] trait makes every subsystem testable with
//! [`crate::testing::MockExecutor`] while production uses [`SystemExecutor`].
//!
//! Execution events use the `tracing` facade. Command starts are logged at
//! debug level, while validation errors, spawn failures and unexpected
//! non-zero exits are logged at warn level with [`CommandSpec::redacted`].
//! Non-zero exits allowed by `allow_failure` are logged at info level.
//! Arguments of sensitive commands never reach log events. For sensitive
//! failures in [`run_checked`], log events omit stderr and the returned error
//! replaces stderr with `<redacted>`.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Maximum bytes captured from stdout or stderr for one command.
pub const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

/// Placeholder prefix replaced by the deployment root when commands run in a
/// staged/chroot-like directory (used by tests and `--root` dry runs).
pub const ROOT_PLACEHOLDER: &str = "@ROOT@";

/// A single program invocation. Arguments are never interpreted by a shell.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    /// Sensitive commands (WireGuard keys, secrets) have their arguments hidden
    /// from logs and error messages.
    #[serde(default)]
    pub sensitive: bool,
    /// If true a non-zero exit status is treated as a warning, not an error.
    #[serde(default)]
    pub allow_failure: bool,
    /// Optional wall-clock limit in seconds for the system executor. On expiry
    /// the whole process group is killed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

impl fmt::Debug for CommandSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut dbg = f.debug_struct("CommandSpec");
        dbg.field("program", &self.program);
        if self.sensitive {
            dbg.field("args", &format!("<redacted {} arg(s)>", self.args.len()));
        } else {
            dbg.field("args", &self.args);
        }
        dbg.field("sensitive", &self.sensitive)
            .field("allow_failure", &self.allow_failure)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl CommandSpec {
    pub fn new(program: impl Into<String>) -> Self {
        CommandSpec {
            program: program.into(),
            args: Vec::new(),
            sensitive: false,
            allow_failure: false,
            timeout_secs: None,
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn sensitive(mut self) -> Self {
        self.sensitive = true;
        self
    }

    pub fn allow_failure(mut self) -> Self {
        self.allow_failure = true;
        self
    }

    /// Kill the command's process group if it runs longer than `seconds`.
    pub fn timeout(mut self, seconds: u64) -> Self {
        self.timeout_secs = Some(seconds.max(1));
        self
    }

    /// Validate program and arguments before anything is spawned.
    pub fn validate(&self) -> Result<()> {
        validate_program(&self.program)?;
        for (i, arg) in self.args.iter().enumerate() {
            if arg.contains('\0') {
                return Err(Error::InvalidInput(format!(
                    "command argument {i} contains a NUL byte"
                )));
            }
        }
        Ok(())
    }

    /// Human readable command line with secrets removed.
    pub fn redacted(&self) -> String {
        if self.sensitive {
            return format!("{} [redacted {} arg(s)]", self.program, self.args.len());
        }
        let mut out = self.program.clone();
        for arg in &self.args {
            out.push(' ');
            if arg.is_empty() || arg.chars().any(|c| c.is_whitespace()) {
                out.push('"');
                out.push_str(&arg.replace('"', "\\\""));
                out.push('"');
            } else {
                out.push_str(arg);
            }
        }
        out
    }

    /// Replace `@ROOT@` placeholders in arguments with `root`.
    pub fn resolve_root(&self, root: &Path) -> CommandSpec {
        let root_str = root.to_string_lossy();
        let base = root_str.trim_end_matches('/');
        let args = self
            .args
            .iter()
            .map(|arg| {
                if arg == ROOT_PLACEHOLDER {
                    root_str.to_string()
                } else if let Some(rest) = arg.strip_prefix("@ROOT@/") {
                    format!("{base}/{rest}")
                } else {
                    arg.clone()
                }
            })
            .collect();
        CommandSpec {
            program: self.program.clone(),
            args,
            sensitive: self.sensitive,
            allow_failure: self.allow_failure,
            timeout_secs: self.timeout_secs,
        }
    }
}

impl fmt::Display for CommandSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted())
    }
}

fn validate_program(program: &str) -> Result<()> {
    if program.is_empty() {
        return Err(Error::InvalidInput("program must not be empty".into()));
    }
    if program.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(Error::InvalidInput(format!(
            "program contains whitespace or control characters: {program:?}"
        )));
    }
    if program.starts_with('/') {
        if program.ends_with('/') || program == "/" {
            return Err(Error::InvalidInput(format!(
                "program path must name a file: {program:?}"
            )));
        }
        for comp in program.split('/').skip(1) {
            if comp.is_empty() || comp == "." || comp == ".." {
                return Err(Error::InvalidInput(format!(
                    "program path has an invalid component: {program:?}"
                )));
            }
            if !comp
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
            {
                return Err(Error::InvalidInput(format!(
                    "program path has unexpected characters: {program:?}"
                )));
            }
        }
        return Ok(());
    }
    if program.starts_with('-') || program == "." || program == ".." {
        return Err(Error::InvalidInput(format!(
            "invalid program name: {program:?}"
        )));
    }
    if !program
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
    {
        return Err(Error::InvalidInput(format!(
            "program name has unexpected characters: {program:?}"
        )));
    }
    Ok(())
}

/// Captured result of a command invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        CommandOutput {
            status: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn success(&self) -> bool {
        self.status == 0
    }
}

/// Abstraction over command execution.
pub trait CommandExecutor: Send + Sync {
    fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput>;
}

/// Executes commands directly via `std::process::Command` with a clean
/// environment and a fixed `PATH`. Never uses a shell.
///
/// The command start is logged at debug level. Spawn errors, rejected specs
/// and unexpected non-zero exit statuses are logged at warn level; non-zero
/// exits allowed by `allow_failure` are logged at info level. The command
/// field is always produced with [`CommandSpec::redacted`].
#[derive(Debug, Clone, Default)]
pub struct SystemExecutor {
    path: Option<String>,
}

impl SystemExecutor {
    /// Override `PATH` used when resolving bare program names.
    pub fn with_path(path: impl Into<String>) -> Self {
        SystemExecutor {
            path: Some(path.into()),
        }
    }
}

impl CommandExecutor for SystemExecutor {
    fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput> {
        if let Err(e) = spec.validate() {
            tracing::warn!(
                event = "exec.invalid_spec",
                command = %spec.redacted(),
                error = %e,
                "command rejected before execution"
            );
            return Err(e);
        }
        tracing::debug!(
            event = "exec.start",
            command = %spec.redacted(),
            sensitive = spec.sensitive,
            "executing command"
        );
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .env_clear()
            .env(
                "PATH",
                self.path
                    .as_deref()
                    .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // A dedicated process group lets a timeout kill tcpdump and any
            // children it spawned instead of leaking them.
            .process_group(0);
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                tracing::warn!(
                    event = "exec.spawn_failed",
                    command = %spec.redacted(),
                    error = %e,
                    "failed to spawn command"
                );
                return Err(Error::Exec(format!(
                    "failed to spawn `{}`: {e}",
                    spec.program
                )));
            }
        };
        let stdout_reader = child.stdout.take().map(|pipe| {
            std::thread::spawn(move || {
                let mut reader = pipe;
                let (bytes, _truncated) = read_capped(&mut reader, MAX_CAPTURE_BYTES);
                bytes
            })
        });
        let stderr_reader = child.stderr.take().map(|pipe| {
            std::thread::spawn(move || {
                let mut reader = pipe;
                let (bytes, _truncated) = read_capped(&mut reader, MAX_CAPTURE_BYTES);
                bytes
            })
        });
        let status = if let Some(timeout_secs) = spec.timeout_secs {
            let deadline = Instant::now() + Duration::from_secs(timeout_secs);
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status,
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Ok(None) => {
                        // Kill the whole process group, then reap the child.
                        let pid = child.id() as i32;
                        // SAFETY: kill(2) accepts a negative pid to target the
                        // process group created above for this child.
                        unsafe {
                            libc::kill(-pid, libc::SIGKILL);
                        }
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_reader.map(|h| h.join());
                        let _ = stderr_reader.map(|h| h.join());
                        tracing::warn!(
                            event = "exec.timeout",
                            command = %spec.redacted(),
                            timeout_secs,
                            "command timed out and was killed"
                        );
                        return Err(Error::Exec(format!(
                            "command `{}` timed out after {timeout_secs} seconds",
                            spec.program
                        )));
                    }
                    Err(e) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(Error::Exec(format!(
                            "failed to wait for `{}`: {e}",
                            spec.program
                        )));
                    }
                }
            }
        } else {
            match child.wait() {
                Ok(status) => status,
                Err(e) => {
                    return Err(Error::Exec(format!(
                        "failed to wait for `{}`: {e}",
                        spec.program
                    )));
                }
            }
        };
        let stdout = stdout_reader
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr = stderr_reader
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let status = status.code().unwrap_or(-1);
        if status != 0 {
            if spec.allow_failure {
                tracing::info!(
                    event = "exec.non_zero_exit",
                    command = %spec.redacted(),
                    status = status,
                    allow_failure = true,
                    "command exited with non-zero status"
                );
            } else {
                tracing::warn!(
                    event = "exec.non_zero_exit",
                    command = %spec.redacted(),
                    status = status,
                    allow_failure = false,
                    "command exited with non-zero status"
                );
            }
        }
        Ok(CommandOutput {
            status,
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }
}

/// Read at most `cap` bytes while draining the rest of the pipe so the child
/// never blocks on a full pipe buffer. Returns the captured bytes and whether
/// output was truncated.
fn read_capped(reader: &mut impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = (cap - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, truncated)
}

/// Execute a command and convert a non-zero exit into `Error::CommandFailed`
/// unless the spec carries `allow_failure`.
///
/// Allowed failures are logged at debug level. Real failures are logged at
/// warn level with the redacted command and exit status. For sensitive
/// commands, log events omit stderr and the returned error replaces it with
/// `<redacted>`. Non-sensitive failures keep stderr in both places.
pub fn run_checked(executor: &dyn CommandExecutor, spec: &CommandSpec) -> Result<CommandOutput> {
    let output = executor.execute(spec)?;
    if output.success() {
        return Ok(output);
    }
    if spec.allow_failure {
        tracing::debug!(
            event = "exec.allowed_failure",
            command = %spec.redacted(),
            status = output.status,
            "command failed with allow_failure set"
        );
        return Ok(output);
    }
    let raw_stderr = output.stderr.trim().to_string();
    let stderr = if spec.sensitive {
        tracing::warn!(
            event = "exec.run_checked_failed",
            command = %spec.redacted(),
            status = output.status,
            "checked command failed"
        );
        "<redacted>".to_string()
    } else {
        tracing::warn!(
            event = "exec.run_checked_failed",
            command = %spec.redacted(),
            status = output.status,
            stderr = %raw_stderr,
            "checked command failed"
        );
        raw_stderr
    };
    Err(Error::CommandFailed {
        program: spec.program.clone(),
        status: output.status,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_quotes_whitespace_arguments() {
        let spec = CommandSpec::new("ifconfig").args(["em0", "description", "my lan"]);
        assert_eq!(spec.redacted(), "ifconfig em0 description \"my lan\"");
    }

    #[test]
    fn placeholder_in_middle_is_left_alone() {
        let spec = CommandSpec::new("echo").arg("x@ROOT@/y");
        assert_eq!(spec.resolve_root(Path::new("/tmp/r")).args[0], "x@ROOT@/y");
    }

    #[test]
    fn system_executor_custom_path() {
        let exec = SystemExecutor::with_path("/nonexistent-path");
        let out = exec
            .execute(&CommandSpec::new("/bin/echo").arg("ok"))
            .unwrap();
        assert_eq!(out.stdout, "ok\n");
        assert!(exec
            .execute(&CommandSpec::new("echo").arg("no-path"))
            .is_err());
    }

    #[test]
    fn read_capped_keeps_prefix_and_reports_truncation() {
        let data = vec![b'x'; 100];
        let mut reader = data.as_slice();
        let (captured, truncated) = read_capped(&mut reader, 10);
        assert_eq!(captured.len(), 10);
        assert!(truncated);
        let mut small = &b"abc"[..];
        let (captured, truncated) = read_capped(&mut small, 10);
        assert_eq!(captured, b"abc");
        assert!(!truncated);
    }

    #[test]
    fn command_spec_default_is_not_sensitive() {
        let spec: CommandSpec = serde_json::from_str(r#"{"program":"true","args":[]}"#).unwrap();
        assert!(!spec.sensitive && !spec.allow_failure);
    }
}
