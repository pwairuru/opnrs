//! Startup banner data, secret redaction helpers, and plain text rendering.

use crate::{REDACTED, UNSET};

const EMPTY: &str = "<empty>";
const SEPARATOR: &str = "========================================================================";

/// Pieces displayed in the startup banner.
///
/// Callers collect the values at startup, run command line arguments through
/// [`redact_argv`] and chosen environment values through [`redact_env`], and
/// pass the structure to [`render_banner`] or [`log_banner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BannerInfo {
    /// Program name shown in the heading.
    pub title: String,
    /// Program version shown next to the title.
    pub version: String,
    /// Operating system or build platform description.
    pub platform: String,
    /// Process id of the running program.
    pub pid: u32,
    /// Startup timestamp string prepared by the caller.
    pub timestamp: String,
    /// Command line arguments, usually built with [`redact_argv`].
    pub invocation: Vec<String>,
    /// Startup argument labels and values.
    pub arguments: Vec<(String, String)>,
    /// Selected environment names and values, usually built with [`redact_env`].
    pub environment: Vec<(String, String)>,
    /// Logging setting labels and values.
    pub logging: Vec<(String, String)>,
}

/// Return true when a flag or environment name should have its value hidden.
///
/// Matching ignores letter case and looks for `PASSWORD`, `PASSWD`, `SECRET`,
/// `TOKEN`, `APIKEY`, `PRIVATEKEY`, `SSHKEY`, `CREDENTIAL`, `_KEY`, `-KEY`,
/// `_PASS`, `-PASS`, `_PWD`, or `-PWD` within the name, plus bare `KEY` or
/// `PASS` names.
fn is_sensitive_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    const MARKERS: [&str; 14] = [
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "TOKEN",
        "APIKEY",
        "PRIVATEKEY",
        "SSHKEY",
        "CREDENTIAL",
        "_KEY",
        "-KEY",
        "_PASS",
        "-PASS",
        "_PWD",
        "-PWD",
    ];
    if MARKERS.iter().any(|marker| upper.contains(marker)) {
        return true;
    }
    matches!(upper.as_str(), "KEY" | "PASS")
}

fn is_sensitive_flag_name(name: &str) -> bool {
    is_sensitive_name(name) || name.eq_ignore_ascii_case("PWD")
}

/// Replace control characters, including newlines, with visible escapes so
/// untrusted values cannot forge extra banner or log lines.
fn sanitize_field(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if other.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{{{:04X}}}", other as u32);
            }
            other => out.push(other),
        }
    }
    out
}

/// Replace sensitive command line values with `<redacted>`.
///
/// A flag is treated as sensitive when its name, after removing leading
/// dashes and without regard to letter case, contains `password`, `passwd`,
/// `secret`, `token`, `apikey`, `privatekey`, `sshkey`, `credential`, `_key`,
/// `-key`, `_pass`, `-pass`, `_pwd`, `-pwd`, or is bare `key` or `pass`. Both
/// `--admin-password VALUE` and `--admin-password=VALUE` forms are handled.
/// In the separate form the next argument is always replaced, even when it
/// starts with `-`, because a password or token value may begin with a dash.
/// Control characters in returned arguments are escaped. Other arguments are
/// returned unchanged.
///
/// ```
/// use opnrs_logging::redact_argv;
///
/// let args = redact_argv([
///     "opnrsd",
///     "--admin-password",
///     "hunter2",
///     "--api-token=abc123",
///     "--listen",
///     "443",
/// ]);
/// assert_eq!(
///     args,
///     [
///         "opnrsd",
///         "--admin-password",
///         "<redacted>",
///         "--api-token=<redacted>",
///         "--listen",
///         "443",
///     ]
/// );
/// ```
pub fn redact_argv<I, S>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut result = Vec::new();
    let mut redact_next = false;

    for arg in args {
        let arg = arg.as_ref();

        if redact_next {
            result.push(REDACTED.to_string());
            redact_next = false;
            continue;
        }

        let dashes = arg.len() - arg.trim_start_matches('-').len();
        let body = &arg[dashes..];
        if dashes > 0 && !body.is_empty() {
            if let Some((name, _value)) = body.split_once('=') {
                if is_sensitive_flag_name(name) {
                    result.push(format!(
                        "{}{}={}",
                        &arg[..dashes],
                        sanitize_field(name),
                        REDACTED
                    ));
                    continue;
                }
            } else if is_sensitive_flag_name(body) {
                result.push(sanitize_field(arg));
                redact_next = true;
                continue;
            }
        }

        result.push(sanitize_field(arg));
    }

    result
}

/// Prepare an environment value for display in the startup banner.
///
/// Returns [`UNSET`] (`"<unset>"`) when `value` is `None`. When the variable
/// name contains a sensitive marker (`PASSWORD`, `PASSWD`, `SECRET`, `TOKEN`,
/// `APIKEY`, `PRIVATEKEY`, `SSHKEY`, `CREDENTIAL`, `_KEY`, `-KEY`, `_PASS`,
/// `-PASS`, `_PWD`, or `-PWD`, or is bare `KEY`/`PASS`, matched without regard
/// to case), a non-empty value is replaced with [`REDACTED`] (`"<redacted>"`)
/// and an empty value is shown as `"<empty>"`. Other values are returned with
/// control characters and newlines escaped so they cannot forge log lines.
///
/// ```
/// use opnrs_logging::redact_env;
///
/// assert_eq!(redact_env("OPNRS_LOG", None), "<unset>");
/// assert_eq!(redact_env("OPNRS_LOG", Some("debug")), "debug");
/// assert_eq!(redact_env("OPNRS_ADMIN_PASSWORD", Some("hunter2")), "<redacted>");
/// assert_eq!(redact_env("OPNRS_ADMIN_PASSWORD", Some("")), "<empty>");
/// ```
pub fn redact_env(name: &str, value: Option<&str>) -> String {
    match value {
        None => UNSET.to_string(),
        Some("") if is_sensitive_name(name) => EMPTY.to_string(),
        Some(_) if is_sensitive_name(name) => REDACTED.to_string(),
        Some(value) => sanitize_field(value),
    }
}

fn push_entries(lines: &mut Vec<String>, heading: &str, entries: &[(String, String)]) {
    lines.push(format!("{heading}:"));
    if entries.is_empty() {
        lines.push("  (none)".to_string());
    } else {
        for (name, value) in entries {
            lines.push(format!(
                "  {} = {}",
                sanitize_field(name),
                sanitize_field(value)
            ));
        }
    }
}

/// Render banner information as plain ASCII text.
///
/// The output has `=` separator lines and contains the title and version,
/// platform, process id, timestamp, invocation, startup arguments,
/// environment entries, and logging entries. Colors and ANSI escapes are
/// never added. The invocation is passed through [`redact_argv`] as a safety
/// net, so secrets stay hidden even when a caller passes unsanitized
/// arguments. Empty argument, environment, or logging lists are shown as
/// `(none)`. The returned string has no trailing newline.
pub fn render_banner(info: &BannerInfo) -> String {
    let invocation = redact_argv(info.invocation.iter().map(String::as_str));

    let mut lines = Vec::new();
    lines.push(SEPARATOR.to_string());
    lines.push(format!(
        "{} {}",
        sanitize_field(&info.title),
        sanitize_field(&info.version)
    ));
    lines.push(SEPARATOR.to_string());
    lines.push(format!("Platform: {}", sanitize_field(&info.platform)));
    lines.push(format!("PID: {}", info.pid));
    lines.push(format!("Timestamp: {}", sanitize_field(&info.timestamp)));
    lines.push(String::new());

    if invocation.is_empty() {
        lines.push("Invocation: (none)".to_string());
    } else {
        lines.push(format!(
            "Invocation: {}",
            invocation
                .iter()
                .map(|arg| sanitize_field(arg))
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    lines.push(String::new());

    push_entries(&mut lines, "Startup arguments", &info.arguments);
    lines.push(String::new());
    push_entries(&mut lines, "Environment", &info.environment);
    lines.push(String::new());
    push_entries(&mut lines, "Logging", &info.logging);
    lines.push(SEPARATOR.to_string());

    lines.join("\n")
}

impl BannerInfo {
    /// Render this banner as plain ASCII text.
    ///
    /// This is shorthand for [`render_banner`] on `self`.
    pub fn render(&self) -> String {
        render_banner(self)
    }
}

/// Write the startup banner to the active tracing subscriber as one event.
///
/// The event is emitted at info level with target `opnrs::banner` and its
/// message is a newline followed by the text from [`render_banner`]. It is
/// subject to the active log filter, so a filter such as `warn` or
/// `opnrs::banner=off` suppresses the banner. When the subscriber writes text
/// output, the whole banner appears inside a single event record.
///
/// ```
/// use opnrs_logging::{log_banner, BannerInfo};
///
/// let banner = BannerInfo {
///     title: "opnrsd".to_string(),
///     version: "0.1.0".to_string(),
///     platform: "OpenBSD".to_string(),
///     pid: 42,
///     timestamp: "2026-01-01T00:00:00Z".to_string(),
///     invocation: vec!["opnrsd".to_string()],
///     arguments: Vec::new(),
///     environment: Vec::new(),
///     logging: Vec::new(),
/// };
/// log_banner(&banner);
/// ```
pub fn log_banner(info: &BannerInfo) {
    tracing::info!(target: "opnrs::banner", "\n{}", render_banner(info));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_banner() -> BannerInfo {
        BannerInfo {
            title: "opnrsd".to_string(),
            version: "0.1.0".to_string(),
            platform: "OpenBSD 7.6 amd64".to_string(),
            pid: 4242,
            timestamp: "2026-01-02T03:04:05Z".to_string(),
            invocation: vec![
                "opnrsd".to_string(),
                "--admin-password".to_string(),
                "hunter2".to_string(),
                "--api-token".to_string(),
                "=abc123".to_string(),
                "--listen".to_string(),
                "443".to_string(),
            ],
            arguments: vec![
                ("listen".to_string(), "443".to_string()),
                ("tls".to_string(), "on".to_string()),
            ],
            environment: vec![
                ("OPNRS_LOG".to_string(), "info".to_string()),
                ("OPNRS_ADMIN_PASSWORD".to_string(), REDACTED.to_string()),
                ("MISSING_SETTING".to_string(), UNSET.to_string()),
            ],
            logging: vec![
                ("filter".to_string(), "info".to_string()),
                ("format".to_string(), "text".to_string()),
                ("file".to_string(), "(stderr only)".to_string()),
            ],
        }
    }

    #[test]
    fn redact_argv_separate_value() {
        let args = redact_argv(["opnrsd", "--admin-password", "hunter2", "--listen", "443"]);
        assert_eq!(
            args,
            ["opnrsd", "--admin-password", REDACTED, "--listen", "443"]
        );
    }

    #[test]
    fn redact_argv_equals_value() {
        let args = redact_argv([
            "opnrsd",
            "--admin-password=hunter2",
            "--Secret=abc",
            "--api-token=xyz",
        ]);
        assert_eq!(
            args,
            [
                "opnrsd",
                "--admin-password=<redacted>",
                "--Secret=<redacted>",
                "--api-token=<redacted>",
            ]
        );
    }

    #[test]
    fn redact_argv_leaves_other_arguments_untouched() {
        let args = redact_argv([
            "opnrsd",
            "--listen",
            "443",
            "--config=/etc/opnrsd.toml",
            "password-file.txt",
            "--",
            "--verbose",
        ]);
        assert_eq!(
            args,
            [
                "opnrsd",
                "--listen",
                "443",
                "--config=/etc/opnrsd.toml",
                "password-file.txt",
                "--",
                "--verbose",
            ]
        );
    }

    #[test]
    fn redact_argv_always_hides_value_after_sensitive_flag() {
        let args = redact_argv(["opnrsd", "--token", "--verbose", "--api-key", "-secret"]);
        assert_eq!(args, ["opnrsd", "--token", REDACTED, "--api-key", REDACTED]);
    }

    #[test]
    fn redact_argv_handles_empty_and_missing_values() {
        assert_eq!(
            redact_argv(["opnrsd", "--token=", "--secret"]),
            ["opnrsd", "--token=<redacted>", "--secret"]
        );
    }

    #[test]
    fn redact_argv_keeps_redacted_values_idempotent() {
        let once = redact_argv(["opnrsd", "--token", "abc", "--passwd=xyz"]);
        let twice = redact_argv(&once);
        assert_eq!(once, twice);
    }

    #[test]
    fn redact_env_unset_sensitive_and_normal() {
        assert_eq!(redact_env("OPNRS_LOG", None), UNSET);
        assert_eq!(redact_env("OPNRS_ADMIN_PASSWORD", None), UNSET);

        assert_eq!(
            redact_env("OPNRS_ADMIN_PASSWORD", Some("hunter2")),
            REDACTED
        );
        assert_eq!(redact_env("db_passwd", Some("secret")), REDACTED);
        assert_eq!(redact_env("api_secret", Some("value")), REDACTED);
        assert_eq!(redact_env("AUTH_TOKEN", Some("value")), REDACTED);
        assert_eq!(redact_env("SSH_KEY", Some("value")), REDACTED);
        assert_eq!(redact_env("OPENAI_APIKEY", Some("value")), REDACTED);
        assert_eq!(redact_env("OPNRS_ADMIN_PASSWORD", Some("")), EMPTY);

        assert_eq!(redact_env("OPNRS_LOG", Some("debug")), "debug");
        assert_eq!(redact_env("MONKEY", Some("banana")), "banana");
        assert_eq!(redact_env("EMPTY_NORMAL", Some("")), "");
    }

    #[test]
    fn banner_render_includes_all_fields_and_entries() {
        let info = sample_banner();
        let rendered = info.render();
        assert_eq!(rendered, render_banner(&info));

        for expected in [
            "opnrsd 0.1.0",
            "Platform: OpenBSD 7.6 amd64",
            "PID: 4242",
            "Timestamp: 2026-01-02T03:04:05Z",
            "Invocation: opnrsd --admin-password <redacted> --api-token <redacted> --listen 443",
            "Startup arguments:",
            "listen = 443",
            "tls = on",
            "Environment:",
            "OPNRS_LOG = info",
            "OPNRS_ADMIN_PASSWORD = <redacted>",
            "MISSING_SETTING = <unset>",
            "Logging:",
            "format = text",
            "file = (stderr only)",
        ] {
            assert!(rendered.contains(expected), "missing {expected:?}");
        }
        assert!(rendered.contains('='));
        assert!(rendered.is_ascii());
        assert!(!rendered.contains("hunter2"));
        assert!(!rendered.contains("abc123"));
        assert!(rendered.contains('\n'));
    }

    #[test]
    fn banner_render_marks_empty_sections() {
        let info = BannerInfo {
            title: "opnrsd".to_string(),
            version: "0.1.0".to_string(),
            platform: "OpenBSD".to_string(),
            pid: 1,
            timestamp: "now".to_string(),
            invocation: Vec::new(),
            arguments: Vec::new(),
            environment: Vec::new(),
            logging: Vec::new(),
        };
        let rendered = render_banner(&info);
        assert!(rendered.contains("Invocation: (none)"));
        assert_eq!(rendered.matches("(none)").count(), 4);
        assert!(rendered.contains("Startup arguments:\n  (none)"));
        assert!(rendered.contains("Environment:\n  (none)"));
        assert!(rendered.contains("Logging:\n  (none)"));
    }

    #[test]
    fn banner_render_is_deterministic() {
        let info = sample_banner();
        assert_eq!(render_banner(&info), render_banner(&info));
    }

    #[test]
    fn redaction_covers_additional_sensitive_names_without_monkey() {
        for name in [
            "DB_PASS",
            "SMTP_PWD",
            "AWS_CREDENTIAL",
            "OPNRS_CREDENTIALS",
            "PRIVATEKEY",
            "SSHKEY",
            "KEY",
            "OPNRS_KEY",
            "PASS",
        ] {
            assert_eq!(redact_env(name, Some("value")), REDACTED, "{name}");
        }
        assert_eq!(redact_env("PWD", Some("/home/user")), "/home/user");
        assert_eq!(redact_env("MONKEY", Some("banana")), "banana");
        assert_eq!(redact_env("KEYBOARD_LAYOUT", Some("us")), "us");

        let args = redact_argv([
            "opnrsd",
            "--pass",
            "p1",
            "--db-pass=p2",
            "--pwd",
            "p3",
            "--key",
            "p4",
            "--credential=p5",
            "--listen",
            "443",
        ]);
        assert_eq!(
            args,
            [
                "opnrsd",
                "--pass",
                REDACTED,
                "--db-pass=<redacted>",
                "--pwd",
                REDACTED,
                "--key",
                REDACTED,
                "--credential=<redacted>",
                "--listen",
                "443",
            ]
        );
    }

    #[test]
    fn banner_render_escapes_control_characters_and_newlines() {
        let info = BannerInfo {
            title: "opnrsd\nINJECTED".to_string(),
            version: "1.0\r\x1b[31m".to_string(),
            platform: "OpenBSD\nPlatform: fake".to_string(),
            pid: 7,
            timestamp: "2026-01-01\0".to_string(),
            invocation: vec![
                "opnrsd".to_string(),
                "--note".to_string(),
                "line\nbreak".to_string(),
                "--secret=@bad".to_string(),
            ],
            arguments: vec![
                ("arg\nname".to_string(), "value\r\nnext".to_string()),
                ("normal".to_string(), "tab\there".to_string()),
            ],
            environment: vec![
                ("VAR\nNAME".to_string(), "val\x1b[2J".to_string()),
                ("NORMAL".to_string(), "ok".to_string()),
            ],
            logging: vec![
                ("filter\nx".to_string(), "info\nwarn".to_string()),
                ("format".to_string(), "text".to_string()),
            ],
        };
        let rendered = render_banner(&info);
        assert!(!rendered.contains('\r'));
        assert!(!rendered.contains('\0'));
        assert!(!rendered.contains('\u{1b}'));
        assert!(rendered.contains("opnrsd\\nINJECTED 1.0\\r\\u{001B}[31m"));
        assert!(rendered.contains("Platform: OpenBSD\\nPlatform: fake"));
        assert!(rendered.contains("Timestamp: 2026-01-01\\u{0000}"));
        assert!(rendered.contains("Invocation: opnrsd --note line\\nbreak --secret=<redacted>"));
        assert!(rendered.contains("arg\\nname = value\\r\\nnext"));
        assert!(rendered.contains("normal = tab\\there"));
        assert!(rendered.contains("VAR\\nNAME = val\\u{001B}[2J"));
        assert!(rendered.contains("filter\\nx = info\\nwarn"));
        // Only the banner's structural newlines remain; field newlines are escaped.
        assert_eq!(rendered.lines().count(), 21);
        assert!(!rendered.lines().any(|line| line == "INJECTED"));
    }

    #[test]
    fn redact_env_and_argv_escape_control_characters() {
        assert_eq!(redact_env("NORMAL", Some("a\nb\x1b")), "a\\nb\\u{001B}");
        assert_eq!(
            redact_argv(["opnrsd", "--note", "a\nb"]),
            ["opnrsd", "--note", "a\\nb"]
        );
        assert!(!redact_argv(["opnrsd", "a\r\nb"]).join(" ").contains('\n'));
    }
}
