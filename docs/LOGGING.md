# Logging guide

OPNrs routes diagnostic logging through one central crate, `opnrs-logging`. The daemon CLI and every library crate share one subscriber, one format and one set of redaction rules. This guide covers the logging architecture, the flags and environment variables that control it, the startup banner, and common troubleshooting.

## Architecture and flow

`opnrs-logging` owns all logging setup: subscriber construction, text and JSON formatting, the stderr console sink, the optional file sink, redaction helpers and the startup banner. No other crate initializes a subscriber or writes log files directly. Other crates depend on the `tracing` facade and emit events with the structured macros (`tracing::info!`, `warn!`, `error!`, `debug!`, `trace!`) using fields rather than string-concatenated context.

The flow looks like this:

1. `opnrsd` parses CLI arguments, including the global logging flags.
2. `opnrsd` resolves logging settings from CLI flags, environment variables and defaults, then calls into `opnrs-logging` once to build and install the subscriber.
3. `opnrs-logging` opens any enabled sinks. For `serve`, it opens the log file at this point, before `opnrsd` applies the OpenBSD `unveil`/`pledge` sandbox.
4. On `serve` (including the no-subcommand default serve), the daemon logs the startup banner at info level. The banner goes through the same subscriber as every other event, so it appears on every enabled sink and is hidden by filters below info.
5. Runtime code across `opnrsd` and the libraries emits `tracing` events with structured fields.
6. The subscriber formats each event and sends it to the enabled sinks: the console sink (stderr) and/or the file sink.

Because the console sink writes to stderr, commands such as `opnrsd render` and `opnrsd apply` can print JSON to stdout while log output stays separate.

## Sinks

The logger supports two sinks, which can be enabled together.

The console sink writes formatted events to stderr. `--log-color` and `OPNRS_LOG_COLOR` control color mode:

- `auto` colors output only when stderr is a terminal and `NO_COLOR` is unset or empty. This is the default.
- `always` forces color when the console sink is enabled.
- `never` disables color.

The file sink appends to a file. When the logger opens the file, it creates missing parent directories and sets the file mode to 0600 on Unix. It writes text lines or JSON lines depending on `--log-format`, the same format the console sink uses. The logger opens the file once at initialization in append-only mode and keeps it open for the life of the process.

If both sinks are disabled, for example with `--no-log-file --no-log-console` on `serve`, or `--no-log-console` on a CLI command that has no file sink, logging initialization fails with a clear error instead of silently dropping all events.

## Flags and environment variables

All logging flags are global clap arguments and are accepted before or after the subcommand.

| Flag | Environment | Default | Description |
|---|---|---|---|
| `--log-level <FILTER>` | `OPNRS_LOG` | `info` | `tracing` EnvFilter directives, such as `info`, `debug` or `warn,opnrs_web=debug`. |
| `--log-format <text\|json>` | `OPNRS_LOG_FORMAT` | `text` | Text lines or one JSON object per line. |
| `--log-color <auto\|always\|never>` | `OPNRS_LOG_COLOR` | `auto` | Console color policy; `auto` checks whether stderr is a terminal and whether `NO_COLOR` is set to a non-empty value. |
| `--log-file <PATH>` | `OPNRS_LOG_FILE` | `serve` and the no-subcommand default serve: `<root>/var/log/opnrs/opnrsd.log`; other commands: none | Enable the append-only file sink at `PATH`. |
| `--no-log-file` | none | unset | Disable the file sink, overriding the `serve` default and `OPNRS_LOG_FILE`. |
| `--no-log-console` | none | unset | Disable the stderr console sink. |

Precedence is CLI flag first, then environment variable, then default. For example, `--log-file` overrides `OPNRS_LOG_FILE`, and `--no-log-file` overrides both the `serve` default path and `OPNRS_LOG_FILE`.

The default file path follows `--root`. With `--root /tmp/opnrs-demo`, the default serve log file is `/tmp/opnrs-demo/var/log/opnrs/opnrsd.log`. Commands other than serve (`init`, `validate`, `render`, `apply`, `version`, `sandbox-check`) do not create a log file unless `--log-file` or `OPNRS_LOG_FILE` is set.

### Runtime thread log event

After logging initialization, `opnrsd` emits one info event with the effective Tokio runtime sizes:

```text
configured Tokio runtime worker_threads=1 blocking_threads=4
```

`opnrsd` emits the event for every command, including `version` and `validate`. On `serve` it follows the startup banner. A filter below info hides it, and it contains no secrets or configuration contents. The values come from the global `--threads` and `--blocking-threads` flags, the `OPNRS_THREADS` and `OPNRS_BLOCKING_THREADS` environment variables, or the `web.worker_threads` and `web.blocking_threads` configuration keys. See the runtime threads section in [OPERATIONS.md](OPERATIONS.md) for precedence and defaults.

The startup banner Environment section discovers set `OPNRS_*` variables, so `OPNRS_THREADS` and `OPNRS_BLOCKING_THREADS` appear in sorted order after the six fixed recognized variables without changing the banner layout.

## Examples

Default `serve` with both sinks. Console logs go to stderr and the file goes to `<root>/var/log/opnrs/opnrsd.log`:

```sh
opnrsd serve --root /etc/opnrs-root --config /etc/opnrs/config.toml
```

Debug console output while keeping the serve log file:

```sh
opnrsd serve --log-level debug
```

JSON lines on stderr and in a chosen log file. The format setting applies to both sinks:

```sh
opnrsd serve --log-format json --log-file /var/log/opnrs/opnrsd.jsonl
```

Disable the file sink on `serve` and keep only stderr:

```sh
opnrsd serve --no-log-file
```

Disable the console sink and keep only the file:

```sh
opnrsd serve --no-log-console
```

Write logs to a file for a CLI command that has none by default:

```sh
opnrsd apply --log-file /tmp/opnrs-apply.log
```

Disable the console sink on a CLI command with no file sink. This fails at logging initialization because neither sink is enabled:

```sh
opnrsd validate --no-log-console
```

Environment variables work the same way as flags:

```sh
OPNRS_LOG=debug OPNRS_LOG_FORMAT=json OPNRS_LOG_FILE=/tmp/opnrs.log opnrsd serve
```

## Startup banner

`opnrsd` emits the startup banner only for `serve`, including the no-subcommand default serve. It logs the banner at info level through the normal logging pipeline, so the banner reaches every enabled sink, including the log file and stderr. A filter that excludes info events hides it.

The banner contains:

- Title and version.
- Platform as `os/arch`, process id, and timestamp.
- The invocation argv after sanitization. The value after `--admin-password` is replaced with `<redacted>` for both `--admin-password VALUE` and `--admin-password=VALUE` forms.
- Every effective serve/startup argument: `command`, `root`, `config`, `listen`, `tls_cert`, `tls_key`, `admin_user`, `admin_password` (shown as `<redacted>` or `<unset>`), `no_sandbox`, `simulate`, and the effective `log_level`, `log_format`, `log_color`, `log_file` and `log_console` settings. `listen`, `tls_cert` and `tls_key` show `<from config>` when no command-line override was passed, and `log_file` shows `<disabled>` when the file sink is off.
- An Environment section listing six recognized variables first: `OPNRS_LOG`, `OPNRS_LOG_FORMAT`, `OPNRS_LOG_COLOR`, `OPNRS_LOG_FILE`, `OPNRS_ADMIN_PASSWORD` (shown as `<redacted>` when set or `<empty>` when set to an empty string) and `NO_COLOR`. Any other set variables whose names start with `OPNRS_` follow in sorted order.
- A Logging summary section with the effective console, file, format, color and filter settings.

Absent environment variables and the unset `admin_password` show `<unset>`. Empty sensitive environment values show `<empty>`. The redaction rule for environment variables applies to sensitive names such as password, secret, token and key.

The sample below shows the banner in text format. The log layer adds the timestamp, level and target prefix to the first line, and the file mode has no ANSI color:

```text
========================================================================
OPNrs 0.1.0
========================================================================
Platform: openbsd/amd64
PID: 4127
Timestamp: 2026-12-15T10:42:07Z

Invocation: opnrsd serve --root / --admin-password <redacted>

Startup arguments:
  command = serve
  root = /
  config = /etc/opnrs/config.toml
  listen = <from config>
  tls_cert = <from config>
  tls_key = <from config>
  admin_user = admin
  admin_password = <redacted>
  no_sandbox = false
  simulate = false
  log_level = info
  log_format = text
  log_color = auto
  log_file = /var/log/opnrs/opnrsd.log
  log_console = on

Environment:
  OPNRS_LOG = <unset>
  OPNRS_LOG_FORMAT = <unset>
  OPNRS_LOG_COLOR = <unset>
  OPNRS_LOG_FILE = <unset>
  OPNRS_ADMIN_PASSWORD = <unset>
  NO_COLOR = <unset>

Logging:
  console = on (stderr)
  file = /var/log/opnrs/opnrsd.log
  format = text
  color = auto
  filter = info
========================================================================
```

## Log format examples

In text mode each event is a formatted line with a UTC timestamp, level, target and message, followed by structured fields. A typical event looks like:

```text
2026-12-15T10:42:08.238027Z  INFO opnrsd: opnrsd listening (HTTP) address=127.0.0.1:8080 tls=false
```

In JSON mode each event is one JSON object per line. The message and structured fields sit inside `fields`:

```json
{"timestamp":"2026-12-15T10:42:08.238027Z","level":"INFO","fields":{"message":"opnrsd listening (HTTP)","address":"127.0.0.1:8080","tls":false},"target":"opnrsd"}
```

Prefer structured fields over building a single formatted message. For example, log `user = %username` and `path = %path` as fields so text and JSON output both keep them separable.

## Filter syntax

`--log-level` and `OPNRS_LOG` accept `tracing` EnvFilter directives. Common forms:

- `info`: info and above from all targets.
- `debug`: debug and above from all targets.
- `warn`: warnings and errors only.
- `warn,opnrs_web=debug`: warnings globally, debug and above for the `opnrs_web` target.
- `opnrsd=debug,opnrs_apply=trace`: per-target levels.

An empty or whitespace-only filter falls back to `info`. A malformed filter causes logging initialization to fail with an error rather than being ignored.

Because the startup banner is an info event, a filter such as `warn` or `error` hides the banner on all sinks, including the log file. Use `info` or a directive that enables info for the banner target to see it.

## What each crate logs

Logging is diagnostic, not a replacement for the audit log. At a high level:

- `opnrsd`: startup and shutdown lifecycle, listen address and TLS mode, command-line overrides that are not persisted, simulation mode warnings, TLS handshake failures, accept failures, connection endings and sandbox setup.
- `opnrs-web`: HTTP request outcomes at info level for normal API and UI paths, with static assets and health polls at debug level; authentication outcomes such as login success, failure and lockout; authorization and CSRF denials; config mutations with actor and affected section; apply and rollback outcomes; revisions and restores; and status or service action failures. It caches validation results in `AppState`, so the five-second status sampler does not repeat validator warnings.
- `opnrs-apply`: apply plan steps, artifact writes, validators and reloads, rollback on validator or reload failure, replay of previous reloads during rollback and warnings from allowed failures.
- `opnrs-plugins`: plugin resolution order, plugin validation and rendering activity and failures.
- `opnrs-services` and `opnrs-net`: validators, config render errors and status collection failures.
- `opnrs-auth`: login throttling and lockout events, session and token failures without logging raw tokens.
- `opnrs-core`: command execution failures and other low-level operational errors with sensitive arguments redacted.

The daemon logs service actions such as `rcctl` restarts and runtime changes with the service name, action and outcome. Status collection failures appear in the status response. When the error list appears or changes, the daemon logs a warning with the error count, and it logs each failing command and error detail at debug level. The API still returns the status it could collect.

## Redaction rules

Never log any of these:

- Passwords, admin passwords or password hashes.
- Raw session tokens, API tokens or CSRF tokens.
- `Authorization` headers or cookies.
- WireGuard private keys.
- Full configuration dumps.
- Unredacted sensitive command arguments.

Use the redaction helpers in `opnrs-logging` and `CommandSpec::redacted()` whenever a value or command could carry a secret. Sensitive commands also hide stderr in apply reports, warnings and errors. The startup banner redacts argv after sensitive flags and redacts sensitive environment values. Logs may include actor usernames, paths, ids, counts, statuses and error codes. The logging code trims control characters from request-derived fields such as login names and revision ids and caps their length before logging. Configuration parse failures log a byte span or line and column rather than raw parser error text, since parser errors can quote config content.

The audit log at `<root>/var/log/opnrs/audit.jsonl` remains separate from diagnostic logs at `<root>/var/log/opnrs/opnrsd.log`. The daemon does not write audit events into the diagnostic log, and diagnostic events do not change the audit trail.

## File permissions, rotation and OpenBSD sandbox

On Unix the logger creates the log file with mode 0600 and creates any missing parent directories. It opens the file once at logging initialization in append-only mode, and the daemon does not reopen or rotate it.

On OpenBSD, the logger opens the log file before `opnrsd` applies `unveil` and `pledge`. `/var/log/opnrs` is already in the sandbox unveil list. Because the logger opens the file before the sandbox and keeps it open, appends continue to work under the sandbox.

External rotation is expected. Configure `newsyslog` to rotate `/var/log/opnrs/opnrsd.log` with an appropriate owner, mode 0600 and signal or restart policy. The daemon does not rotate the file itself, and it does not reopen a renamed file after rotation, so a restart or a newsyslog rule that restarts the daemon is the reliable way to start a fresh file.

## Testing and troubleshooting

Unit and integration tests should use `opnrs-logging` helpers to assert redaction, filter parsing, banner contents and sink setup without writing to production paths. Tests that need a file sink should write below a temporary directory.

Common problems and fixes:

- Log file not created. Check that the command creates a log sink. Only `serve` and the no-subcommand default serve create `<root>/var/log/opnrs/opnrsd.log` by default. Other commands need `--log-file` or `OPNRS_LOG_FILE`. Also check that `--no-log-file` is not set and that the process can create the parent directories.
- Startup banner missing. Check the effective filter. The banner is logged at info level, so `--log-level warn` or `OPNRS_LOG=warn` hides it on every sink. Confirm you are running `serve` or the no-subcommand default; other commands do not emit the banner.
- No sinks error. Logging initialization fails when both sinks are disabled, for example `opnrsd serve --no-log-file --no-log-console`, or a CLI command with `--no-log-console` and no file sink. Enable one sink.
- Invalid filter error. Check the `--log-level` or `OPNRS_LOG` value against EnvFilter syntax, such as `info`, `debug` or `warn,opnrs_web=debug`. An empty value falls back to `info`; a malformed directive fails initialization.
- Permission denied opening the log file. The daemon must be able to create or append to the file, including parent directories. On OpenBSD run `serve` as the intended service user with access to `/var/log/opnrs` (installed as mode 0700), or pass `--log-file` pointing to a writable path. On OpenBSD the daemon must open the file before it applies the sandbox; the default path is already in the unveil list.
- Console output missing. Check that `--no-log-console` is not set, and remember that console logs go to stderr, not stdout.
- Colors missing or unwanted. `auto` checks for a terminal on stderr and honors `NO_COLOR`. Use `--log-color always` or `--log-color never` to force the choice.
