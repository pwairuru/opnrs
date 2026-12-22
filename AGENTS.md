# Agent guide

This file is for coding agents working in the OPNrs repository. Read it before changing code, and read the linked docs for the area you touch.

## Project summary

OPNrs is an OpenBSD firewall, router and gateway control plane written in Rust. It drives the native OpenBSD base system (`pf`, `ifconfig`, `route`, `sysctl`, `dhcpd`, `unbound`, `rad`, `ntpd`, `bgpd`, `ospfd`, `rcctl`) instead of importing third-party daemons.

The stack has three main parts:

- `opnrs-web` provides the server-rendered Axum/Askama web UI and the `/api/v1` JSON REST API. Both call the same validation, persistence, audit and apply code.
- `opnrsd` is the daemon and CLI. It handles `init`, `validate`, `render`, `apply`, `serve`, `version` and `sandbox-check`, plus TLS, the background status sampler, logging setup and the OpenBSD sandbox.
- `opnrs-core` and the supporting crates define the configuration models, renderers, validators and transactional apply engine.

All external commands are argument-vector `CommandSpec` values run through a `CommandExecutor`. No shell is ever invoked. Rendered configuration is validated with the real daemon config tests and activated transactionally with backup, reload and rollback on failure.

## Workspace crates

| Crate | Role |
|---|---|
| `opnrs-core` | Shared types, validation reports, `CommandSpec`/`CommandExecutor` (system and mock), atomic file writes, `Artifact`, crypto helpers, audit log. |
| `opnrs-pf` | pf model, aliases, schedules, filter/NAT rendering, validation, shadow analysis. |
| `opnrs-net` | Interfaces, VLANs, bridges, trunks, gateways, routes, `hostname.if`, status parsers. |
| `opnrs-services` | Models, validation and renderers for dhcpd, unbound, rad, ntpd, WireGuard, bgpd, ospfd. |
| `opnrs-auth` | Argon2id hashes, password policy, sessions, CSRF, API tokens, login limiter, clocks. |
| `opnrs-config` | Root `Config`, cross-validation, revisions, rollback, backups, versioning. |
| `opnrs-plugins` | `Plugin` trait, dependency registry, built-in plugins, pf stack assembly. |
| `opnrs-apply` | System files (`rc.conf.local`, `sysctl.conf`), transactional apply and rollback. |
| `opnrs-web` | Axum router, REST API, Askama UI, templates, static assets, simulated executor. |
| `opnrs-logging` | Logging subscriber setup, text/JSON formatting, console and file sinks, redaction helpers, startup banner. |
| `opnrsd` | Daemon and CLI, TLS accept loop, metric sampler, sandbox setup. |

## Build, test and lint

Keep build parallelism low so a workstation or OpenBSD lab VM stays usable. Use `CARGO_BUILD_JOBS=4` (the repo's `.cargo/config.toml` also caps jobs).

```sh
CARGO_BUILD_JOBS=4 cargo check --workspace --all-targets
CARGO_BUILD_JOBS=4 cargo test --workspace
CARGO_BUILD_JOBS=4 cargo clippy --workspace --all-targets -- -D warnings
```

End-to-end tests run Playwright against `opnrsd serve --simulate` with fresh state per spec file:

```sh
cd e2e && npx playwright test --workers=1
```

The test suite is part of the product. Do not delete, skip or weaken tests to make a change pass. Add tests for new behavior, including redaction and security boundaries where relevant. Do not run `cargo` commands that block on work other agents are editing at the same time; check for concurrent changes first.

## Logging rules

Every crate logs through the `tracing` facade macros (`tracing::info!`, `warn!`, `error!`, `debug!`, `trace!`) with structured fields. Only `opnrs-logging` sets up subscribers, formats output, opens sinks and builds the startup banner. `opnrsd` initializes the subscriber once after parsing CLI arguments.

Global flags are accepted before or after the subcommand:

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--log-level <FILTER>` | `OPNRS_LOG` | `info` | `tracing` EnvFilter directives, for example `debug` or `warn,opnrs_web=debug`. |
| `--log-format <text\|json>` | `OPNRS_LOG_FORMAT` | `text` | Text lines or JSON lines. |
| `--log-color <auto\|always\|never>` | `OPNRS_LOG_COLOR` | `auto` | Console color; `auto` checks for a stderr terminal and uses color only when `NO_COLOR` is unset or empty. |
| `--log-file <PATH>` | `OPNRS_LOG_FILE` | `serve`: `<root>/var/log/opnrs/opnrsd.log`; other commands: none | Optional append-only file sink. |
| `--no-log-file` | none | unset | Disable the file sink, overriding the default and `OPNRS_LOG_FILE`. |
| `--no-log-console` | none | unset | Disable the stderr console sink. |

Precedence is CLI flag, then environment variable, then default. Console output always goes to stderr so CLI stdout JSON stays clean. Both sinks can be enabled together. The file is created with mode 0600 on Unix and parent directories are created. If both sinks are disabled, logging initialization fails with a clear error.

The startup banner is emitted only for `serve` (including the no-subcommand default serve) at info level through the logging pipeline, so it lands on every enabled sink and is hidden when the filter is below info. See [docs/LOGGING.md](docs/LOGGING.md) for the full contract and examples.

### Redaction and secrets

Never log any of the following:

- Passwords, password hashes, admin passwords or secrets.
- Raw session tokens, API tokens or CSRF tokens.
- `Authorization` headers, cookies or other credentials.
- WireGuard private keys.
- Full configuration dumps.
- Unredacted sensitive command arguments; use `CommandSpec::redacted()`.

Logs may include actor usernames, filesystem paths, ids, counts, statuses and error codes. Treat request input as untrusted when logging: trim it, replace control characters, cap length with the existing helpers (for example `sanitize_log_field` in `opnrs-web`), and avoid logging raw parser error text from configuration files. Environment values whose names look sensitive (password, secret, token, `_key` or `-key`) show `<redacted>`, empty sensitive values show `<empty>`, and missing values show `<unset>`. The startup banner redacts argv values after sensitive flags, including `--admin-password VALUE` and `--admin-password=VALUE`, and shows `admin_password` as `<redacted>` or `<unset>`.

The audit log at `<root>/var/log/opnrs/audit.jsonl` is separate from diagnostic logs at `<root>/var/log/opnrs/opnrsd.log`. Do not merge them or log audit payloads into diagnostic output.

## Code conventions

- Keep root path handling consistent: every filesystem operation is resolved below `--root` (default `/`) through the existing path helpers. Do not hardcode `/etc` or `/var` in code that should honor a non-root root.
- Validate every config mutation before saving. Use the existing `mutate_config` path, validate through the plugin registry, save a revision and write an audit event.
- Preserve revisioning and audit behavior for any persisted change. Rollback restores files and records a new revision.
- Never introduce a shell. Build `CommandSpec` argument vectors, avoid string interpolation into command lines, and mark sensitive commands as sensitive so logs and reports redact them.
- Respect the OpenBSD sandbox. On OpenBSD, `serve` applies `unveil`/`pledge`; new files or paths must be opened before the sandbox is applied or added to the unveil list in `crates/opnrsd/src/sandbox.rs` with a comment explaining why. Logging opens its file before `unveil`/`pledge`; `/var/log/opnrs` is already unveiled.
- `--simulate` is for demos, UI work and tests only. It must never be presented as safe for production or enabled by default on a real firewall.
- Keep existing tests passing and preserve their intent. Add coverage for new behavior.

## Documentation style

New or rewritten documentation must read like plain human prose. Follow these rules:

- No em dashes or en dashes. Use commas, periods, colons or parentheses.
- No curly quotes. Use straight quotes.
- No emojis.
- Avoid stock AI filler and inflated claims. Skip overused marketing adjectives, filler verbs, hype framing and phrases that add emphasis without facts. Write directly: name the thing, the action and the reason.
- Use sentence-case headings.
- Do not use bold mini-heading bullet lists. Prefer normal paragraphs, tables and code blocks.
- Keep facts concrete and tied to implemented behavior. Do not describe features that do not exist.

## Where to read more

- [README.md](README.md): overview, quick start, workspace layout and CLI summary.
- [docs/LOGGING.md](docs/LOGGING.md): logging architecture, flags, banner, redaction, rotation and troubleshooting.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): crate graph, configuration model, plugins, apply transaction, web data flow and OpenBSD integration.
- [docs/OPERATIONS.md](docs/OPERATIONS.md): file layout, build, CLI reference, OpenBSD deployment, TLS, backups and troubleshooting.
- [docs/SECURITY.md](docs/SECURITY.md): threat model, authentication, authorization, secret handling and hardening.
- [docs/API.md](docs/API.md): REST API reference.
- [docs/PLUGIN_GUIDE.md](docs/PLUGIN_GUIDE.md): writing and registering plugins.
