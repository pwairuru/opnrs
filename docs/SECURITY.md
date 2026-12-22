# Security model

OPNrs is a security device, so the admin plane has to stay locked down while the data plane
handles pf, NAT, routing and VPN traffic. This document describes the threat model, implemented
controls and known limitations, with references to the code and tests.

## 1. Threat model and trust boundaries

- Untrusted network clients can reach only configured data-plane services and any exposed web
  listener. They must never reach the admin UI or API without credentials; pf default-deny protects
  forwarded traffic.
- Untrusted authenticated lower-privilege users face two limits. A `viewer` must not mutate
  config or manage users, tokens or plugins. An `operator` must not manage users, tokens, plugins,
  backup export/import or web listener settings. `Role` capability checks enforce both limits in
  every handler, and the tests cover them.
- Hostile input to the web layer can arrive in request bodies, forms, cookies, headers, JSON,
  query parameters or imported configuration. The controls are strict validation, output escaping,
  CSP, a body-size limit and no shell.
- A compromised admin browser is mitigated with HttpOnly/SameSite=Strict host-only cookies, CSRF
  tokens bound to sessions, a CSP without inline script or style, no CORS and no open redirects.
- Insider or local log readers must never find secrets in config reads, API responses, HTML, the
  audit log, plan output, logs or error messages. Config, audit, revision and backup files are
  0600/0700.

## 2. Authentication and authorization

### Passwords (`opnrs-auth`)
- Argon2id v19 PHC hashes via the `argon2` crate. Production parameters m=19456 KiB, t=2, p=1;
  `PasswordHasher::testing()` uses m=4096, t=1, p=1 for fast tests (still standard PHC format).
- Passwords > 1024 bytes are rejected on hash and verification never panics.
- `PasswordPolicy::default` requires 12 to 128 characters and rejects passwords that contain the
  username (case-insensitive). `strict()` enables stricter classes.
- Timing: unknown usernames still run an Argon2 verification against a dummy hash
  (`attempt_login`), returning the same generic error.

### Roles
| Capability | admin | operator | viewer |
|---|---|---|---|
| View UI/API/status | yes | yes | yes |
| Modify config / apply | yes | yes | no |
| Run diagnostics | yes | yes | no |
| Manage users / tokens / plugins / backups / import/export / web settings | yes | no | no |

- Last active administrator protection prevents disabling, demoting or deleting the last enabled
  admin through the API or UI (409 Conflict). Imported configs with no active admin are rejected.
- Disabling or deleting a user, or changing that user's password, revokes all sessions. Role
  changes update live sessions (`set_role_for_user`), and every request re-checks the user record:
  disabled or missing users are rejected and their session is revoked.

### Sessions, cookies and CSRF
- Login creates a 256-bit random URL-safe token (`random_token(32)`) and a 192-bit CSRF token.
  Only SHA-256(token) is stored (`SessionStore`).
- Each request enforces the idle timeout (default 1800 s) and absolute timeout (default 43200 s).
- Cookie `opnrs_session`: `Path=/; HttpOnly; SameSite=Strict; Max-Age=<absolute>`, host-only (no
  `Domain`); `Secure` when TLS is configured or `web.secure_cookies=true`; HSTS with TLS.
- API session writes require `X-CSRF-Token` matching the session CSRF (constant-time compare);
  UI forms embed `<input type="hidden" name="_csrf">` verified against the session CSRF.
- Login form uses double-submit CSRF (`opnrs_csrf` cookie + `_csrf` hidden field) to prevent login
  CSRF; the cookie is cleared after successful login.
- Bearer API tokens are exempt from CSRF by design (no ambient browser credentials); using a
  Bearer header suppresses cookie fallback, so an invalid token cannot silently use a session.
- Logout revokes the session on the server and clears the cookie. A password change revokes all
  sessions for that user.
- Login throttling (`LoginLimiter`, default 5 failures in a 300 s window, then a 900 s lockout)
  returns 429 with `Retry-After` and logs a `Denied` audit event. A successful login resets the
  counter.

### API tokens
- Tokens use the format `opnrs_<id>_<43 base64url chars>`. Only SHA-256 of the full token is
  stored. The raw secret is returned once at creation and never again. Expired or disabled tokens
  are rejected. Names must be valid and unique, and token comparisons use constant time.

## 3. Secret handling and redaction

- Secrets in config: user `password_hash` (and `totp_secret`), API `token_hash`, WireGuard
  `private_key` / `preshared_key`, BGP neighbor `password`, IPsec tunnel `psk`, sasyncd
  `sharedkey`, NPPPD user passwords, PPPoE `auth_key` and `peer_key`, spamd `sync_key`, radiusd
  client shared secrets and module option values whose key contains `secret`/`password`, and LDP
  TCP MD5 signature passwords/keys. Spamd and radiusd mutations are administrator-only because
  they can run external `exec`/module programs and divert SMTP; `spamd.key` and `radiusd.conf`
  are private 0600 artifacts. GET responses and HTML pages redact all of these values and PUT
  preserves stored secrets when `[redacted]` is returned.
- `GET /api/v1/config`, user and token list endpoints, and all HTML pages never expose secrets.
  The config export is the full backup and requires an administrator; it is audited.
  - `GET /api/v1/wireguard` and BGP return `[redacted]` placeholders; `PUT` accepts `[redacted]`
    and preserves the stored secret by matching id/address.
  - Users/tokens views omit hashes entirely.
  - WireGuard interface/peer pages show `(configured, hidden)` / `set` badge only; BGP password
    shows `set`.
  - Config plan API returns artifact metadata (path/mode/size/description) without content and
    redacted command lines; `apply` logs use `CommandSpec::redacted()`.
  - WireGuard commands (`wgkey`, `wgpsk`, `wgpeer`) are `sensitive: true`; arguments are hidden
    from logs and errors.
  - Full DDNS, PPPoE, OpenVPN and IPsec configuration writes require administrator privileges. A `[redacted]` placeholder restores a stored secret only when the service id and destination or trust settings are unchanged; reusing it after changing a server, endpoint, route or trust path is rejected.
  - HA peer tokens, CARP passphrases and IPsec RADIUS secrets must be at least 16 visible ASCII characters. The public HA configuration sync endpoint throttles invalid bearer token attempts.
  - Package-backed services (Squid, Suricata and generated OpenVPN instances) are listed in `pkg_scripts` so they start at boot. Background runtimes such as DDNS, DNS feed sync, lease reloads, backups, monitoring and HA sync read the applied configuration snapshot, not saved unapplied edits.
  - IPsec PSKs/sasyncd shared key and NPPPD user passwords are returned as `[redacted]` by
    `/api/v1/ipsec`, `/api/v1/npppd`, `/api/v1/config` and all HTML pages; PUT with `[redacted]`
    preserves stored values, while a placeholder for a newly added secret is rejected (400).
    `iked.conf`, `isakmpd.conf`, `sasyncd.conf` and NPPPD config/users files are private 0600
    artifacts marked sensitive.
  - Squid proxy users store APR1-MD5 crypt hashes (`$apr1$...`) compatible with OpenBSD
    `basic_ncsa_auth` (which does not accept SHA-512 `$6$` hashes on OpenBSD 8.0).
    `GET /api/v1/squid` and the Squid UI return `[redacted]` for hashes and
    never return plaintext passwords; UI forms accept a new password and hash it before saving.
    The rendered `/etc/opnrs/squid_users` file is mode 0644 because the Squid helper runs as
    `_squid`; `/etc/opnrs` must be traversable by `_squid` (0711 or 0755, with `config.toml`
    still 0600) so the helper, category ACL files and block pages can be read. Treat the users
    file as credential material and restrict host access accordingly.
  - Web filter block pages are sanitized against scripts, frames, embeds and inline event
    handlers; placeholders are HTML-escaped. Category sources are fetched over HTTP(S) with an
    8 MiB response limit, no redirect following and optional SHA-256 verification; error
    messages and logs omit URLs, query strings and response bodies.
  - `rarpd` renders `/etc/ethers` and a marked managed block in `/etc/hosts`; the apply engine's
    managed-block merge preserves unrelated host lines and validates markers.
- File permissions are 0600 for the config, revision files and audit log, 0700 for backup
  snapshot directories and private directories, and 0600 for backup snapshot files. The config file
  contains password hashes, private keys and token hashes, and OPNrs creates it with mode 0600.
- Audit events record actor, action, target and outcome, never credentials, keys or raw tokens.
  Tests scan the raw audit file after token creation, user creation, WireGuard config and apply.

## 4. Injection defenses

### Command and option injection
- OPNrs never uses a shell. `SystemExecutor` calls `Command::new(program).args(...).env_clear()`
  with a fixed PATH. Program names and arguments are validated to reject whitespace, control
  characters and NUL, and to allow only a safe character set.
- Diagnostics (`ping`, `traceroute`, `dig`) accept only validated targets. OPNrs trims the input
  and rejects control characters, leading `-` (which blocks option injection) and targets longer
  than 253 characters. The target must be an IP address or strict DNS hostname. Ping count is
  1..=10, DNS record types come from a whitelist, and commands use fixed arguments.
- `@ROOT@` placeholder resolution only replaces a leading `@ROOT@` / `@ROOT@/` argument.

### Configuration injection
- Every renderer validates input before rendering:
  - pf labels max 63 chars without `"`/control; descriptions max 256 without control; interface
    names strict; alias content typed/validated; addresses/ports parsed; duplicate/conflicting
    aliases/rules/NAT checked.
  - hostname.if descriptions reject `"`, `\`, control chars; interface names strict.
  - dhcpd: domain, MAC, IP, subnet/range relationships validated and MACs normalized.
  - unbound: hostnames/domains validated, local-data values parsed, quoted strings escaped.
  - rad/bgpd/ospfd/ntpd/rc.conf.local/sysctl: strict field validators; plugin service names and
    flags validated before writing `rc.conf.local`; timeout keys whitelisted.
- Tests submit newline, quote, `pass in all` and `}` payloads through the API and UI. They assert
  a 4xx response and no config change (`configuration_injection_payloads_are_rejected`,
  `dhcp_and_service_...`).

### Template injection and XSS
- Askama compile-time templates auto-escape all `{{ }}` output; no `|safe` is used for user data.
- Flash messages are user-controlled query strings capped at 400 chars, HTML-escaped, and rendered
  literally (template syntax like `{{7*7}}` is not evaluated).
- Stored XSS tests put `<script>`, `<img onerror>`, `<svg onload>`, `<b onmouseover>` in alias,
  schedule, rule, BGP and interface fields and verify the HTML contains escaped forms only and no
  script executes.
- CSP on every response: `default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`.
  No inline `<script>` or `style=` attributes in templates; JS/CSS are static same-origin assets.

### Path traversal, open redirect and header injection
- Artifact paths validated: relative, components restricted, no `..`, `.`, empty, backslash or NUL;
  duplicate artifact paths rejected. Revisions ids restricted to `[A-Za-z0-9_-]{1,64}`; traversal
  attempts in `/api/v1/revisions/...` and UI rollback return 400/404.
- Managed `/etc/hosts` block markers are fixed policy strings validated for length, control
  characters and uniqueness; unmatched marker state is rejected rather than overwriting host
  content.
- Captive portal bypass entries validate MAC/IP/subnet syntax, duplicates, bandwidth bounds and
  expiry. MAC bypass is spoofable on the segment and IP bypass can be taken over when DHCP
  reassigns addresses; the UI warns operators, and MAC entries are resolved to addresses through
  the kernel ARP/NDP neighbor tables rather than accepting arbitrary MACs from packets.
- Login `next` is only honoured if it starts with `/`, not `//`, no `\`, no `://`, no control
  characters; otherwise `/`. Open-redirect and CRLF attempts are tested.
- User-controlled values never become header values except cookies generated server-side; token
  names/usernames restrictions prevent header/log injection.

## 5. DDoS protection

OPNrs exposes native pf(4) DDoS controls that OpenBSD 8.0 accepts in `pfctl -nf`. FreeBSD and OPNsense-only options are not exposed or emitted.

### Global settings

`syncookies` is always rendered as `set syncookies never|adaptive|always` and defaults to `adaptive`.

`state_defaults` renders `set state-defaults pflow, no-sync` only when at least one option is enabled, comma separated in that order. `no-sync` stops states from being synchronized to a pfsync peer, for HA pairs that require local-only state; `pflow` marks states for pflow export.

`reassemble` is optional and renders `set reassemble yes|no`, with `no-df` when `no_df` is true. `no-df` clears the don't-fragment bit on reassembled packets.

Global state and table limits are optional and must be at least 1: `set limit states N`, `set limit src-nodes N`, `set limit frags N`, `set limit tables N`, `set limit table-entries N`, `set limit anchors N` and `set limit pktdelay-pkts N`. OpenBSD 8.0 `pfctl` rejects `set limit src-states` ("unable to set limit src-states"), so `limit_src_states` was removed from the model, renderer and UI; per-rule `max-src-states` is the supported option.

### Per-rule state options

Pass rules with state tracking can set `max-src-states`, `max-src-nodes`, `max-src-conn`, `max-src-conn-rate C/S`, `source-track rule|global`, `overload <table> [flush [global]]`, `no-sync` and `pflow`. The state options render only when `state` is not `none`. Setting a new state option on a rule that is not a pass rule with state tracking is rejected with `state_option_requires_state` (`pflow` keeps `pflow_requires_state`). Source and connection limits must be at least 1, and rates must have a valid count and interval.

Source tracking has these constraints:

| Combination | Result |
|---|---|
| `source-track rule` with any source or connection limit | Allowed. |
| `source-track global` with `max-src-states` | Allowed. |
| `source-track global` with `max-src-conn`, `max-src-conn-rate` or `max-src-nodes` | Rejected (`source_track_incompatible`). |
| `overload_table` without `max-src-conn` or `max-src-conn-rate` | Rejected (`overload_requires_limit`). |
| `overload_flush` set to `flush` or `global` without `overload_table` | Rejected (`overload_flush_without_table`). |

`overload_table` must be a valid alias/table token and must not be a pf reserved word (`invalid_overload_table`, `reserved_overload_table`) or collide case-insensitively with an alias (`overload_table_conflicts_alias`).

The existing state modes remain available. `state keep` tracks connections, `state modulate` randomizes initial TCP sequence numbers, `state synproxy` completes the TCP handshake with the client before forwarding to the server, and `state none` is stateless. `no-sync` and the other state options can be combined with `modulate` or `synproxy` state clauses.

### Overload tables and automatic blocking

When an enabled rule references `overload_table`, the main `pf.conf` emits `table <name> persist` once per table in first-use order, after aliases and extra tables and before traffic shaping and anchors. Rendering fails when an overload table name is invalid or collides with an alias or extra table.

The filter anchor emits one block rule immediately before the first included rule that references each overload table:

```
block drop log quick from <table> label "opnrs-overload-<table>"
```

Earlier rules, such as an SSH guard, still match first, so an overloaded source cannot lock out management access. Later matching rules see the overloaded source blocked. Disabled rules and rules whose schedule is inactive do not emit their overload table or block rule.

Overload entries are added by pf and persist in the kernel table until they are flushed through the Firewall DDoS Protection UI, the API (`POST /api/v1/firewall/tables/{name}/flush`), or `pfctl -t <name> -T flush`. Individual entries can be deleted from the DDoS Protection page. Flush and delete actions require a write role, enforce CSRF for session requests and write audit events (`firewall.table.flush`, `firewall.table.delete`).

OpenBSD 8.0 pf has no `set limit src-states`, `adaptive.start`, `adaptive.end`, `max states` or `max-pkt-rate` directives. Those FreeBSD and OPNsense options are not exposed in the model, UI or renderer.

## 6. Transport and HTTP hardening

- Default bind is `127.0.0.1:8080`; binding a non-loopback address without TLS produces a config
  validation warning. TLS via rustls (ring provider), PEM cert/key, ALPN http/1.1.
- Response headers middleware (`opnrs-web/src/security.rs`): CSP, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, COOP/CORP,
  `Strict-Transport-Security` when TLS is on; `Server`/`X-Powered-By` removed.
- Dynamic responses use `Cache-Control: no-store`; static assets use explicit content types and
  revalidate on each request (`public, max-age=0, must-revalidate`).
- Request bodies limited to 1 MiB (`DefaultBodyLimit`); deep JSON / oversized form tests ensure
  4xx responses and the server stays healthy.
- Unauthenticated UI requests redirect to `/login?next=...` (local path only); API returns 401
  JSON with `WWW-Authenticate: Bearer`. Unknown API endpoints return JSON 404.

## 7. Transactional apply and rollback

- Only `apply` activates configuration. It backs up files first (0700/0600 snapshot), writes them
  atomically with exact modes, validates them with native tools, and then runs reload commands.
- If a validator or reload fails, OPNrs restores every touched file (new files removed, old
  content and mode restored) and makes a best-effort replay of reloads after a reload failure. The
  error says "configuration rolled back". The web dirty flag stays set until a successful apply.
- This keeps partial or broken pf and daemon configurations from persisting.

### Service runtime controls

- The `/api/v1/services/{name}/start|stop|restart` endpoints and Status -> Services buttons
  validate the service name (`^[a-z][a-z0-9_]{0,31}$`) and action allowlist, run a shell-free
  `rcctl <action> <name>`, require operator or admin (`AuthActor::require_write`), enforce CSRF
  for session cookies, audit every attempt (`service.<action>` success or failure), and return 502
  when `rcctl` exits non-zero. Viewers receive 403 before any command executes. UI forms require
  CSRF and hide buttons from read-only users.

## 8. OpenBSD sandbox (`unveil` and `pledge`)

- During startup on OpenBSD, `opnrsd serve` applies `sandbox::spec(&paths)`:
  - unveils managed roots where files are written (`/etc`, `/etc/opnrs`, root-relative
    `/var/db/opnrs`, `/var/log/opnrs`, `/var/unbound`, `/var/nsd`, `/var/run` `rwc`, plus custom
    `--root` `rwc`), `/tmp` `rwc`, `/dev/pf` `rw` (pfctl), and read-only/exec paths
    (`/usr/share/zoneinfo r`, `/etc/ssl r`, writable `/etc/resolv.conf` for the apply engine,
    writable `/etc/hosts` and `/etc/ethers` for `rarpd`, `/etc/services`, `/etc/protocols`,
    `/dev/urandom`, `/dev/null`, `/usr/sbin`, `/usr/libexec`, `/usr/bin`, `/sbin`, `/bin` `rx`).
    The apply-managed files under `/etc` need `rwc` because atomic writes create a temporary file
    and rename it over the destination, and more specific unveil entries override the parent
    `/etc` permissions.
  - package management from the UI needs root-relative `/usr/local` `rwcx` (offline bundle reads,
    `pkg_add`/`pkg_delete` file installation and package daemon execution) and `/var` `rwc` for the
    package database and package-created runtime trees (`/var/squid`, `/var/suricata`, logs).
    The sandbox exposes `/usr/local` and `/var` because package installation and removal need
    them while `unveil`/`pledge` is active. Packages that do not need those writes still work
    inside the sandbox.
  - `unveil(2)` returns `ENOENT` for non-existent paths on OpenBSD 8.0, so `existing_unveil()`
    skips optional paths that are absent at startup (e.g. `/etc/opnrs/pf` on a fresh install);
    their parent directories are already unveiled, so created files remain reachable.
  - The pledge promises are `stdio rpath wpath cpath fattr flock unix inet dns proc exec id unveil`.
- `--no-sandbox` exists for debugging only. Non-OpenBSD platforms treat sandboxing as a no-op.
- The sandbox specification is broad enough to execute native daemon tools. Review and tighten it
  if your deployment does not need diagnostics or execution from the web user.

## 9. Logging and audit

- The audit sink is JSON Lines at `/var/log/opnrs/audit.jsonl` with mode 0600. Events cover login
  success, failure and denial, logout, password change, user/token/plugin/config/service CRUD,
  apply, diagnostics, export/import/rollback. Sensitive values are never included.
- Application logs (`tracing`) use redacted command strings. Runtime worker/blocking thread
  pool limits can be lowered for resource-constrained hosts; see `docs/OPERATIONS.md`.
- Antivirus scanning is optional and off by default because ClamAV/c-icap need substantial RAM
  and are not in the offline package bundle. Enabling fails closed by default (`fail_open=false`);
  fail-open is an explicit operator choice. The capability status reports package and memory
  readiness.
- In-memory sessions and limiter reset on daemon restart (sessions are logged out; limiter state
  clears). Audit, revisions, backups and config persist.

## 10. Known limitations and hardening checklist

- TOTP MFA is available for local users. WebAuthn, external IdP/OIDC and HSM integration are not implemented; local admin auth uses Argon2id users.
- Sessions/limiter are in-memory (single-node daemon); API tokens persist hashed in config.
- Audit log is not cryptographically chained/signed; protect with host/file permissions and
  remote syslog if required.
- `opnrsd` runs as root (needed to write `/etc`, reload daemons, exec pfctl). Use the built-in
  unveil/pledge sandbox and keep the admin listener on LAN/VPN or TLS.
- `unveil`/`pledge` code is `#[cfg(target_os = "openbsd")]`; it was built and smoke-tested
  natively on OpenBSD 8.0 (`serve` starts, sampler commands succeed under sandbox, `rcctl restart
  pflogd` probe works; see `docs/PHYSICAL_TESTS.md`). Before production, validate restarts of every
  managed daemon under the sandbox on a dedicated VM, since child daemons inherit the unveil list.
- The daemon scheduler re-applies time-scheduled rules every 30 seconds using the last applied
  configuration snapshot and the shared serialized filter-anchor reload path.
- `/etc/rc.conf.local` and `/etc/sysctl.conf` are overwritten as managed appliance files.
- Backup export contains secrets (admin-only, audited); protect exported files accordingly.

## 11. Security test suites

- `crates/opnrs-web/tests/security_adversarial.rs`: path and header auth bypasses, CSRF binding
  across sessions, token forgery and swap, open redirects, privilege escalation, mass assignment,
  config injection payloads, oversized and deep inputs, audit secret scan, XSS/template injection,
  traversal, cookie flags and parsing, diagnostics option injection, error leakage and method
  restrictions.
- `api_auth.rs`, `api_users_tokens_plugins.rs`, `api_resources.rs`, `api_ops.rs`: authn/z, RBAC,
  redaction, last-admin protection, revocation, CSRF, rate limiting, validation and apply/rollback.
- `opnrs-auth/tests/*`: Argon2id, policy, sessions, timeouts, eviction, token expiry and limiter.
- `e2e/tests/06-ops-security.spec.ts` and `01-auth.spec.ts`: browser checks for XSS, CSRF, headers,
  viewer restrictions and redaction.
