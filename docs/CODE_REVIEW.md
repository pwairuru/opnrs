# Code review & resolution log

This review was performed across the workspace after the bulk of implementation and again during
real OpenBSD 8.0 lab validation. Findings marked **resolved** have code + regression-test evidence;
remaining items are deliberate documented limitations.

## Third-pass review (2026-12-18)

All High, Medium and Low findings from `docs/CODE_REVIEW_2026-12-18_THIRD_PASS.md` were addressed:

- Service secret preservation for DDNS, PPPoE, OpenVPN and IPsec now requires administrator writes and rejects reusing a `[redacted]` secret after changing the destination, endpoint, provider or trust settings.
- Render output rejects symlinked roots/parents, staged PF anchor paths follow the deployment root, `opnrsd` applies its sandbox before spawning tasks, and `pkg_scripts` lists package-backed and generated services.
- Portal cookies work on the plain HTTP listener, active session API redacts voucher codes, voucher limits reserve atomically, and failed PF deletions are queued and retried.
- Apply rollback replays only file-based reloads, snapshots normalize unsafe modes, stale managed hostname files are pruned through a manifest, and dry runs recover interrupted journals.
- Background runtimes use the applied snapshot; password hashing and AAA work is bounded and throttled; HA sync and peer limiter boundaries were tightened.
- Audit paths reject symlinks and foreign ownership, logs use bounded tail reads and sanitized/rate-limited request logging, multi-WAN probes use valid OpenBSD ping flags, aliases validate case-sensitively and system identity/resolver/timezone settings are applied.
- Lab scripts use private `mktemp` directories with ownership checks; secret-bearing structs redact `Debug`.

Final verification: `cargo test --workspace -- --test-threads=2` passed 1,935 tests across 113 test binaries plus 5 doc tests (1,940 total), `cargo clippy --workspace --all-targets -- -D warnings` is clean, and `cargo fmt --all -- --check` passes.

## Resolved findings

### 1. pf(4) NAT syntax rejected by OpenBSD 8.0 (high)
- **Finding**: rendered NAT used classic FreeBSD/old-OpenBSD `rdr pass on ... ->` and `nat on ... ->`
  syntax. `pfctl -nf` failed on OpenBSD 8.0 with syntax errors. Also the filter anchor was loaded
  before the NAT anchor, so port-forward `pass` rules could be shadowed by the filter anchor's
  implicit default-deny.
- **Fix**: `crates/opnrs-pf/src/render.rs` now emits
  `pass in quick on <if> ... port <dport> rdr-to <target> port <rport>` and
  `match out on <if> ... nat-to (<target>) [static-port]`; `render_pf` orders
  `anchor "opnrs-nat"` → plugin anchors → `anchor "opnrs-filter"`. Outbound NAT uses `match`
  (translation only, no implicit pass) so filter rules still decide.
- **Evidence**: `opnrs-pf` 230 tests green; `pfctl -nf` on OpenBSD 8.0 accepts full generated
  ruleset/anchors (see `PHYSICAL_TESTS.md`).

### 2. Unbound DNSSEC option rejected by OpenBSD unbound (high)
- **Finding**: renderer emitted `dnssec-validation: ...`, which OpenBSD's unbound (1.26.1) rejects in
  `unbound-checkconf`. OpenBSD's stock config instead relies on the validator module plus
  `auto-trust-anchor-file: "/var/unbound/db/root.key"` bootstrapped by `unbound-anchor`.
- **Fix**: `crates/opnrs-services/src/dns.rs` removes `dnssec-validation`; when DNSSEC is enabled
  emits `auto-trust-anchor-file: "/var/unbound/db/root.key"`; when disabled emits
  `module-config: "iterator"`. `opnrs-plugins` DNS plugin adds
  `unbound-anchor -a @ROOT@/var/unbound/db/root.key` (`allow_failure`) before
  `unbound-checkconf`. Tests updated (`opnrs-services/tests/dns.rs`, `opnrs-plugins`).

### 3. `rad.conf` option names rejected (high)
- **Finding**: renderer emitted abbreviated `autonomous yes`, `managed no`, `other no`, which
  `rad -n -f` rejects on OpenBSD 8.0.
- **Fix**: emit `autonomous address-configuration yes|no`, `managed address configuration yes|no`,
  `other configuration yes|no` (`crates/opnrs-services/src/rad.rs`); tests updated.

### 4. hostname.if ordering and unsupported DHCPv6 (medium/high)
- **Finding**: `hostname.<dev>` files placed `up` first; OpenBSD `netstart` executes directives in
  order, so `up` before topology/addressing is wrong/poorly defined. Also `inet6 dhcp` is not a
  supported address-client mode in OpenBSD base (`dhcp6leased` is prefix delegation), yet the UI
  exposed a `dhcp6` IPv6 mode.
- **Fix**: `opnrs-net/src/render.rs` orders topology (`vlan`/`trunkport`/`add`) → `description` →
  `mtu` → addressing/`dhcp`/`inet6 autoconf` → final `up` (or `down` when disabled); `validate.rs`
  rejects `Ipv6Mode::Dhcp6` with code `ipv6_dhcp6_unsupported`; `render.rs` comments if constructed
  directly; UI IPv6 partials (`ip_fields.html`, `ip_fields_default.html`) no longer offer DHCPv6.
  Tests updated (`opnrs-net` 146 tests).

### 5. Secret redaction on round-trips (high)
- **Finding**: WireGuard/BGP secret fields returned in GET could be echoed back in PUT and
  overwrite real keys, or leak via config/UI.
- **Fix**: GET handlers return `[redacted]` placeholders; PUT preserves stored private key/PSK/
  neighbor password when the placeholder is sent; command specs for `ifconfig wg*` are marked
  sensitive and redacted from logs/errors; HTML shows `(configured, hidden)`/`set`. Tests:
  `opnrs-web` API/redaction tests, E2E `05-services-vpn`, adversarial audit log secret scan.

### 6. Last-admin and session/role enforcement (high)
- **Finding**: role checks must be enforced on every handler, not just hidden in UI; disabled users
  and role changes must affect existing sessions; last admin must not be removable.
- **Fix**: role capability checks in every mutating handler; middleware re-validates user record
  on each request and revokes sessions on disable/delete/password change; role changes update live
  sessions; last-admin protection returns 409 in API and UI; import rejects configs without active
  admin. Tests in `api_users_tokens_plugins.rs`, `security_adversarial.rs`, E2E `03`/`06`.

### 7. CSRF completeness against login CSRF and token/session confusion (high)
- **Finding**: API session mutations need session-bound CSRF; login form itself needs protection;
  Bearer tokens must not silently fall back to cookies.
- **Fix**: double-submit CSRF on login filter (`opnrs_csrf` cookie + hidden/header field), session
  CSRF token (`X-CSRF-Token` / `_csrf`), constant-time compare; Bearer header suppresses cookie
  fallback; logout revokes session. Tests: `security_adversarial.rs`, E2E `06` (missing token 403),
  `api_auth.rs`.

### 8. Transactional apply + rollback ordering (medium)
- **Finding**: a failed validator/reload must not leave broken pf/daemon files; apply snapshot must
  preserve modes and remove newly-created files on rollback.
- **Fix**: `opnrs-apply` snapshots existing targets (0700 dir/0600 files), writes atomically,
  validates, reloads, rolls back on any failure (replaying reloads best-effort after reload failure)
  and reports `configuration rolled back`; dirty flag stays set until success. Tests in
  `opnrs-apply/tests/` and web apply tests.

### 9. Plugin/command/config injection surfaces (high)
- **Finding**: free-form inputs could reach pf/hostname/dhcp/unbound/rc.conf renderers or
  diagnostics command arguments.
- **Fix**: strict per-field validators (no control chars/quotes/newlines; typed addresses, ports,
  id slugs, artifact path rules, plugin id/anchor regex, rc service name/flags validation);
  shell-free `CommandSpec` + `SystemExecutor` with `env_clear`; diagnostics targets validated
  (no leading `-`, DNS/IP only) with fixed args; `@ROOT@` substitution restricted to leading
  root path. Tests: 24 adversarial tests + injection unit tests per crate.

### 10. Stored XSS/template injection in UI (high)
- **Finding**: flash messages and rendered config values could carry `<script>`/template payloads.
- **Fix**: Askama autoescape for all interpolations (no raw user data), flash query strings capped
  and escaped, strict CSP disallowing inline script/style, no inline event handlers (`data-confirm`
  handled by `app.js`), all static assets same-origin. Tests: adversarial XSS/template-injection
  tests and E2E `06` stored XSS + flash checks.

### 11. `authd` assumption and OpenBSD base daemon list (medium)
- **Finding**: task brief mentions `authd`; OpenBSD 8.0 base has no `authd` binary. Claiming it
  would be wrong.
- **Fix**: documented that OPNrs local admin auth is Argon2id/session-based and OS-level auth uses
  `sshd`/BSD auth/`doas`/`authpf`/`radiusd`/`ldapd`; no code or docs claim `authd` support.
  Verified absence on the lab VM and recorded in `PHYSICAL_TESTS.md`.

### 12. Release binary not stripped / build parallelism (medium)
- **Fix**: release profile `strip = "symbols"`, `lto = "thin"`, `codegen-units = 1`,
  `panic = "abort"`; `.cargo/config.toml` sets `jobs = 2`; `install.sh` uses `install -s`.
  Verified `file target/release/opnrsd` reports `stripped`; debug keeps debug info.

### 13. E2E suite distracting headed browser (process)
- **Fix**: switched `e2e/playwright.config.ts` to `headless: true`; `npm test` runs
  `playwright test --workers=1`; docs updated; all 40 tests pass headless (`e2e/RESULTS.md`).
  Also changed `webServer.reuseExistingServer` to `false` so every run starts a fresh daemon/root
  instead of silently testing a stale server.

### 14. unveil(2) fails on not-yet-created paths on OpenBSD (high, runtime-only)
- **Finding**: compiling/running natively on OpenBSD 8.0 revealed `unveil(2)` returns `ENOENT`
  (errno 2) for a path that does not exist. `sandbox::spec` includes optional directories
  (`/etc/opnrs/pf`, `/usr/local/etc/opnrs`, root-relative `var/log/opnrs` before init, etc.), so
  `opnrsd serve` would abort at sandbox setup on a fresh deployment.
- **Fix**: `existing_unveil()` filters the spec to paths that currently exist before calling
  `unveil`; parent directories (`/etc`, `/etc/opnrs`, custom root) are already unveiled so files
  created later remain accessible. New unit test `existing_unveil_skips_missing_paths`; verified
  live on OpenBSD with native build + `serve` starting from a fresh root.

### 15. Sandbox lacked paths required by real OpenBSD commands (high, runtime-only)
- **Finding**: native OpenBSD smoke testing showed `pfctl` needs `/dev/pf` (absent from unveil list,
  so `pfctl -s info` fails under sandbox) and Unbound's trust-anchor/runtime directory
  `/var/unbound` was not unveiled for `unbound-anchor`/`unbound-checkconf`.
- **Fix**: added `/dev/pf` `rw` and root-relative `/var/unbound` `rwc` to `sandbox::spec`.
  Rebuilt natively; post-5s sampler status under sandbox reported `command_errors: []` (real
  `uname`, `ifconfig`, `route`, `rcctl ls on`, `pfctl -s info`, `netstat` all succeed). A sandbox
  exec harness also verified `rcctl restart pflogd` works. See `PHYSICAL_TESTS.md`.

## Deliberate limitations / follow-ups (not defects)

- **DHCPv6 address assignment**: not supported by OpenBSD base; `dhcp6` rejected, SLAAC/static
  supported; `dhcp6leased` prefix delegation, `dhcpleased`, `slaacd` and `resolvd` are managed by
  the `dhcpclient` plugin.
- **Scheduler daemon**: the background scheduler and multi-WAN runtime share one serialized
  anchor-reload path using the applied configuration snapshot, so unapplied edits do not reach pf.
- **In-memory sessions/limiter**: restart logs out UI sessions and resets throttle counters;
  config/revisions/audit/backups persist. TOTP MFA is supported for local users with enrollment
  confirmation and replay tracking; no WebAuthn, OIDC or HSM integration is implemented.
- **Audit log**: JSONL 0600, not signed/chained.
- **Single-node**: no HA/pfsync/carp orchestration.
- **Root privileges + unveil/pledge**: daemon runs as root to write `/etc` and execute native
  tools. The OpenBSD sandbox (`crates/opnrsd/src/sandbox.rs`) is `cfg(target_os="openbsd")` and
  must be verified on real hardware after a build on OpenBSD (see `PHYSICAL_TESTS.md` for the VM
  build/smoke validation when available).
- **Edge network services**: wireless `hostapd` IAPP, `radiusd`, `ldapd`/`ypldap` and legacy
  boot/mail/AAA daemons are present in OpenBSD base but not modeled as built-in plugins; the 23
  plugins cover firewall/NAT, routing, VPN, DNS/DHCP, HTTP, SMTP, SNMP, LLDP, proxies and client
  daemons. `snmpd`, `httpd`, `unwind`, `lldpd`, `smtpd`, `dhcrelay`, `dhcpclient` and `proxies`
  were added in phase 3.
- **Lab upstream DNS/outbound**: lab VM could not reach `9.9.9.9@853` during this run (outbound
  filtering); local-zone DNSSEC-aware resolver tests pass and the generated config is accepted.
- **Unbound/nsd live tests on high ports**: physical scripts rewrite listen port/interface in a
  private copy to avoid disturbing system resolvers on the shared lab VM.
- **Apply engine live reload**: real daemon config tests pass on VM; full live reconfiguration of
  the lab VM's only NIC is intentionally not automated (risk of SSH lockout). pf data-plane test
  preserves SSH first and restores `/etc/pf.conf` afterwards.

## Verification snapshot

- `cargo test --workspace` (see README for latest counts after final run; run with
  `CARGO_BUILD_JOBS=2`), `cargo clippy --workspace --all-targets -- -D warnings`.
- `CARGO_BUILD_JOBS=2 cargo build -p opnrsd` (debug) and `cargo build --release -p opnrsd`
  (stripped release).
- See the latest `cargo test --workspace` summary for current totals; clippy is clean with
  `-D warnings`.
- Playwright headless: 60/60 tests pass across 13 specs (`e2e/RESULTS.md`, `e2e/last-run.txt`).
- OpenBSD 8.0 VM live suite: 57/57 scripts pass (`scripts/lab/live/results/latest.txt`) plus the
  external pf probe (`results/pf-external-latest.txt`).
- OpenBSD 8.0 VM: config tests + live unbound/nsd/ntpd + pf allow/block data-plane
  (`docs/PHYSICAL_TESTS.md`).

## Phase 4 review: complete feature/plugin testing and missing network daemons

### Findings and fixes
1. **Disabled plugins still had direct UI/API routes (high)**: `PluginRegistry::menu` already hid
   sidebar entries, but `/services/<plugin>`, `/vpn/<plugin>`, `/routing/*`, `/firewall/*` and the
   matching `/api/v1/*` endpoints stayed reachable when the plugin was disabled, and the dashboard
   always rendered the Firewall widget/action. Added `opnrs-web::plugin_gate` path ownership,
   middleware checks in UI and API authentication, branded 404 responses
   (message "plugin <id> is disabled"), and conditional dashboard firewall elements. Tests cover
   disabled HTTP plugin pages/forms/API, disabled Firewall dashboard/action/routes, and live-copy
   disable/enable/apply.
2. **Disabled plugin config sections still blocked validation (medium)**: `Config::validate`
   validated every typed section unconditionally. It now skips sections owned by disabled plugins,
   so disabling a plugin with a broken section works; enabled plugins still validate fully. Tested
   in `net_extra_plugins.rs`.
3. **SNMPv3 silently disabled by v2c listener flag (high, live finding)**: OpenBSD 8.0 `snmpd`
   treats an explicit subsystem flag list as replacing the default SNMPv3; `listen on ... snmpv2c`
   disabled SNMPv3 and SNMPv3 queries timed out. The renderer now emits `snmpv2c snmpv3`; live
   SNMPv2c and SNMPv3 authPriv queries both pass.
4. **DHCPv6 relay destinations without output interface (medium, live finding)**: `dhcrelay6`
   rejects plain unicast IPv6 destinations. Validation now requires `IPv6%interface` or an
   interface name; fixture/UI/tests updated; live dhcrelay6 starts and flags verify.
5. **Unwind test determinism and force rules (medium)**: added `unwind.force` support
   (`force [accept bogus] <resolver> { domains }`) with validation, UI CRUD, API, and unit tests;
   live fixture uses an unbound forwarder to the lab gateway DNS and a forced `accept bogus`
   forwarder for `home.arpa`, so unwind forwarding, blocklist and `unwindctl status` pass without
   relying on outbound DNS probe timing.
6. **New network daemons as plugins (feature)**: added 8 plugins / 13 daemons: `dhcpclient`
   (`dhcpleased`, `dhcp6leased`, `slaacd`, `resolvd`), `dhcrelay` (`dhcrelay`, `dhcrelay6`),
   `httpd`, `unwind`, `snmpd`, `lldpd`, `smtpd`, and `proxies` (`ftp-proxy`, `tftp-proxy` with pf
   divert anchor). Each has a typed model/validator/renderer, REST singleton endpoint, UI page
   with CRUD forms, SNMP secret redaction/placeholder preservation, plugin metadata/dependencies,
   and live OpenBSD validation tests.
7. **Live test harness flakiness/safety**:
   - `pf_external_phase.sh` reused a stale `/tmp/opnrs-live/backup` from earlier tests, restoring
     obsolete `/etc/opnrs/config.toml` after the external probe. It now always takes a fresh
     backup on `up-allow`; rerun verified 23-plugin config preserved after the probe.
   - `test_relayd.sh` now starts its backend before apply and polls HTTP response; previously a
     late backend/health-check race occasionally produced an empty response.
   - `test_service_control.sh` allows 15 s and retries the `/api/v1/services` listing under VM load.
   - fixture `httpd.toml` newline escaping fixed; `test_dhcpclient`/`test_dhcrelay` no longer
     preconfigure addresses that the fixture's network section also configures.
   - Playwright `acceptDialogs` helper is idempotent (multiple calls in one test previously
     attached duplicate dialog handlers and threw "dialog already handled").

### New verification
- Rust: **1,935 tests** pass across 113 test binaries (plus 5 doc tests), clippy `-D warnings` clean (third-pass review update: 1,940 total with doc tests).
- Playwright headless: **60/60** pass across 13 specs, including `08-network-daemons.spec.ts`
  (all 8 new pages, form CRUD/validation, SNMP secret non-disclosure/redaction, plugin disable
  hiding menu/page/form/API and firewall dashboard/menu/route removal).
- OpenBSD live suite: **57/57** single-VM scripts plus 10/10 multi-VM LAN/DMZ/service tests and
  10/10 routing/VPN/HA scripts pass; external pf allow/block probe passes; live running copy
  updated to all plugins and verified real (no simulation banner, real OpenBSD 8.0 data).

## Phase 3 review: simulation-mode transparency and real lab copy

- **Finding (user report)**: the lab copy was started with `--simulate`; the UI showed a `wg0`
  WireGuard interface that did not exist in `ifconfig -a` on OpenBSD. `SimulatedExecutor` returns
  hard-coded fake interfaces (em0, em1, wg0), routes, pf state counts and advancing traffic counters,
  and neither the UI nor API indicated the data was simulated.
- **Fix**: `AppState` now carries an `is_simulated` flag set by `opnrsd serve --simulate`;
  `/api/v1/health` and `/api/v1/status` expose `simulated`; every UI page (including login) shows a
  prominent red simulation banner when true; tests cover both states and banner placement without
  colliding with flash selectors.
- **Real lab copy**: the running lab instance now uses `SystemExecutor` with no `--simulate`
  (`/usr/local/sbin/opnrsd serve --root / --no-sandbox --listen 0.0.0.0:8080`), latest native
  OpenBSD debug build. Verified from the workstation: `/api/v1/health` returns `simulated:false`,
  `/api/v1/status` reports OpenBSD 8.0 and the real interface list; the UI has no simulation
  banner. Real API config mutations and apply were exercised end-to-end: firewall SSH/outbound/web
  guard rules loaded into PF (SSH stayed reachable), and a WireGuard `wg0` interface configured via
  `/api/v1/wireguard` + `/api/v1/config/apply` was created in the kernel (`ifconfig wg0` shows
  wgpubkey/wgpeer/wgendpoint/address) and appears in `/api/v1/status` with `command_errors: []`.
  Snapshot of pre-deployment VM files is at `/home/wairuru/opnrs-pre-real-backup.tgz`.

## Phase 2 review: additional daemons, live tests and service control

### Added coverage
- 6 new plugins (`ipsec`, `relayd`, `npppd`, `nsd`, `inetd`, `ifstated`) and expanded `routing`
  to 15 built-ins total. Unified IPv4/IPv6 models: OSPF `family` per interface renders
  `ospfd.conf` + `ospf6d.conf`; RIP renders `ripd.conf` + `route6d` flags; dual-stack LDP, EIGRP
  and BGP run in one daemon each.
- Typed models/validators/renderers in `opnrs-services` with unit + integration tests:
  `rip`, `dvmrp`, `mrouted`, `ldp`, `eigrp`, `ipsec`, `relayd`, `nsd`, `inetd`, `ifstated`,
  `npppd` (plus OSPF dual-stack/BGP tests in `routing.rs`).
- New REST endpoints for all sections with IPsec/NPPPD secret redaction and placeholder-preserving
  PUTs; new SSR pages for every daemon and unified OSPF family selector.
- Runtime service control: `/api/v1/services`, `/api/v1/services/{name}/{start|stop|restart}`,
  `/status/services` Start/Stop/Restart forms; shell-free, role/CSRF checked, audited.
- Live repeatable suite `scripts/lab/live/` (23 VM tests + external pf probe) and multi-VM lab
  documentation `docs/MULTI_VM_LAB.md`; results captured in `results/latest.txt` and
  `results/pf-external-latest.txt`.

### Findings resolved during live OpenBSD validation
1. **Routing config permissions (high)**: `dvmrpd`/`eigrpd` etc. enforce non-group/world readable
   config files (matching `/etc/examples/*.conf` mode 0600). Routing plugin artifacts changed from
   0644 to 0600; all live routing daemons then started. `bgpd.conf` (may hold neighbor passwords)
   is now private too.
2. **dvmrpd `mfc-update` parser mismatch (high)**: OpenBSD 8.0 dvmrpd rejects both `mfc-update yes`
   and `no` despite the man page. Renderer omits it (default enabled); validation rejects
   `mfc_update=false` with `unsupported_mfc_update`; live dvmrp passes.
3. **dvmrpd rejects `vether` ifindex**: live `dvmrpd -n` failed with "interface vether0 index too
   large" on the VM's dynamically-created vether; fixture uses passive `em0`. Other routing
   daemons worked with `vether0`. Documented as lab quirk (real hardware interfaces work).
4. **NSD zone access under private `/etc/opnrs` (high)**: `nsd` drops to `_nsd` and could not
   traverse 0700 `/etc/opnrs/nsd/zones`, yielding "Zone is configured but not loaded". NSD config
   and zones now render under `/var/nsd/opnrs/` (world-readable, no secrets); live dig A/AAAA and
   nsd-control status pass; run-state backup/restore added.
5. **ifstated state-name quoting (high)**: unquoted `state up`/`init-state up`/`set-state down`
   fail `ifstated -n`; renderer now emits quoted strings; live start passes.
6. **IPsec daemon configtests differ**: `iked -n -f` and `sasyncd -n -c FILE` are real configtests
   (`sasyncd` needs root and config mode 0600). `isakmpd` has NO configtest mode (`-n` runs the
   daemon; `-f` is FIFO); plugin writes `/etc/isakmpd/isakmpd.conf` (isakmpd unveils
   only `/etc/isakmpd/`, so a config under `/etc/opnrs` is silently ignored) and
   omits a bogus validator; IKEv1 renders an explicit `AUTHENTICATION_METHOD= PRE_SHARED`
   Phase 1 transform (the built-in default offers only RSA_SIG). Live IKEv1 ESP SA and
   tunnel ping pass. IKEv1 selector networks are restricted to IPv4
   (`ikev1_ipv4_required`) because IPv6 selector netmask encoding could not be
   configtest-verified; IKEv2 supports IPv6.
7. **Relayd named tables**: OpenBSD 8.0 rejects `check http` / multiple direct `forward to`
   targets; remaining valid configs use direct forward only for single-backend TCP/no-check, and
   named tables + protocol blocks for HTTP checks/multi-backend. Live HTTP relay test passes.
8. **NPPPD path restrictions**: `npppd -f /tmp/...` is rejected (`pushfile: Permission denied`);
   artifacts use `/etc/npppd/opnrs.conf` + `opnrs-users` (0600 private); validators pass, pipex
   sysctl reload added, live `npppctl` control socket responds.
9. **Networking side effects in live tests**: network plugin reloads re-assert interface addresses;
   fixtures keep `em0` at its existing lab IP and use disposable `vether` interfaces; snapshot
   restores `/etc/hostname.*`, `/etc/opnrs`, `/etc/npppd`, `/var/nsd/opnrs`, pf/rc.conf/sysctl
   and baseline running services. External pf probe verified SSH stays reachable.
10. **Service runtime control gap**: the previous UI had no start/stop/restart actions; added
    validated shell-free `rcctl` actions with RBAC (operator+), session CSRF, audit, 502 mapping
    and viewer gating; covered by Rust and live API tests.

### Remaining documented limitations
- Peer-dependent data-plane tests need additional VMs as described in `docs/MULTI_VM_LAB.md`.
- `rtadvd` does not exist in OpenBSD 8.0 base; `rad` is its replacement and is the supported
  router-advertisement daemon.
- `isakmpd`, `npppd`, `inetd` and `mrouted` have no native configtest mode; their syntax is
  validated by models/tests and live startup/control checks.
- NPPPD PPTP requires `net.inet.gre.allow=1`; apply adds that sysctl alongside `net.pipex.enable=1`
  when NPPPD is enabled. L2TP/PPTP tunnel establishment still requires a peer VM/client.
- Full live apply/reload of daemons driven from inside the sandboxed `opnrsd serve` process was not
  re-tested with all new daemons; sandbox paths now include `/var/run`, `/var/nsd`, `/var/unbound`,
  `/dev/pf` for pidfiles/control sockets/runtime state, and child daemons inherit the unveil list.
  Dedicated VM validation of each daemon restart under sandbox is recommended before production.
