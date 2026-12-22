# OPNrs third-pass code review, 2026-12-18

This source-level review covers the current working tree at `/run/media/wairuru/filos/projects/opnrs`. The review changed no files. The working tree already contains uncommitted changes from earlier work and prior reviews; preserve them.

Line numbers refer to the code at review time. Use function and symbol names as the stable reference when implementing. The previous baseline had 1,728 passing tests across 97 test binaries plus 5 doc tests, with clean clippy and formatting; this pass did not rerun the suite.

## Priority table

| Priority | ID | Area | Finding |
|---|---|---|---|
| High | H1 | Web auth | Write-role DDNS update can send stored password to attacker URL or server |
| High | H2 | Web auth | Write-role PPPoE update can preserve auth key while changing parent or AC and use PAP |
| High | H3 | Web auth | Write-role OpenVPN update can preserve auth password while changing remote endpoint or CA |
| High | H4 | Web auth | Write-role IPsec settings can preserve RADIUS secret while changing server |
| High | H5 | CLI/packaging | `opnrsd render --output-dir` follows symlinked parents and writes as root |
| High | H6 | Multi-WAN | Health probes use invalid OpenBSD `ping -W`; failover cannot work |
| High | H7 | Scheduler/apply | Stale applied snapshot can overwrite newly applied PF anchor |
| High | H8 | Apply | Rollback replays forward commands that embed failed configuration |
| High | H9 | Captive portal | Session expiry and manual cleanup remove state before PF delete and never retry |
| High | H10 | Apply/boot | Package-backed services and generated OpenVPN services are omitted from `pkg_scripts` |
| Medium | M1 | Captive portal | Active sessions API exposes raw voucher codes to viewers |
| Medium | M2 | Captive portal | Portal CSRF cookie gets `Secure` on plain HTTP listener when admin TLS is enabled |
| Medium | M3 | Captive portal | Voucher `max_clients` check has a TOCTOU race |
| Medium | M4 | Monitoring | Alert directory preparation chmods existing ancestor directories to 0700 |
| Medium | M5 | Auth/web | Password change and user admin handlers run Argon2 synchronously on Tokio workers |
| Medium | M6 | Diagnostics | Packet capture can leak `tcpdump` children and blocking threads indefinitely |
| Medium | M7 | Runtime | Background runtimes activate saved but unapplied configuration |
| Medium | M8 | Backup | Remote backup upload allows plaintext HTTP while sending a bearer token |
| Medium | M9 | HA/IPsec | One-character shared secrets accepted; public HA sync endpoint is unthrottled |
| Medium | M10 | PF | Alias validation is case-insensitive but renderer emits original spelling |
| Medium | M11 | System | Hostname, domain, timezone, and DNS server settings are never applied to the host |
| Medium | M12 | OpenVPN | Valid OpenVPN instance names can fail `rc.conf.local` service-name validation during apply |
| Medium | M13 | Audit | Audit log parent symlinks are accepted and file or parent ownership is not checked |
| Medium | M14 | Auth | Peer login limiter resets on any successful login; AAA skips global limiter; tasks spawn before lockout checks |
| Medium | M15 | PF/apply | `--root` does not affect hardcoded PF anchor load paths in `pf.conf` |
| Medium | M16 | Captive portal | Portal listener binds only configured static interface addresses, not DHCP or current runtime addresses |
| Low | L1 | Logs | Admin log tail reads entire log file into memory |
| Low | L2 | Logs | Unauthenticated request paths are logged to unbounded diagnostic file sink |
| Low | L3 | Sandbox | Background tasks and portal listener start before `unveil`/`pledge` is applied |
| Low | L4 | UI | Some UI add forms accept literal `[redacted]` as a real new credential |
| Low | L5 | Secrets | Secret-bearing structs still derive `Debug` |
| Low | L6 | Apply | Recovery edge cases: dry-run skips journal, crash recovery does not reload daemons, stale hostname files remain, world-writable modes break rollback |
| Low | L7 | Lab | Lab scripts use predictable `/tmp` paths with root writes and extraction |
| Low | L8 | Audit | `AuditEvent.remote_addr` schema exists but production events never populate it |

## High findings

### H1. Write-role DDNS update can send stored password to an attacker endpoint

`PUT /api/v1/ddns` requires only `require_write()` and calls `preserve_ddns_secrets()` before saving (`crates/opnrs-web/src/api_services_native.rs:184-223`). The preservation helper matches old services by id or name and restores a stored password whenever the incoming value is `[redacted]`, without binding the secret to the old endpoint (`crates/opnrs-services/src/ddns.rs:464-511`).

An operator can GET `/api/v1/ddns`, PUT the same service or reuse its name with a new `update_url` or DynDNS `server` and `password: "[redacted]"`, then call `POST /api/v1/ddns/update` or wait for the background task. Runtime expands `{password}` placeholders or sends Basic auth to the selected endpoint (`crates/opnrs-web/src/ddns_runtime.rs:58-120,231-243`).

Fix: require admin for full DDNS config writes, or reject endpoint changes when a preserved secret is reused and require re-entering the secret. Also bind preservation to the original provider and destination, not just id or name. Add API tests for existing-service endpoint change, new-id same-name reuse, manual update, and rejection or admin-only behavior.

### H2. Write-role PPPoE update can preserve auth key while redirecting authentication

`PUT /api/v1/pppoe/{key}` requires write and calls `preserve()` to restore an old `auth_key` when the payload carries a redacted placeholder (`crates/opnrs-web/src/api_native.rs:580-592,652-683`). The update allows changing `parent`, `ac`, `service`, and `auth_proto`. The default auth protocol is PAP (`crates/opnrs-net/src/advanced.rs:55-78`). Apply executes generated runtime commands containing `authproto`, `authname`, `authkey`, and `pppoeac` directly through `ifconfig` (`crates/opnrs-net/src/render.rs:483-521`). Moving the parent to a LAN or attacker-adjacent link lets a malicious PPPoE access concentrator capture PAP credentials in cleartext.

Fix: require admin for PPPoE update, or reject parent, AC, service, or protocol changes when an auth key is preserved. Add tests covering placeholder preservation with changed parent or AC and ensuring no apply command with old key reaches a retargeted interface.

### H3. Write-role OpenVPN update can preserve auth password while changing endpoint or trust settings

`PUT /api/v1/openvpn` requires write and calls `preserve_openvpn_secrets()` (`crates/opnrs-web/src/api_parity.rs:87-108`). Preservation matches stored instances by id or name and restores `auth_password` for `[redacted]` (`crates/opnrs-services/src/openvpn.rs:500-516`), while validation permits changing `remote_host`, `remote_port`, `ca_path`, and other instance fields. Apply writes the auth file and restarts the service (`crates/opnrs-services/src/openvpn.rs:443-472`; `crates/opnrs-plugins/src/parity.rs:158-200`). A client can then send stored credentials to an operator-controlled server when the changed trust settings accept that server certificate.

Fix: require admin for OpenVPN config writes, or disallow remote host, port, role, and trust-path changes when reusing a preserved password. Add round-trip tests for a new id with same name and for an existing client changing `remote_host` and `ca_path`.

### H4. Write-role IPsec settings can preserve RADIUS secret while changing server

The IPsec settings UI handler checks only `require_write()` and treats an empty `radius_secret` form field as "keep old secret" even when `radius_server` changes (`crates/opnrs-web/src/ui/ipsec.rs:266-330`). The API `PUT /api/v1/ipsec` similarly requires write and preserves IPsec PSK, sasyncd key, and RADIUS secret placeholders while replacing the full config (`crates/opnrs-web/src/api_extra.rs:145-161`; `crates/opnrs-web/src/redaction.rs:37-100`). Redirecting RADIUS or tunnel endpoints while keeping stored credentials exposes the appliance to credential or handshake material capture.

Fix: require admin for IPsec writes, or forbid destination changes when secrets are preserved. Add UI and API tests for server change with blank and placeholder secret.

### H5. `opnrsd render --output-dir` follows symlinked parents and writes as root

`cmd_render` joins each artifact path directly onto `--output-dir` and calls `atomic_write` (`crates/opnrsd/src/main.rs:611-624`). `atomic_write` calls `create_dir_all` and uses path-based temporary creation, chmod, and rename without checking symlink components (`crates/opnrs-core/src/fs.rs:30-56`). The documented deployment flow runs as root with predictable `/tmp/opnrs-render` (`packaging/openbsd/README.md:47`). A local attacker can precreate `/tmp/opnrs-render` as a symlink to `/` and cause root overwrites of `/etc/pf.conf`, `/etc/rc.conf.local`, `/etc/sysctl.conf`, hostname files, or generated rc.d scripts.

Fix: reject symlinks in the output directory path and every artifact path below it, including dangling symlinks, before writing. Prefer directory-handle based writes or reuse the apply path safety check. Add tests with symlinked output root and symlinked parent component. Update the documented command to use a private directory.

### H6. Multi-WAN health probes are invalid on OpenBSD

`health_ping_spec` emits `ping -c 1 -W <milliseconds> <target>` (`crates/opnrs-web/src/multiwan_runtime.rs:12-15`). OpenBSD `ping` has no `-W` option; it uses `-w` in seconds, and IPv6 uses `ping6`. Every probe exits with usage error, `record_probe` treats non-zero as failure, and after thresholds `active_failover_member` falls back to the first member when all are unhealthy (`crates/opnrs-web/src/multiwan.rs:128-154`). Unit tests use `MockExecutor`, so the invalid argv is not caught.

Additional gaps in the same runtime: `check_interval_secs` is validated and editable but never read; only `check_targets.first()` is used (`multiwan_runtime.rs:77-136`); probes are not bound to the gateway interface, source address, or routing table, so secondary WAN checks can traverse the primary path.

Fix: use valid OpenBSD `ping`/`ping6` arguments with timeout in supported units, honor per-group intervals, handle all check targets or define explicit target semantics, and route probes through the relevant interface or routing table when possible. Add tests asserting exact command specs for IPv4 and IPv6 and tests for interval gating and target selection.

### H7. Stale applied snapshot can overwrite newly applied PF anchor

`run_schedule_tick` reads `state.applied_config()` before acquiring `anchor_reload_lock` (`crates/opnrs-web/src/scheduler.rs:194-195`). `run_health_tick` also reads the applied config before lengthy probes (`crates/opnrs-web/src/multiwan_runtime.rs:78,113-136`). Both pass the captured snapshot into `reload_filter_anchor`; the lock is taken inside `reload_filter_anchor_sync` (`scheduler.rs:103-131`). Apply holds the same lock, writes the new anchor, updates `applied_config`, and releases the lock (`crates/opnrs-web/src/state.rs:697-725`).

Race: a scheduler or health tick snapshots old config, waits on the lock while apply completes, then renders and loads the old ruleset over the new one. This can leave pf inconsistent with the applied config for up to the next tick and can revert newly applied firewall changes.

Fix: read `applied_config()` after acquiring the anchor lock, or pass a config generation and skip when it is stale. Add a deterministic test that pauses a tick after snapshotting, runs apply, then releases the tick and asserts the new anchor is not overwritten.

### H8. Apply rollback replays forward commands that embed failed configuration

On a reload failure, apply restores files and then calls `replay_reloads_for_rollback(&plan, ..., idx)` with the original forward plan (`crates/opnrs-apply/src/engine.rs:630-674,742-784`). Many reload commands embed new state in argv instead of reading restored files: network `ifconfig` and `route` commands (`crates/opnrs-net/src/render.rs:411-595,679-680`), sysctl multicast and pipex values (`crates/opnrs-apply/src/system.rs:124-134`), and WireGuard runtime commands. Replay can therefore restore `/etc/hostname.*` while reactivating new addresses, routes, sysctls, or keys. The failed command itself is also retried because take uses `idx + 1`.

Fix: rollback must only execute commands derived from the restored configuration or stored rollback plan, not the forward plan. Prefer file-based reloads after restore, and never replay the failed command. Add tests with an early successful `ifconfig` reload and a later failing reload, asserting rollback commands restore previous values.

### H9. Captive portal session cleanup is fail-open and not retried

`expire_portal_sessions` removes expired sessions from memory before running `pfctl -t opnrs_cp_authed -T delete`; a failed execution only logs a warning (`crates/opnrs-web/src/ui/portal.rs:793-831`). The session is already gone, so later ticks never retry the PF deletion and the client remains authorized in the table. Logout removes the session and ignores PF deletion result (`ui/portal.rs:744-766`). API and UI kick handlers also remove the session, ignore command failure, and record success (`crates/opnrs-web/src/api_services_native.rs:384-408`; `crates/opnrs-web/src/ui/native_services.rs:1713-1745`). The table is only flushed when the portal plugin renders/apply runs (`crates/opnrs-plugins/src/native.rs:273-285`).

Fix: keep pending PF deletions until the command succeeds, or restore/reinsert session tracking on failure. Audit kick/logout success only after successful PF removal. Add tests with a failing executor followed by a successful retry.

### H10. Package-backed services and generated OpenVPN services are not listed in `pkg_scripts`

`render_rc_conf_local` always emits only `pkg_scripts=opnrsd` and then emits `<service>_flags` lines (`crates/opnrs-apply/src/system.rs:35-62`). OpenBSD starts package daemons only when they are listed in `pkg_scripts`. Squid, Suricata, and generated `opnrs_openvpn_*` services are returned by their plugins (`crates/opnrs-plugins/src/parity.rs:73-79,128-137,203-211`), so they are started by apply's explicit `rcctl restart` but not at boot. The fixed `pkg_scripts=opnrsd` assignment also overwrites any existing package script list configured on the system.

Fix: generate `pkg_scripts` from the active package-backed and generated service specs (preserving required ordering and existing non-managed entries as appropriate), and add a test asserting `squid`, `suricata`, and generated OpenVPN services appear in `pkg_scripts`.

## Medium findings

### M1. Active portal sessions API exposes raw voucher codes

`PortalSession` serializes `voucher: Option<String>` (`crates/opnrs-web/src/portal.rs:14-20`), populated with the raw voucher code at authorization (`crates/opnrs-web/src/ui/portal.rs:315-330,661-668`). `GET /api/v1/captiveportal/sessions` returns `state.portal.list()` unredacted (`crates/opnrs-web/src/api_services_native.rs:375-382`). Any authenticated viewer or API token with default empty permissions passes the services section check and can reuse active voucher codes; the UI intentionally exposes only `voucher_present` (`crates/opnrs-web/src/ui/native_services.rs:1391-1404`).

Fix: return a redacted session DTO from the API or skip serializing the voucher field, retaining only voucher presence or an internal identifier. Add viewer API test asserting raw codes never appear.

### M2. Portal CSRF cookie becomes `Secure` on the plain HTTP listener when admin TLS is enabled

`portal_cookie` uses `cookies_secure(state)` (`crates/opnrs-web/src/ui/portal.rs:163-169`), which returns true whenever `web.tls.is_enabled()` or `web.secure_cookies` is set (`crates/opnrs-web/src/auth.rs:172-175`). The dedicated portal listener is plain HTTP (`crates/opnrsd/src/main.rs:1225-1278`). With normal TLS-enabled admin UI config, browsers do not return a `Secure` cookie over HTTP, so portal login fails CSRF checks. Existing tests default to TLS disabled.

Fix: set `Secure` for portal cookies only when the portal request itself is HTTPS (or add an explicit portal TLS setting), not based on admin UI TLS config. Add a test with TLS enabled and a plain HTTP portal request asserting the cookie is usable.

### M3. Voucher `max_clients` check has a TOCTOU race

`authenticate_method` counts active sessions before authorization (`crates/opnrs-web/src/ui/portal.rs:315-330`). `portal_auth` then awaits `pfctl` in a blocking task and only afterwards calls `authorize_with_idle` (`ui/portal.rs:643-668`). The count and insert are separate mutex acquisitions (`crates/opnrs-web/src/portal.rs:71-95,129-146`). Concurrent requests from different IPs with the same code can all pass the count before any session is inserted and exceed `max_clients`.

Fix: add an atomic reserve/authorize operation in `PortalState` that checks and inserts under one lock, with cleanup on PF failure, or recheck limit after insertion. Add a concurrent test using the same voucher code.

### M4. Alert directory preparation chmods existing ancestor directories

`prepare_alert_dir` recursively calls itself for a missing parent and then unconditionally calls `set_permissions(path, 0700)` at the end for every path that existed or was created (`crates/opnrs-web/src/monitor_runtime.rs:205-238`). If `/var/db/opnrs` is missing when an alert is persisted, the existing `/var/db` (or root path parent) is changed to 0700. This is latent when initial snapshot creation failed or directories were removed.

Fix: only create and tighten the alert directory and its missing intermediate components; never chmod existing unrelated ancestors. Add a test creating a root with an existing ancestor at 0755 and a missing alert directory, then assert the ancestor mode is unchanged.

### M5. Argon2 password work runs synchronously on Tokio async workers

`api_change_password` calls `hasher.verify()` and `hasher.hash()` directly inside the async handler (`crates/opnrs-web/src/api.rs:255-335`). The UI password handler does the same (`crates/opnrs-web/src/ui/system.rs:1490-1586`). User create/update API and UI paths also hash inline (`crates/opnrs-web/src/api.rs:1159,1253`; `crates/opnrs-web/src/ui/system.rs:377,482`; `crates/opnrs-web/src/ui/native_services.rs:1539`). Any authenticated viewer session can send concurrent wrong-current-password requests and occupy Tokio worker threads with expensive Argon2 verification. There is no rate limit on this endpoint.

Fix: move password verify and hash into bounded `spawn_blocking` work with timeouts, and add per-session or per-user throttling for password-change attempts. Add tests using blocking or delayed mock hooks if practical.

### M6. Packet capture can leave child processes and blocking workers running indefinitely

`packet_capture_spec` builds `tcpdump -c N` without a wall-clock bound (`crates/opnrs-web/src/visibility.rs:159-188`). `SystemExecutor` uses `Command::output()` with no timeout and no child kill path (`crates/opnrs-core/src/exec.rs:251-303`). The API wraps capture in a 20-second timeout over `spawn_blocking` (`crates/opnrs-web/src/api_visibility.rs:48-64,296-350`), but dropping the timeout future does not cancel the blocking task or child process. The UI capture handler has no timeout (`crates/opnrs-web/src/ui/visibility.rs:435-458`). On an idle interface, each request can leave a permanent `tcpdump` process and blocked worker. Unbounded stdout/stderr capture is also a memory risk for large commands.

Fix: add executor support for command timeout and process-group kill, cap captured output, and use it in packet capture and diagnostic paths. Add tests with a long-running mock or helper process confirming kill and slot release.

### M7. Background runtimes still read saved, unapplied configuration

Scheduler and multi-WAN were fixed to use `applied_config()`, but these paths still read live `state.config()`:

- DHCP lease DNS sync writes `unbound-leases.conf` and restarts Unbound (`crates/opnrs-web/src/dns_leases_runtime.rs:31-36,60-85`).
- DDNS updates use live saved config (`crates/opnrs-web/src/ddns_runtime.rs:235-260`; daemon loop `crates/opnrsd/src/main.rs:1124-1138`).
- DNS feed sync and config mutation use live config (`crates/opnrs-web/src/dns_feed_runtime.rs:84-98,183-216`).
- Monitoring sampling and alerts use live config (`crates/opnrs-web/src/monitor_runtime.rs:280,356,455`).
- Automatic backups serialize and read settings from live config (`crates/opnrs-web/src/backup_runtime.rs:10-26`; daemon loop `crates/opnrsd/src/main.rs:1082-1096`).
- RADIUS accounting, portal supervisor/listener, ACME renewal, and HA loop also read live config (`crates/opnrs-web/src/radius_acct.rs:24-42`; `crates/opnrs-web/src/ui/portal.rs:25-31`; `crates/opnrsd/src/main.rs:1155-1270`).

A saved edit can reach external endpoints or daemons without Apply. Decide the boundary explicitly: use `applied_config()` or a dirty guard for side-effecting background runtimes, while keeping auth/session and UI policy changes live only where immediate effect is intentional. Add tests proving saved unapplied edits do not trigger DDNS, lease reload, backup upload, or HA push.

### M8. Remote backup upload allows plaintext HTTP while sending a bearer token

`BackupConfig::validate` accepts `http://` and `https://` without warning (`crates/opnrs-config/src/backup.rs:90-100`). `backup_runtime` includes `Authorization: Bearer {remote_token}` and posts the encrypted backup envelope to that URL (`crates/opnrs-web/src/backup_runtime.rs:54-80`). Plain HTTP exposes the reusable token and backup envelope.

Fix: require `https://` whenever a remote URL is configured, or at minimum whenever `remote_token` is set, matching HA sync policy. Add validation tests for HTTP rejection and HTTPS acceptance.

### M9. Weak shared secrets accepted; public HA sync endpoint is unthrottled

`valid_secret_token` permits lengths 1 through 128 (`crates/opnrs-services/src/util.rs:90-96`). HA config sync peer tokens accept that validator (`crates/opnrs-services/src/ha.rs:327-333`) and IPsec EAP-RADIUS secrets accept it too (`crates/opnrs-services/src/ipsec.rs:622-628`), unlike main RADIUS validation which requires at least 16 characters (`crates/opnrs-auth/src/aaa.rs`). `/api/v1/config/sync` is mounted on the public router (`crates/opnrs-web/src/api.rs:1815-1819`) and compares the token with no rate limit (`crates/opnrs-web/src/api_native.rs:265-299`). A one-character misconfigured token is trivially brute-forced and grants full config replacement and optional apply.

Fix: enforce minimum secret length or entropy for HA peer tokens, IPsec RADIUS secrets, and preferably CARP passphrases; add failure throttling and audit-event rate limiting to the sync receiver. Add tests rejecting short tokens and secrets.

### M10. Alias validation is case-insensitive but rendering preserves reference case

`AliasResolver::find` falls back to lowercase lookup (`crates/opnrs-pf/src/validate.rs:211-235,737-743`), while address aliases render the original reference spelling (`crates/opnrs-pf/src/model.rs:753-763`; `crates/opnrs-pf/src/alias.rs:268-286`) and outbound NAT aliases do the same (`crates/opnrs-pf/src/render.rs:847-850`). A rule using `lan_net` against table `<LAN_NET>` passes validation but emits a different table name, causing `pfctl -nf` failure or an incorrect empty table at runtime. Port alias expansion uses case-insensitive lookup but is a different path.

Fix: make address alias validation exact-case like limiter resolution, or canonicalize rendered references to the stored alias name. Add validation and render tests for case-mismatched references.

### M11. System general settings are never applied to the host

General settings updates `system.hostname`, `domain`, `timezone`, and `dns_servers` (`crates/opnrs-web/src/ui/system.rs:108-153`), and API `PUT /api/v1/system` stores the same struct. `system_output` emits only `/etc/rc.conf.local` and `/etc/sysctl.conf` (`crates/opnrs-apply/src/system.rs:115-135`). No artifact or command writes `/etc/myname`, `/etc/resolv.conf`, `/etc/localtime`, or runs `hostname`; the scheduler uses process local time through `chrono::Local::now()` (`crates/opnrs-web/src/scheduler.rs:29-35`). These fields are editable and validated but do not affect the host.

Fix: either implement artifacts and reload commands for system identity, timezone, and resolver settings, or clearly relabel them as metadata and document the limitation. Add render tests and update scheduler timezone handling if timezone is meant to control schedules.

### M12. Valid OpenVPN instance names can fail `rc.conf.local` service validation

OpenVPN validation accepts safe identifiers with uppercase, dots, hyphens, and up to 32 characters (`crates/opnrs-services/src/openvpn.rs:238-243`); `rc_service_name` prefixes `opnrs_openvpn_` (`openvpn.rs:207-210`). `render_rc_conf_local` requires service names to start lowercase, contain only lowercase letters, digits, or underscore, and be at most 32 characters (`crates/opnrs-apply/src/system.rs:45-51`; `crates/opnrs-apply/src/runtime.rs:51-60`). A config such as `VPN-1` or a 20-character lowercase name validates but fails apply during `build_output`.

Fix: align OpenVPN name validation with the generated service-name constraints, or sanitize/limit rc service names with a stable mapping. Move the service-name check into config validation so bad names fail before apply. Add boundary tests.

### M13. Audit log parent symlinks and ownership are not enforced

`prepare_audit_parent` calls `create_dir_all`, reads `symlink_metadata` on the final parent, and skips chmod when it is a symlink instead of rejecting it (`crates/opnrs-core/src/audit.rs:109-124`). `open_audit_append` applies `O_NOFOLLOW` only to the final file and checks neither file owner nor parent ownership (`audit.rs:127-150`). Intermediate directories created by `create_dir_all` are not forced private. A symlinked parent can redirect audit output out of the intended tree; a pre-existing foreign-owned regular file can receive audit events.

Fix: reuse the stricter logging setup pattern: reject symlink or non-directory components, create missing directories with 0700, verify owner is current euid for parent and file, and open with no-follow flags. Add tests for symlinked parent directory, foreign owner if testable, and intermediate permissions.

### M14. Login limiter reset and pre-limiter worker spawn weaken brute-force controls

`record_success` clears both the authenticated username key and the shared peer key (`crates/opnrs-web/src/auth.rs:486-490`) and runs for local and external successes (`auth.rs:584`). When AAA is active, the global limiter check is skipped (`auth.rs:507-519`). A user with valid low-privilege credentials can make 19 failed attempts across usernames, log in once to reset the shared peer key, and repeat, defeating the peer throttle for distributed username probing and backend load. Separately, `attempt_login_with_otp_async` spawns a blocking login task before limiter checks happen (`auth.rs:408-429`); concurrent bursts can all pass the lockout check and run Argon2 or network auth. Portal password login has the same pre-check spawn pattern (`crates/opnrs-web/src/ui/portal.rs:269-285,530-550`).

Fix: do not clear the shared peer failure record on a successful login for a different account, apply a global cap to AAA attempts, and check lockouts before spawning expensive work or gate with a concurrency semaphore. Add concurrency tests where possible.

### M15. `--root` does not affect PF anchor load paths

`pf.conf` emits `load anchor ... from "/etc/opnrs/pf/<name>.anchor"` via the hardcoded `ANCHOR_LOAD_DIR` constant (`crates/opnrs-pf/src/render.rs:75-76,553-555`). Artifacts are written below `--root` (`crates/opnrs-plugins/src/lib.rs:594-638`) and only command arguments resolve the `@ROOT@` placeholder (`crates/opnrs-core/src/exec.rs:107-122`). With a custom staging root, `pfctl -nf <root>/etc/pf.conf` and `pfctl -f` load anchors from the host `/etc/opnrs/pf`, not the staged tree.

Fix: render anchor load paths relative to the deployment root, use a supported PF mechanism that works under a staged root, or reject non-root apply/render paths that require absolute anchor loads. Add a render test for a non-root prefix.

### M16. Portal listener binds only configured static addresses

`portal_bind_addresses` collects only static IPv4/IPv6 addresses from configured interfaces, VLANs, bridges, trunks, tunnels, and wireless radios (`crates/opnrsd/src/main.rs:30-82`). Configuration cross-validation only checks that portal interface names exist (`crates/opnrs-config/src/lib.rs:925-934`). An interface configured by DHCP, SLAAC, or runtime alias yields no bind address, so the portal listener never starts even though PF redirects to the interface address.

Fix: discover current interface addresses from the executor/status path, restrict validation to interfaces with a usable static address, or expose a clear validation error. Add tests for DHCP and static interface cases.

## Low findings

### L1. Admin log tail reads whole files into memory

`read_log_tail` uses `std::fs::read_to_string` on whitelisted logs and then splits the entire content into lines (`crates/opnrs-web/src/visibility.rs:531-555`). The API and UI log viewers are admin-only, but a large `/var/log/messages` can consume substantial memory and block the request. Replace with bounded tail reading by seeking backward and reading a capped byte window.

### L2. Unauthenticated request logging can fill the diagnostic log

Every non-static HTTP request logs method, raw URI path, status, and latency at info level (`crates/opnrs-web/src/lib.rs:112-142`). The diagnostic file sink opens once in append mode and is not rotated or size-capped by the daemon (`crates/opnrs-logging/src/lib.rs:121-153,365-385`); installation does not add a newsyslog rule. An unauthenticated client can flood requests to grow `/var/log/opnrs/opnrsd.log`. Add path length and control sanitization, rate-limit request logs for unauthenticated/error traffic, and install or document a newsyslog rule.

### L3. Sandbox is applied after background tasks and portal listener start

The status sampler, scheduler, multi-WAN, portal expiry, backup, monitoring, DDNS, DNS feed, HA, ACME, and portal listener tasks are spawned before `sandbox::apply` runs (`crates/opnrsd/src/main.rs:1012-1311`). On OpenBSD, work during the startup window runs before `unveil`/`pledge` restrictions are locked. Move sandbox application before spawning background tasks and listeners, while keeping file opens that must happen before restrictions explicit.

### L4. UI add forms accept literal `[redacted]` as a real credential

UI add handlers for OpenVPN, SNMPv3, and IPsec tunnels do not reject the literal redaction placeholder for new secrets (`crates/opnrs-web/src/ui/parity.rs:480-485`; `crates/opnrs-web/src/ui/net_extra.rs:1330-1340`; `crates/opnrs-web/src/ui/ipsec.rs:373,405`). Service validators accept `[redacted]` as a valid password, key, or PSK. API paths reject or clear placeholders for new objects, so the behavior is inconsistent and can turn a sentinel into a known active credential. Reject placeholders in UI create paths and add tests.

### L5. Secret-bearing structs still derive `Debug`

`PppoeInterface`, `WirelessRadio`/`WirelessConfig`, `BgpNeighbor`, `CommandSpec`, and `Session`/`CreatedSession` derive `Debug` while containing secrets or credentials (`crates/opnrs-net/src/advanced.rs:85-102`; `crates/opnrs-net/src/wireless.rs:121-141,168-175`; `crates/opnrs-services/src/routing.rs:19-34`; `crates/opnrs-core/src/exec.rs:27-38`; `crates/opnrs-auth/src/session.rs:39-59`). No production tracing call currently formats them, but future logs or error reports could leak keys, tokens, or sensitive argv. Add redacting `Debug` implementations or wrapper types.

### L6. Apply recovery edge cases

- Dry-run and plan-build failures return before `recover_interrupted_apply` (`crates/opnrs-apply/src/engine.rs:337-397`); a previous uncommitted journal can remain while dry-run or invalid config is used.
- Startup crash recovery restores files only and does not replay reload commands, so daemons may remain on one configuration while files revert to another (`engine.rs:184-320`; `crates/opnrsd/src/main.rs:925-938`).
- Removing an interface or pseudo-device does not delete stale managed `etc/hostname.*` files; artifacts only write current devices (`crates/opnrs-net/src/render.rs:346-406`), so a removed device may be configured again at boot.
- Existing target modes are copied verbatim; a world-writable target mode makes rollback call `atomic_write` with an invalid mode, leaving the journal stuck (`engine.rs:410-430,864-877`; `crates/opnrs-core/src/fs.rs:81-91`).

Fix in order: normalize and reject unsafe rollback modes early, recover journals before early returns, reload restored daemons or mark state inconsistent for operator action, and prune stale managed hostname artifacts through an explicit ownership manifest.

### L7. Lab scripts use predictable `/tmp` paths with root writes

Shared variables use fixed `/tmp/opnrs-lab`, `/tmp/opnrs-lab-logs`, `/tmp/opnrs-live`, `/tmp/opnrs-multi-*`, and `/tmp/opnrs-multi-vpn-*` paths (`scripts/lab/lib.sh:5-7`; `scripts/lab/live/lib.sh:22-24`; `scripts/lab/multi/run-multi.sh:36-40`; `scripts/lab/multi-vpn/lib-vpn.sh:17,93-99,435-436,473-476`). Root redirections and archives can follow attacker-precreated symlinks on a shared host. Use `mktemp -d` with restrictive modes and verify ownership before root writes or extraction.

### L8. Audit remote address is never populated

`AuditEvent` has `remote_addr` support (`crates/opnrs-core/src/audit.rs:38,64-67`), but `AppState::audit_event` does not accept or set it (`crates/opnrs-web/src/state.rs:376-378`), and `mutate_config` callers pass `None` for remote. Handler logs include peer fields, but audit records do not. Thread the peer address through mutation and login audit calls where available.

## Deliberate limitations not re-flagged

Known documented limitations remain out of scope for this pass: NSD SOA serial is content-hash based, WireGuard has no validator command, portal `local_users` is limited to non-TOTP viewer accounts, and HA config sync sends full configuration over verified HTTPS with a dedicated peer token.

## Implementation guidance

Work in priority order. Keep the existing apply/config/session architecture and do not weaken or skip tests. Add focused regression tests for each fixed behavior, especially:

- Secret preservation tests proving endpoint changes cannot carry old secrets for DDNS, PPPoE, OpenVPN, and IPsec.
- Symlink tests for `render --output-dir`, audit setup, and alert persistence.
- Apply tests for stale-anchor generation, rollback command derivation, journal recovery ordering, and service name registration.
- Portal tests for PF delete failure retry, voucher redaction, Secure-cookie behavior under TLS config, voucher concurrency, and DHCP interface binding behavior.
- OpenBSD command-spec tests for IPv4 and IPv6 ping, packet capture timeout/kill, and `pkg_scripts` rendering.

Run with low parallelism because this host has shown restarts during long builds:

```sh
cargo fmt --all
CARGO_BUILD_JOBS=1 cargo test --workspace -- --test-threads=2
CARGO_BUILD_JOBS=1 cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Update README, `docs/PARITY.md`, `docs/CODE_REVIEW.md`, and test counts only after the final test count is known.
