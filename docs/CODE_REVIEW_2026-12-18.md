# OPNrs full code review, 2026-12-18

This is a read-only review of the OPNrs workspace at `/run/media/wairuru/filos/projects/opnrs`. The review changed no application code and added only this report.

## Verification performed

- `CARGO_BUILD_JOBS=4 cargo test --workspace`: 1,643 tests passed, 0 failed.
- `CARGO_BUILD_JOBS=4 cargo clippy --workspace --all-targets -- -D warnings`: clean.
- `cargo fmt --all -- --check`: fails, with 1,654 formatting hunks across 124 files.
- The review covered all production Rust crates (`opnrs-core`, `opnrs-pf`, `opnrs-net`, `opnrs-services`, `opnrs-auth`, `opnrs-config`, `opnrs-plugins`, `opnrs-apply`, `opnrs-runtime`, `opnrs-logging`, `opnrs-web`, `opnrsd`), UI templates and static assets, plus packaging and lab scripts.

## Summary

The architecture is largely sound. It uses shell-free `CommandSpec` execution, Argon2id hashing, hashed sessions and tokens, CSRF checks, atomic artifact writes, plugin validation, and broad test coverage. The review still found four critical issues that let write-role users or attackers escape the intended privilege boundary. It also found multiple high-severity bugs in authentication, secret exposure, and firewall activation, plus significant dead and duplicated code. Formatting is not clean.

Recommended fix order:

1. Remove both shell command injection sinks in `hostname.if` and `rc.conf.local`.
2. Restore admin-only enforcement on the UI handlers for web/TLS, captive portal, ACME, and monitoring, and restrict `ifstated` command editing.
3. Fix PF anchor ownership, scheduling, and multi-WAN reload behavior so unapplied configuration cannot go live.
4. Redact TOTP secrets and fix login rate limiting, audit logging, and blocking work on async workers.
5. Close captive portal exposure, XSS, CSRF, and HA transport issues.
6. Address apply, storage, AAA, validation, and cleanup items below.

## Critical findings

### C1. Root shell command injection through `hostname.if` fields

Files:

- `crates/opnrs-net/src/render.rs:33-36, 166-225`
- `crates/opnrs-net/src/validate.rs:50-79, 153-170`
- `crates/opnrs-net/src/wireless.rs:568-570`

OpenBSD `netstart` evaluates each `hostname.if` line with `eval`. Interface, VLAN, bridge, trunk, PPPoE, tunnel, and wireless descriptions accept `$(...)` and backticks because validation only rejects control characters, double quotes, and backslashes for device descriptions. The renderer writes them raw inside `description "..."`. PPPoE `auth_name`, `auth_key`, `service`, and `ac` have the same problem; `service` and `ac` pass through the weak `quote_hostname_arg`, which only adds double quotes and does not escape `$` or backticks.

Example payload: interface description `$(id)`. Validation passes, apply writes `/etc/hostname.em0` with `description "$(id)"`, and the next `/etc/netstart` or boot executes it as root. Any write-role user can change network fields and apply.

Fix: restrict these fields to a strict character allowlist and render all interpolated values with proper single-quote shell escaping. Replace the two divergent `quote_hostname_arg` helpers with one safe helper. Add regression tests containing `$(...)`, backticks, semicolons, and pipes.

### C2. Root shell command injection through `/etc/rc.conf.local` via DHCP relay IDs

Files:

- `crates/opnrs-services/src/dhcrelay.rs:12-18, 204-245`
- `crates/opnrs-plugins/src/net_extra.rs:136-149`
- `crates/opnrs-apply/src/system.rs:52-60`

`valid_relay_id` accepts any printable ASCII byte except `"`, `\`, and `'`. That allows `$`, backticks, parentheses, semicolons, and braces. `v4_flags` and `v6_flags` place circuit ID, remote ID, and interface ID values into rc.d flags. `render_rc_conf_local` only rejects control characters, double quotes, and backslashes, then emits the joined flags inside double quotes:

```sh
dhcrelay_flags="-C $(touch${IFS}/tmp/pwn) -i em1 192.0.2.1"
```

OpenBSD `/etc/rc` sources `rc.conf.local` through the shell, so command substitution runs as root. The `dhcrelay` plugin is enabled by default. A write-role user can enable the relay section, set `circuit_id` or `remote_id`, and apply.

Fix: restrict relay IDs to a small token alphabet such as `[A-Za-z0-9._:@-]+` and validate every flag centrally in `render_rc_conf_local`. Reject `$`, backticks, semicolons, ampersands, pipes, angle brackets, parentheses, braces, and quotes. Do not rely on double-quote wrapping.

### C3. UI RBAC bypass exposes admin-only settings and stored secrets to operators

Files:

- `crates/opnrs-web/src/ui/system.rs:95-137`
- `crates/opnrs-web/src/ui/native_services.rs:290-462, 1492-1664, 2337-2780`

The API equivalents correctly require admin, for example `api.rs:585-592`, `api_services_native.rs:48-53, 232-237`, and `api_monitor.rs:60-65, 164-169`. The UI handlers only call `require_write()`.

`general_save` lets an operator modify `cfg.web.tls.cert_path`, `key_path`, `client_ca_path`, `require_client_cert`, and the theme, despite `/api/v1/web` being admin-only and the security model saying operators must not manage web settings.

ACME handlers let an operator add authorities and domains with arbitrary absolute account key, domain key, certificate, and challenge paths, then trigger root-run `acme-client` through the issue endpoint.

Captive portal handlers let an operator:

- Change LDAP or Active Directory URL while leaving the stored bind password blank. `build_ldap_config` preserves the old password, so the next portal login sends the stored credential to the operator-controlled server.
- Change RADIUS server while preserving the stored shared secret in `build_radius_config`.
- Change webhook URLs and SMTP host while preserving the stored SMTP password when blank. `monitor_test_notify` then connects and performs `AUTH PLAIN` against the new host.
- Set `prometheus_public=true` and expose `/metrics`.
- Write raw portal `header_html`, `footer_html`, and `custom_css`, which chains into the public portal stored XSS issue below.

Fix: require `require_admin()` for all mutations of web/TLS, captive portal, ACME, and monitoring settings.

### C4. Operator can execute arbitrary root commands through `ifstated`

Files:

- `crates/opnrs-services/src/ifstated.rs:55-65, 183-195`
- `crates/opnrs-web/src/ui/edge.rs:950-1040`

`ifstated` configuration includes `run "..."` commands that OpenBSD executes through `/bin/sh` as root. The operator-writable UI and API handlers allow setting `init_commands` and transition `commands`. Validation only rejects control characters, quotes, backslashes, and braces.

Fix: restrict `ifstated` configuration to administrators or remove free-form root command fields from the operator-writable model. If retained for admins, treat it as explicit root command execution.

## High findings

### H1. PF filter anchor activation bypasses apply and has a scheduler/multi-WAN race

Files:

- `crates/opnrs-web/src/scheduler.rs:89-142`
- `crates/opnrs-web/src/multiwan_runtime.rs:77-190`
- `crates/opnrsd/src/main.rs:984-1008`
- `crates/opnrs-plugins/src/lib.rs:530-566`
- `crates/opnrs-pf/src/render.rs:388-441`
- `crates/opnrs-apply/src/system.rs:42-44`

Both background tasks render from live in-memory `state.config()`, including saved-but-unapplied edits, then write and reload `etc/opnrs/pf/opnrs-filter.anchor`. A saved rule edit can go live without Apply and without `pfctl -nf` validation, while the dirty flag stays set.

The scheduler uses static gateway routes while multi-WAN uses health-aware routes. After failover the 30-second scheduler tick rewrites `route-to` back to the failed primary gateway until the next 5-second multi-WAN tick, creating repeated outages and reload contention.

`render_pf_with_context` renders scheduled rules unconditionally, with only a trailing comment. After apply, inactive scheduled pass rules are active for up to 30 seconds, or indefinitely under CLI apply or if the scheduler task is not running.

The anchor helpers used by scheduler and multi-WAN emit limiter definitions even when `traffic_shaping.enabled` is false, so disabled shaping can be reactivated on the first tick. `multiwan_runtime` does not check the firewall plugin or `firewall.settings.enabled`.

`render_rc_conf_local` writes `pf=YES` when the firewall plugin is active even if `firewall.settings.enabled=false`. Apply calls `pfctl -d`, but reboot re-enables pf and loads the generated rules.

Fix: use one serialized owner for anchor rendering and reloads, based on the applied configuration snapshot plus live health state. Enforce firewall plugin and `settings.enabled` checks. Render the initial schedule-filtered anchor during apply and keep the anchor content consistent across apply, scheduler, and multi-WAN.

### H2. TOTP secrets leak through `/api/v1/config`; MFA controls are incomplete

Files:

- `crates/opnrs-web/src/state.rs:618-695`
- `crates/opnrs-auth/src/user.rs:112-113`
- `crates/opnrs-web/src/api.rs:326-331, 1638`
- `crates/opnrs-web/src/ui/system.rs:379-422`
- `crates/opnrs-auth/src/totp.rs:327-337`
- `crates/opnrs-web/src/api.rs:1245-1284`
- `crates/opnrs-web/src/ui/system.rs:520-556`
- `crates/opnrs-auth/src/aaa.rs:31-32`

`redact_config` redacts password hashes and token hashes but not `users[].totp_secret`. The field is serialized. Any authenticated viewer or operator can call `GET /api/v1/config` because empty `permissions` grants all sections, which is the default for non-admin users and API tokens. The response contains every user's Base32 TOTP seed. Revision, import, rollback, sync, and backup restore responses using `redacted_config` leak it as well.

The admin user edit page re-renders every existing TOTP secret and `otpauth://` URI on a normal GET.

TOTP verification has no replay prevention. A captured code is valid for both the current and adjacent steps. Enabling TOTP does not require verifying a code and does not revoke existing sessions.

`AuthConfig.fallback_to_local` and `AuthConfig.totp_required_default` are exposed in the AAA UI but never read by login logic.

Fix: redact `totp_secret` everywhere except encrypted export/backup, show enrollment secrets only once, require enrollment confirmation, track used TOTP steps, revoke sessions on enrollment, and either implement or remove the ignored policy switches.

### H3. Unauthenticated login denial of service, limiter bypass, and audit log fill

Files:

- `crates/opnrs-web/src/auth.rs:371-490`
- `crates/opnrs-web/src/api.rs:101-180`
- `crates/opnrs-web/src/lib.rs:80`
- `crates/opnrs-auth/src/limiter.rs:101-150`

The request body limit is 1 MiB and username length is not capped before use. `attempt_login_with_otp` builds the limiter key from the full lowercased username. `LoginLimiter` stores the full key in its map, up to 4,096 entries. Failed login handlers write the raw trimmed username to `audit.jsonl`. A few thousand requests with large usernames can consume gigabytes of memory and grow the audit file by gigabytes. `/api/v1/audit` then reads the entire file into memory.

Limiter eviction removes the oldest unlocked entries when over 4,096 keys, so an attacker can evict the target account's failure counter with random usernames and bypass per-account lockout. There is no peer-IP or global rate limit.

Argon2 verification and LDAP/RADIUS authentication run synchronously on Tokio worker threads. Login and logout also await RADIUS accounting. Concurrent requests can block the HTTP runtime. Separately, `api.rs:1465-1519` `run_diag` and `services_runtime.rs` execute blocking subprocesses directly on async workers. `run_diag` audits every `Ok(out)` as success regardless of exit status.

Fix: cap usernames before limiter and audit, sanitize and truncate audit actors, hash limiter keys or cap key length, use `spawn_blocking` with timeouts, detach accounting, and add peer-based and global rate limits.

### H4. Captive portal exposure, CSRF, idle timeout, stored XSS, and admin credential use

Files:

- `crates/opnrs-web/src/ui/mod.rs:826-833`
- `crates/opnrs-web/src/ui/portal.rs:150-158, 228-255, 397-406, 604-657, 699-709`
- `crates/opnrsd/src/main.rs:1150-1152`
- `crates/opnrs-web/src/portal.rs:53-98`
- `crates/opnrs-services/src/captiveportal.rs:206-225, 343, 667-674`
- `crates/opnrs-web/templates/captive_portal.html:67, 72, 191`

Portal routes are always merged into the public router and check only `captiveportal.enabled`, not whether the captiveportal plugin is enabled. The dedicated portal listener binds `0.0.0.0:<portal_port>` regardless of configured interfaces. `/portal` is also reachable on the main admin listener. Disabling the plugin leaves the main-listener routes active and able to run `pfctl -t ... -T add`.

`/portal/logout` discards `_csrf` and performs logout and pf table removal. Cross-site POST can disconnect a client. It also acts while the portal is disabled.

`local_users` mode authenticates any enabled local account, including administrators, using only the password with no TOTP and only a per-IP limiter. This exposes admin credentials to public portal brute force.

`idle_timeout_secs` is validated and stored but never enforced. Sessions expire only at absolute timeout.

`captive_portal.html` renders `header_html`, `footer_html`, and `custom_css` with `|safe`. Validation is a lowercase substring blacklist. Payloads such as `<img src=x onerror =alert(document.cookie)>` pass. The dedicated portal listener applies no CSP or security headers, so this is stored XSS reachable by unauthenticated portal visitors. On the main listener, CSP blocks inline scripts, but `<meta http-equiv="refresh">` payloads still pass the blacklist.

Fix: gate portal routes on plugin and enabled state, bind or restrict to configured interfaces, require CSRF on logout, enforce idle timeout, separate portal users from admin accounts or require MFA, remove raw HTML or use a real allowlist sanitizer, and apply security headers to the portal listener.

### H5. HA config sync sends all secrets over cleartext HTTP and ignores peer token on receive

Files:

- `crates/opnrs-services/src/ha.rs:224-231, 254-262`
- `crates/opnrs-web/src/ha_runtime.rs:42-63`
- `crates/opnrs-web/src/api_native.rs:245-296`

`config_sync.peer_url` accepts `http://`. `verify_tls=false` is accepted with no validation warning and disables certificate verification. `push_config_to_peer` sends the full unredacted configuration, including password hashes, TOTP seeds, API token hashes, VPN keys, and AAA secrets, plus `Authorization: Bearer <peer_token>`.

`/api/v1/config/sync` only calls `actor.require_admin()` and never verifies the configured peer token. It is not gated by the HA plugin. A leaked peer token is only useful if it is also separately registered as an admin API token.

Fix: require HTTPS with verification for enabled sync, authenticate peers with a dedicated token or HMAC check independent of admin sessions, redact or scope the synced configuration, and reject the endpoint while the HA plugin is disabled.

### H6. Squid can become an open proxy

Files:

- `crates/opnrs-services/src/squid.rs:56-57, 80-88, 150-154, 173-181`

Empty `allowed_networks` passes validation and renders:

```
http_port 3128
acl allowed_networks src all
http_access allow allowed_networks
```

There is no bind address, so Squid listens on all interfaces. Defaults also allow all RFC1918 sources on query ports. The plugin only installs a pf redirect for port 80, not protection for direct port 3128 access.

Fix: reject empty allowlists or emit `http_access deny all`, bind to explicit internal addresses or interfaces, and filter direct proxy port access.

### H7. Suricata IPS mode does not block traffic

Files:

- `crates/opnrs-services/src/suricata.rs:175, 203-205`
- `crates/opnrs-plugins/src/parity.rs:119-133`

Selecting `SuricataMode::Ips` only changes YAML `runmode` to `workers`. The plugin still starts `suricata -c ... --pcap`, which cannot drop packets, and only adds a warning. Operators selecting IPS receive alert-only behavior.

Fix: implement real inline blocking with pf integration, or reject and hide IPS mode until implemented.

### H8. External AAA sessions survive disable and role changes; AAA protocol weaknesses

Files:

- `crates/opnrs-web/src/auth.rs:253-260`
- `crates/opnrs-auth/src/aaa.rs:762-777`
- `crates/opnrs-auth/src/ldap.rs:706-728`
- `crates/opnrs-auth/src/radius.rs:10-12, 190-203, 589-597`
- `crates/opnrs-auth/src/aaa.rs:533-547`

External sessions return their cached role and are never revalidated against AAA config or plugin state. Disabling AAA, changing group mappings, or removing directory access does not invalidate an existing admin session. There is no API to revoke external sessions except daemon restart.

Group mapping compares only the first CN. `CN=admins,OU=Groups,DC=corp` matches `CN=admins,OU=Users,DC=corp`, which can grant elevated roles if untrusted OUs contain same-CN groups.

`unescape_dn_value` slices a UTF-8 string by byte offsets without boundary checks. `CN=\aé,...` can panic an authentication worker.

Plain `ldap://` sends bind passwords in cleartext. `verify_tls=false` is only a warning and accepts any certificate.

RADIUS uses PAP with no Message-Authenticator and accepts one-character shared secrets. Accounting responses are accepted without checking declared length or the Response Authenticator.

Fix: revoke and revalidate external sessions when AAA settings or plugin state changes, compare full normalized DNs, make DN unescaping UTF-8-safe, require LDAPS or StartTLS, strengthen shared-secret validation, and implement or verify Message-Authenticator and accounting response authentication.

## Medium findings

### Apply, persistence, and concurrency

- `crates/opnrs-apply/src/engine.rs:416-437`: when a reload command returns `Err` from the executor, files are rolled back, but earlier successful reloads are not replayed. The non-zero exit branch does replay. Services can remain on new configuration while files are restored.
- `crates/opnrs-web/src/state.rs:416-462`: `apply_config` does not share `save_lock` with `mutate_config`. A mutation during apply can be cleared as clean or left unapplied, and concurrent applies race backups, writes, and rollback. Apply paths follow symlinked parent components and have no crash journal.
- `crates/opnrs-config/src/store.rs:116-123, 139-165`: `config.toml` is written before the revision. A revision write or prune failure can change disk while callers see an error. `load_revision` never verifies `meta.sha256` or the revision id. Prune sorts by second-precision timestamps plus random id.
- `crates/opnrs-config/src/lib.rs:434-466`: the active-admin invariant is `if !users.is_empty() && active_admins == 0`. Import, backup restore, and rollback accept a configuration with zero users, locking out local admin login and bypassing last-admin protection. Persist `active_admins >= 1` for existing installations and keep bootstrap separate.

### Plugin gating and background runtimes

- `crates/opnrs-web/src/backup_runtime.rs:10-17` and its daemon loop check only `backup.enabled`, not the backup plugin. Disabling the plugin still runs scheduled encrypted backups and remote uploads.
- `crates/opnrs-web/src/dns_leases_runtime.rs:10-14` checks only `dns.enabled`. Disabling the DNS plugin still regenerates lease records and restarts Unbound.
- `crates/opnrs-web/src/radius_acct.rs:22-43` ignores AAA and captive portal plugin flags and keeps sending accounting packets.
- `crates/opnrs-web/src/plugin_gate.rs:192-265` omits `/diagnostics/capture`, `/vpn/wireguard/status`, `/vpn/ipsec/status`, `/config/sync`, and `/config/backup/*`. Disabled plugins still expose these routes. UI gate omits `/diagnostics/logs`.
- `crates/opnrs-web/src/api_services.rs:13-39` and `services_runtime.rs:138-269` allow operators to start, stop, or restart any valid rc.d service name, including `sshd`, `pf`, or daemons belonging to disabled plugins. They also execute synchronously on async workers.

### Validation and firewall semantics

- `crates/opnrs-services/src/dns.rs:1007-1030` and `crates/opnrs-web/src/dns_leases_runtime.rs:15-27`: DHCP `client-hostname` accepts full multi-label FQDNs and writes them as `local-zone` and `local-data`. A LAN DHCP client can advertise `www.example.com` and hijack that name. Runtime reloads Unbound without `unbound-checkconf`. Restrict to single-label hostnames under a configured local domain.
- `crates/opnrs-pf/src/render.rs:585-591, 644-651`: disabled or unresolved rule gateway and `reply_to` references silently omit `route-to` and `reply-to`. Cross-validation in `opnrs-config/src/lib.rs:767-790` checks existence but not enabled state.
- `crates/opnrs-pf/src/render.rs:634-638` and `validate.rs:68-85, 908-922`: ICMPv6 renders `icmp-type` instead of `icmp6-type`; protocol, family, and ICMP type combinations are not validated.
- `crates/opnrs-pf/src/validate.rs:1009-1056`: pass rules with `state: none` can carry state or source limiters, producing invalid pf syntax.
- `crates/opnrs-pf/src/validate.rs:1127-1141, 1295-1472`: port-forward targets accept unspecified and multicast addresses; 1:1 NAT does not require equal prefix lengths; NPTv6 prefix invariants are incomplete; gateway and gateway-group names share no common namespace.
- `crates/opnrs-services/src/wireguard.rs:255-266, 338-347, 407-409`: allowed-IP duplicate check uses raw equality while renderer normalizes CIDRs, so overlapping prefixes pass. Addresses accept unspecified and multicast. No validator command exists and sequential `ifconfig` commands can leave partial state on failure.
- `crates/opnrs-services/src/dns.rs:805-870`: Unbound emits no `private-address` rebinding protection and sets `chroot: ""`.
- `crates/opnrs-services/src/dns.rs:416-422` and `dns_feed_runtime.rs`: operator-writable subscription URLs allow arbitrary HTTP and HTTPS SSRF, including loopback and private targets. Manual sync ignores `dns.enabled` and subscription `enabled`.
- `crates/opnrs-services/src/dns.rs:440-448, 640-662`: feed domain validation normalizes input, but renderer emits the original string. Whitespace can pass validation and fail rendering.
- `crates/opnrs-services/src/ipsec.rs:775-789, 146-150, 517-539`: IKEv1 hardcodes SHA-1 and MODP-1024. IKEv2 PSK mode permits a missing PSK. Default sasyncd control targets `iked` for IKEv1-only deployments.
- `crates/opnrs-services/src/openvpn.rs:324-338`: client config omits `remote-cert-tls server`, so any CA-signed certificate can impersonate the server.
- `crates/opnrs-services/src/inetd.rs:26-28, 41-48, 303-331`: defaults to `user=root` and wildcard bind.
- `crates/opnrs-services/src/nsd.rs:12, 337-338`: fixed SOA serial constant means zone updates never propagate.
- `crates/opnrs-services/src/relayd.rs:224-227`: appends to client-supplied `X-Forwarded-For` instead of replacing it.
- `crates/opnrs-services/src/snmpd.rs:241-291`: SNMP seclevel is not enforced against per-user key presence.
- `crates/opnrs-services/src/syslog.rs:204-214`: non-default facility is ignored when a custom filter is configured.
- `crates/opnrs-services/src/geoip.rs:129-131, 181-205`: arbitrary absolute CSV paths are read without regular-file or size checks. `/dev/zero` can hang allocation. Parse errors echo the first CSV field.
- `crates/opnrs-services/src/suricata.rs:84-91` and `acme.rs:220-240`: privileged daemon output paths are not confined to managed directories.

### Transport, secrets, and file handling

- `crates/opnrs-runtime/src/notify.rs:444-475`: SMTP sends `AUTH PLAIN` and mail over plaintext TCP whenever a username is configured. No TLS or STARTTLS path exists.
- `crates/opnrs-runtime/src/http.rs` and `net.rs`: unrestricted SSRF, DNS resolution outside request deadline, caller-supplied `Host` header accepted, and 1xx responses treated as final.
- API responses lack `Cache-Control: no-store` for login CSRF tokens, token and TOTP creation secrets, `/config`, exports, and backups.
- Monitoring page reveals full webhook URLs; DDNS UI reveals full update URLs, which often contain tokens. `get_activity` returns raw `ps` argv to viewers, including any secrets passed on command lines such as `opnrsd --admin-password`. `/config`, `/backup`, and `/ha` URLs are not redacted.
- `crates/opnrs-web/src/monitor_runtime.rs:166-183`: `alerts.jsonl` is created without mode `0600` and without restricting the parent directory.
- `crates/opnrs-logging/src/lib.rs:205-259`: log parent directories are not forced to `0700`; existing log files are opened without `O_NOFOLLOW`, regular-file checks, or permission tightening.
- `crates/opnrs-logging/src/banner.rs:80-142`: sensitive-name matching misses `*_PASS`, `*_PWD`, `*_CREDENTIAL`, `PRIVATEKEY`, `SSHKEY`, and bare `KEY`. Raw control characters and newlines can forge banner or log lines.
- `crates/opnrs-runtime/src/metrics.rs:132-212, 241-309`: metric queries load unbounded day files before downsampling. Metrics files and directories follow symlinks and do not enforce private modes.
- Secret-bearing structs in `monitor.rs`, `ha.rs`, `ipsec.rs`, `openvpn.rs`, `npppd.rs`, `snmpd.rs`, and `captiveportal.rs` derive `Debug`, so formatting a model leaks secrets. `DdnsProvider` already uses a custom redacting `Debug`.
- `crates/opnrs-web/src/state.rs:141-152`: session and limiter settings saved through `/api/v1/web` do not affect the in-memory stores until daemon restart.

## Low severity and cleanup

### Automated formatting

`cargo fmt --all -- --check` fails with 1,654 hunks across 124 files. This should be fixed before considering the codebase clean.

### Dead and unused code

- `crates/opnrs-web/src/api.rs:633-640` generates unused unredacted `get_bgp` and `put_bgp` handlers. Routing uses the redacted pair. Remove them to avoid future password leakage.
- Import-preserving fake helpers: `_config_type_check`, `_metric_names`, `_portal_auth_mode_used`, `_assert_executor_send_sync`.
- Unused helpers: `api_token_from_auth`, `ensure_valid`, `with_header`, `with_details`, `load_probe_specs`, `parse_socket_addr`, `hmac_sha256_hex`, `packages_for`, `with_retain`, `rollback_to`, `render_bundle_entry`, `parse_simple_csv`, `ConfigSyncPayload.note`, and test-only render wrappers.
- `state.scheduled_anchor` is written by scheduler and multi-WAN and never read.
- Write-only validated fields: `dhcp.rs` interface binding, `dvmrp.mfc_update`, `ipsec` local certificate and key paths, `radius.nas_id`, `lldpd` render output.
- Unused `opnrs-runtime` dependencies: `sha1`, `flate2`, `libc`. Unused `health` and `error` compatibility modules.
- `opnrs-pf` shadow analysis has no production caller.
- Duplicate `/firewall/geoip` entries in `plugin_gate.rs`.
- Stale comment and docs claim `/api/v1/monitoring/prometheus` exists; it is not routed.

### Redundant and divergent code

- `crud!` in `api.rs` and `native_crud!` in `api_native.rs` duplicate CRUD logic and responses.
- Redaction logic is duplicated across `state.rs`, `api.rs`, `api_native.rs`, `api_backup.rs`, `api_monitor.rs`, and `api_services_native.rs`. The duplication already caused the TOTP omission.
- `parse_ifconfig_blocks` and `parse_blocks` are identical.
- `opnrs-net` duplicates `quote_hostname_arg`, netmask helpers, and wireless IP validation with different escaping and duplicate-address rules.
- `opnrs-apply/src/system.rs` and `runtime.rs` duplicate service-name validation.
- `opnrs-apply/src/system.rs` has two consecutive `if pipex` blocks.
- `opnrs-config/src/store.rs` has a dead `let _ = note`.
- `opnrs-apply/src/engine.rs` `write_backup` ignores its `mode` argument.
- OpenVPN validation checks `inst.port == 0` twice.
- DNS feed validation repeats feed-domain cap checks and has checks already covered by `valid_dns_name`.

### Documentation, templates, and packaging

- `docs/API.md` and `api_monitor.rs` reference a nonexistent `/api/v1/monitoring/prometheus` route.
- `README.md` test-binary counts do not match the current workspace output.
- `docs/CODE_REVIEW.md` claims scheduler and import protections that are incomplete.
- `captive_portal.html` uses inline `<style>`, and `diagnostics_firewall_log.html` and `diagnostics_logs.html` use inline `style=` attributes. These are blocked by the strict CSP. Portal styling only works on the dedicated listener because it has no CSP.
- `/metrics` link on the monitoring page returns 401 for browser sessions when `prometheus_public` is false because only bearer headers are accepted.
- Lab SSH scripts disable host-key checking for convenience. Acceptable only in an isolated lab, not outside it.
- ISO build and firstboot scripts use predictable `/tmp` paths under root.

## Verified strengths

- `SystemExecutor` never invokes a shell, clears environment, uses a fixed PATH, and redacts sensitive command arguments and stderr. Outside the two shell-config sinks, commands use validated argument vectors.
- Argon2id hashing, password policy, hashed session tokens, API token hashing, constant-time comparisons, cookie flags, CSRF checks on protected UI forms and API writes, and session-bound API CSRF are mostly well implemented.
- Main router applies strong security headers, request body limit, and no-store caching for HTML. Templates use Askama autoescaping outside the captive portal raw HTML fields.
- Artifact validation rejects absolute paths, `..`, empty components, world-writable modes, and sensitive artifacts with group or other permissions. Duplicate targets are rejected.
- Transactional apply has broad tests for validation, write, rollback, backup modes, and reload ordering. The remaining gaps are reload execution-error rollback, concurrency, crash journaling, and symlinked parent paths.
- Tests are extensive and all pass. Clippy is clean with warnings denied.

## Key references from subagent review that were verified in source

- OpenBSD `netstart` evaluates hostname.if lines with `eval`, confirming the hostname.if injection impact.
- `valid_relay_id` and `render_rc_conf_local` checks were verified directly in source.
- The UI RBAC gaps, secret preservation paths, TOTP redaction omission, raw login audit writes, portal CSRF omission, scheduler/multi-WAN context mismatch, HA sync HTTP handling, Squid open-proxy rendering, Suricata IPS mode gap, external session revalidation gap, LDAP CN-only mapping, RADIUS missing Message-Authenticator, and the unused helpers listed above were all verified against current code.
