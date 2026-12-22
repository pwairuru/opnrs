# Triage of four live-suite failures (D)

Scope: read-only triage of the OpenBSD live suite run on 2026-12-20.
Full log: `/tmp/opencode/full-live-results.txt`.
Repository: `/run/media/wairuru/filos/projects/opnrs`.

Verdict legend: (a) real product bug, (b) outdated test expectation, (c) environment limitation, (d) timing/flake.

Summary:

| # | Test | Verdict | Confidence |
|---|---|---|---|
| 1 | `test_dhcpclient` | (d) timing/load flake | 0.7 |
| 2 | `test_dns_dhcp_advanced` | (b) outdated test expectation | 0.85 |
| 3 | `test_parity_aaa_security` | (b) outdated test (missing apply), with a related product inconsistency | 0.7 |
| 4 | `test_parity_captiveportal_advanced` | (a) real product bug, already fixed after the run | 0.8 |

Caveat: `crates/opnrsd/src/main.rs` has mtime 2026-12-20 20:39, later than the run (02:41Z in the log), so the portal analysis below includes a fix that was not in the tested binary. All other cited source files predate the run.

---

## 1. test_dhcpclient: apply failed on `rcctl restart dhcpleased`

### Log evidence

`/tmp/opencode/full-live-results.txt:126-132`:

```
126: 2026-12-20T02:41:36.536354Z  WARN opnrs_core::exec: command exited with non-zero status event="exec.non_zero_exit" command=rcctl restart dhcpleased status=1 allow_failure=false
127: 2026-12-20T02:41:36.536452Z  WARN opnrs_apply::engine: reload failed command=rcctl restart dhcpleased status=1
128: 2026-12-20T02:41:36.536477Z  WARN opnrs_apply::engine: rollback triggered reason="reload failed: rcctl restart dhcpleased" files=12
131: opnrsd: error: apply failed: reload `rcctl restart dhcpleased` failed with status 1: ; configuration rolled back
132: FAIL: test_dhcpclient: opnrsd apply failed for dhcpclient.toml
```

The validators for the same files passed just before (`full-live-results.txt:109-110`):

```
validator passed command=dhcpleased -n -f /etc/opnrs/dhcpleased.conf status=0
validator passed command=dhcp6leased -n -f /etc/opnrs/dhcp6leased.conf status=0
```

### Test and fixture

`scripts/lab/live/test_dhcpclient.sh:10`:

```sh
apply_fixture dhcpclient.toml
```

The fixture `scripts/lab/live/configs/dhcpclient.toml:56-77` enables `dhcpclient` with a v4 client on `vether0` and prefix delegation on `vether1`.

### Product code

`crates/opnrs-plugins/src/net_extra.rs:80-83`:

```rust
out.reloads
    .push(CommandSpec::new("rcctl").args(["restart", "dhcpleased"]));
out.reloads
    .push(CommandSpec::new("rcctl").args(["restart", "dhcp6leased"]));
```

`crates/opnrs-apply/src/engine.rs:686-731` runs each reload and rolls back on the first non-allowed failure:

```rust
match executor.execute(&resolved) {
    Ok(output) if output.success() => { ... }
    Ok(output) if reload.allow_failure => { ... }
    Ok(output) => {
        ...
        let rb = finalize_failed_apply(
            &journal_path,
            rollback_files(&backups, &mut log,
                &format!("reload failed: {}", reload.redacted())),
        );
        ...
        return Err(Error::Apply(format!(
            "reload `{}` failed with status {}: {}{}",
            reload.redacted(), output.status,
            command_stderr(reload, &output.stderr), rollback_suffix(rb)
        )));
```

The empty stderr in the log (`failed with status 1: ;`) is expected: OpenBSD `rc.subr` runs the start command through `_rc_do`, which redirects output to `/dev/null`, and `restart` is `stop && start` (`/etc/rc.d/rc.subr`). `dhcpleased` also takes an exclusive lock at startup and exits 1 with "already running" if an instance it cannot stop is still alive (`sbin/dhcpleased/dhcpleased.c`, `open(_PATH_LOCKFILE, ... O_EXLOCK|O_NONBLOCK)`).

### Analysis

The generated config is valid (both the validator and the plugin unit tests agree), so the failure is in the service restart, not in rendering. `rcctl restart` is a stop/start pair keyed on the process command line from the rc.d runfile; a leftover `dhcpleased` that does not match that command line makes stop a no-op and start fail on the lock. The repository's own test report records the same test passing on rerun:

`docs/TEST_REPORT_2026-12-20.md:113`:

```
| `test_dhcpclient` | `rcctl restart dhcpleased` exited 1, apply rolled back | PASSED on rerun, load flake |
```

Nothing in the product change set explains a deterministic failure, and a rerun passed. This is a load-sensitive flake or a leftover-daemon environment state, not a reproducible product defect.

### Verdict

(d) timing/flake. The exact mechanism (leftover instance holding the lock under load) is inferred, not proven.

### Minimal fix

No product change. Rerun the test. If it reproduces, capture `rcctl -d restart dhcpleased` output, and have the test stop any pre-existing instance before apply (`rcctl stop dhcpleased 2>/dev/null || true`). Do not mark the reload `allow_failure`: a failed daemon restart should roll back.

Confidence: 0.7.

---

## 2. test_dns_dhcp_advanced: Unbound did not resolve the lease hostname

### Log evidence

`/tmp/opencode/full-live-results.txt:150-154`:

```
150: PASS: ... unbound includes generated lease records
...
154: FAIL: test_dns_dhcp_advanced: Unbound resolves DHCP lease hostname from live dhcpd.leases (missing '10.250.0.50' in output)
```

### Test and fixture

`scripts/lab/live/test_dns_dhcp_advanced.sh:17-25` writes a lease with `client-hostname "leasedhost"` and address 10.250.0.50. Lines 42-44:

```sh
grep -q 'leasedhost' /etc/opnrs/unbound-leases.conf || fail "DHCP lease not rendered into unbound-leases.conf"
leased=$(dig @127.0.0.1 -p 15353 leasedhost A +short +time=3 +tries=2 2>&1)
assert_contains "$leased" '10.250.0.50' "Unbound resolves DHCP lease hostname from live dhcpd.leases"
```

The `grep` passed (no fail message), so the include file was written and contained `leasedhost`. The fixture `scripts/lab/live/configs/dns_advanced.toml` sets `register_dhcp_leases = true` (line 55) and does not set `local_domain`.

### Product code

`crates/opnrs-services/src/dns.rs:131`:

```rust
pub const DEFAULT_LEASE_LOCAL_DOMAIN: &str = "lan";
```

`crates/opnrs-services/src/dns.rs:715-721` uses the configured domain or that default, and `dns.rs:1154-1171` renders a fully qualified name:

```rust
let label = hostname.to_ascii_lowercase();
let fqdn = format!("{label}.{domain}.");
...
let _ = writeln!(out, "local-zone: \"{}\" static", escape_quoted(&fqdn));
let data = format!("{fqdn} IN A {}", lease.ip);
let _ = writeln!(out, "local-data: \"{}\"", escape_quoted(&data));
```

With no `local_domain` in the fixture, the record is `leasedhost.lan.`, while `dig leasedhost A` asks for `leasedhost.` (dig does not apply the resolver search list by default).

The intended behavior is confirmed by the unit test `crates/opnrs-web/src/dns_leases_runtime.rs:149-150`:

```rust
assert!(rendered.contains("laptop.home.arpa."), "{rendered}");
assert!(!rendered.contains("laptop.lan."), "{rendered}");
```

### Analysis

The lease renderer and the test disagree on the query name. The product deliberately qualifies single-label lease hostnames with the local domain (default `lan`), and the unit test enforces a fully qualified record. The live test still queries the bare label, so it gets an empty `+short` answer. File mtimes support a behavior change after the last passing run: `crates/opnrs-services/src/dns.rs` is dated 2026-12-18 02:23 while the last passing results file is 2026-12-17 18:38, and the test script is unchanged since 2026-12-17 02:53.

### Verdict

(b) outdated test expectation, assuming the FQDN design is intended (the code comments and unit tests say it is). If bare-hostname resolution were the intended product behavior, this would instead be (a).

### Minimal fix

Change the query in the test to the qualified name, for example:

```sh
leased=$(dig @127.0.0.1 -p 15353 leasedhost.lan A +short +time=3 +tries=2 2>&1)
```

or set `local_domain = "live.test"` in `dns_advanced.toml` and query `leasedhost.live.test`. Optionally assert the exact `local-data` line for `10.250.0.50` in `unbound-leases.conf`.

Confidence: 0.85.

---

## 3. test_parity_aaa_security: RADIUS accounting Start packet not captured

### Log evidence

`/tmp/opencode/full-live-results.txt:399-403`:

```
399: PASS: ... AAA RADIUS accounting config saved
400: PASS: ... AAA API redacts RADIUS secret
401: PASS: ... external RADIUS admin login succeeded
402: PASS: ... RADIUS default external role mapped
403: FAIL: ... RADIUS admin accounting Start packet captured (accounting log missing 'code=4 user=radiususer status=1': )
```

The accounting log is empty, so no Accounting-Request reached the UDP listener at all.

### Test

`scripts/lab/live/test_parity_aaa_security.sh:196-209`:

```sh
aaa_json='{"enabled":true,...,"accounting_enabled":true,"accounting_port":18119,...}'
put_aaa=$(api_csrf PUT /api/v1/auth/aaa "$aaa_json")
assert_contains "$put_aaa" '"enabled":true' "AAA RADIUS accounting config saved"
...
rad_login=$(curl ... -d "{\"username\":\"radiususer\",...}" "$BASE/api/v1/auth/login")
...
wait_acct_pattern 'code=4 user=radiususer status=1' "RADIUS admin accounting Start packet captured"
```

There is no `POST /api/v1/config/apply` between the save and the login.

### Product code

`crates/opnrs-web/src/api_aaa.rs:42-45` only saves:

```rust
state.mutate_config(actor.actor_name(), "aaa.update", "aaa", None, |cfg| {
    cfg.aaa = value.clone();
    Ok(())
})?;
```

`crates/opnrs-web/src/radius_acct.rs:25-36` decides from the applied snapshot:

```rust
fn radius_for_accounting(state: &AppState) -> Option<RadiusConfig> {
    let cfg = state.applied_config();
    ...
    let radius = cfg.aaa.radius?;
    if cfg.aaa.enabled && radius.enabled && radius.accounting_enabled { Some(radius) } else { None }
}
```

`crates/opnrs-web/src/auth.rs:551` authenticates against the saved configuration instead:

```rust
let aaa = state.config_read(|cfg| cfg.aaa.clone());
```

The applied-only rule is documented at `crates/opnrs-web/src/state.rs:68-71` ("Background runtime tasks use this snapshot instead of the live editable configuration") and enforced by `crates/opnrs-web/src/dns_leases_runtime.rs:154-184` (`saved_unapplied_lease_sync_settings_do_not_reload_unbound`).

### Analysis

The login succeeds because authentication reads the saved config. Accounting reads the applied config, which still has no RADIUS section, so it silently does nothing. The failure is deterministic, not a timing issue: waiting longer cannot produce a packet that was never sent. The test predates the applied-snapshot split (script dated 2026-12-17 14:25, `radius_acct.rs` dated 2026-12-18 14:47) and never applies the AAA change.

There is a secondary product inconsistency: the same unapplied AAA edit affects admin authentication immediately but not accounting. That is worth aligning, but the immediate test failure is the missing apply.

### Verdict

(b) outdated test expectation. Related product smell (a) in the auth-versus-accounting config source.

### Minimal fix

Add an apply after the PUT and before the login:

```sh
applied=$(api_csrf POST /api/v1/config/apply '{}')
assert_contains "$applied" '"applied":true' "AAA config applied"
```

Alternative product fix, if immediate effect is intended for admin AAA: make `radius_for_accounting` read `state.config()` like `auth.rs` does (one line in `radius_acct.rs:26`), leaving `radius_for_portal` on the applied snapshot because portal authentication also uses `active_portal_config` from the applied config.

Confidence: 0.7.

---

## 4. test_parity_captiveportal_advanced: portal listener unreachable

### Log evidence

`/tmp/opencode/full-live-results.txt:421-423`:

```
421: PASS: ... portal template sanitization rejected script injection
422: curl: (7) Failed to connect to 10.250.0.1:18188 after 0 ms: Could not connect to server
423: ===== test_parity_dns_feeds
```

The script aborts silently there because `scripts/lab/live/lib.sh:9` sets `set -eu` and the failing command is `page=$(curl ...)` at `test_parity_captiveportal_advanced.sh:264`, with no retry or explicit fail message.

### Test

`scripts/lab/live/test_parity_captiveportal_advanced.sh:101-120` applies the fixture, starts `opnrsd serve`, and waits for the listener:

```sh
apply_fixture parity_captiveportal_advanced.toml "$PASS"
...
"$OPNRSD" serve --root / --no-sandbox --listen "127.0.0.1:$SERVE_PORT" ... &
...
while [ "$i" -lt 100 ]; do
    if nc -z -w 1 10.250.0.1 "$PORTAL_PORT" 2>/dev/null; then portal_listener=1; break; fi
```

Then it saves portal settings through the UI form and applies them (`:216` `api_csrf POST /api/v1/config/apply '{}'`), and later fetches the public page at `:262-264`.

### Product code

`crates/opnrsd/src/main.rs:1352-1447` is the portal listener supervisor. It reads `applied_config()` every 2 seconds and rebinds when the computed address set changes:

```rust
let cfg = portal_state.applied_config();
let enabled = cfg.plugins.enabled.iter().any(|p| p == "captiveportal")
    && cfg.captiveportal.enabled
    && !cfg.captiveportal.interfaces.is_empty();
...
if !same {
    if let Some((_, handles)) = active.take() {
        for handle in handles { handle.abort(); }
    }
    ...
```

On serve startup the applied snapshot is recovered from disk, `crates/opnrs-web/src/state.rs:150-182`:

```rust
// Recover the applied snapshot across restarts. A saved configuration
// that differs from the last successfully applied version must stay
// dirty so background tasks never activate unapplied edits.
...
let (applied_config, initial_dirty) = match existing_snapshot {
    Some(snapshot) => { let dirty = snapshot != saved_config; (snapshot, dirty) }
    None => { ... (saved_config, false) }
```

A CLI `opnrsd apply` did not write that snapshot, so `serve` started with the previous snapshot (or none) while the freshly applied fixture sat in `config.toml`. The API apply at `:216` later swaps the snapshot under the supervisor, which can change the bind set and abort/rebind the listener, leaving a window with no listener. The test's single `nc` check happens before that swap, and the first `curl` after it is not retried.

### Corroboration

`docs/TEST_REPORT_2026-12-20.md:117` lists "curl could not connect to 10.250.0.1:18188, portal listener did not start", and issue 4 at `docs/TEST_REPORT_2026-12-20.md:282`:

```
| 4 | Apply / serve state | CLI `opnrsd apply` does not update `var/db/opnrs/applied.toml`, so `serve` treats an applied config as unapplied and never starts background features such as the captive portal listener | high | fixed in `crates/opnrsd/src/main.rs`, verification pending |
```

The fix is present in the current `main.rs:739-755`:

```rust
// Keep the applied snapshot used by `serve` background tasks in sync with a
// CLI apply. Without this, a subsequent `serve` would treat the freshly
// applied configuration as unapplied and never activate features such as the
// captive portal listener.
if !args.dry_run && report.applied {
    let snapshot_path = args.common.root.join("var/db/opnrs/applied.toml");
    ...
```

### Verdict

(a) real product bug: CLI apply did not persist the applied snapshot, so the serve process's portal listener lifecycle did not track the applied configuration. The exact last step (listener gone at the first public request) is inferred from the supervisor's abort/rebind behavior; the root cause is documented and fixed in the current tree.

### Minimal fix

Already implemented: write `var/db/opnrs/applied.toml` after a successful CLI apply (`main.rs:743-756`). Verify with a rerun. As test hardening, retry the first public portal request instead of letting `set -e` abort with no diagnostic:

```sh
i=0
while [ $i -lt 20 ]; do
    page=$(curl -sS -m 15 -c "$TMPROOT/click.cookies" "$PORTAL_URL/portal") && break
    sleep 1; i=$((i + 1))
done
[ $i -lt 20 ] || fail "public portal page not reachable on $PORTAL_URL"
```

Confidence: 0.8.
