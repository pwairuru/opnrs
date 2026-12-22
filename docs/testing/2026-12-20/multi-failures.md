# Multi-VM lab failures: root-cause analysis

Repo: `/run/media/wairuru/filos/projects/opnrs`
Context: gateway `opnrs-gw` runs an `opnrsd` built Dec 17 from an older source
snapshot. The tests and fixtures below are the current repo versions.
`docs/TEST_REPORT_2026-12-20.md:91-93` states that the gateway runs the
"installed `opnrsd` (Dec 17 build, since the gateway cannot rebuild from source:
its `/home` has only 92 MB free)".

## Summary

| # | Failure | Most likely cause | Confidence |
|---|---|---|---|
| 1 | relayd table `<opnrs_multiweb_80>` missing | Stale gateway binary (named tables are a later relayd fix) | High (~0.9) |
| 2 | relayd table `<opnrs_rrweb_80>` missing | Stale gateway binary | High (~0.9) |
| 3 | NSD `www.multi.test A` query returns empty | Real current-source bug: umask-dependent parent directory mode blocks `_nsd` from reading the zone file. Stale binary is a secondary possibility. | Medium (~0.7) |
| 4 | `rules[2].interface` rejects empty interface on an rdomain rule | Stale gateway binary (old validator checked interface unconditionally) | High (~0.95) |
| 5 | API session missing `"voucher_present":true` | Stale gateway binary (field added after the Dec 18 review) | High (~0.9) |

None of the five looks like an out-of-date test expectation: in each case the
current repo source produces exactly what the current test asserts, except
failure 3, where the current source can fail through directory permissions.

---

## 1. `test_relayd_live.sh`: missing `table <opnrs_multiweb_80> { 10.20.0.10 }`

### Test and fixture

`scripts/lab/multi/test_relayd_live.sh:31-35`:

```sh
apply_fixture relayd_live.toml
assert_running relayd
assert_contains "$(cat /etc/opnrs/relayd.conf)" 'listen on 192.168.100.144 port 8080' "relayd.conf listens on gateway WAN port 8080"
assert_contains "$(cat /etc/opnrs/relayd.conf)" 'table <opnrs_multiweb_80> { 10.20.0.10 }' "relayd.conf defines DMZ backend load-balancing table"
assert_contains "$(cat /etc/opnrs/relayd.conf)" 'forward to <opnrs_multiweb_80> port 80 mode roundrobin check http "/" code 200' "relayd.conf forwards to DMZ backend with HTTP health check"
```

`scripts/lab/multi/configs/relayd_live.toml:101-110` defines one relay with one
HTTP backend and `check_path = "/"`:

```toml
[[relayd.relays]]
name = "multiweb"
listen_address = "192.168.100.144"
listen_port = 8080
protocol = "http"
check_path = "/"

[[relayd.relays.backends]]
address = "10.20.0.10"
port = 80
```

### Product code

`crates/opnrs-services/src/relayd.rs`:

- `effective_check` turns `check_path = "/"` into `check http "/" code 200`
  (lines 1120-1132).
- `relay_uses_table` returns true for a non-`None` effective check even with a
  single backend (lines 1134-1144):

```rust
fn relay_uses_table(relay: &RelaydRelay) -> bool {
    relay.backends.len() > 1
        || !matches!(effective_check(relay), RelaydCheck::None)
        ...
}
```

- `render_relay_block` emits the forward line using the table name
  `opnrs_<relay>_<port>` (lines 1393-1418):

```rust
if relay_uses_table(relay) {
    let check = render_check_phrase(&effective_check(relay));
    for (port, _backends) in grouped_backends(&relay.backends) {
        let table_name = format!("opnrs_{}_{}", table_component(&relay.name), port);
        let mut line = format!(
            "    {prefix}{with_tls}to <{table_name}> port {port} mode {}",
            render_mode(relay.mode)
        );
```

- `render_relayd_conf` emits the matching table line before the relay blocks
  (lines 1553-1562):

```rust
for (port, addresses) in grouped_backends(&relay.backends) {
    let hosts: Vec<(IpAddr, Option<u16>)> = addresses
        .into_iter()
        .map(|address| (address, retry))
        .collect();
    table_lines.push_str(&render_table_line(
        &format!("opnrs_{}_{}", table_component(&relay.name), port),
        relay.table_disabled,
        &hosts,
    ));
}
```

`render_table_line` (lines 1179-1195) produces exactly
`table <opnrs_multiweb_80> { 10.20.0.10 }\n`.

### Analysis

With current source, `multiweb` has one backend, `mode` defaults to
roundrobin (`crates/opnrs-services/src/relayd.rs:35-50`), `check_path` forces a
table, and the table name is `opnrs_multiweb_80`. Both assertions at test lines
34-35 should pass.

The gateway binary is older. `docs/CODE_REVIEW.md:309-311` records named tables
as a live-validation fix:

> **Relayd named tables**: OpenBSD 8.0 rejects `check http` / multiple direct
> `forward to` targets; remaining valid configs use direct forward only for
> single-backend TCP/no-check, and named tables + protocol blocks for HTTP
> checks/multi-backend.

A binary from before that fix would render a direct
`forward to 10.20.0.10 port 80 ...` and no table, which matches the observed
failure. The test has already passed the `listen on ...` assertion, so the relay
itself rendered.

### Root cause and minimal fix

Root cause: stale-binary artifact. The current test matches current source; the
gateway binary predates named-table rendering.

Minimal fix: rebuild `opnrsd` from current source on the workstation and
install/copy it to the gateway (or point `OPNRSD` at the fresh binary), then
rerun. No test or fixture change is needed.

---

## 2. `test_relayd_algorithms_live.sh`: missing `table <opnrs_rrweb_80> { 10.20.0.10, 10.20.0.11 }`

### Test and generated config

`scripts/lab/multi/test_relayd_algorithms_live.sh:191-201` generates the
`rrweb` relay:

```sh
[[relayd.relays]]
name = "rrweb"
listen_address = "@MULTI_GW@"
listen_port = 18082
protocol = "http"
mode = "roundrobin"
check = { type = "http", path = "/", expect = { code = 200 } }
backends = [
    { address = "10.20.0.10", port = 80 },
    { address = "10.20.0.11", port = 80 },
]
```

Assertions at lines 269-275:

```sh
assert_contains "$conf" 'table <opnrs_rrweb_80> { 10.20.0.10, 10.20.0.11 }' "relayd.conf groups both DMZ backends into one table"
assert_contains "$conf" 'forward to <opnrs_rrweb_80> port 80 mode roundrobin check http "/" code 200' "relayd.conf forwards to DMZ backends with HTTP health check"
assert_contains "$conf" 'forward to <opnrs_hashweb_80> port 80 mode hash 0x000102030405060708090a0b0c0d0e0f check tcp' "relayd.conf renders hash mode"
assert_contains "$conf" 'forward to <opnrs_lbweb_80> port 80 mode loadbalance "sessid"' "relayd.conf renders loadbalance mode"
assert_contains "$conf" 'forward to <opnrs_srcweb_80> port 80 mode source-hash "client-source"' "relayd.conf renders source-hash mode"
assert_contains "$conf" 'forward to <opnrs_randweb_80> port 80 mode random' "relayd.conf renders random mode"
```

### Product code

Same relayd renderer. `grouped_backends`
(`crates/opnrs-services/src/relayd.rs:1146-1155`) groups the two backends by port
80 while preserving address order, so the table is
`table <opnrs_rrweb_80> { 10.20.0.10, 10.20.0.11 }`. The forward line comes from
lines 1396-1406 and renders
`forward to <opnrs_rrweb_80> port 80 mode roundrobin check http "/" code 200`.
`render_mode_key` (lines 1208-1214) leaves `0x...` keys unquoted and quotes
`sessid`/`client-source`, matching the other assertions.

### Analysis

All six assertions are consistent with current source. The gateway binary is
older; as in failure 1, a pre-named-table binary would emit direct forwards or
different table names. The test reached line 270 after a successful apply and
`assert_running relayd`, so this is about rendered content, not service startup.

### Root cause and minimal fix

Root cause: stale-binary artifact, same as failure 1.

Minimal fix: reinstall a current `opnrsd` on the gateway and rerun. No test
change.

---

## 3. `test_dns_live.sh`: NSD authoritative A query from client returns empty

### Test and fixture

`scripts/lab/multi/test_dns_live.sh:38-42` checks the files as root:

```sh
assert_contains "$(cat /var/nsd/opnrs/nsd.conf)" 'ip-address: 10.20.0.1' "NSD config listens on gateway DMZ address"
zone_file=/var/nsd/opnrs/zones/multi.test.zone
[ -f "$zone_file" ] || fail "NSD zone file not rendered at $zone_file"
assert_contains "$(cat "$zone_file")" 'www IN A 10.10.0.1' "NSD zone file has www A record"
assert_contains "$(cat "$zone_file")" 'v6 IN AAAA fd10:10::1' "NSD zone file has v6 AAAA record"
```

Then lines 78-89 query NSD from the client:

```sh
dig @10.20.0.1 +short +time=2 +tries=1 www.multi.test A 2>&1 || true
...
assert_eq "$nsd_www" "10.10.0.1" "client resolved NSD authoritative A record from 10.20.0.1"
```

`scripts/lab/multi/configs/dns_live.toml:190-212` enables NSD on
`10.20.0.1:53` with zone `multi.test` and `www A 10.10.0.1`.

### Product code

- `crates/opnrs-services/src/nsd.rs:254-291` renders `nsd.conf` with
  `username: "_nsd"` (line 258), `chroot: ""` (line 259) and
  `zonesdir: "/var/nsd/opnrs/zones"` (line 264).
- `crates/opnrs-services/src/nsd.rs:376-407` renders the zone file.
- `crates/opnrs-plugins/src/extra.rs:261-290` writes artifacts to
  `var/nsd/opnrs/nsd.conf` and `var/nsd/opnrs/zones/<zone>.zone`, runs
  `nsd-checkconf`/`nsd-checkzone`, and reloads with
  `CommandSpec::new("rcctl").args(["restart", "nsd"])`.
- `crates/opnrs-plugins/src/extra.rs:293-299` declares the service as
  `ServiceSpec::new("nsd", &["-c", "/var/nsd/opnrs/nsd.conf"])`.

### Analysis

The rendering and service wiring are correct in current source. The failure is
that the query got no answer while all file assertions passed. The most likely
cause is that `nsd` could not read the zone file after dropping to `_nsd`:

1. `crates/opnrs-core/src/fs.rs:21-33` creates parent directories with plain
   `fs::create_dir_all(dir)` and only sets an exact mode on the file:

```rust
let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
if let Some(dir) = parent {
    fs::create_dir_all(dir)?;
}
```

   Directory modes therefore follow the process umask.

2. `scripts/lab/live/lib.sh:25` (sourced by `scripts/lab/multi/lib.sh:38`)
   sets `umask 077` for the live suites. Under that umask,
   `/var/nsd/opnrs` and `/var/nsd/opnrs/zones` are created as `0700 root`, so
   `_nsd` cannot traverse them even though the files inside are `0644`.

3. `docs/OPERATIONS.md:20` states the NSD files "must be readable by `_nsd`,
   not secrets". `docs/CODE_REVIEW.md:294-297` records the same failure class
   for an earlier layout:

> **NSD zone access under private `/etc/opnrs` (high)**: `nsd` drops to `_nsd`
> and could not traverse 0700 `/etc/opnrs/nsd/zones`, yielding "Zone is
> configured but not loaded". NSD config and zones now render under
> `/var/nsd/opnrs/` (world-readable, no secrets) ...

Moving the files to `/var/nsd/opnrs` fixed the file mode, but not the
umask-dependent directory mode. A `0700` directory reproduces exactly this
symptom: `nsd` stays running (so `assert_running nsd` passes), root can read the
files (so the file assertions pass), and `dig` gets SERVFAIL/empty for the zone.

The Dec 17 binary may also be stale, but rebuilding alone will not fix this
directory mode if the directories are recreated under `umask 077`.

Secondary possibility: the old binary's NSD service or reload wiring differs
from current `extra.rs:288-295`. That cannot be distinguished from the
permission bug without the gateway's `ls -ld` output, but the permission bug is
present in the current source and is sufficient to explain the failure.

### Root cause and minimal fix

Most likely root cause: real product bug in current source (directory mode of
NSD artifacts is inherited from umask).

Minimal fix, in order of preference:

1. Give artifacts an explicit directory mode, or add a public-directory
   variant of `atomic_write` that creates parent directories with `0755`, and
   use it for the NSD artifacts in `crates/opnrs-plugins/src/extra.rs`. Keep
   `/etc/opnrs` private (`0700`) for secret-bearing artifacts.
2. Truly minimal patch: before `rcctl restart nsd`, add a reload step
   `CommandSpec::new("chmod").args(["0755", "@ROOT@/var/nsd/opnrs", "@ROOT@/var/nsd/opnrs/zones"])`
   (reload specs are root-resolved in `crates/opnrs-apply/src/engine.rs:664-665`).
3. Add a regression test that runs apply with umask `077` for an NSD fixture
   and asserts both directory modes are `0755` and that a non-root user can read
   the zone file.

Diagnostic to confirm on the lab: `ls -ld /var/nsd/opnrs /var/nsd/opnrs/zones`
and `doas -u _nsd cat /var/nsd/opnrs/zones/multi.test.zone`. A permission
denied confirms this cause.

---

## 4. `test_rdomain_live.sh`: apply rejects `firewall.rules[2].interface [invalid_interface]: invalid interface name ''`

### Test and fixture

`scripts/lab/multi/test_rdomain_live.sh:26-27` seeds rdomain 1 and applies
`rdomain_live.toml`.

`scripts/lab/multi/configs/rdomain_live.toml:32-60` has two rules that set
`rdomain = 1` and deliberately omit `interface`:

```toml
[[firewall.rules]]
id = "transit-rdomain-in"
enabled = true
action = "pass"
direction = "in"
rdomain = 1
family = "any"
...
```

(the same shape for `transit-rdomain-out`). These are rules index 2 and 3, which
matches the reported `rules[2]` and `rules[3]`.

### Product code

`crates/opnrs-pf/src/validate.rs:1028-1044`:

```rust
match (rule.rdomain, rule.interface.is_empty()) {
    (Some(_), false) => report.error(
        format!("{base}.rdomain"),
        "conflicting_interface_rdomain",
        "a rule cannot specify both interface and rdomain; use `on rdomain N` without an interface",
    ),
    (None, _) => {
        if !is_valid_interface_name(&rule.interface) {
            report.error(
                format!("{base}.interface"),
                "invalid_interface",
                format!("invalid interface name `{}`", rule.interface),
            );
        }
    }
    (Some(_), true) => {}
}
```

`crates/opnrs-pf/src/model.rs:843-849` documents that `interface` "May be empty
only when `rdomain` is set", and `crates/opnrs-pf/src/render.rs:770-776` renders
`on rdomain N` instead of `on <if>` in that case. The regression test
`crates/opnrs-pf/tests/rule_validation.rs:896-951` explicitly asserts that an
empty interface with `rdomain = Some(3)` is valid and that empty without
rdomain is invalid.

### Analysis

The committed baseline at `HEAD` (Dec 15) contains the old unconditional check:

```rust
if !is_valid_interface_name(&rule.interface) {
    report.error(
        format!("{base}.interface"),
        "invalid_interface",
        format!("invalid interface name `{}`", rule.interface),
    );
}
```

(`git show HEAD:crates/opnrs-pf/src/validate.rs`, function `validate_rules`).
An older binary built from that logic ignores the rdomain exemption and
produces exactly the reported message for rules 2 and 3. If the old binary
also ignored the unknown `rdomain` field during deserialization, the field
would be `None`, and the same unconditional check fires. The gateway binary is
from Dec 17, the baseline is Dec 15, and the rdomain exemption is in the
uncommitted working tree, so this is consistent.

No current source path produces this error for these rules.

### Root cause and minimal fix

Root cause: stale-binary artifact.

Minimal fix: rebuild and reinstall `opnrsd` on the gateway, then rerun. No test
or fixture change.

---

## 5. `test_captiveportal_client_live.sh`: missing `"voucher_present":true`

### Test and fixture

`scripts/lab/multi/test_captiveportal_client_live.sh:212-231` performs voucher
login and then reads the admin API:

```sh
authed=$(curl ... --data-urlencode "method=voucher" --data-urlencode "voucher=MULTI2026" ...)
...
assert_contains "$voucher_out" 'VOUCHER_AUTH_OK' "client voucher authentication succeeded"
assert_table_has_client "client added to pf table opnrs_cp_authed after voucher auth"
check_peer_allowed "client allowed to reach peer 10.30.0.2:8080 after voucher auth"
sessions=$(curl -sS -m 10 -b "$STATE_DIR/cp-cookies" "http://127.0.0.1:$API_PORT/api/v1/captiveportal/sessions")
assert_contains "$sessions" '"voucher_present":true' "API portal session records voucher use"
```

`scripts/lab/multi/configs/captiveportal_client_live.toml:143-148` defines
voucher `MULTI2026` with `max_clients = 2`.

### Product code

- `crates/opnrs-web/src/ui/portal.rs:315-330` returns
  `MethodOutcome::Authorized { voucher: Some(v.code.clone()), ... }` for a
  valid voucher.
- `crates/opnrs-web/src/ui/portal.rs:661-686` stores it through
  `authorize_voucher_limited`.
- `crates/opnrs-web/src/portal.rs:14-28` has `voucher: Option<String>` on
  `PortalSession`; `authorize_voucher_limited` (lines 105-139) sets
  `voucher: Some(voucher.to_string())`.
- `crates/opnrs-web/src/api_services_native.rs:364-390` returns
  `"voucher_present": session.voucher.as_deref().is_some_and(|v| !v.is_empty())`.
- `crates/opnrs-web/tests/native_api.rs:962-985` covers exactly this: the raw
  code must not leak and `voucher_present` must be `true`.

### Analysis

Current source records the voucher on the session and exposes only its
presence, so the assertion should pass.

The field is newer than the gateway binary.
`docs/CODE_REVIEW_2026-12-18_THIRD_PASS.md:116-120` (finding M1) says the API
returned `state.portal.list()` with the raw voucher code and recommended a
redacted DTO retaining only voucher presence. The fix is the current
`voucher_present` field. A Dec 17 binary predates it. The old captured run in
`scripts/lab/multi/results/latest.txt:33` shows the older test form failing
against that binary:

```
FAIL: test_captiveportal_client_live: API portal session records voucher code (missing 'MULTI2026' in output)
```

That is consistent with an older session payload, not with the current test
being wrong.

### Root cause and minimal fix

Root cause: stale-binary artifact.

Minimal fix: rebuild and reinstall `opnrsd` on the gateway, then rerun. No test
change.

---

## Cross-cutting note

For failures 1, 2, 4 and 5, the current source and the current tests agree, and
the gateway binary is the odd one out. Rebuilding and reinstalling `opnrsd`
from this checkout is the single fix.

Failure 3 is different: even a fresh binary will recreate
`/var/nsd/opnrs` with the process umask, and the live harness sets `umask 077`.
That directory needs an explicit public mode for `_nsd` before the DNS test can
pass reliably.
