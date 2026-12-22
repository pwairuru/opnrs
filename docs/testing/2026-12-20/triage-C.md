# Triage: three live-suite failures (2026-12-20)

Repo: `/run/media/wairuru/filos/projects/opnrs`
Log: `/tmp/opencode/full-live-results.txt`
Read-only triage; no files in the repo were modified.

| # | Test | Log lines | Category | Confidence |
|---|---|---|---|---|
| 1 | `test_pf` | 538-541 | (d) timing/flake, likely with stale VM state (c) | Medium (~0.55) |
| 2 | `test_parity_squid` | 471-474 | (b) outdated test expectation | High (~0.9) |
| 3 | `test_parity_packages` | 469-470 | (c) environment limitation | High (~0.95) |

---

## 1. `test_pf`: default-deny missing from the kernel filter anchor

### Evidence

Log (`/tmp/opencode/full-live-results.txt:538-541`):

```
===== test_pf
[test_pf] opnrsd apply (pf_allow.toml) succeeded
PASS: test_pf: PF kernel filter anchor contains live-allow rule
FAIL: test_pf: PF filter anchor has implicit default-deny (missing 'block drop log quick all label "opnrs-default-deny"' in output)
```

Test (`scripts/lab/live/test_pf.sh:9-12`):

```sh
apply_fixture pf_allow.toml
rules=$(pfctl -a opnrs-filter -sr 2>&1)
assert_contains "$rules" 'label "live-allow"' "PF kernel filter anchor contains live-allow rule"
assert_contains "$rules" 'block drop log quick all label "opnrs-default-deny"' "PF filter anchor has implicit default-deny"
```

`assert_contains` is an exact fixed-string grep (`scripts/lab/live/lib.sh:387-394`), and `fail` exits the script (`lib.sh:42`), so the later SSH/deny checks never ran.

### What the product code does

The filter anchor artifact is built with `render_filter_anchor_at_with_context` and written to `/etc/opnrs/pf/opnrs-filter.anchor` (`crates/opnrs-plugins/src/lib.rs:767-790`). That renderer always appends the line (`crates/opnrs-pf/src/render.rs:485-493`, called at `render.rs:533`):

```rust
fn append_default_deny(cfg: &FirewallConfig, out: &mut String) {
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if cfg.rules.iter().any(|rule| rule.enabled) {
        out.push('\n');
    }
    out.push_str(DEFAULT_DENY_LINE);
}
```

This path is covered by unit tests: `crates/opnrs-pf/tests/native_parity.rs:575-623` asserts the exact anchor text ending in the rule, and `crates/opnrs-plugins/tests/plugin_registry.rs:404-409` asserts the artifact ends with it. `crates/opnrsd/tests/cli.rs:147-148` asserts the same on a rendered CLI output.

`pfctl -sr` prints a loaded rule in exactly this form when it is present. In OpenBSD `sbin/pfctl/pfctl_parser.c`, `print_rule` emits `block`, ` drop`, ` log`, ` quick`, then `print_fromto` (which prints ` all` for an any-to-any rule), then `label "..."`. So the needle matches the canonical output; the failure means the rule was genuinely not in the kernel anchor at read time.

### Analysis

- The same test passed on 2026-12-17 (`scripts/lab/live/results/latest.txt:521-529`, "PASS: test_pf: PF filter anchor has implicit default-deny", suite summary `passed=57 failed=0`).
- Current source cannot produce a filter anchor without the line: the only writer of `opnrs-filter.anchor` from the config (`opnrs-plugins/src/lib.rs:780-790`) uses the renderer that appends it unconditionally.
- The only runtime rewriter of the anchor is the schedule/multi-WAN runtime (`crates/opnrs-web/src/scheduler.rs:103-137`), which also renders through `render_filter_anchor_at_with_context` (`scheduler.rs:69,93`) and therefore also appends the line.
- The live-allow rule was present, so the anchor was populated by this apply. That leaves stale/racing state outside the current source (e.g. an older running daemon rewriting the anchor, or a leftover anchor loaded by another process) rather than a reproducible code defect.

I could not prove the exact mechanism from the log excerpt. If a rerun alone passes, it is a flake; if it reproduces, compare `cat /etc/opnrs/pf/opnrs-filter.anchor` with `pfctl -a opnrs-filter -sr`.

### Minimal fix

No product change. Make the test self-contained and diagnostic:

1. In `test_pf.sh`, before reading the kernel anchor, reload the just-rendered file:
   `pfctl -a opnrs-filter -f /etc/opnrs/pf/opnrs-filter.anchor`
2. Assert the file first, then the kernel:
   `assert_contains "$(cat /etc/opnrs/pf/opnrs-filter.anchor)" 'block drop log quick all label "opnrs-default-deny"' ...`
3. On failure, dump both the file and `pfctl -a opnrs-filter -sr` (the current test prints only the missing needle).
4. Restart `opnrsd` from the same binary that the suite uses before the run, so a stale daemon cannot rewrite the anchor mid-test.

---

## 2. `test_parity_squid`: missing `http_port 18128`

### Evidence

Log (`/tmp/opencode/full-live-results.txt:471-474`):

```
===== test_parity_squid
[test_parity_squid] squid package already installed; validating existing plugin state only
PASS: test_parity_squid: squid configuration applied
FAIL: test_parity_squid: squid.conf has configured listen port (missing 'http_port 18128' in output)
```

Test (`scripts/lab/live/test_parity_squid.sh:10,138-139`):

```sh
PROXY_PORT=18128
...
conf=$(cat /etc/opnrs/squid.conf)
assert_contains "$conf" "http_port $PROXY_PORT" "squid.conf has configured listen port"
```

Fixture (`scripts/lab/live/configs/parity_squid.toml:83-87`) sets `listen_port = 18128` but no `listen_address`.

### What the product code does

`SquidConfig::listen_address` defaults to loopback (`crates/opnrs-services/src/squid.rs:19-21,40-43,59-64`), and the renderer always prints `address:port` (`squid.rs:206-221`):

```rust
let bind_addr = match config.listen_address {
    IpAddr::V4(addr) => addr.to_string(),
    IpAddr::V6(addr) => format!("[{addr}]"),
};
...
} else {
    let _ = writeln!(out, "http_port {bind_addr}:{}", config.listen_port);
}
```

So with this fixture the rendered line is `http_port 127.0.0.1:18128`, which does not contain the substring `http_port 18128`. The unit test for the renderer expects the address form (`crates/opnrs-services/tests/parity_features.rs:27`: `assert!(conf.contains("http_port 127.0.0.1:3128 intercept"));`).

### Analysis

The renderer is behaving as designed; the live test's needle predates the bind-address being included in `http_port`. The test's later checks connect to `127.0.0.1:$PROXY_PORT` (`test_parity_squid.sh:150`), which matches the loopback bind, so the fixture and the product are consistent with each other.

### Minimal fix

Change `test_parity_squid.sh:139` to assert the full rendered line:

```sh
assert_contains "$conf" "http_port 127.0.0.1:$PROXY_PORT" "squid.conf has configured listen port"
```

Optionally add `listen_address = "192.168.100.140"` to the fixture if the intent is a LAN-reachable proxy, but then the needle must use that address too.

---

## 3. `test_parity_packages`: all catalog packages already installed

### Evidence

Log (`/tmp/opencode/full-live-results.txt:469-470`):

```
===== test_parity_packages
FAIL: test_parity_packages: all catalog packages already installed; cannot test non-destructive install/remove lifecycle
```

Test (`scripts/lab/live/test_parity_packages.sh:63-70`):

```sh
TARGET=""
for p in openvpn squid suricata; do
    if ! pkg_info -e "$p-*" >/dev/null 2>&1; then
        TARGET="$p"
        break
    fi
done
[ -n "$TARGET" ] || fail "all catalog packages already installed; cannot test non-destructive install/remove lifecycle"
```

The catalog is exactly those three packages (`crates/opnrs-services/src/packages.rs:25-49`). The same run shows all three already installed: openvpn at log line 452, squid at 472, suricata at 476.

### Analysis

This is not a product defect. The package manager reports installed state correctly (`crates/opnrs-web/src/packages.rs:250-274`, `package_installed` at 138-148), and the test aborts before it reaches any API, UI, firmware or lifecycle code. The VM simply has all three optional packages preinstalled, so the non-destructive install/remove lifecycle has nothing to operate on. This matches the report's own note (`docs/TEST_REPORT_2026-12-20.md:120`).

### Minimal fix

Do not hard-fail when the catalog is fully installed. Keep the read-only API/UI/firmware checks and skip only the destructive lifecycle, for example:

```sh
LIFECYCLE=1
if [ -z "$TARGET" ]; then
    LIFECYCLE=0
    TARGET=squid   # any installed catalog package for read-only assertions
    log "all catalog packages installed; skipping install/remove lifecycle"
fi
```

Then guard the enable/disable block (`test_parity_packages.sh:136-178`) with `[ "$LIFECYCLE" = 1 ]` and branch the `installed` expectation at lines 107-111 on `$LIFECYCLE`. Alternatively run the suite on a VM where at least one catalog package is absent, but the test should still not fail on a fully provisioned firewall.

---

## Summary

1. **`test_pf`**: no evidence of a current-source product bug or outdated assertion; the renderer and unit tests guarantee the line in the anchor file, and the same live test passed on 2026-12-17. Most likely stale/racing anchor state on the VM. Category (d), with (c) stale-daemon state as the likely contributor. Confidence Medium.
2. **`test_parity_squid`**: outdated expectation. The product renders `http_port 127.0.0.1:18128`; the test greps for `http_port 18128`. Category (b). Confidence High.
3. **`test_parity_packages`**: environment limitation. All three catalog packages are preinstalled, so the non-destructive lifecycle cannot run. Category (c). Confidence High.
