# Triage A: three live-suite failures

Read-only triage of the OPNrs tree at `/run/media/wairuru/filos/projects/opnrs`.
Sources used:

- Full run log: `/tmp/opencode/full-live-results.txt` (Dec 20 2026, 53 passed, 15 failed).
- Older result artifact: `scripts/lab/live/results/latest.txt` (Dec 17 build). All three tests below passed on that run (DDNS lines 50-56, DNS feeds lines 333-342, GeoIP lines 360-382).
- Prior triage notes: `docs/TEST_REPORT_2026-12-20.md` section 4.
- Security review that motivated the current URL hardening: `docs/CODE_REVIEW_2026-12-18.md`.

Cross-cutting observation: all three tests passed on the Dec 17 build and fail after the URL/HTTP hardening and message changes that followed the Dec 18 review. The tests still encode the older behavior.

## 1. test_ddns

Log line 72:

```
FAIL: test_ddns: DDNS update reported ok (missing '"ok":true' in output)
```

### What the test does

- `scripts/lab/live/test_ddns.sh:14` creates `vether0`.
- `:16` applies `ddns_http.toml`, `:17-19` starts `opnrsd serve --no-sandbox` with no private-HTTP opt-in.
- `:27` starts a mock endpoint with `nc -l 18090`.
- `:30-32` posts `{"address":"192.0.2.77"}` to `/api/v1/ddns/update` and asserts `'"ok":true'`.
- The fixture URL is loopback: `scripts/lab/live/configs/ddns_http.toml:61`

```toml
update_url = "http://127.0.0.1:18090/update?host={hostname}&ip={address}"
```

The generator has the same value at `scripts/lab/live/gen_fixtures.py:484`.

### What the product does

- `crates/opnrs-web/src/ddns_runtime.rs:247` sets the policy for API-triggered updates:

```rust
let allow_private = state.private_http_allowed();
```

- `:254-256` passes that flag into the blocking update, and `:122-133` puts it on `HttpRequest { ..., allow_private }`.
- `crates/opnrs-web/src/state.rs:257` defaults it to `false`. `:822-831` is the only switch:

```rust
/// Testing-only opt-in allowing HTTP clients to reach loopback/private
/// mock servers. Never called by production request paths.
```

- `crates/opnrs-runtime/src/net.rs:148-155` rejects the target before connecting:

```rust
if !allow_private {
    if let Some(addr) = addrs.iter().find(|addr| is_disallowed_ip(addr.ip())) {
        return Err(RuntimeError::invalid(format!(
            "refusing to connect to disallowed address {}",
            addr.ip()
        )));
    }
}
```

`127.0.0.1` is loopback, so `is_ipv4_disallowed` (`net.rs:45-55`) returns true.

- `crates/opnrs-web/src/api_services_native.rs:231-232` turns the per-service result into the API reply:

```rust
let ok = results.iter().all(|r| r["ok"] == true);
Ok(ok_json(json!({ "ok": ok, "results": results })))
```

The update fails, so `ok` is `false` and the assertion at test line 32 fails.

- The intended policy is also asserted by the Rust unit test at `crates/opnrs-web/src/ddns_runtime.rs:352-363`:

```rust
// Production policy rejects loopback targets unless explicitly opted in.
...
let err = update_service(&blocked, "192.0.2.5".parse().unwrap()).unwrap_err();
assert!(err.contains("disallowed address"), "{err}");
```

Secondary inconsistency (not the primary failure): `crates/opnrs-services/src/ddns.rs:320-334` validates the update URL for syntax only, so the fixture applies cleanly even though the runtime will always refuse that target.

### Classification

Category (b), outdated test expectation. Category (c) explains why the test uses a private URL (the lab has no public DDNS endpoint), but the product behavior is deliberate and unit-tested, so this is not (a) and not (d).

### Minimal fix

Keep the success-path coverage by using a locally routed address that the guard treats as public. `net.rs:45-55` does not classify 192.0.2.0/24 (TEST-NET-1) as disallowed, and a local alias routes it back to the VM:

```sh
# in test_ddns.sh, after create_vether vether0
ifconfig vether0 inet 192.0.2.10/32 alias
```

Then change the fixture and generator from `127.0.0.1` to `192.0.2.10` (`gen_fixtures.py:484`, `configs/ddns_http.toml:61`, and `configs-192.168.100.144/ddns_http.toml`). The `nc -l 18090` mock binds wildcard, so it already accepts the alias.

Alternatives:

- If private DDNS targets are a real deployment requirement, add an explicit config opt-in, default false, and wire it into both `update_all` and config validation. This reopens the SSRF class the Dec 18 review asked to close, so it needs documentation.
- If the success path is not needed in the live suite, change the test to assert `"ok":false` and that the mock received no request. This loses the update-success coverage.

## 2. test_parity_dns_feeds

Log line 428:

```
FAIL: test_parity_dns_feeds: create subscription Adblock Feed failed: {"error":{"code":"validation_failed","details":{"issues":[{"code":"invalid_url","message":"subscription URL must be an http:// or https:// URL with a public host","path":"dns.subscriptions[0].url","severity":"error"}]},"message":"configuration validation failed"}}
```

### What the test does

- `scripts/lab/live/test_parity_dns_feeds.sh:44-74` runs a local Perl feed server bound to `127.0.0.1:18190`.
- `:76` waits for that port, `:78` applies the fixture.
- `:117-131` creates three subscriptions with `http://127.0.0.1:$FEED_PORT/...` and then syncs them.
- The fixture `scripts/lab/live/configs/parity_dns_feeds.toml` has no subscriptions; they are added through the API.

### What the product does

- `crates/opnrs-web/src/api_dns_feeds.rs:92-101` pushes the entry and calls `mutate_config`, which runs config validation. The 422 in the log comes from there.
- `crates/opnrs-services/src/dns.rs:522-528` rejects the URL:

```rust
if !valid_subscription_url(&subscription.url) {
    report.error(
        format!("{base}.url"),
        "invalid_url",
        "subscription URL must be an http:// or https:// URL with a public host",
    );
}
```

- `dns.rs:262-305` is the check. For a literal IPv4 host, `:290-292`:

```rust
if let Ok(v4) = host.parse::<Ipv4Addr>() {
    return !disallowed_subscription_ip(IpAddr::V4(v4));
}
```

- `dns.rs:222-234` marks loopback as disallowed (`v4.is_loopback()`).
- Even if the URL were accepted, the fetch would still be blocked: `crates/opnrs-web/src/dns_feed_runtime.rs:42-57` calls `fetch_feed_domains_for(url, format, false)` and sets `request.allow_private = allow_private`, again hitting `net.rs:148-155`.
- This is intended and covered by Rust tests: `crates/opnrs-web/tests/dns_feeds.rs:26-35` asserts that `http://127.0.0.1/feed.txt`, `localhost`, `10.0.0.5`, `169.254.169.254` and `[::1]` are all rejected, and `:318-335` asserts the same for the UI form. `docs/PARITY.md:35` says "validation rejects unsafe URLs".
- The hardening responds to `docs/CODE_REVIEW_2026-12-18.md:272` and `:287`, which flagged SSRF in subscription URLs and in the runtime HTTP client.

### Classification

Category (b), outdated test expectation, again with (c) as the reason the test uses loopback. It is not (a), because rejection is the documented, unit-tested behavior, and not (d).

### Minimal fix

Use a locally routed TEST-NET address so validation and the fetch guard both pass while traffic stays local:

```sh
# in test_parity_dns_feeds.sh
create_vether vether0
ifconfig vether0 inet 192.0.2.10/32 alias
```

Then bind the Perl server to `192.0.2.10` (`LocalAddr=>"192.0.2.10"` at test line 47), use `http://192.0.2.10:$FEED_PORT/...` in the `for spec` loop at `:117-120`, and replace the `wait_tcp_loopback` check at `:76` with a loop that probes `192.0.2.10`. `valid_subscription_url` (`dns.rs:290-292`) and `net.rs:45-55` both allow 192.0.2.0/24.

Alternative if the team prefers not to add an alias: change the test to assert the 422 for a loopback subscription and keep the NXDOMAIN checks by writing the blocklist directly. That drops feed sync coverage.

## 3. test_parity_geoip

Log line 450:

```
FAIL: test_parity_geoip: missing GeoIP CSV rejected with clear render error (missing 'cannot read GeoIP blocks' in output)
```

### What the test does

`scripts/lab/live/test_parity_geoip.sh:133-140` installs the fixture in a temp root, points `blocks_path` at a missing file, runs `opnrsd render`, requires it to fail, and then asserts the log text:

```sh
assert_contains "$(cat "$LOG_DIR/geoip-missing.log")" 'cannot read GeoIP blocks' "missing GeoIP CSV rejected with clear render error"
```

### What the product does

- `crates/opnrs-plugins/src/parity.rs:253-254` loads the CSVs during render:

```rust
let all =
    opnrs_services::geoip::load_country_networks(&config.geoip).map_err(Error::Config)?;
```

- `crates/opnrs-services/src/geoip.rs:240` reads the blocks path.
- `geoip.rs:186-217` distinguishes open failures from read failures. A missing file fails at open, `:192-194`:

```rust
let file = options.open(path).map_err(|e| {
    format!("cannot open GeoIP {kind} {path} as a regular non-symlink file: {e}")
})?;
```

The string `cannot read GeoIP {kind} {path}` only exists at `:210`, for a failure of `read_to_string` after a successful open.

So a missing CSV produces `cannot open GeoIP blocks ...: No such file or directory`, and the render does fail as the test intends. Only the expected substring is wrong. This is the same class as the prior note in `docs/TEST_REPORT_2026-12-20.md:119` ("missing-CSV error text changed | test expectation").

### Classification

Category (b), outdated test expectation. The product behavior is correct (clean render failure, no artifacts), and there is no product bug here.

### Minimal fix

Change `test_parity_geoip.sh:140` to match the open error:

```sh
assert_contains "$(cat "$LOG_DIR/geoip-missing.log")" 'cannot open GeoIP blocks' "missing GeoIP CSV rejected with clear render error"
```

Or make it tolerant of both wordings with `grep -Eq 'cannot (open|read) GeoIP blocks'`.

Optional product-side alternative: change `geoip.rs:193` to say `cannot read GeoIP blocks ...`. That would satisfy the old test but conflates open and read errors, so the test change is better.

## Summary

| Failure | Classification | Minimal fix | Confidence |
|---|---|---|---|
| `test_ddns` | (b), with (c) context | Point the mock at a locally routed TEST-NET address (192.0.2.10) on `vether0`, or assert the deliberate refusal | High on cause (SSRF guard), medium on b vs c label, high that it is not a product bug |
| `test_parity_dns_feeds` | (b), with (c) context | Same TEST-NET alias and URL change; the product rejects loopback at validation and at fetch by design | High |
| `test_parity_geoip` | (b) | Expect `cannot open GeoIP blocks` instead of `cannot read GeoIP blocks` | High |
