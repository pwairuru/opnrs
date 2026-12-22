# Triage B: three live-suite failures

Source log: `/tmp/opencode/full-live-results.txt` (full OpenBSD live suite).
Repo: `/run/media/wairuru/filos/projects/opnrs`.

Run context: `test_service_control` logs `2026-12-20T02:49:36Z` for its `opnrsd init`
(log lines 659-663), and `test_schedule` runs immediately before it in suite order
(log lines 655-657), so the suite ran around 02:49 local time. That matters for the
schedule test.

Summary:

| Test | Verdict | Confidence |
|---|---|---|
| `test_ha_sync` | Outdated test expectation, plus environment limitation (no HTTPS peer in the lab script) | High, ~0.9 |
| `test_service_control` | Outdated test expectation (targets an unmanaged service) | Medium-high, ~0.8 |
| `test_schedule` | Outdated test expectation, time-of-day dependent | High, ~0.95 |

## 1. `test_ha_sync`

Failure: `FAIL: test_ha_sync: HA config_sync saved via API (missing '"enabled":true' in output)`
(log line 181). Only the preceding apply line is in the log: `[test_ha_sync] opnrsd apply (ha_sync.toml) succeeded`.

### What the test does

`scripts/lab/live/test_ha_sync.sh`:

- Line 16 applies `configs/ha_sync.toml`. That fixture is 47 lines and has no `[ha]`
  section at all, so the applied HA config is `HaConfig::default()` with
  `enabled = false` and `config_sync.enabled = false`.
- Lines 17-19 start `opnrsd serve --root / --no-sandbox --listen 127.0.0.1:18096`
  with no TLS flags, so the peer is plain HTTP.
- Lines 29-39 GET `/api/v1/ha`, then set:
  `enabled = true`, `config_sync.enabled = true`,
  `config_sync.peer_url = "http://127.0.0.1:18096"`, a peer token, `auto_push = false`.
- Lines 40-42 PUT the document back and assert the response contains `"enabled":true`.

### What the product does

`crates/opnrs-services/src/ha.rs:278-297` validates config sync when enabled and
deliberately rejects a non-TLS peer:

```rust
if self.config_sync.enabled {
    if !valid_url_http(&self.config_sync.peer_url) {
        // invalid_url
    } else if !self.config_sync.peer_url.trim().to_ascii_lowercase().starts_with("https://") {
        report.error(
            "config_sync.peer_url",
            "https_required",
            "config sync peer URL must use https:// when enabled",
        );
    }
```

`crates/opnrs-web/src/state.rs:629-631` validates the candidate on every mutation:

```rust
let report = self.registry.validate_config(&candidate);
if !report.is_valid() {
    let err = ApiError::validation(&report);
```

`crates/opnrs-web/src/api_native.rs:143-148` only returns the HA config when the mutation
succeeded; on validation failure the response is the error envelope from
`crates/opnrs-web/src/error.rs:72-80` (`422 validation_failed` with `details.issues`), which
contains no `"enabled":true`.

This is not accidental. `crates/opnrs-web/tests/native_api.rs:113-131` asserts that a PUT with
`peer_url = "http://127.0.0.1:1/"` is rejected with `UNPROCESSABLE_ENTITY`.

There is a second test-design problem behind the first: even if the PUT succeeded, the test
immediately calls `/api/v1/ha/sync-now` at lines 45-48 and expects `"ok":true`. `PUT /api/v1/ha`
only saves (`mutate_config`), and `push_config_to_peer` reads `state.applied_config()`
(`crates/opnrs-web/src/ha_runtime.rs:24-32`), so the saved settings would not be used. The
unit test `saved_unapplied_ha_sync_settings_do_not_push`
(`crates/opnrs-web/src/ha_runtime.rs:153-182`) pins that behavior. `push_config_to_peer` also
rejects a non-HTTPS URL at lines 36-43.

### Verdict

(b) Outdated test expectation, with (c) environment limitation: the lab script uses a plain
HTTP peer and never applies the saved HA settings, while the product requires HTTPS and uses
the applied snapshot.

### Minimal fix

Short term, make the test match the documented behavior:

- Change lines 33-42 to a negative check: PUT the HTTP peer URL and assert
  `422` / `"https_required"`, then drop the sync-now round trip, or
- Keep the round trip by running the peer with `--tls-cert`/`--tls-key`, pointing
  `SSL_CERT_FILE` at the test CA (`crates/opnrs-runtime/src/http.rs:967-978`), using
  `https://127.0.0.1:18096`, and calling `POST /api/v1/config/apply` after the PUT so
  `sync-now` sees the applied settings.

Also update `scripts/lab/live/README.md:196` and `docs/PHYSICAL_TESTS.md`, which describe
"HA config sync over HTTP".

## 2. `test_service_control`

Failure: `FAIL: test_service_control: API service restart response (missing '"service":"pflogd"' in output)`
(log line 663). The log only shows init/serve startup, not the HTTP response.

### What the test does

`scripts/lab/live/test_service_control.sh:26-29`:

```sh
restart=$(curl -sS -m 15 -b "$TMPROOT/cookies" -H "X-CSRF-Token: $csrf" -X POST \
    http://127.0.0.1:18095/api/v1/services/pflogd/restart)
assert_contains "$restart" '"service":"pflogd"' "API service restart response"
assert_contains "$restart" '"action":"restart"' "API service restart action"
```

### What the product does

`crates/opnrs-web/src/services_runtime.rs:211-231` builds the managed-service list and
rejects anything not in it:

```rust
let managed = managed_services(&state.registry, &state.config()).map_err(...)?;
if !managed.iter().any(|svc| svc.name == name) {
    ...
    return Err(ApiError::forbidden(
        "service is not managed by an active plugin",
    ));
}
```

`managed_services` (`crates/opnrs-apply/src/runtime.rs:107-123`) contains `pf` when the
firewall plugin is active plus whatever active plugins return from `services(config)`.
The string `pflogd` appears nowhere in `crates/opnrs-web`, `crates/opnrs-apply` or
`crates/opnrs-plugins` source (only docs and a command unit test), and `FirewallPlugin` has
no `services` implementation, so `pflogd` is not managed. The temp-root config from
`opnrsd init` does not enable any plugin that would contribute it.

The documented contract agrees: `docs/API.md:374` says the endpoint runs `rcctl start <name>`
"for a service managed by an active plugin".

So the restart request returns `403 forbidden` with an error body, and neither
`"service":"pflogd"` nor `"action":"restart"` is present.

Secondary inconsistency worth noting: `crates/opnrs-web/templates/status_services.html:41-54`
renders Start/Stop/Restart buttons for every row, including `managed:false` system services,
which the API will reject. That is a UI defect, but it is not needed to explain this failure.

### Verdict

(b) Outdated test expectation. The product policy is explicit and documented; the test
targets a service the API intentionally refuses to control. Confidence is slightly lower
than the other two only because the response body is not in the captured log, but the
managed check is the only gate before the command runs.

### Minimal fix

Retarget the restart assertion to a managed service, `pf` being the reliable one because the
firewall plugin is active in the default config:

```sh
restart=$(curl ... http://127.0.0.1:18095/api/v1/services/pf/restart)
assert_contains "$restart" '"service":"pf"' "API service restart response"
assert_contains "$restart" '"action":"restart"' "API service restart action"
rcctl check pf ...
```

The list assertions at lines 32-39 can stay: `pflogd` is still an enabled rc.d row and `pf`
is the managed row. If controlling `pflogd` is actually desired, the alternative is a product
change adding `pflogd` to `FirewallPlugin::services` (and updating `docs/API.md`), but that is
a policy change, not a bug fix.

## 3. `test_schedule`

Failure: `FAIL: test_schedule: scheduled rule initially in anchor before scheduler tick (missing 'label "live-scheduled"' in output)`
(log line 657).

### What the test does

`scripts/lab/live/test_schedule.sh:12-15`:

```sh
apply_fixture schedule.toml
# The immediate apply includes all enabled rules (with # schedule annotation).
rules=$(pfctl -a opnrs-filter -sr 2>&1)
assert_contains "$rules" 'label "live-scheduled"' "scheduled rule initially in anchor before scheduler tick"
```

The fixture `configs/schedule.toml:49-55` defines a one-minute window:

```toml
[[firewall.schedules]]
name = "past_window"
days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
start_time = "00:00"
end_time = "00:01"
```

At ~02:49 that schedule is inactive.

### What the product does

`crates/opnrs-plugins/src/lib.rs:755-772` explicitly renders the initial filter anchor
time-filtered during apply:

```rust
let local_now = chrono::Local::now();
...
let minute = local_now.hour() * 60 + local_now.minute();
let filter_body = opnrs_pf::render_filter_anchor_at_with_context(
    &effective_firewall,
    &ctx,
    day,
    minute,
);
```

`crates/opnrs-pf/src/render.rs:468-483` includes a scheduled rule only while its schedule
is active:

```rust
|rule| match &rule.schedule {
    None => true,
    Some(name) => cfg.schedules.iter()
        .find(|schedule| schedule.name == *name)
        .is_some_and(|schedule| schedule.is_active(day, minute_of_day)),
}
```

So the anchor file written by apply at 02:49 omits `live-scheduled`, and the kernel anchor
loaded from it omits it too. The daemon tick
(`crates/opnrs-web/src/scheduler.rs:191-207`, spawned at `crates/opnrsd/src/main.rs:1177-1191`)
then keeps the time-filtered anchor in sync.

This behavior is intentional and was a review fix, not a regression.
`docs/CODE_REVIEW_2026-12-18.md:110` described the old behavior as a bug: "After apply,
inactive scheduled pass rules are active for up to 30 seconds, or indefinitely under CLI
apply or if the scheduler task is not running." Line 116 prescribes: "Render the initial
schedule-filtered anchor during apply".

The test still encodes the old behavior, which also means it only ever passed in the one
minute per day when `past_window` was active. `scripts/lab/live/README.md:192` and
`docs/PHYSICAL_TESTS.md:355` describe the same stale flow and should be updated.

### Verdict

(b) Outdated test expectation, with (d) time-of-day dependence. Not a product bug and not an
environment issue.

### Minimal fix

Deterministic minimal version: after apply, assert the inactive rule is absent and that the
SSH guard and default-deny survived:

```sh
rules=$(pfctl -a opnrs-filter -sr 2>&1)
if printf '%s' "$rules" | grep -qF 'label "live-scheduled"'; then
    fail "inactive scheduled rule present before scheduler tick"
fi
pass "inactive scheduled rule filtered at apply"
```

and drop the 45 s wait plus the `firewall.schedule.reload` audit assertion, or move that
assertion to a unit test.

If the tick must stay covered live, make the window relative to now: copy the fixture to a
temp file, set `start_time` to one minute before now and `end_time` to one or two minutes
after now (guard the midnight edges), apply, assert the rule is present, start serve, wait
for the end time plus one tick (up to ~150 s), then assert removal, the rewritten anchor file
and the audit entry.
