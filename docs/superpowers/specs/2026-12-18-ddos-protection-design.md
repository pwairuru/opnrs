# OpenBSD DDoS protection, state limits and overload tables

Date: 2026-12-18
Status: Approved by direct execution request ("Come back with a working setup" and "Come back when done").

## Intent and why

OPNrs should protect an OpenBSD firewall/router from SYN floods, connection
floods, state-table exhaustion, spoofed rate floods and abusive sources using
native pf(4) features, not only packet filtering rules. OpenBSD 8.0 pf has
DDoS controls that OPNrs did not expose: syncookies, per-rule source and
connection limits, connection-rate limits with overload tables, fragment and
state-table limits, state defaults and fragment reassembly controls.

The goal is a complete, working feature: configuration model, validation,
pf.conf and anchor rendering, REST API, web UI under the Firewall section,
diagnostics/flush ecosystem, unit and integration tests, live OpenBSD
data-plane tests with real TCP connections, and a headless Playwright E2E spec.

## Scope

### Verified OpenBSD 8.0 pf syntax

The implementation only emits directives accepted by `pfctl -nf` on the lab
OpenBSD 8.0 VM:

- `set syncookies never|adaptive|always`
- `set state-defaults pflow, no-sync` (also `sloppy` is valid but not exposed)
- `set reassemble yes|no [no-df]`
- `set limit states N`, `set limit src-nodes N`, `set limit frags N`,
  `set limit tables N`, `set limit table-entries N`, `set limit anchors N`,
  `set limit pktdelay-pkts N`
- Rule state options: `max-src-states N`, `max-src-nodes N`,
  `max-src-conn N`, `max-src-conn-rate C/S`, `source-track rule|global`,
  `overload <table> [flush [global]]`, `no-sync`, `pflow`
- `table <name> persist`
- `block in quick ... from <table>`

Important verified corrections and constraints:

- `set limit src-states N` is rejected by OpenBSD 8.0 pfctl ("unable to set
  limit src-states"). Remove `limit_src_states` from the model, renderer, UI
  and tests; `max-src-states` is the supported per-rule option.
- `overload <table>` requires `max-src-conn` or `max-src-conn-rate` on the same
  rule. It is rejected alone and with only `max-src-states` or `max-src-nodes`.
- `source-track global` is incompatible with `max-src-conn`,
  `max-src-conn-rate` and `max-src-nodes`. It is accepted with
  `max-src-states`.
- FreeBSD/OPNsense `adaptive.start`, `adaptive.end`, `max states` and
  `max-pkt-rate` do not exist in OpenBSD 8.0 pf, so they are not emitted.
  OPNsense-style layout is used instead: global pf protections live in
  Firewall Settings, per-rule controls live in the rule editor, and live
  overload/blocked-source management gets a dedicated Firewall DDoS
  Protection page plus table flush API.

### Model changes (`opnrs-pf`)

New public types exported from `opnrs_pf`:

```rust
pub enum Syncookies { Never, Adaptive, Always } // default Adaptive
pub enum OverloadFlush { None, Flush, Global }  // default None
pub enum SourceTrack { Rule, Global }
pub struct StateDefaults { pub pflow: bool, pub no_sync: bool } // default false/false
pub struct Reassembly { pub enabled: bool, pub no_df: bool }
```

Each has `render()` for pf syntax and `as_str()` where used by UI/API.
`Syncookies::default()` is `Adaptive`; `Reassembly::default()` is
`enabled: true, no_df: false`. Serialization uses snake_case.

`PfSettings` adds:

- `syncookies: Syncookies` (always rendered; default adaptive)
- `state_defaults: StateDefaults` (rendered as `set state-defaults ...` only
  when at least one option is enabled, comma separated, order pflow then
  no-sync)
- `reassemble: Option<Reassembly>` (rendered only when set)
- `limit_tables`, `limit_table_entries`, `limit_anchors`,
  `limit_pktdelay_pkts`: `Option<u32>`
- Removes `limit_src_states`.

`FilterRule` adds `#[serde(default)]` fields:

- `max_src_states: Option<u32>`
- `max_src_nodes: Option<u32>`
- `max_src_conn: Option<u32>`
- `max_src_conn_rate: Option<RateSpec>`
- `source_track: Option<SourceTrack>`
- `overload_table: Option<String>`
- `overload_flush: OverloadFlush`
- `no_sync: bool`

### Rendering

`settings_lines` order: skip interfaces, block-policy, state-policy,
optimization, syncookies, state-defaults, reassemble, limits (states,
src-nodes, frags, tables, table-entries, anchors, pktdelay-pkts), timeouts,
loginterface.

`pf.conf` emits `table <name> persist` once for every overload table referenced
by an enabled rule, in first-use order, after aliases/extra tables and before
traffic shaping and anchors. Render fails with `Error::InvalidInput` on
invalid overload table names or collisions with aliases or extra tables.

The filter anchor renders a generated block rule immediately before the first
included rule that references each overload table:

```
block drop log quick from <table> label "opnrs-overload-<table>"
```

Earlier rules such as an SSH guard keep matching first, which avoids locking
out management access. Later matching rules see the overloaded source blocked.
If a rule is disabled or scheduled inactive, its table/block is not emitted.

Pass-rule state options render in one parenthesized list after the state
clause, only when state is not `none`, in this order: `max-src-states`,
`max-src-nodes`, `max-src-conn`, `max-src-conn-rate C/S`, `source-track`,
`overload <table>` plus flush suffix, `no-sync`, `pflow`. A pflow-only rule
keeps the existing `keep state (pflow)` output.

### Validation

- Settings limits must be at least 1 (`invalid_limit`).
- New rule state options require a pass rule with state tracking
  (`state_option_requires_state`; pflow keeps `pflow_requires_state`).
- `max_src_states`, `max_src_nodes`, `max_src_conn` must be at least 1
  (`invalid_limit`); `max_src_conn_rate` uses existing `invalid_rate`.
- `source_track: Global` with `max_src_conn`, `max_src_conn_rate` or
  `max_src_nodes` is rejected (`source_track_incompatible`).
- `overload_table` must be a valid alias/table token and not a pf reserved
  word (`invalid_overload_table`, `reserved_overload_table`), must not
  collide case-insensitively with any alias (`overload_table_conflicts_alias`),
  and requires `max_src_conn` or `max_src_conn_rate`
  (`overload_requires_limit`).
- `overload_flush != None` requires `overload_table`
  (`overload_flush_without_table`).

### Web UI and API

Firewall Settings page (`/firewall/settings`) adds syncookies select, new
limits, state-defaults checkboxes (pflow, no-sync), reassemble select
(default/yes/no/yes_no_df/no_no_df), and removes limit_src_states.

Rule new/edit form (`/firewall/rules/new`, `/firewall/rules/{id}/edit`) adds
a "DDoS protection and connection limits" fieldset with:

- `max_src_states`, `max_src_nodes`, `max_src_conn`
- `max_src_conn_rate_count`, `max_src_conn_rate_seconds`
- `source_track` select (`""` none, `rule`, `global`)
- `overload_table` text input
- `overload_flush` select (`""`/`none`, `flush`, `global`)
- `no_sync` checkbox

Form posts without the new fields remain valid and default to empty/false.

New Firewall page `/firewall/ddos` titled "DDoS Protection" (separate module
`crates/opnrs-web/src/ui/ddos.rs` or in native_firewall, mounted in ui router):

- Global protection summary with link to `/firewall/settings`.
- Live pf counters parsed from `pfctl -s info` when available (state entries,
  state-limit, src-limit, synproxy).
- Overload tables referenced by enabled rules with live entries from
  `pfctl -t NAME -T show`, a Flush button (`POST
  /firewall/ddos/tables/{name}/flush`, CSRF, write role, audit
  `firewall.table.flush`) and per-entry delete button (`POST
  /firewall/ddos/tables/{name}/entries/delete`, CSRF, write role, audit
  `firewall.table.delete`). Shows a helpful empty state when no rule uses
  overload tables.
- Protected/rate-limited rules table with limits summary and edit links.
- Navigation entry "DDoS Protection" under Firewall in the firewall plugin
  menu, with plugin gate and docs mapping updated.

Diagnostics tables page gains a Flush button per table posting to
`/diagnostics/tables/{name}/flush` (CSRF, write role, audit).

REST API: `POST /api/v1/firewall/tables/{name}/flush` (write role, validated
table name, runs `pfctl -t NAME -T flush`, audited, returns JSON on success,
apply error on failure). New rule/settings fields are automatically exposed
through existing `/api/v1/firewall/settings` and `/api/v1/firewall/rules`
JSON endpoints.

Command helper: `pf_table_flush_spec(name)` in `opnrs-web/src/visibility.rs`
validates the table name and returns `CommandSpec::new("pfctl").args(["-t",
name, "-T", "flush"])`.

### Tests

Unit/integration tests in `opnrs-pf` cover model defaults/serde, exact
rendering order for all new directives and state options, overload table
persistence/dedupe/block placement, disabled/inactive rules, validation errors
and incompatible combinations. Check all struct literals compile.

`opnrs-web` tests cover settings form/API, rule form with DDoS fields,
invalid combinations, DDoS page and flush/delete actions, table flush API and
viewer/write enforcement. Update PageExpectations, plugin gate tests and any
exact HTML assertions.

Headless Playwright spec `e2e/tests/21-ddos-protection.spec.ts` covers settings
persistence, rule creation/edit with limits, invalid overload rule rejection,
DDoS page summary/overload table, flush button flash, flush API, and viewer
read-only visibility. Run headless only.

Live OpenBSD tests:

- `scripts/lab/live/gen_fixtures.py`: add `ddos` fixture (regenerate configs)
  with settings lines and rules: max-src-conn 2 on port 18082, max-src-states
  2 on port 18084, max-src-conn-rate 3/30 with overload table
  `ddos_overloaded` and flush global on port 18083, source-track global rule on
  port 18086, synproxy state rule with no-sync on port 18085.
- `scripts/lab/live/test_ddos.sh`: real `opnrsd apply`, verify rendered
  pf.conf and `pfctl -a opnrs-filter -sr` options, overload block rule, kernel
  table existence.
- `scripts/lab/live/ddos_external.sh` and `ddos_external_phase.sh`: from the
  workstation, start holding TCP listeners on the VM, verify max-src-conn
  rejects a third concurrent connection, max-src-states rejects a third state,
  connection-rate flood adds the workstation IP to `<ddos_overloaded>` and
  blocks further connections while SSH stays alive, flush clears the table,
  and synproxy connection succeeds.
- Update live README matrix and docs.

## Non-goals

- No FreeBSD-only pf options.
- No Suricata/IDS integration or external DDoS appliances.
- No emulation of `--simulate` as production-safe.
