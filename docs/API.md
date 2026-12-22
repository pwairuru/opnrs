# REST API reference (`/api/v1`)

## Conventions

All endpoints are relative to `http(s)://<host>:<port>/api/v1`.

Success responses use `200/201` with `{ "data": ... }` or `{ "data": ..., "meta": { ... } }`. Error responses use `{ "error": { "code": "...", "message": "...", "details": { ... } } }`.

Authentication accepts either a session cookie or an API token. The session cookie comes from `POST /api/v1/auth/login` (or the HTML login form) as `opnrs_session=...` (HttpOnly, SameSite=Strict). Mutating requests (`POST/PUT/PATCH/DELETE`) must also send `X-CSRF-Token: <csrf_token>` from login/`/auth/me`/the HTML meta tag. API tokens use `Authorization: Bearer opnrs_<id>_<secret>`. They do not require CSRF and cannot be combined with a session cookie on the same request. Create tokens via `/api/v1/tokens` (admin) or the UI; the raw secret is shown once.

Roles are `admin` (all), `operator` (read + config writes + apply + diagnostics) and `viewer` (read-only). Admin-only operations are users, tokens, plugins toggle, audit, config export/import, revisions detail/rollback and web settings.

Status codes are 200 OK, 201 Created, 303 See Other (UI forms), 400 invalid input, 401 unauthenticated, 403 forbidden/CSRF, 404 not found, 409 conflict/last admin, 413 payload too large, 415 unsupported media type, 422 validation failed (with `details.issues`), 429 rate limited (`Retry-After`) and 502 apply/diagnostic command failure. Error codes include `unauthorized`, `forbidden`, `csrf_failed`, `not_found`, `conflict`, `invalid_input`, `validation_failed`, `too_many_attempts`, `apply_failed` and `internal_error`.

### Configuration JSON shapes

- `AddressSpec`: `{"type":"any"}` | `{"type":"host","value":"192.168.1.10"}` |
  `{"type":"network","value":"10.0.0.0/24"}` | `{"type":"alias","value":"LAN_NET"}` |
  `{"type":"interface","value":"em1"}`.
- `PortSpec`: `{"type":"any"}` | `{"type":"port","value":443}` |
  `{"type":"range","value":[8000,8010]}` | `{"type":"alias","value":"WEB_PORTS"}`.
- `Endpoint`: `{"negate":false,"address":<AddressSpec>,"port":<PortSpec>}`.
- `OutboundTarget` (externally tagged): `{"interface_address":"em1"}` | `{"address":"203.0.113.5"}` |
  `{"alias":"WAN_IP"}`.
- `Config`: full schema in `crates/opnrs-config/src/lib.rs`; `GET /api/v1/config` returns it with
  secrets replaced by `[redacted]`.

## Health & auth

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/health` | public | `{status:"ok", product:"opnrs", version, dirty, simulated}`; `simulated:true` only when `opnrsd serve --simulate` is active. |
| POST | `/auth/login` | public | JSON `{username,password}` → `{username, role, via:"session", csrf_token, expires_at}` + `Set-Cookie`. Generic 401 on failure; 429 with `Retry-After` when locked. |
| POST | `/auth/logout` | any | Revokes cookie session, clears cookie. |
| GET | `/auth/me` | any | `{username, role, via, user_id, csrf_token}`. |
| POST | `/auth/password` | session | `{current_password, new_password}`. Verifies current, applies policy, revokes all sessions. Forbidden for Bearer tokens. |

```sh
curl -c jar -H 'content-type: application/json' \
  -d '{"username":"admin","password":"..."}' http://127.0.0.1:8080/api/v1/auth/login
# response data.csrf_token = $CSRF ; jar contains opnrs_session
curl -b jar -H "X-CSRF-Token: $CSRF" -H 'content-type: application/json' \
  -d '{"username":"bot","password":"Quiet-Strong-Passw0rd#1","role":"viewer"}' \
  http://127.0.0.1:8080/api/v1/users
```

## Configuration, apply, revisions, audit

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/config` | any | Full config with secrets redacted. |
| POST | `/config/validate` | any | Body: candidate `Config`. Returns `{valid, error_count, warning_count, issues}` (HTTP 200). Does not save. |
| GET | `/config/plan` | any | `{artifacts:[{path,mode,description,size,sensitive}], validators, reloads, warnings}`; no file contents, commands redacted. |
| POST | `/config/apply` | operator+ | Optional `{dry_run: bool}` (body may be omitted). Returns `ApplyReport`; 502 `apply_failed` on validator/reload failure (files rolled back). |
| GET | `/config/export` | admin | Full unredacted config JSON attachment; audited. |
| POST | `/config/import` | admin | Body: full `Config`. Validated and stored as new revision; redacted config returned. |
| GET | `/revisions` | any | List revision metadata newest first (`meta.count`). |
| GET | `/revisions/{id}` | admin | `{revision, config}` with config secrets redacted. |
| POST | `/revisions/{id}/rollback` | admin | Restores revision as new current config; returns redacted config. |
| GET | `/audit?limit=N` | admin | Recent audit events (`limit` default 100, clamped 1..1000); `meta {count,total}`. |

## Singleton sections

All support `GET` (any authenticated) and `PUT` (operator+ unless noted), returning the updated
section. `PUT` replaces the whole section (fields omitted fall back to serde defaults).

| Path | Type | Notes |
|---|---|---|
| `/system` | `SystemConfig` | hostname, domain, timezone, dns_servers. |
| `/web` | `WebConfig` | **admin only**; listener/TLS/session/throttle/theme settings. |
| `/firewall/settings` | `PfSettings` | pf options, DDoS controls, limits and timeouts; see [Firewall DDoS settings and rule fields](#firewall-ddos-settings-and-rule-fields). |
| `/dhcp` | `DhcpConfig` | global + interfaces/pools/reservations. |
| `/dns` | `DnsConfig` | Unbound settings + overrides. |
| `/rad` | `RadConfig` | router advertisements. |
| `/ntp` | `NtpConfig` | servers/listen/constraints. |
| `/wireguard` | `WireGuardConfig` | `GET` redacts keys; `PUT` preserves existing key/PSK when `[redacted]` is sent back. |
| `/bgp` | `BgpConfig` | `GET` redacts neighbor passwords; `PUT` preserves on `[redacted]`; `rtable` and `fib_update` included. |
| `/ospf` | `OspfConfig` | router-id, areas, interfaces, `fib_update`, `rdomain`. |
| `/ldp` | `LdpConfig` | full `ldpd.conf(5)` model including global/AF/interface/neighbor options, TCP MD5 signatures (redacted, preserved on `[redacted]`), `rdomain`, and VPLS `l2vpn`/`pseudowire` blocks. |
| `/relayd` | `RelaydConfig` | global options, relays with all scheduling modes/checks/TLS/proxy-protocol/table options, redirects (including `least-states`), and routers with `rtable`/`rtlabel`. |
| `/spamd` | `SpamdConfig` | admin-only `PUT`; all spamd/spamlogd options, `spamd.conf` lists and `all_order`, allowed domains, PF interfaces, `sync_key` redacted and preserved on `[redacted]`. |
| `/radiusd` | `RadiusdConfig` | admin-only `PUT`; listeners, clients, modules/options and authenticate/filter/accounting rules; shared secrets redacted and preserved on `[redacted]`. |
| `/tftpd` | `TftpdConfig` | all tftpd(8) flags, directory and rewrite socket. |
| `/ftpd` | `FtpdConfig` | all ftpd(8) flags, standalone/inetd mode, passive port range, allowed networks and anonymous confirmation. |
| `/rarpd` | `RarpdConfig` | interfaces/flags and `/etc/ethers` plus managed `/etc/hosts` entries. |
| `/rtrd` | `RtrdConfig` | bind address, max protocol version, port, control socket, verbose/foreground. |
| `/bgplgd` | `BgplgdConfig` | socket paths, bgpctl path, user, foreground. |

### Firewall DDoS settings and rule fields

`GET` and `PUT` on `/firewall/settings` carry the `PfSettings` fields listed below. The `limit_src_states` field was removed because OpenBSD 8.0 `pfctl` rejects `set limit src-states`; use the per-rule `max_src_states` option instead.

| Field | Shape | Behavior |
|---|---|---|
| `syncookies` | `"never"`, `"adaptive"` (default) or `"always"` | Always rendered as `set syncookies <value>`. |
| `state_defaults` | `{"pflow": bool, "no_sync": bool}` (default both `false`) | Rendered as `set state-defaults ...` only when at least one option is enabled, comma separated in the order `pflow` then `no-sync`. |
| `reassemble` | Optional `{"enabled": bool, "no_df": bool}` (default `enabled: true`, `no_df: false`) | Rendered only when set: `set reassemble yes` or `no`, with `no-df` when `no_df` is true. |
| `limit_tables` | `Option<u32>` | `set limit tables N` when set. |
| `limit_table_entries` | `Option<u32>` | `set limit table-entries N` when set. |
| `limit_anchors` | `Option<u32>` | `set limit anchors N` when set. |
| `limit_pktdelay_pkts` | `Option<u32>` | `set limit pktdelay-pkts N` when set. |
| `limit_states`, `limit_src_nodes`, `limit_frags` | `Option<u32>` | Existing limits, still rendered as `set limit states N`, `set limit src-nodes N` and `set limit frags N` when set. |

Example `PfSettings` body:

```json
{
  "enabled": true,
  "skip_interfaces": ["lo0"],
  "block_policy": "drop",
  "state_policy": "floating",
  "optimization": "normal",
  "limit_states": 100000,
  "limit_src_nodes": 20000,
  "limit_frags": 10000,
  "limit_tables": 1000,
  "limit_table_entries": 200000,
  "limit_anchors": 512,
  "limit_pktdelay_pkts": 4096,
  "syncookies": "adaptive",
  "state_defaults": {"pflow": false, "no_sync": false},
  "reassemble": {"enabled": true, "no_df": true},
  "log_interface": "em0",
  "timeouts": {}
}
```

`GET`, `POST` and `PUT` on `/firewall/rules` carry the `FilterRule` fields listed below. All of them use serde defaults, so rule bodies that omit them remain valid and default to null, false or `none`.

| Field | Shape | pf syntax |
|---|---|---|
| `max_src_states` | `Option<u32>` | `max-src-states N` |
| `max_src_nodes` | `Option<u32>` | `max-src-nodes N` |
| `max_src_conn` | `Option<u32>` | `max-src-conn N` |
| `max_src_conn_rate` | `Option<RateSpec>`, for example `{"count": 30, "seconds": 60}` | `max-src-conn-rate C/S` |
| `source_track` | `Option<SourceTrack>`: `"rule"` or `"global"` | `source-track rule` or `source-track global` |
| `overload_table` | `Option<String>` | `overload <table>` |
| `overload_flush` | `"none"` (default), `"flush"` or `"global"` | Adds `flush` or `flush global` after `overload <table>`. |
| `no_sync` | `bool` (default `false`) | `no-sync` |
| `queue` | `Option<String>` | `set queue <name>` for a configured native PF queue (or generated `pol_<name>`) |

Example rule with DDoS fields:

```json
{
  "id": "r-web",
  "enabled": true,
  "action": "pass",
  "direction": "in",
  "interface": "em0",
  "family": "inet",
  "protocol": "tcp",
  "source": {"negate": false, "address": {"type": "any"}, "port": {"type": "any"}},
  "destination": {"negate": false, "address": {"type": "any"}, "port": {"type": "port", "value": 443}},
  "state": "keep",
  "log": true,
  "quick": true,
  "label": "web",
  "description": "allow web with connection limits",
  "max_src_states": 100,
  "max_src_nodes": 500,
  "max_src_conn": 20,
  "max_src_conn_rate": {"count": 30, "seconds": 60},
  "source_track": "rule",
  "overload_table": "web_overloaded",
  "overload_flush": "global",
  "no_sync": false
}
```

State options render in one parenthesized list after the state clause and only when `state` is not `none`, in this order: `max-src-states`, `max-src-nodes`, `max-src-conn`, `max-src-conn-rate`, `source-track`, `overload` with optional flush suffix, `no-sync`, `pflow`. A rule with only `pflow` keeps the `keep state (pflow)` output.

Invalid values return `422` with `error.details.issues`. Validation issue codes include:

| Code | Condition |
|---|---|
| `invalid_limit` | A settings limit, `max_src_states`, `max_src_nodes` or `max_src_conn` is below 1. |
| `invalid_rate` | `max_src_conn_rate` has an invalid count or interval. |
| `state_option_requires_state` | A new state option is set on a rule that is not a pass rule with state tracking. `pflow` keeps `pflow_requires_state`. |
| `source_track_incompatible` | `source_track` is `global` together with `max_src_conn`, `max_src_conn_rate` or `max_src_nodes`. |
| `invalid_overload_table`, `reserved_overload_table` | `overload_table` is not a valid alias/table token or is a pf reserved word. |
| `overload_table_conflicts_alias` | `overload_table` collides case-insensitively with an alias. |
| `overload_requires_limit` | `overload_table` is set without `max_src_conn` or `max_src_conn_rate`. |
| `overload_flush_without_table` | `overload_flush` is not `none` without an `overload_table`. |

Rendering also fails for an invalid overload table name or for a collision with an alias or extra table. [SECURITY.md](SECURITY.md#5-ddos-protection) describes overload table state and block rule placement.

## Collection CRUD

Every collection below supports the same five operations:

- `GET /<collection>` → `{data:[...], meta:{count}}`
- `POST /<collection>` (operator+) body item → `201 {data:item}`; duplicate key → 409
- `GET /<collection>/{key}` → `{data:item}`
- `PUT /<collection>/{key}` (operator+) body item; body key must equal path key → `{data:item}`
- `DELETE /<collection>/{key}` (operator+) → `{data:{deleted:true, item}}`

| Collection path | Key | Item |
|---|---|---|
| `/interfaces` | `name` | `Interface` (name, description, enabled, ipv4, ipv6, mtu) |
| `/vlans` | `id` | `Vlan` (device, parent, tag, ipv4, ipv6, mtu, enabled) |
| `/bridges` | `id` | `Bridge` (device, members[], ...) |
| `/trunks` | `id` | `Trunk` (device, members[], protocol) |
| `/gateways` | `id` | `Gateway` (name, interface, family, address, default_gateway, far, enabled) |
| `/static_routes` | `id` | `StaticRoute` (network CIDR, gateway name, enabled) |
| `/firewall/rules` | `id` | `FilterRule` |
| `/firewall/aliases` | `id` | `Alias` (name, kind host/network/port/url, content[], enabled) |
| `/firewall/schedules` | `id` | `Schedule` (name, days[], start_time, end_time) |
| `/firewall/nat/port_forwards` | `id` | `PortForward` (interface, family, protocol, source/destination, destination_port, redirect_target, redirect_port) |
| `/firewall/nat/outbound` | `id` | `OutboundRule` (interface, family, protocol, source/destination endpoints, target, static_port) |

Firewall rule extras:

- `POST /firewall/rules/{id}/toggle` (operator+) → flips `enabled`, returns rule.
- `POST /firewall/rules/{id}/move` body `{"direction":"up"|"down"}` → returns reordered rules array.

Example rule body:

```json
{
  "id": "r1", "enabled": true, "action": "pass", "direction": "in", "interface": "em0",
  "family": "inet", "protocol": "tcp",
  "source": {"negate": false, "address": {"type": "alias", "value": "LAN_NET"}, "port": {"type": "any"}},
  "destination": {"negate": false, "address": {"type": "any"}, "port": {"type": "port", "value": 443}},
  "state": "keep", "log": true, "quick": true, "label": "web", "description": "allow LAN web"
}
```

`action`: `pass|block|reject|match`; `direction`: `in|out|any`; `family`: `any|inet|inet6`;
`protocol`: `any|tcp|udp|tcp_udp|icmp|icmp6|gre|esp|ah`; `state`: `keep|modulate|synproxy|none`
(block/reject/match require `none`).

## Users (admin only)

| Method | Path | Description |
|---|---|---|
| GET | `/users` | List `{id, username, role, description, disabled}` (no hashes). |
| POST | `/users` | `{username, password, role, description?}` → 201 user view. Validates username, password policy, uniqueness. |
| GET | `/users/{id}` | One user view. |
| PUT | `/users/{id}` | Partial `{role?, description?, disabled?, password?}`. Last active admin cannot be demoted/disabled → 409. Disable/password change revokes sessions; role change refreshes sessions. |
| DELETE | `/users/{id}` | Last active admin → 409; revokes sessions. |

## API tokens (admin only)

| Method | Path | Description |
|---|---|---|
| GET | `/tokens` | List token views (no hashes/secrets). |
| POST | `/tokens` | `{name, role, description?, expires_at?}` (unix secs, must be > now) → 201 `{token: view, secret: "opnrs_...", id}`. Secret shown once. |
| DELETE | `/tokens/{id}` | Delete token (immediately invalid). |

## Plugins

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/plugins` | any | 48 built-in plugins with metadata, dependencies, required packages, menu, `manpages`, `enabled`. |
| POST | `/plugins/{id}/enable` | admin | Validates dependency closure (422 if unmet), installs required OpenBSD packages (local ISO bundle when present, otherwise `pkg_add` online), then adds id to `plugins.enabled`. Returns `packages_installed`. |
| POST | `/plugins/{id}/disable` | admin | Removes id (422 if enabled plugins depend on it) and deletes packages no other enabled plugin needs. Returns `packages_removed`. A disabled plugin's UI pages, forms and API endpoints return 404 (message "plugin <id> is disabled") and its menu entries, artifacts, validators, services and pf anchors disappear from plans until re-enabled. |

`GET /plugins` returns each plugin's `manpages` array. Each entry has `name`, `section` (0 for external links without a manual section), `source` (`"internal"` or `"external"`) and an optional `url` for external entries. Internal entries refer to OpenBSD base manuals rendered by the UI. External entries have no server-side fetch and link to their configured `https://` URL, or to the matching `https://man.openbsd.org/` page when an external entry with a section omits `url`.

The non-API endpoint `GET /help/man/{plugin}/{name}/{section}`, outside `/api/v1`, serves internal manuals to authenticated UI users. Its JSON response contains `label` (for example `trunk(4)`), `source`, `html` (rendered man page markup), `sections` (section names available for jump chips), `external_url` (the online reference link when available) and `simulated` (`true` when `--simulate` returns the generated sample). Each UI page has a Docs drawer that calls this endpoint when the user selects the tab. External tabs render a link card for the configured `https://` URL instead.

## Package, firmware and feature endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/packages` | Catalog packages with installed, bundled and enabled-plugin requirement state. |
| POST | `/packages/{name}/install` | Install a catalog package (admin). Uses the offline bundle manifest when available, otherwise online `pkg_add`. |
| POST | `/packages/{name}/remove` | Remove a catalog package (admin); 409 while an enabled plugin requires it. |
| GET | `/firmware` | Firmware updater metadata (`fw_update -n` check, `fw_update -a` update). |
| POST | `/firmware/check`, `/firmware/update` | Run `fw_update` dry run or update and return status/stdout/stderr (admin). |
| GET/PUT | `/squid`, `/suricata`, `/openvpn`, `/geoip`, `/wireless` | Manage Squid, Suricata, OpenVPN, GeoIP and wireless AP configuration (secrets redacted on GET and preserved on PUT). Squid includes `proxy_users` (APR1-MD5 crypt hashes redacted/preserved), `ssl_bump`, `transparent_https_interfaces`, `delay_pools`, `auth_realm` and `auth_children`. |
| GET/PUT | `/webfilter` | Web filter policy configuration: policies, categories, category sources, block pages, default action and authentication requirement. `POST /webfilter/test {user?, groups?, ip?, device?, url}` returns the policy decision from the shared evaluation engine. `POST /webfilter/sources/{name}/sync` syncs one source and `POST /webfilter/sync` syncs due sources; `GET /webfilter/status` returns compiled category counts and source status. |
| GET/PUT | `/antivirus` | Optional ClamAV/c-icap settings; `GET /antivirus/status` reports package/memory capability readiness. |
| POST | `/dns/subscriptions`, DELETE `/dns/subscriptions/{id}`, POST `/dns/subscriptions/{id}/sync`, POST `/dns/subscriptions/sync` | Manage and synchronize DNS blocklist/threat-feed subscriptions. |
| GET | `/geoip/status` | GeoIP configuration and country alias list. |
| PUT | `/users/{id}` / POST `/users` | Accept optional `permissions` array (`system`, `interfaces`, `firewall`, `services`, `vpn`, `routing`, `status`, `diagnostics`) for per-section page privileges. |

## Diagnostics (operator+)

| Method | Path | Body | Tool |
|---|---|---|---|
| POST | `/diagnostics/ping` | `{target, count?}` (count 1-10, default 4) | `ping -c N <target>` |
| POST | `/diagnostics/traceroute` | `{target}` | `traceroute -n -m 16 -w 2 <target>` |
| POST | `/diagnostics/dns` | `{name, record_type?}` (A/AAAA/MX/TXT/NS/CNAME/SOA/PTR/SRV/CAA) | `dig +short +time=3 +tries=1 <name> <TYPE>` |

The API validates targets (IP or DNS hostname; no leading `-`, no control/whitespace/shell chars).
It returns `{command, status, stdout, stderr}`; a non-zero tool exit is still 200 with the output.

## Status

| Method | Path | Description |
|---|---|---|
| GET | `/status` | `SystemStatus`: hostname/domain/timezone/version/platform/uptime, `simulated` flag, parsed interfaces, routes, rc services, pf info (enabled, state entries, half-open TCP, searches/rate, inserts, removals), traffic counters, `metrics` (load averages, CPU user/sys/idle percentages, memory used/free MiB, root disk usage), dirty flag, validation counts, command_errors. In `--simulate` mode interfaces/routes/pf/traffic/metrics are mocked; when `simulated:false` they come from the real `uname`/`ifconfig`/`route`/`rcctl`/`pfctl`/`netstat`/`uptime`/`vmstat`/`df` output of the OpenBSD host. |
| GET | `/status/interfaces` | Interface list + `meta.errors`. |
| GET | `/status/routes` | Route list + `meta.errors`. |
| GET | `/status/services` | Enabled rc.d services + `meta.errors`. |
| GET | `/status/charts` | Dashboard live chart payload: `traffic_chart`, `pf_chart` and `iface_bars`, computed from retained metric history and the cached status snapshot. Each line chart includes `y_ticks` and `x_ticks` (label, SVG position, anchor) plus endpoint coordinates. Polled by the dashboard every 5 seconds. |

## Full example: create interface, alias, rule, apply

```sh
BASE=http://127.0.0.1:8080
curl -s -c jar -H 'content-type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$PW\"}" $BASE/api/v1/auth/login > login.json
CSRF=$(python3 -c 'import json;print(json.load(open("login.json"))["data"]["csrf_token"])')
curl -s -b jar -H "X-CSRF-Token: $CSRF" -H 'content-type: application/json' \
  -d '{"name":"em0","description":"LAN","enabled":true,"ipv4":{"mode":"static","address":"192.168.1.1","subnet_bits":24},"ipv6":{"mode":"none"}}' \
  $BASE/api/v1/interfaces
curl -s -b jar -H "X-CSRF-Token: $CSRF" -H 'content-type: application/json' \
  -d '{"id":"a1","name":"LAN_NET","kind":"network","content":["192.168.1.0/24"],"enabled":true}' \
  $BASE/api/v1/firewall/aliases
curl -s -b jar -H "X-CSRF-Token: $CSRF" -H 'content-type: application/json' \
  -d '{"dry_run":true}' $BASE/api/v1/config/apply
curl -s -b jar -H "X-CSRF-Token: $CSRF" -H 'content-type: application/json' \
  -d '{}' $BASE/api/v1/config/apply
```

Errors: validation failures return `422` with `error.details.issues` (array of
`{path, code, message, severity}`). Example:

```json
{"error":{"code":"validation_failed","message":"configuration validation failed",
 "details":{"issues":[{"path":"network.interfaces[0].name","code":"invalid_name","message":"...","severity":"error"}]}}}
```

## Additional native daemon endpoints (phase 2)

Singleton config sections support `GET` (any authenticated) and `PUT` (operator+, CSRF for
session cookies), returning the updated section the same way as the sections above:

| Path | Model | Notes |
|---|---|---|
| `/api/v1/rip` | `RipConfig` | Unified RIP: `interfaces[{name, family:"inet"|"inet6", cost?}]`, `fib_update`, `redistribute_connected`, `split_horizon`, `ipv6_ignore_interfaces`, `ipv6_advertise_statics`, `ipv6_log_updates`. Renders `ripd.conf` and `route6d` flags. |
| `/api/v1/eigrp` | `EigrpConfig` | Dual-stack EIGRP: `router_id?`, `ipv4_asn?`, `ipv4_interfaces`, `ipv4_redistribute_connected`, `ipv6_asn?`, `ipv6_interfaces`, `ipv6_redistribute_connected`. |
| `/api/v1/ldp` | `LdpConfig` | Full LDP/MPLS config: `router_id`, `transport_preference`, `rdomain`, `fib_update`, TCP MD5 signatures (redacted), per-AF explicit-null/GTSM/keepalive/transport-address, interface/targeted-neighbor timers, neighbor blocks and LDP VPLS `l2vpns` with pseudowires. |
| `/api/v1/dvmrp` | `DvmrpConfig` | `enabled`, `mfc_update`, `robustness?`, `interfaces[{name, passive, metric?, igmp_version?}]`. |
| `/api/v1/mrouted` | `MroutedConfig` | `enabled`, `cache_lifetime?`, `pruning`, `interfaces[{name, metric?, threshold?}]`, `tunnels[{local, remote, metric?, threshold?}]`. |
| `/api/v1/relayd` | `RelaydConfig` | global settings, `relays` (mode `roundrobin|hash|loadbalance|random|source-hash|least-states`, checks, TLS, proxy-protocol, retry, table options), `redirects`, `routers` (routes, gateways, `rtable`, `rtlabel`). |
| `/api/v1/nsd` | `NsdConfig` | `enabled`, `listen[]`, `port`, `zones[{name, default_ttl, records[{name, record_type:"a"|"aaaa"|"cname"|"mx"|"ns"|"txt", value, ttl?}]}]`. |
| `/api/v1/inetd` | `InetdConfig` | `enabled`, `services[{service, bind_address?, socket_type:"stream"|"dgram", protocol:"tcp"|"udp"|"tcp6"|"udp6", wait, max_instances?, user, internal, program, args[]}]`. |
| `/api/v1/ifstated` | `IfstatedConfig` | `enabled`, `init_state?`, `states[{name, init_commands[], transitions[{expression, commands[], set_state?}]}]`. |
| `/api/v1/ipsec` | `IpsecConfig` | `enabled`, `tunnels[{name, version:"ikev2"|"ikev1", mode:"active"|"passive", local_gateway, remote_gateway, local_network, remote_network, psk?}]`, `sasyncd_enabled`, `sasyncd_peers[]`, `sasyncd_interface?`, `sasyncd_sharedkey?`, `sasyncd_control:"iked"|"isakmpd"|"all"|"none"`. **PSKs and sasyncd key returned as `[redacted]`; PUT preserves stored values when placeholders are sent back; placeholder for a new secret returns 400.** |
| `/api/v1/npppd` | `NpppdConfig` | `enabled`, `protocol:"l2tp"|"pptp"`, `listen[]`, `max_sessions?`, `pool_start?`, `pool_end?`, `local_address?`, `dns_servers[]`, `pppx_interface`, `users[{name, password, framed_ip?}]`. **User passwords redacted and preserved on `[redacted]` round-trip.** |

## Additional network daemon endpoints (phase 3)

| Path | Model | Notes |
|---|---|---|
| `/api/v1/dhcpclient` | `DhcpClientConfig` | `enabled`, `rapid_commit`, `v4_interfaces[{name, ignore_dns, ignore_routes, prefer_ipv6, send_hostname?, no_hostname, client_id?, vendor_class_id?}]`, `prefix_delegation[{upstream_interface, downstream_interfaces[{interface, prefix_len}]}]`, `slaacd`, `resolvd`. |
| `/api/v1/dhcrelay` | `DhcpRelayConfig` | `enabled`, optional `ipv4{listen_interface, servers[], add_agent_info, replace_agent_info, circuit_id?, remote_id?}`, optional `ipv6{listen_interface, destinations[], lightweight, interface_id?, remote_id?}`. Unicast IPv6 destinations must include `%interface`. |
| `/api/v1/httpd` | `HttpdConfig` | `enabled`, `prefork?` (1-32), `servers[{name, listen_address, listen_port, root, index_content?, locations[{path, root?, redirect?}]}]`. Writes optional `index_content` under `/var/www<root>/index.html`. |
| `/api/v1/unwind` | `UnwindConfig` | `enabled`, `forwarders[{address, port?, tls, auth_name?}]`, `blocklist[]`, `log_blocked`, `force[{resolver, domains[], accept_bogus}]` (`resolver` is `DoT`, `oDoT-forwarder`, `forwarder`, `recursor`, `oDoT-autoconf`, `autoconf` or `stub`). |
| `/api/v1/snmpd` | `SnmpdConfig` | `enabled`, `listen_address`, `listen_port`, `read_only_community?`, `seclevel:"none"|"auth"|"enc"`, `system_contact?/location?/name?`, `users[{name, auth_key?, auth_protocol, enc_key?, enc_cipher}]`, `oids[{oid, name, read_write, value_type, value}]`. **Community and user keys are returned as `[redacted]`; PUT preserves stored values on placeholders and rejects placeholders for new secrets (400).** The rendered config enables SNMPv3 alongside SNMPv2c and is mode 0600. |
| `/api/v1/lldpd` | `LldpdConfig` | `enabled`; runs native `lldpd(8)`. |
| `/api/v1/smtpd` | `SmtpdConfig` | `enabled`, `listen_address`, `listen_port`, `hostname?`, `local_delivery`, optional `relay{host, port, tls}`. No open relay rules are generated (relay matches local users only). |
| `/api/v1/proxies` | `ProxiesConfig` | `enabled`, optional `ftp{interface, listen_address, listen_port, source_address?, ipv6, anonymous_only, max_sessions?, timeout?, tag?}`, optional `tftp{interface, listen_address, listen_port, ipv6, transwait, verbose}`. Renders `opnrs-plugin-proxies` pf anchor plus `ftpproxy`/`tftpproxy` rc.d services. |

OSPF `/api/v1/ospf` includes an `OspfAddressFamily` (`inet`/`inet6`) per
`OspfInterface`; a single config can render `ospfd.conf` (IPv4) and `ospf6d.conf` (IPv6)
together. BGP `/api/v1/bgp` is the single dual-stack `bgpd` config; passwords stay
redacted/preserved.

## Runtime service control

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/api/v1/services` | any authenticated | List managed services (contributed by active plugins plus `pf`) and enabled rc.d services. Each entry: `{name, managed, plugins[], flags[], enabled, running}` where `running` comes from `rcctl check <name>`. `meta` includes `{count, enabled[], errors[]}`. |
| POST | `/api/v1/services/{name}/start` | operator+ | Runs `rcctl start <name>` shell-free for a service managed by an active plugin; returns `{service, action, command, status, stdout, stderr}`; audits `service.start`. |
| POST | `/api/v1/services/{name}/stop` | operator+ | Runs `rcctl stop <name>`; audits `service.stop`. |
| POST | `/api/v1/services/{name}/restart` | operator+ | Runs `rcctl restart <name>`; audits `service.restart`. |

The API validates service names strictly (`^[a-z][a-z0-9_]{0,31}$`) and accepts only the
allowlisted action names (`start|stop|restart`, `check` is internal only). Non-zero `rcctl` exits
return `502` with `error.code = "service_action_failed"` and stderr in the message. The server
enforces CSRF for session cookies (Bearer API tokens are exempt), and viewers get 403 before any
command runs.

UI equivalents live on `/status/services`: the Services table shows running/enabled state,
managing plugin(s), flags, and Start/Stop/Restart buttons (hidden for viewers; CSRF-protected
POSTs to `/status/services/{name}/{action}`). Daemon pages are `/routing/{rip,eigrp,ldp,dvmrp,mrouted}`,
`/routing/ospf` (dual-stack family selector), `/vpn/ipsec`, `/vpn/npppd`,
`/services/{relayd,nsd,inetd,ifstated}`.

## Native parity endpoints

All endpoints below use the same authentication, CSRF, RBAC, validation, revision and audit rules as the endpoints above. The API returns secrets as `[redacted]` (PPPoE auth keys use `<redacted>`) and preserves them when sent back unchanged.

### Firewall visibility

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/firewall/log?limit=N` | any | Parse recent `/var/log/pflog` lines via `tcpdump -r` |
| GET | `/firewall/states` | any | PF state table (`pfctl -s state`) |
| POST | `/firewall/states/kill` | operator+ | Body `{id?, address?, confirm: true}`; kills a state by id or host via `pfctl -k` |
| GET | `/firewall/tables` | any | PF table names (`pfctl -s Tables`) |
| GET | `/firewall/tables/{name}` | any | Table entries (`pfctl -t name -T show`) |
| POST | `/firewall/tables/{name}/add` / `delete` | operator+ | Body `{entry}`; IP, CIDR or MAC validated |
| POST | `/firewall/tables/{name}/flush` | operator+ | Flush the table with `pfctl -t <name> -T flush`. The endpoint validates the table name (invalid names return 400), audits the action as `firewall.table.flush`, returns `{table, flushed: true}` on success, and returns the apply error on command failure. It enforces CSRF for session cookies (Bearer API tokens are exempt) and rejects viewers with 403 before the command runs. |
| GET | `/firewall/neighbors` | any | Parsed `arp -an` and `ndp -an` rows |
| GET | `/diagnostics/activity` | any | `uptime`, `vmstat`, `ps` and `df` output |
| POST | `/diagnostics/capture` | operator+ | Body `{interface, count?, snaplen?, filter?}`; validated tcpdump capture, 20s timeout |
| GET | `/system/logs?source=messages\|authlog\|daemon\|opnrsd&lines=N` | admin | Whitelisted log viewer below the deployment root |

### HA, multi-WAN, interfaces and NAT

| Method | Path | Role | Description |
|---|---|---|---|
| GET/PUT | `/ha` | admin (PUT) | CARP interfaces, pfsync and config sync settings (secrets redacted) |
| GET | `/ha/status` | any | Parsed `carp*`/`pfsync*` interfaces from `ifconfig -a` and last sync status |
| POST | `/ha/sync-now` | operator+ | Push config to configured HTTPS HA peer (`POST peer_url/api/v1/config/sync`, dedicated peer bearer token) |
| POST | `/config/sync` | HA peer bearer token | Receive `ConfigSyncPayload {config, source_hostname?, apply?}` from an HA peer; requires the HA plugin and config sync enabled with the configured dedicated peer token, validates, saves a revision and optionally applies |
| GET | `/multiwan/status` | any | Gateway health records and resolved group `route-to` targets |
| GET/PUT | `/nat/settings` | operator+ (PUT) | Outbound NAT mode plus 1:1 and NPTv6 rule lists |
| GET/PUT | `/shaper` | operator+ (PUT) | OpenBSD 8.0 native PF bandwidth queues (`queues`) and shaping policies (`policies`) plus state/source limiters and priority/delay classes (`traffic_shaping`). Filter rules accept an optional `queue` reference. |
| CRUD | `/gateway_groups`, `/ip_aliases`, `/tunnels`, `/pppoe`, `/aggr`, `/rdomains`, `/mpls` | operator+ writes | Typed collections keyed by `id`; PPPoE redacts/preserves both `auth_key` and `peer_key`; network devices support `rdomain`, `rtable`/`tunneldomain`; `service_rtables` maps rc.d services to routing tables; PF rules include `rdomain`/`rtable`; WireGuard interfaces include `rtable`. |
| GET/PUT | `/spamd`, `/radiusd`, `/tftpd`, `/ftpd`, `/rarpd`, `/rtrd`, `/bgplgd` | admin radiusd/spamd writes, operator+ others | Additional gateway/AAA/legacy daemon sections; secrets redacted and preserved on `[redacted]`. |

### Web filter, antivirus, legacy services and shaping shapes

`WebFilterConfig` (`GET/PUT /webfilter`) contains `enabled`, `default_action` (`allow`/`deny`),
`require_authentication`, `log_matches`, `description`, `policies[]`, `categories[]`, `sources[]`
and `block_pages[]`. A policy has `name`, `enabled`, `priority`, `subject` (`{"type":"any"}` or
`{"type":"user"|"group"|"network","value":"..."}`; device MAC subjects are rejected because OpenBSD
Squid lacks a MAC ACL type), `categories[]`, `domains[]`, `paths[]`, `keywords[]`, `action`,
`schedule?`, `scan_antivirus`, `block_page?`, `log` and `description`. A category source has
`name`, `enabled`, `category`, `url`, `format` (`domain_list`/`hosts_file`),
`update_interval_secs`, `sha256?`, cached `domains[]`, `last_updated_at?`, `last_status?` and
`last_count`. A block page has `name`, `title`, `body_html`, `redirect_url?` and `description`.

`AntivirusConfig` (`GET/PUT /antivirus`) contains `enabled`, `scan_executables`,
`scan_documents`, `scan_archives`, `block_encrypted_archives`, `max_file_size_mb`,
`max_archive_depth`, `scan_timeout_secs`, `fail_open`, `signature_update_interval_secs`,
`clamd_socket`, `icap_host`, `icap_port`, `icap_service`, `min_memory_mb` and `description`.

`FtpdConfig` covers all ftpd(8) flags plus `standalone`, `confirm_anonymous`,
`anonymous_root`, passive ports, `allowed_networks[]` and `description`. `RarpdConfig` covers
`enabled`, `all_interfaces`, `interfaces[]`, `log_requests`, `check_tftp`, `debug`, `foreground`,
`description` and `entries[{mac, hostname, ip, description?}]`.

`TrafficShapingConfig` (`GET/PUT /shaper`) adds `queues[]` (`name`, `interface`, `parent?`,
`bandwidth_kbit`, `min_kbit?`, `max_kbit?`, `burst_kbit?`, `burst_ms?`, `flows?`, `qlimit?`,
`default`, `description`) and `policies[]` (`name`, `enabled`, `scope`
`overall|group|user|device`, `target`, `sources[]`, `interface`, `parent?`, `bandwidth_kbit`,
`min_kbit?`, `max_kbit?`, `burst_kbit?`, `burst_ms?`, `priority?`, `delay_ms?`, `description`)
beside the existing limiters/classes. `FilterRule` accepts an optional `queue` name.

### Services and system

| Method | Path | Role | Description |
|---|---|---|---|
| GET/PUT | `/acme` | admin | ACME authorities/domains; `POST /acme/issue {handle, force?}` runs `acme-client` (admin), `GET /acme/certs` lists certificate paths |
| GET/PUT | `/ddns` | operator+ (PUT) | DDNS config (redacted) plus last status; `POST /ddns/update {address?}` runs updates; `GET /ddns/status` |
| GET/PUT | `/captiveportal` | admin | Portal configuration (password hash/voucher codes redacted) including `bypass_entries`; `POST /captiveportal/bypass` and `DELETE /captiveportal/bypass/{id}` manage MAC/IPv4/IPv6/subnet bypass entries; `GET /captiveportal/sessions`, `DELETE /captiveportal/sessions/{id}` (admin) kicks a client from pf table |
| GET/PUT | `/pflow` | operator+ (PUT) | pflow export config; `GET /pflow/status` |
| GET/PUT | `/syslog` | operator+ (PUT) | syslogd local/remote configuration |
| GET/PUT | `/monitoring` | admin (PUT) | Monitoring config, active alert count and recent events (secrets redacted); `GET /monitoring/series`, `GET /monitoring/alerts`, `POST /monitoring/test-notify` |
| GET | `/metrics` | public, bearer token or authenticated session | Prometheus text exposition when `monitoring.prometheus_enabled`; public when `prometheus_public` is true, otherwise requires the configured `prometheus_token` or an authenticated session |
| GET/PUT | `/auth/aaa` | admin | LDAP/RADIUS configuration (secrets redacted); `POST /auth/aaa/test {username,password}` tests a backend; `POST /auth/login` accepts optional `otp` for TOTP users |
| POST | `/users/{id}/totp/enable` / `confirm` / `disable` | admin | Start enrollment (returns secret + `otpauth://` URI once), confirm with `{code}`, or disable TOTP |
| GET/PUT | `/backup` | admin | Automatic encrypted backup config; `POST /backup/run` runs one now |
| POST | `/config/backup/encrypt` | admin | Body `{passphrase}`; returns `{format:"opnrs-backup-v1", data:<base64>}` encrypted with Argon2id + ChaCha20-Poly1305 |
| POST | `/config/backup/decrypt-import` | admin | Body `{passphrase, data, apply?}`; decrypts, validates, restores as new revision and optionally applies |
| GET | `/vpn/wireguard/status` | any | Parsed `wg*` interfaces from `ifconfig -a` |
| GET | `/vpn/ipsec/status` | any | `ikectl show sa`, `ipsecctl -sa` and daemon check state |
| GET/PUT | `/system/reboot`, `/system/shutdown` | admin | POST with `{confirm:"CONFIRM"}` runs `shutdown -r now` / `shutdown -p now` |
