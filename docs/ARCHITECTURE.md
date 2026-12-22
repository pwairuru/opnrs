# Architecture

## 1. Goals and principles

1. OpenBSD native: OPNrs drives `pf`, `ifconfig`, `route`, `sysctl`, `dhcpd`, `unbound`, `rad`,
   `ntpd`, `bgpd`, `ospfd` and rc.d. Core firewall and router features need no ports.
2. Pure Rust: memory-safe with a small dependency surface and a stripped release binary (about 9 MB
   on Linux).
3. Shell-free: every command is a validated `CommandSpec { program, args, sensitive, allow_failure }`
   executed through a `CommandExecutor`, with no string interpolation into a shell.
4. Declarative and transactional: subsystems render artifacts, validator commands and reload
   commands. The apply engine snapshots files, writes them atomically, validates them with native
   daemons, reloads services and rolls back files on any failure.
5. Everything is an API: UI forms and REST handlers call the same config mutation, validation and
   apply code, and the plugin registry drives both.
6. Tests and defense in depth: every model, validator and renderer has tests, and CI runs
   adversarial HTTP, injection, redaction, CSRF and RBAC tests.

## 2. Crate dependency graph

```mermaid
graph TD
  core[opnrs-core]
  pf[opnrs-pf] --> core
  net[opnrs-net] --> core
  svc[opnrs-services] --> core
  auth[opnrs-auth] --> core
  cfg[opnrs-config] --> core & pf & net & svc & auth
  plugins[opnrs-plugins] --> core & cfg & pf & net & svc
  apply[opnrs-apply] --> core & cfg & plugins
  web[opnrs-web] --> core & cfg & plugins & apply & pf & net & svc & auth
  logging[opnrs-logging]
  daemon[opnrsd] --> core & cfg & plugins & apply & auth & web & logging
  logging --> tracing[tracing / tracing-subscriber]
```

All other crates log through the `tracing` facade macros and do not depend on `opnrs-logging`. Only `opnrsd` calls into `opnrs-logging` to initialize the subscriber.

| Crate | Responsibility |
|---|---|
| `opnrs-core` | `Id` (validated slug/UUID), `Error`/`Result`, `ValidationReport`/`ValidationIssue`, `CommandSpec`/`CommandOutput`/`CommandExecutor`/`SystemExecutor`, `MockExecutor`, atomic file writes (`atomic_write` with exact mode + fsync), `Artifact`/`ManagedBlock`/`RenderOutput`/`MenuEntry`, SHA-256/HMAC/constant-time/random tokens, audit event + `MemoryAuditLog`/`JsonlAuditLog`. |
| `opnrs-pf` | `FirewallConfig` (settings, rules including optional queue references, aliases, schedules), `TrafficShapingConfig` (native PF queues and policies, state/source limiters, priority/delay classes) and `NatConfig` (port forwards, outbound rules). Validators, rendering of `pf.conf` (including queues, DDoS settings and persistent overload tables), filter anchor (limiter definitions, policy match rules, rule state options and automatic overload block rules), NAT anchor and plugin anchors, schedule active-time evaluation, conservative shadowed-rule analysis. |
| `opnrs-net` | `NetworkConfig` (interfaces, VLANs, bridges, trunks, gateways, static routes), validation, `hostname.<dev>` rendering, runtime `ifconfig`/`route` command generation, status parsers for `ifconfig -a`, `route -n show -inet{,6}`, `rcctl ls on`, `sysctl`. |
| `opnrs-services` | Service models, validation and native config renderers, including `DhcpConfig`, `DnsConfig` (Unbound), `RadConfig`, `NtpConfig`, `WireGuardConfig`, `BgpConfig`, `OspfConfig`, `FtpdConfig`, `RarpdConfig`, `WebFilterConfig`, `SquidConfig`, `AntivirusConfig` and the legacy/parity daemon modules. |
| `opnrs-auth` | `Role`/`User`, Argon2id `PasswordHasher` (production/testing params), `PasswordPolicy`, `SessionStore` (hashed tokens, idle/absolute expiry, eviction, CSRF verify), API tokens (`opnrs_<id>_<secret>`, SHA-256 stored), `LoginLimiter`, `Clock`/`SystemClock`/`ManualClock`. |
| `opnrs-config` | Root `Config` (version, system, web, network, firewall, nat, dhcp, dns, rad, ntp, wireguard, bgp, ospf, dhcpclient, dhcrelay, httpd, unwind, snmpd, lldpd, smtpd, proxies, users, api_tokens, plugins), `SystemConfig`/`WebConfig`/`TlsConfig`/`Theme`, cross-subsystem validation (device names, DHCP interface/subnet, RAD/OSPF interfaces, WireGuard name conflicts, firewall interface warnings, last active admin, token hashes), TOML/JSON, migrations, `ConfigStore` revisions and rollback. |
| `opnrs-plugins` | `Plugin` trait (`info`, `validate`, `render`, `pf_anchor`, `services`), `PluginInfo`, `ServiceSpec`, `PluginRegistry` (registration, dependency resolution with cycle detection, validation, rendering, menus, rc services, pf anchor assembly), built-in plugins. |
| `opnrs-apply` | `system_output` (`etc/rc.conf.local`, `etc/sysctl.conf`, `sysctl` reload), `build_output` (validate + render plugins + system), `apply` (backup snapshot → atomic writes → validators → reloads → rollback). |
| `opnrs-web` | `AppState` (config lock, ConfigStore, registry, executor, audit, sessions, limiter, hasher, policy, clock, metric history), `AppPaths`, auth glue/cookies/CSRF, security headers middleware, REST API, SSR UI modules, Askama templates, static assets, `SimulatedExecutor`. |
| `opnrs-logging` | Logging subscriber setup, text and JSON formatting, stderr console and append-only file sinks, color policy, redaction helpers, startup banner. Depends on `tracing` and `tracing-subscriber`. |
| `opnrsd` | clap CLI (`init`, `validate`, `render`, `apply`, `serve`, `version`, `sandbox-check`) with global logging flags, logging init after CLI parsing, TLS accept loop (rustls + hyper), background 5 s metric sampler, `unveil`/`pledge` sandbox. |

## 3. Configuration model

`Config` (`crates/opnrs-config/src/lib.rs`) is a versioned (`version = 1`) TOML/JSON document with
`#[serde(default)]` throughout so partial files work. Sections:

- `system`: hostname, domain, timezone, DNS servers. Apply writes `etc/myname` and `etc/resolv.conf`, runs `hostname`, and links `/etc/localtime` to the configured zoneinfo file.
- `web`: listen socket, TLS cert/key paths, session idle/absolute timeouts, login max attempts /
  lockout, theme (`opnsense` / `opnsense-dark`), secure-cookies override, and optional
  `worker_threads` / `blocking_threads` bounds for the Tokio runtime.
- `network`: `interfaces[]`, `vlans[]`, `bridges[]`, `trunks[]`, `gateways[]`, `static_routes[]`.
- `firewall`: `settings` (including syncookies, state-defaults, reassembly and limits), `rules[]`
  (including per-rule source and connection limits, source tracking and overload tables),
  `aliases[]`, `schedules[]`; `nat`: `port_forwards[]`, `outbound[]`.
- `dhcp`, `dns`, `rad`, `ntp`, `wireguard`, `bgp`, `ospf`, `ftpd`, `rarpd`, `squid`,
  `webfilter`, `antivirus`: per-service configuration. Every daemon section has a typed model,
  validation, renderer and owning plugin.
- `firewall.traffic_shaping`: native PF queue definitions, shaping policies, state/source
  limiters and priority/delay classes; filter rules can reference a queue.
- `users[]` (Argon2 PHC hashes), `api_tokens[]` (SHA-256 hashes).
- `plugins`: `enabled` plugin ids + free-form `settings` map. Typed service sections of a
  disabled plugin are skipped by `Config::validate`, and disabled plugins contribute no menus,
  artifacts, validators, services or pf anchors. UI/API route ownership is enforced in
  `opnrs-web::plugin_gate`, returning 404 for disabled plugin pages/endpoints.

Validation produces structured `ValidationIssue { path, code, message, severity }` entries.
`Config::validate()` validates each section and runs cross-checks; `PluginRegistry::validate_config`
adds plugin existence, dependency closure and plugin-specific validators. A config is saved only
if validation passes.

`ConfigStore` writes `/etc/opnrs/config.toml` atomically with mode 0600 and records every saved
revision as JSON (0600) in `/var/db/opnrs/revisions/` with metadata `{id, created_at, note, sha256}`.
Retention defaults to 50; rollback restores a revision and records a new revision.

## 4. Plugin architecture

```mermaid
classDiagram
  class Plugin {
    +info() PluginInfo
    +validate(config) ValidationReport
    +render(config) RenderOutput
    +pf_anchor(config) Option~(name, body)
    +services(config) Vec~ServiceSpec~
  }
  class PluginRegistry {
    +register(plugin)
    +resolve(enabled_ids) Vec~Plugin~
    +validate_config(config) ValidationReport
    +render_all(config) RenderOutput
    +enabled_services(config) Vec~ServiceSpec~
    +menu(config) Vec~MenuEntry~
  }
  PluginRegistry o-- Plugin
```

Built-in plugins are registered in `opnrs-plugins/src/builtin.rs`, `src/extra.rs`,
`src/net_extra.rs`, `src/native.rs`, `src/parity.rs`, `src/gateway_extra.rs`, `src/legacy.rs` and
`src/webfilter.rs`. There are 48 in total. The table below lists the original 23 core and daemon
plugins. The native parity set adds HA, multi-WAN, shaper, ACME, DDNS, captive portal, pflow,
syslog, monitoring, AAA, backup, Squid, Suricata, OpenVPN, GeoIP and wireless access point
plugins. The web filtering and legacy stage adds `ftpd`, `rarpd`, `webfilter` and `antivirus`.
`PluginInfo::requires_package` declares optional packages that OPNrs installs or removes when a
package-backed plugin is enabled or disabled:

| id | deps | renders / validates | rc.d services (`rc.conf.local` flags) |
|---|---|---|---|
| `network` | none | `NetworkConfig::render()`: `etc/hostname.*`, runtime `ifconfig`/`route` commands | none |
| `firewall` | `network` | controls pf stack in registry (`etc/pf.conf`, filter anchor, validators/reloads) | `pf=YES` (via `is_active`) |
| `nat` | `firewall` | controls NAT anchor inclusion | none |
| `dhcp` | `network` | `etc/opnrs/dhcpd.conf`, `dhcpd -n -c`, `rcctl restart dhcpd` | `dhcpd_flags="-c /etc/opnrs/dhcpd.conf"` |
| `dns` | none | `etc/opnrs/unbound.conf`, `unbound-anchor -a` (when DNSSEC), `unbound-checkconf`, `rcctl restart unbound` | `unbound_flags="-c /etc/opnrs/unbound.conf"` |
| `rad` | `network` | `etc/opnrs/rad.conf`, `rad -n -f`, `rcctl restart rad` | `rad_flags="-f /etc/opnrs/rad.conf"` |
| `ntp` | none | `etc/opnrs/ntpd.conf`, `ntpd -n -f`, `rcctl restart ntpd` | `ntpd_flags="-f /etc/opnrs/ntpd.conf"` |
| `wireguard` | `network` | sensitive `ifconfig wg*` commands (keys never written to artifacts) | none |
| `routing` | `network` | `bgpd`, `ospfd` + `ospf6d` (one dual-stack OSPF config), `ripd` + `route6d` (one dual-stack RIP config), `dvmrpd`, `ldpd` (dual-stack), `mrouted`, `eigrpd` (dual-stack); rendered configs, native validators and `rcctl restart` reloads | `bgpd_flags`, `ospfd_flags`, `ospf6d_flags`, `ripd_flags`, `route6d_flags`, `dvmrpd_flags`, `ldpd_flags`, `mrouted_flags`, `eigrpd_flags` |
| `ipsec` | `network` | private 0600 `etc/opnrs/iked.conf`, `etc/isakmpd/isakmpd.conf` (plus empty `isakmpd.policy` under isakmpd's unveil root), `etc/opnrs/sasyncd.conf`; `iked -n`, `sasyncd -n -c` validators; IKEv1 renders an explicit PRE_SHARED Phase 1 transform; reloads; secrets redacted in API/UI | `iked_flags`, `isakmpd_flags`, `sasyncd_flags` |
| `relayd` | `network` | `etc/opnrs/relayd.conf`, `relayd -n -f` validator, reload | `relayd_flags` |
| `npppd` | `network` | private 0600 `etc/npppd/opnrs.conf` + `opnrs-users`, `npppd -n -f`, pipex sysctl reload, reload | `npppd_flags` |
| `nsd` | none | `etc/opnrs/nsd.conf` + `etc/opnrs/nsd/zones/<zone>.zone`, `nsd-checkconf` and `nsd-checkzone` validators, reload | `nsd_flags` |
| `inetd` | none | `etc/opnrs/inetd.conf`, no configtest, reload | positional config path in `inetd_flags` |
| `ifstated` | `network` | `etc/opnrs/ifstated.conf`, `ifstated -n -f` validator, reload | `ifstated_flags` |
| `dhcpclient` | `network` | `etc/opnrs/dhcpleased.conf`, `etc/opnrs/dhcp6leased.conf`, `dhcpleased -n -f` and `dhcp6leased -n -f` validators, reloads | `dhcpleased_flags`, `dhcp6leased_flags`, optional `slaacd_flags`/`resolvd_flags` |
| `dhcrelay` | `network` | no config file; validated flags for `dhcrelay(8)`/`dhcrelay6(8)`, reloads | `dhcrelay_flags`, `dhcrelay6_flags` |
| `httpd` | `network` | `etc/opnrs/httpd.conf`, optional `var/www/.../index.html`, `httpd -n -f`, reload | `httpd_flags` |
| `unwind` | `network` | `etc/opnrs/unwind.conf`, optional `etc/opnrs/unwind-blocklist`, `unwind -n -f`, reload | `unwind_flags` |
| `snmpd` | `network` | private 0600 `etc/opnrs/snmpd.conf`, `snmpd -n -f`, reload | `snmpd_flags` |
| `lldpd` | `network` | no config file; reload | `lldpd_flags=""` |
| `smtpd` | `network` | `etc/opnrs/smtpd.conf`, `smtpd -n -f`, reload | `smtpd_flags` |
| `proxies` | `network`, `firewall` | pf anchor `opnrs-plugin-proxies` with ftp/tftp divert rules + proxy dynamic anchors; reloads | `ftpproxy_flags`, `tftpproxy_flags` |
| `ftpd` | `network` | standalone rc.d flags or inetd entry, passive port sysctls, `etc/opnrs/ftpd` anchor for allowed networks; reloads `sysctl`/`rcctl` | `ftpd_flags` (standalone) |
| `rarpd` | `network` | `etc/ethers`, managed `/etc/hosts` block (`ManagedBlock` merge), service flags; reload `rcctl restart rarpd` | `rarpd_flags` |
| `webfilter` | `squid` | `etc/opnrs/webfilter/categories/*.txt`, `etc/opnrs/webfilter/block_pages/ERR_OPNRS_*.html`; consumed by Squid config | none |
| `antivirus` | `squid` (packages `clamav`, `c-icap`) | `etc/opnrs/antivirus/{clamd,c-icap,squidclamav}.conf`; Squid ICAP lines; capability status endpoint | none |

Dependencies must be explicitly enabled; cycles, unknown plugins, disabled dependencies and
duplicate/invalid ids are errors. Rendering order is deterministic topological order.

## 5. pf(4) stack layout

`PluginRegistry::render_all` assembles the pf stack when the `firewall` plugin is active:

```
/etc/pf.conf                 # main ruleset
/etc/opnrs/pf/opnrs-nat.anchor
/etc/opnrs/pf/opnrs-filter.anchor
/etc/opnrs/pf/opnrs-plugin-<id>.anchor   # optional plugin pf_anchor bodies
```

- Main `/etc/pf.conf`: the header, `set ...` options (skip interfaces, block-policy, state-policy,
  optimization, syncookies, state-defaults, reassemble, limits in the order states, src-nodes,
  frags, tables, table-entries, anchors, pktdelay-pkts, timeouts, loginterface), alias tables
  (`table <NAME> persist { ... }`; URL aliases are empty), persistent overload tables
  (`table <name> persist` once per overload table referenced by an enabled rule, in first-use order,
  after aliases and extra tables and before traffic shaping and anchors), and anchor directives in
  evaluation order: NAT anchor → plugin anchors → filter anchor. Anchor load paths are absolute
  `/etc/opnrs/pf/<name>.anchor`.
- NAT anchor (OpenBSD 7.x/8.x rule options):
  - port forwards: `pass in quick on <if> <af> proto <p> from <src> to <dst> port <dport> rdr-to <ip> port <rport>`
  - outbound NAT: `match out on <if> <af> [proto <p>] from <src> to <dst> nat-to (<if>|<ip>|<ALIAS>) [static-port]`
  Because outbound uses `match` (not `pass`), firewall filtering still decides pass/block in the
  filter anchor. Port forwards are `pass in quick` and must precede the filter anchor's default deny.
- Filter anchor: enabled rules in order (`pass|block|block return|match`, direction, optional
  `log`, optional `quick`, `on <if>`, `inet|inet6`, `proto`, `from ... to ...`, `icmp-type`,
  `flags`, state, `label`, schedule comment), then the firewall plugin appends
  `block drop log quick all label "opnrs-default-deny"`, which makes default-deny explicit.

  For pass rules with state tracking, state options render in one parenthesized list after the
  state clause in the order `max-src-states`, `max-src-nodes`, `max-src-conn`,
  `max-src-conn-rate C/S`, `source-track`, `overload <table>` with optional `flush` or
  `flush global` suffix, `no-sync`, `pflow`. A rule with only `pflow` keeps `keep state (pflow)`.
  Each overload table referenced by an enabled included rule also gets a generated
  `block drop log quick from <table> label "opnrs-overload-<table>"` immediately before the first
  included rule that references the table, so earlier rules such as an SSH guard still match first.
  Disabled rules and rules inactive under a schedule emit no overload table or block rule.
- Validation command: `pfctl -nf @ROOT@/etc/pf.conf`; reload: `pfctl -f @ROOT@/etc/pf.conf` then
  `pfctl -e` (allow failure), or `pfctl -d` when `firewall.settings.enabled = false`.

## 6. Rendered artifacts, validators and reloads

| Artifact | Source | Mode |
|---|---|---|
| `etc/pf.conf`, `etc/opnrs/pf/*.anchor` | firewall/nat/plugins | 0644 |
| `etc/hostname.<device>` | `network` | 0644 |
| `etc/opnrs/{dhcpd,unbound,rad,ntpd,bgpd,ospfd}.conf` | services plugins (when enabled) | 0644 |
| `etc/opnrs/{dhcpleased,dhcp6leased,httpd,unwind,smtpd}.conf`, `etc/opnrs/unwind-blocklist`, `var/www/.../index.html` | phase-3 network plugins | 0644 |
| `etc/opnrs/squid.conf`, `etc/opnrs/squid_users` (APR1-MD5 crypt proxy users, 0644) | `squid` plugin | 0644 |
| `etc/opnrs/webfilter/categories/*.txt`, `etc/opnrs/webfilter/block_pages/ERR_OPNRS_*.html` | `webfilter` plugin | 0644 |
| `etc/opnrs/antivirus/{clamd,c-icap,squidclamav}.conf` | `antivirus` plugin | 0644 |
| `etc/ethers`, managed block in `etc/hosts` | `rarpd` plugin (`ManagedBlock` merge preserves unrelated lines) | 0644 |
| `etc/opnrs/snmpd.conf` | `snmpd` plugin (community/USM keys) | 0600 sensitive |
| `etc/sysctl.conf` | `opnrs-apply::system` | 0644 |
| `etc/rc.conf.local` | `opnrs-apply::system` | 0644 |

`etc/rc.conf.local` contains `opnrsd_flags=""`, `pkg_scripts="opnrsd ..."` (including
package-backed services such as Squid, Suricata and generated OpenVPN instances), `pf=YES` when the
firewall is active, and `<service>_flags="..."` for each active service. OpenBSD `/etc/rc` starts
package daemons listed in `pkg_scripts`, so opnrsd starts on boot. `etc/sysctl.conf` sets IPv4/IPv6
forwarding=1, redirects=0 and source-route=0, and a `sysctl` reload command applies it immediately.

## 7. Apply transaction

```mermaid
sequenceDiagram
  participant H as Handler/CLI
  participant A as opnrs-apply
  participant F as Filesystem (root)
  participant E as CommandExecutor
  H->>A: apply(registry, config, executor, opts)
  A->>A: build_output = registry.validate_config + render_all + system_output + output.validate
  A->>F: snapshot every existing target file into backups/<id>/ (0700 dir, 0600 files)
  A->>F: atomic_write each artifact (temp file, fsync, chmod exact, rename)
  loop validators
    A->>E: execute resolved CommandSpec (@ROOT@ -> root)
    alt non-zero and !allow_failure
      A->>F: rollback (restore old files, delete new files)
      A-->>H: Err(Apply(.. rolled back))
    end
  end
  loop reloads
    A->>E: execute reload
    alt non-zero and !allow_failure
      A->>F: rollback files
      A->>E: best-effort replay of reloads (restore previous runtime state)
      A-->>H: Err(Apply(.. rolled back))
    end
    opt allow_failure non-zero
      A->>A: record warning, continue
    end
  end
  A-->>H: ApplyReport { applied, artifacts_written, validators_run, reloads_run, warnings, backup_dir, log }
```

`dry_run` skips all filesystem and command side effects. Successful non-dry-run apply clears the
web `dirty` flag and writes an audit event (`apply`). In the UI, `dirty` drives the pending-changes
apply banner.

## 8. Web layer data flow

```mermaid
flowchart LR
  Browser[Browser / API client] --> MW[security headers + body limit]
  MW --> API[api_router /api/v1]
  MW --> UI[ui_router SSR pages]
  API --> Auth[api_auth_middleware: session cookie / Bearer token + CSRF]
  UI --> UAuth[ui_auth_middleware: cookie session -> /login redirect]
  Auth --> State[AppState]
  UAuth --> State
  State --> Cfg[(RwLock<Config> + ConfigStore revisions)]
  State --> Reg[PluginRegistry]
  State --> Exec[CommandExecutor: System / Mock / Simulated]
  State --> Audit[(audit.jsonl 0600)]
  State --> Sessions[SessionStore]
  State --> Limiter[LoginLimiter]
  State --> History[VecDeque<MetricSample> max 60]
```

- Config mutations (`mutate_config`) take a lock, apply the closure to a cloned `Config`, validate
  through the plugin registry, save a revision, swap in memory, mark `dirty` and audit the action.
- `collect_status` runs `uname -sr`, `ifconfig -a`, `route -n show -inet`, `route -n show -inet6`,
  `rcctl ls on`, `pfctl -s info`, `netstat -i -b -n`, parses outputs (`opnrs-net` parsers,
  `parse_pf_info`, `parse_netstat_bytes`), records a `MetricSample` in history and returns
  `SystemStatus`. Command failures are captured in `command_errors` rather than failing requests.
- `opnrsd serve` spawns a background task sampling status every 5 seconds; the dashboard renders
  line charts (RX/TX bytes per second, pf state entries) and per-interface volume bars as inline SVG.

## 9. Executors

- `SystemExecutor`: `std::process::Command`, `env_clear()`, fixed `PATH`, stdin null, captures
  stdout/stderr/status; never a shell.
- `MockExecutor` (`opnrs-core::testing`): records `CommandSpec`s and replies from a FIFO queue;
  used across crate/web tests.
- `SimulatedExecutor` (`opnrs-web::simulated`): deterministic OpenBSD 8.0-like outputs (interfaces
  including fake `em0`/`em1`/`wg0`, routes, pf info, advancing traffic counters, ping/traceroute/dig);
  used by `opnrsd --simulate` and Playwright E2E tests. Never used on a real firewall. `AppState`
  tracks whether simulation is active; `/api/v1/health` and `/api/v1/status` expose `simulated`,
  and the UI shows a prominent red simulation banner, so mocked data cannot be mistaken for live
  OpenBSD state. The OpenBSD lab copy runs the real `SystemExecutor` without `--simulate`.

## 10. Logging

`opnrsd` parses CLI arguments, resolves the Tokio runtime thread bounds (`--threads`/`--blocking-threads`, environment variables or `[web] worker_threads`/`blocking_threads`, with a bounded derived blocking pool), builds the runtime and initializes logging once through `opnrs-logging`. The crate builds a `tracing-subscriber` with an `EnvFilter` from `--log-level` / `OPNRS_LOG` (default `info`) and layers for the enabled sinks. The console layer writes to stderr using a text or JSON formatter and a color policy from `--log-color` (auto checks whether stderr is a terminal and honors `NO_COLOR`). The optional file layer appends text or JSON lines to a file opened once at init, creating parent directories and mode 0600 on Unix, and is opened before the OpenBSD sandbox is applied. Both sinks can be active at the same time; if both are disabled, initialization returns an error.

All crates emit events through the `tracing` facade macros with structured fields. For `serve` (including the no-subcommand default serve), the daemon logs the startup banner at info level through the same subscriber, so it reaches each enabled sink and is hidden by filters below info. The banner records version, platform, pid, timestamp, sanitized argv, effective serve arguments and logging settings, recognized environment variables and a logging summary. Values after `--admin-password` in argv are redacted in both `--flag VALUE` and `--flag=VALUE` forms, sensitive environment values show `<redacted>`, and absent values show `<unset>`. Redaction helpers live in `opnrs-logging`; sensitive commands use `CommandSpec::redacted()`.

The diagnostic log at `<root>/var/log/opnrs/opnrsd.log` is separate from the audit log at `<root>/var/log/opnrs/audit.jsonl`. Rotation is external (for example `newsyslog`); the daemon does not rotate the file. See [LOGGING.md](LOGGING.md) for flags, examples, filters and troubleshooting.

## 11. OpenBSD runtime integration

- `opnrsd serve` initializes logging and emits the startup banner before serve startup begins. On OpenBSD it applies `unveil(2)` and `pledge(2)` after loading config, initializing logging (opening the log file), opening the audit log and creating listeners/TLS config (`sandbox::spec`/`apply`). The specification is pure data and unit-tested on all platforms; non-OpenBSD builds treat sandboxing as a no-op.
- Packaging: `packaging/openbsd/rc.d/opnrsd`, `packaging/openbsd/install.sh`.
- TLS: rustls (ring provider) with PEM cert/key; plain HTTP served with `axum::serve`, TLS with a
  hyper HTTP/1.1 accept loop using `tokio-rustls`.

## 12. Real OpenBSD compatibility notes (verified on OpenBSD 8.0)

Validating rendered configurations with real OpenBSD 8.0 tools on the lab VM caught the following
problems, all of which are fixed:

1. pf NAT syntax: OpenBSD 8.0 removed classic `rdr ... ->` / `nat on ... ->`. OPNrs now emits
   `pass in quick ... rdr-to ...` and `match out ... nat-to ...`, and orders the NAT anchor before
   the filter anchor.
2. Unbound DNSSEC: OpenBSD's unbound build rejects `dnssec-validation`. OPNrs relies on the
   default validator module and `auto-trust-anchor-file: "/var/unbound/db/root.key"`
   (bootstrapped with `unbound-anchor` before `unbound-checkconf`), and uses
   `module-config: "iterator"` when DNSSEC is disabled.
3. RAD options: rad.conf requires `autonomous address-configuration yes|no`,
   `managed address configuration yes|no` and `other configuration yes|no`.
4. `hostname.if`: options are ordered topology → description → MTU → addressing → `up`. OpenBSD
   base has no DHCPv6 address client, so `Ipv6Mode::Dhcp6` is rejected by validation and removed
   from the UI. SLAAC/autoconf, static IPv6 and `dhcp6leased` PD are the supported paths.
5. `dhcpd -n -c`, `ntpd -n -f`, `bgpd -n -f`, `ospfd -n -f`, `rad -n -f`, `unbound-checkconf` and
   `pfctl -nf` all return success for the full-feature rendered configuration.

See [PHYSICAL_TESTS.md](PHYSICAL_TESTS.md) for the validation evidence and lab procedure.

## 13. Native parity extensions

The native parity extensions add typed modules and plugins without importing third-party daemons:

- `opnrs-pf`: `TrafficShapingConfig` models OpenBSD 8.0 native bandwidth `queue` trees
  (`TrafficQueue`: root/child, bandwidth/min/max/burst/flows/qlimit/default) and `ShapingPolicy`
  entries that generate `pol_<name>` queues plus `match out ... set queue` rules. Filter rules can
  set `queue`. The module also keeps state/source limiters, rule `set delay`/`set prio`, NAT
  `OutboundNatMode`, `OneToOneNat` (`binat-to`), `Nptv6Rule`, port-forward `nat_reflection`, rule
  `gateway`/`reply_to`, `pflow`, and `render_filter_anchor_at_with_context` for scheduled and
  failover anchor reloads. OpenBSD 8.0 `pfctl` resolves limiter names while loading anchors but
  rejects queue declarations inside anchors, so the filter anchor repeats limiter definitions and
  policy match rules while queue declarations live in the main `pf.conf`.
- `opnrs-net`: `IpAlias`, `PppoeInterface` (PPPoE hostname/runtime commands, secret redaction), `TunnelInterface` (GIF/GRE/VXLAN), and `GatewayGroup` (failover/load-balance route targets with weights).
- `opnrs-services`: `ha` (CARP, pfsync, config sync, sysctl entries), `acme` (acme-client.conf), `ddns` (DynDNS2/HTTP/RFC 2136), `captiveportal` (pf anchor + tables `opnrs_cp_authed` and `opnrs_cp_bypass`, bypass entries), `pflow` (flow export commands), `syslog` (OpenBSD 8.0 syslog.conf grammar), `monitor` (metrics/alerts/webhooks/SMTP model), `ftpd`, `rarpd`, `webfilter` (policy evaluation, category parsing, block pages, Squid rule rendering), `squid` (proxy users, SSL bump, delay pools, ICAP), `antivirus` (ClamAV/c-icap configs), plus Unbound TLS/DNS64/blocklist/lease records, dhcpd advanced options/lease parser and IPsec certificate/mobile/EAP-RADIUS/radius config.
- `opnrs-auth`: LDAPv3 BER client (bind/search/user-bind, TLS), native RADIUS PAP client (MD5 request/response authenticators, retries, Class mapping), RFC 6238 TOTP and external sessions.
- `opnrs-runtime`: HTTP/1.1 client with rustls, persistent JSONL metrics store + Prometheus output, Argon2id+ChaCha20-Poly1305 encrypted backups, RFC 2136+TSIG packet builder/HTTP DDNS URL templates, webhook/SMTP notifications and TCP probes.
- `opnrs-web`/`opnrsd`: new plugins (ha, multiwan, shaper, acme, ddns, captiveportal, pflow, syslog, monitoring, aaa, backup, ftpd, rarpd, webfilter, antivirus), pages/API (including webfilter policy tester and category sync, antivirus status, Squid proxy-user/delay-pool/SSL-bump forms, portal bypass forms and shaping queue/policy forms), public `/portal` listener supervisor, scheduler/multi-WAN/monitoring/DDNS/config-sync/lease-DNS/backup/ACME/webfilter-source/portal-bypass background tasks, encrypted backup endpoints, TOTP login, and firewall visibility diagnostics (pflog, states, tables, neighbors, packet capture, activity, log viewer). The daemon builds its Tokio runtime with configurable worker and blocking thread limits for resource-constrained deployments.
- `unveil`/`pledge` specification adds `/dev/bpf`, `/var/log`, `/var/log/pflog`, `/var/db/dhcpd.leases`, `/var/www/acme`, `/etc/acme`, writable `/etc/hosts` and `/etc/ethers` for the new native features.
- DDoS protections (OpenBSD 8.0): `opnrs-pf` adds `Syncookies`, `StateDefaults`, `Reassembly`, `OverloadFlush` and `SourceTrack` models, expanded `PfSettings` limits, per-rule `max-src-*` options, `no-sync` and connection-rate overload tables with persisted tables and automatic block rules. `limit_src_states` is removed because OpenBSD 8.0 rejects `set limit src-states`. `opnrs-web` adds the settings and rule editor fields, the `/firewall/ddos` page, table flush/delete UI actions and `POST /api/v1/firewall/tables/{name}/flush`.
