# Operations guide

## 1. Files and directories

| Path | Mode | Content |
|---|---|---|
| `/usr/local/sbin/opnrsd` | 0755 | stripped release binary (daemon + CLI) |
| `/etc/rc.d/opnrsd` | 0555 | OpenBSD rc.d service script |
| `/etc/opnrs/config.toml` | 0600 | main configuration (hashes, WireGuard keys) |
| `/etc/opnrs/config.toml.last-good` | 0600 | last-known-good configuration copy for startup recovery |
| `/var/db/opnrs/revisions/*.json` | 0600 | revision history (metadata + TOML snapshot) |
| `/var/db/opnrs/backups/<snapshot>/...` | 0700 dirs / 0600 files | pre-apply file backups |
| `/var/log/opnrs/audit.jsonl` | 0600 | JSON-lines audit trail |
| `/var/log/opnrs/opnrsd.log` | 0600 | diagnostic log (file sink, opened once at logging init, rotated externally) |
| `/etc/pf.conf` | 0644 | generated pf ruleset (managed) |
| `/etc/opnrs/pf/*.anchor` | 0644 | NAT, filter and plugin anchors |
| `/etc/opnrs/{dhcpd,unbound,rad,ntpd}.conf` | 0644 | generated service configs |
| `/etc/opnrs/{bgpd,ospfd,ospf6d,ripd,dvmrpd,ldpd,mrouted,eigrpd}.conf` | 0600 | generated routing configs (routing daemons require private mode; bgpd may hold passwords) |
| `/etc/opnrs/{iked,isakmpd,sasyncd}.conf` | 0600 | IPsec configs (may contain PSKs/shared key; API/UI redact secrets) |
| `/etc/opnrs/{relayd,ifstated,inetd}.conf`, `/var/nsd/opnrs/nsd.conf` + `zones/` | 0644 | relayd, ifstated, inetd and NSD configs (NSD files must be readable by `_nsd`, not secrets) |
| `/etc/opnrs/{dhcpleased,dhcp6leased,httpd,unwind,smtpd}.conf`, `/etc/opnrs/unwind-blocklist`, `/var/www/.../index.html` | 0644 | phase-3 network daemon configs/generated HTTP docs |
| `/etc/opnrs/snmpd.conf` | 0600 | SNMP agent config (may contain community/USM keys; API/UI redact secrets) |
| `/etc/npppd/opnrs.conf`, `/etc/npppd/opnrs-users` | 0600 | NPPPD config/users (npppd requires files under `/etc/npppd/` and users contain passwords) |
| `/etc/hostname.<device>` | 0644 | generated interface files |
| `/etc/rc.conf.local` | 0644 | generated service enablement/flags (managed) |
| `/etc/sysctl.conf` | 0644 | forwarding/hardening sysctls (managed) |

`--root DIR` moves every path below `DIR` (useful for staging/tests); `--config PATH` overrides the
config file location.

## 2. Build

```sh
# Limit parallelism to keep workstation/VM responsive; .cargo/config.toml also sets jobs = 2.
CARGO_BUILD_JOBS=2 cargo build -p opnrsd              # debug (with debug info)
CARGO_BUILD_JOBS=2 cargo build --release -p opnrsd    # release: opt-level 3, LTO thin, strip=symbols
file target/release/opnrsd                            # ... stripped
```

The release profile (`Cargo.toml [profile.release]`) enables `strip = "symbols"`, `lto = "thin"`,
`codegen-units = 1`, `panic = "abort"`; the release binary is ~9 MB on Linux. `install.sh` also
uses `install -s`.

## 3. CLI reference

```
opnrsd [COMMAND]        (no command = serve with defaults)

serve [--root DIR] [--config PATH] [--listen ADDR] [--tls-cert PEM] [--tls-key PEM]
      [--admin-user NAME] [--admin-password PW | env OPNRS_ADMIN_PASSWORD]
      [--no-sandbox] [--simulate]
init  [--root DIR] [--config PATH] [--admin-user NAME] [--admin-password PW]
      [--hostname H] [--domain D] [--timezone TZ] [--listen ADDR] [--force]
validate [--root DIR] [--config PATH]
render [--root DIR] [--config PATH] [--output-dir DIR]
apply  [--root DIR] [--config PATH] [--dry-run] [--backup-dir DIR]
version
sandbox-check [--root DIR]
```

Global logging options accepted before or after the subcommand:

```
--log-level FILTER       (env OPNRS_LOG, default info)
--log-format text|json   (env OPNRS_LOG_FORMAT, default text)
--log-color auto|always|never  (env OPNRS_LOG_COLOR, default auto)
--log-file PATH          (env OPNRS_LOG_FILE; serve defaults to <root>/var/log/opnrs/opnrsd.log)
--no-log-file            disable the file sink, overriding the default and env
--no-log-console         disable the stderr console sink
--threads N              Tokio worker threads 1-256 (env OPNRS_THREADS)
--blocking-threads N     Tokio blocking pool max threads 1-1024 (env OPNRS_BLOCKING_THREADS)
```

Precedence is CLI flag, then environment variable, then default. Console logs go to stderr so CLI
stdout JSON stays clean. If both sinks are disabled, logging initialization fails with a clear
error. See [LOGGING.md](LOGGING.md) for filter syntax, banner contents, JSON format and examples.

- `init` creates `Config::default()` overridden by flags, validates, hashes the admin password
  with Argon2id (production parameters), and saves the initial revision. If no password is supplied
  it generates a strong random one and prints it once to stderr. `--force` overwrites an existing
  config. Policy rejects passwords containing the username and shorter than 12 characters.
- `serve`: loads the config. When `config.toml` is missing, unparsable, or lacks an active
  administrator, it restores `/etc/opnrs/config.toml.last-good` or the newest valid revision
  atomically and logs `config.recovered`. If no configuration exists on a fresh install, it creates
  the default config plus an initial administrator and writes generated credentials to
  `<root>/root/opnrs-initial-admin.txt` (mode 0600) instead of printing them to the log stream. It
  applies CLI listen/TLS overrides in memory only (not persisted), validates, saves the initial
  admin if created, binds the listener, builds the TLS acceptor if cert+key are present, creates
  `AppState`, starts a 5-second metric sampler, applies unveil/pledge (unless `--no-sandbox` or
  `--simulate`), then serves. It shuts down gracefully on SIGINT/SIGTERM. `opnrsd` initializes
  logging after CLI parsing: console logs go to stderr and, by default, the file sink appends to
  `<root>/var/log/opnrs/opnrsd.log` with mode 0600. Use the global logging flags or `OPNRS_LOG*`
  environment variables to change level, format, color or sinks. `opnrsd` logs a startup banner at
  info level to every enabled sink, including stderr and the log file.
- `validate`: prints every issue with severity/path/code/message; exit 0 valid, 1 invalid.
- `render`: prints JSON `{artifacts, validators, reloads, warnings}`; with `--output-dir` writes the
  artifacts below that directory with exact modes.
- `apply`: builds the plan via the plugin registry, backs up replaced files, writes artifacts into
  `--root`, runs validators and reloads through `SystemExecutor`, rolls back on failure; prints the
  `ApplyReport` JSON. `--dry-run` performs no writes/commands.
- `--simulate`: uses `SimulatedExecutor` (no real OpenBSD commands run) for local demos/E2E; logs a
  warning.

### Runtime threads

OPNrs builds its Tokio runtime with bounded worker and blocking thread pools. The settings are
global and apply to every `opnrsd` subcommand, including `serve`.

Global flags accepted before or after the subcommand:

```
--threads N             Tokio worker threads, 1-256 (env OPNRS_THREADS)
--blocking-threads N    maximum Tokio blocking pool threads, 1-1024 (env OPNRS_BLOCKING_THREADS)
```

The configuration file accepts the same limits under `[web]`:

```toml
[web]
worker_threads = 1
blocking_threads = 4
```

Both keys are optional and default to unset. Values outside `1..=256` for `worker_threads` or
`1..=1024` for `blocking_threads` fail validation. If both keys are set and `blocking_threads` is
smaller than `worker_threads`, validation emits a warning but keeps the configuration valid.
Invalid flag or environment values fail during CLI parsing, before the runtime starts.

Resolution order for worker threads is `--threads`, then `OPNRS_THREADS`, then
`web.worker_threads`, then the available CPU count from `std::thread::available_parallelism`
(falling back to 1). Resolution order for blocking threads is `--blocking-threads`, then
`OPNRS_BLOCKING_THREADS`, then `web.blocking_threads`, then a bounded default derived from the
effective worker count:

```
clamp(worker_threads * 4, 4, 64)
```

For example, 1 worker derives 4 blocking threads, 2 workers derive 8, and 16 or more workers
derive 64. This replaces Tokio's default blocking pool limit of 512 threads so small VMs do not
grow an unbounded blocking pool under load. OPNrs logs the resolved settings at info level as
`configured Tokio runtime` with `worker_threads` and `blocking_threads` fields.

For a 1 vCPU / small RAM VM, configure the smallest pool that still handles background status
sampling and command execution:

```sh
opnrsd serve --threads 1 --blocking-threads 4
```

or persist it in `/etc/opnrs/config.toml`:

```toml
[web]
worker_threads = 1
blocking_threads = 4
```

For an OpenBSD VM used for builds and full test runs, 3 vCPU is the recommended baseline. Runtime
thread limits can still be lowered on that VM, for example in `opnrsd_flags` in
`/etc/rc.conf.local` or in `[web]`, without changing the VM CPU count.

To verify the effective values, check the log line that the daemon emits at startup or that any
CLI command emits:

```sh
grep 'configured Tokio runtime' /var/log/opnrs/opnrsd.log
```

or with a one-off validation command:

```sh
opnrsd validate --root /tmp/opnrs-root --threads 1 --blocking-threads 4
```

The stderr line includes `worker_threads=1 blocking_threads=4`. Environment variables
`OPNRS_THREADS` and `OPNRS_BLOCKING_THREADS` also appear in the `serve` startup banner's
Environment section as additional `OPNRS_*` entries.

## 4. OpenBSD deployment

1. Install OpenBSD 8.0 (or newer) base system. Required base daemons/tools: `pfctl`, `ifconfig`,
   `route`, `sysctl`, `dhcpd`, `unbound`, `unbound-checkconf`, `unbound-anchor`, `rad`, `ntpd`,
   `bgpd`, `ospfd`, `rcctl`.
2. Build/install Rust (`pkg_add rust` or rustup toolchain) and build:
   `CARGO_BUILD_JOBS=2 cargo build --release -p opnrsd`.
3. Install: `doas sh packaging/openbsd/install.sh ./target/release/opnrsd`. The script installs the
   binary, rc.d script and docs, and creates `/etc/opnrs`, `/var/db/opnrs`, `/var/log/opnrs` (0700).
4. Initialise: `doas /usr/local/sbin/opnrsd init --hostname fw01 --domain home.arpa --listen 0.0.0.0:8443`
   (or edit config via `init --admin-password`). Edit `/etc/opnrs/config.toml` to set
   `[web.tls] cert_path/key_path`; generate a self-signed cert with
   `openssl req -x509 -newkey rsa:2048 -nodes -days 825 ...`.
5. Validate/render/apply:
   `doas /usr/local/sbin/opnrsd validate`
   `OUT=$(mktemp -d /tmp/opnrs-render.XXXXXX); doas /usr/local/sbin/opnrsd render --output-dir "$OUT"`
   `doas /usr/local/sbin/opnrsd apply --dry-run`
   `doas /usr/local/sbin/opnrsd apply`
6. Start: `doas rcctl start opnrsd` (or reboot; `apply` writes `opnrsd_flags=""`
   and `pkg_scripts="opnrsd ..."` into `/etc/rc.conf.local`, and adds package-backed services
   managed by enabled plugins to the list).

### Generated rc.conf.local flags

```
opnrsd_flags=""
pkg_scripts="opnrsd"
pf=YES
dhcpd_flags="-c /etc/opnrs/dhcpd.conf"
unbound_flags="-c /etc/opnrs/unbound.conf"
rad_flags="-f /etc/opnrs/rad.conf"
ntpd_flags="-f /etc/opnrs/ntpd.conf"
bgpd_flags="-f /etc/opnrs/bgpd.conf"
ospfd_flags="-f /etc/opnrs/ospfd.conf"
ospf6d_flags="-f /etc/opnrs/ospf6d.conf"
ripd_flags="-f /etc/opnrs/ripd.conf"
route6d_flags="-N em0 -s -u"
dvmrpd_flags="-f /etc/opnrs/dvmrpd.conf"
ldpd_flags="-f /etc/opnrs/ldpd.conf"
mrouted_flags="-c /etc/opnrs/mrouted.conf"
eigrpd_flags="-f /etc/opnrs/eigrpd.conf"
iked_flags="-f /etc/opnrs/iked.conf"
isakmpd_flags="-c /etc/isakmpd/isakmpd.conf"
sasyncd_flags="-c /etc/opnrs/sasyncd.conf"
relayd_flags="-f /etc/opnrs/relayd.conf"
npppd_flags="-f /etc/npppd/opnrs.conf"
nsd_flags="-c /var/nsd/opnrs/nsd.conf"
inetd_flags="/etc/opnrs/inetd.conf"
ifstated_flags="-f /etc/opnrs/ifstated.conf"
dhcpleased_flags="-f /etc/opnrs/dhcpleased.conf"
dhcp6leased_flags="-f /etc/opnrs/dhcp6leased.conf"
dhcrelay_flags="-i vether0 192.0.2.10"
dhcrelay6_flags="-i vether1 2001:db8::10%em0"
httpd_flags="-f /etc/opnrs/httpd.conf"
unwind_flags="-f /etc/opnrs/unwind.conf"
snmpd_flags="-f /etc/opnrs/snmpd.conf"
smtpd_flags="-f /etc/opnrs/smtpd.conf"
ftpproxy_flags="-b 127.0.0.1 -p 8021"
tftpproxy_flags="-l 127.0.0.1 -p 6969"
```

The generated `/etc/rc.conf.local` includes only services whose plugin or config is enabled.
Disabling a plugin removes its entries from `rc.conf.local` on the next apply and hides its UI/API
until re-enabled. OpenBSD 8.0's `snmpd` needs explicit `snmpv3` in each `listen on` line when
`snmpv2c` is also enabled; the renderer emits both so SNMPv2c and SNMPv3 coexist. `dhcrelay6`
requires `%interface` on unicast IPv6 destinations; the model rejects destinations without an
output interface. At boot OpenBSD rc.d starts them with these flags and passes the generated config
paths explicitly. For unbound, the stock rc.d `rc_pre` runs
`unbound-checkconf -o auto-trust-anchor-file` and `unbound-anchor -a <path>` if the root key file is
missing; OPNrs also emits `unbound-anchor -a @ROOT@/var/unbound/db/root.key` (allow failure) before
`unbound-checkconf` during apply.

### rc.d script

`packaging/openbsd/rc.d/opnrsd`:
```ksh
daemon="/usr/local/sbin/opnrsd"
daemon_flags="serve --root / --config /etc/opnrs/config.toml"
daemon_logger="daemon.info"
daemon_user="root"
rc_bg=YES
. /etc/rc.d/rc.subr
rc_pre() { [[ -x $daemon ]]; }
rc_cmd $1
```
`rc_bg=YES` marks opnrsd as a foreground daemon that rc.subr starts in the background and checks
with `rc_check`. OpenBSD 8.0 rc.subr requires `rc_bg=YES` whenever `daemon_logger` is set, so
omitting it makes `rcctl start opnrsd` fail with `daemon_logger needs rc_bg to be set to 'YES'`.
The script supports `rcctl start|stop|restart|check`, with graceful shutdown on SIGTERM.

## 5. TLS & reverse proxy

- Set `[web.tls] cert_path = "/etc/ssl/opnrs/cert.pem"` and `key_path = "/etc/ssl/opnrs/key.pem"`.
- `opnrsd` loads PEM certificates/private key via `rustls-pemfile`, uses rustls 0.23 with the ring
  provider, ALPN `http/1.1`, and serves HTTPS via a hyper HTTP/1.1 accept loop.
- With TLS enabled: cookies get `Secure`, responses include
  `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
- Behind a TLS-terminating reverse proxy, keep the listener on loopback and set
  `web.secure_cookies = true` to force `Secure` cookies.
- Default config listens on `127.0.0.1:8080` (local-only HTTP) and validation warns when binding
  a non-loopback address without TLS.

## 6. Backups, revisions, restore

- Each successful config mutation saves `config.toml`, updates `config.toml.last-good`, and writes
  a revision JSON in `/var/db/opnrs/revisions/`. If `config.toml` is corrupt or missing at startup
  or during a CLI load, OPNrs restores the last-known-good copy, then falls back to the newest valid
  revision, and rewrites the live file atomically with mode 0600. The UI Backups page and API
  `/api/v1/revisions` list revisions; rollback restores and records a new revision.
- Full backup export: UI button (admin) or `GET /api/v1/config/export` → unredacted config JSON
  attachment (contains password hashes/tokens/WireGuard keys, so protect it).
- Import: UI textarea or `POST /api/v1/config/import`. OPNrs validates the config before saving and
  rejects it when it has no active admin or invalid sections. Apply afterwards to activate.
- File-level apply snapshots live under `/var/db/opnrs/backups/<timestamp-id>/` (equivalent paths
  below); OPNrs creates them only when it replaces pre-existing files and keeps them for manual
  recovery.

## 7. Monitoring & troubleshooting

- `GET /api/v1/health` (public): liveness + `dirty` flag.
- `GET /api/v1/status`: parsed platform, interfaces, routes, rc services, pf enabled/state entries,
  traffic counters, command errors.
- Logs: diagnostic logging writes to stderr and, for `serve`, to `/var/log/opnrs/opnrsd.log`
  (mode 0600). Run `OPNRS_LOG=debug opnrsd serve ...` for debug output, `--log-format json` for
  JSON lines, `--log-file PATH` to choose a file, or `--no-log-file` / `--no-log-console` to
  disable a sink. The `serve` startup banner appears in the log file and on stderr at info level, so
  filters below info hide it. On OpenBSD, the daemon opens the log file before it applies
  `unveil`/`pledge`, and `/var/log/opnrs` is in the unveil list. Rotation is external (for example
  `newsyslog`); the daemon opens the file once in append-only mode and does not rotate it. Audit
  events stay separate in `/var/log/opnrs/audit.jsonl` (UI System ▸ Audit Log, admin API
  `/api/v1/audit`). See [LOGGING.md](LOGGING.md) for the full guide.
- Apply failures: API/UI return/log the failing validator or reload command (redacted) and state
  that the configuration was rolled back; the `dirty` flag remains set. Check `pfctl -nf /etc/pf.conf`,
  `dhcpd -n -c /etc/opnrs/dhcpd.conf`, `unbound-checkconf /etc/opnrs/unbound.conf`,
  `rad -n -f /etc/opnrs/rad.conf`, `ntpd -n -f /etc/opnrs/ntpd.conf`,
  `bgpd -n -f /etc/opnrs/bgpd.conf`, `ospfd -n -f /etc/opnrs/ospfd.conf`.
- Port 80/443/8080 conflict or bind failure: server exits with `cannot bind <addr>`; adjust
  `web.listen` / `--listen`.
- Sandbox issues on OpenBSD: run once with `--no-sandbox` to diagnose; `opnrsd sandbox-check`
  prints the unveil/pledge spec.

## 8. Known operational notes

- OPNrs generates `/etc/rc.conf.local` and `/etc/sysctl.conf` in full (dedicated appliance model).
  It emits routing domain assignments for rc.d services as `<service>_rtable=N`; OpenBSD
  `rc.subr` launches the daemon through `route -T N exec` and manages its pid/socket inside that
  routing table. Use `network.rdomains` for definitions and native daemon keywords where present
  (`rdomain` for ospfd/ospf6d/ripd/eigrpd/ldpd, `rtable` for bgpd and relayd routers, `wgrtable`
  for WireGuard, `tunneldomain` for MPLS/tunnel underlays, `on rdomain`/`rtable` for pf rules).
  GRE-family tunnels add `net.inet.gre.allow=1` and GIF tunnels add `net.inet.ipip.allow=1` to
  `/etc/sysctl.conf` and runtime sysctl reloads.
- `pf` is enabled via `pf=YES`; the generated `/etc/pf.conf` is loaded by opnrsd apply and at boot
  by the base `pf` rc script. Rules use `set skip on lo0` by default. Persistent overload tables
  created by connection-rate rules stay in the kernel until flushed from Firewall ▸ DDoS Protection,
  `POST /api/v1/firewall/tables/{name}/flush`, or `pfctl -t <name> -T flush`. The generated overload
  block rule sits immediately before the first rule that references the table, so earlier rules such
  as an SSH guard still match first. OpenBSD 8.0 rejects `set limit src-states`; use per-rule
  `max-src-states` instead of the removed `limit_src_states` setting.
- The daemon schedule evaluator rewrites and reloads `opnrs-filter` on its 30-second tick when
  active time-scheduled rules change.
- `unveil`/`pledge` paths include `/etc` and the custom `--root` for writing hostname/pf/rc files,
  `/usr/local` and `/var` so UI package install/remove and package-created runtime directories work,
  `/dev/pf` for pfctl, `/var/unbound` for DNS trust-anchor work, `/var/nsd` for authoritative DNS
  runtime/zones and `/var/run` for pidfiles/daemon control sockets; `/etc/hosts` and `/etc/ethers`
  are writable for rarpd and `/etc/opnrs` covers web filter/antivirus/Squid files. OPNrs skips
  paths that do not exist yet at startup because `unveil(2)` returns ENOENT for them. The daemon
  opens the diagnostic log file before `unveil`/`pledge`, and `/var/log/opnrs` is already in the
  unveil list.
  Review `crates/opnrsd/src/sandbox.rs` for your deployment; child daemons started via
  `rcctl restart` inherit the unveil list, so test daemon restarts under the sandbox on a dedicated VM.
- Uninstall: stop/disable `opnrsd`, remove `/etc/rc.d/opnrsd` and `/usr/local/sbin/opnrsd`; restore
  previous `/etc/pf.conf`, `/etc/rc.conf.local`, `/etc/sysctl.conf`, `/etc/hostname.*` from backups
  before removing `/etc/opnrs`, `/var/db/opnrs`, `/var/log/opnrs`.

## Native parity runtime files and tasks

Additional artifacts written by `opnrsd apply` when their plugins/sections are enabled:

| Path | Source |
|---|---|
| `etc/hostname.carpN`, `etc/hostname.pfsyncN` | `ha` plugin (CARP/pfsync; files containing passphrases are 0600) |
| `etc/hostname.pppoeN`, `etc/hostname.{gif,gre,mgre,egre,nvgre,vxlan}N`, `etc/hostname.{vlan,svlan}N`, `etc/hostname.{trunk,aggr}N`, `etc/hostname.{mpe,mpw,mpip}N`, `etc/hostname.bridgeN` | `network` plugin (VLAN/svlan, bridges, trunks, aggr LACP, PPPoE full options, tunnel modes, MPLS; PPPoE credential file 0600) |
| `etc/mail/spamd.conf`, `etc/mail/spamd.alloweddomains`, `etc/mail/spamd.key` | `spamd` plugin (spamd-setup lists, allowed domains and optional private 0600 sync key; PF diversion anchor `opnrs-plugin-spamd`) |
| `etc/opnrs/radiusd.conf` | `radiusd` plugin (private 0600; validated with `radiusd -n -f`) |
| `tftpboot/.opnrs-tftpd` | `tftpd` plugin directory marker when TFTP is enabled |
| `etc/opnrs/acme-client.conf` | `acme` plugin (`acme-client(1)`, validated with `acme-client -n`) |
| `etc/opnrs/syslog.conf` | `syslog` plugin (`syslogd(8)`, flags `-f /etc/opnrs/syslog.conf`) |
| `etc/opnrs/unbound-blocklist.conf`, `etc/opnrs/unbound-leases.conf` | populated by Unbound plugin and the background DHCP lease sync task |
| `etc/opnrs/iked.conf`, `etc/isakmpd/isakmpd.conf` + `isakmpd.policy`, `etc/opnrs/sasyncd.conf` | `ipsec` plugin (private 0600; isakmpd config/policy under its `/etc/isakmpd` unveil root; certificate/mobile/EAP-RADIUS fields) |
| `etc/opnrs/squid.conf`, `etc/opnrs/squid_users` | `squid` plugin: Squid proxy config (proxy auth, SSL bump, delay pools, ICAP) and APR1-MD5 crypt NCSA proxy users (mode 0644 for `_squid`) |
| `etc/opnrs/webfilter/categories/*.txt`, `etc/opnrs/webfilter/block_pages/ERR_OPNRS_*.html` | `webfilter` plugin: compiled category domain lists and policy block pages consumed by Squid |
| `etc/opnrs/antivirus/clamd.conf`, `c-icap.conf`, `squidclamav.conf` | `antivirus` plugin: optional ClamAV/c-icap/SquidClamAV configuration |
| `etc/ethers`, managed `/etc/hosts` block | `rarpd` plugin: MAC-to-hostname database and marked `/etc/hosts` block merged without touching unrelated lines |
| `etc/inetd.conf` (or appended entry in `etc/opnrs/inetd.conf`) | `ftpd` plugin in inetd mode; `/etc/rc.d/ftpd` flags in standalone mode |

Package daemons run as unprivileged users (`_squid`). When Squid, web filtering or antivirus is
enabled, `/etc/opnrs` must be traversable by `_squid` (for example mode `0711` or `0755`) while
`config.toml` stays `0600`; the live tests temporarily set this mode and restore the original
directory permissions with the baseline snapshot.

Runtime state below the deployment root:

- `/var/db/opnrs/metrics/YYYY-MM-DD.jsonl`: persistent monitoring samples (JSONL, 0600) for the Monitoring page and `/metrics` Prometheus output. Retention follows `monitoring.retention_days`.
- `/var/db/opnrs/alerts.jsonl`: fired/resolved alert events with duration hysteresis.
- Captive portal bypass table `opnrs_cp_bypass` is declared in `pf.conf` when MAC bypass entries are enabled and refreshed from `arp -an`/`ndp -an` every 15 seconds; the portal's authenticated table `opnrs_cp_authed` is flushed on apply/restart.
- Web filter category source sync metadata (last status/time/count and cached domains) is stored in the configuration section and updated by the background source tick and API/UI sync actions.
- `/var/db/opnrs/backups/encrypted/` and `/var/db/opnrs/backups/auto/`: encrypted `.opnrsbak` backups (Argon2id + ChaCha20-Poly1305, 0600); automatic backups can also POST the encrypted envelope to `backup.remote_url`.
- Captive portal: the plain HTTP portal listener binds `0.0.0.0:captiveportal.portal_port` while enabled (supervised every 2 s), serves `/portal` and uses the persistent pf table `opnrs_cp_authed` in `pf.conf`. Sessions expire via the background task and can be kicked from the API/UI.

Background tasks started by `opnrsd serve`: status sampler (5 s), firewall schedule evaluator (30 s, rewrites/reloads `opnrs-filter` anchor only on change), multi-WAN gateway health probes (5 s, reloads the anchor on route change), captive portal expiry (15 s), monitoring sampling/alert evaluation and DHCP lease DNS sync (5 s loop), DDNS updates (30 s check), HA config sync push (30 s check when `auto_push` is on), automatic encrypted backups (60 s check), and ACME renewal every 6 hours. `POST /api/v1/config/sync` lets an HA peer deliver and optionally apply its configuration.
