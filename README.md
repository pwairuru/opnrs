# OPNrs

> **Early alpha.** OPNrs is in active early development and has not been security audited or validated for production use. Test it in a lab or disposable virtual machine, keep backups, and do not expose it to untrusted networks. Interfaces, configuration formats and APIs may change without notice.

**A lean, secure firewall / router / gateway control plane for OpenBSD, written in Rust — with an OPNsense-style web UI, a complete REST API and a plugin architecture.**

OPNrs is a clean-room rebuild of the OPNsense idea for OpenBSD. Instead of importing FreeBSD
packages or third-party daemons, it drives the native OpenBSD base system directly and emits
native configuration for the base daemons:

| Function | Native OpenBSD base daemon / tool | OPNrs plugin |
|---|---|---|
| Packet filter, NAT, aliases, scheduling metadata, state limits and DDoS controls | `pf(4)` / `pfctl(8)` | `firewall`, `nat` |
| Interfaces, VLAN/svlan, bridges, trunk/aggr LACP, MPLS, tunnels, PPPoE, routing domains, gateways, routes | `ifconfig(8)`, `route(8)`, `sysctl(8)` | `network` |
| Spam filtering / greylisting | `spamd(8)`, `spamd-setup(8)`, `spamlogd(8)` | `spamd` |
| RADIUS server / TFTP server / RPKI-to-Router / BGP looking glass | `radiusd(8)`, `tftpd(8)`, `rtrd(8)`, `bgplgd(8)` | `radiusd`, `tftpd`, `rtrd`, `bgplgd` |
| DHCPv4 server | `dhcpd(8)` | `dhcp` |
| Recursive DNS resolver | `unbound(8)` + `unbound-checkconf(8)` + `unbound-anchor(8)` | `dns` |
| IPv6 router advertisements | `rad(8)` | `rad` |
| Time synchronisation | `ntpd(8)` | `ntp` |
| WireGuard tunnels | `wg(4)` via `ifconfig(8)` | `wireguard` |
| BGP / OSPF / RIP / EIGRP / LDP / DVMRP / multicast routing | `bgpd(8)`, `ospfd(8)` + `ospf6d(8)`, `ripd(8)` + `route6d(8)`, `eigrpd(8)`, `ldpd(8)`, `dvmrpd(8)`, `mrouted(8)` | `routing` |
| IPsec VPN / failover | `iked(8)`, `isakmpd(8)`, `sasyncd(8)` | `ipsec` |
| Load balancing / relay | `relayd(8)` | `relayd` |
| L2TP / PPTP VPN access | `npppd(8)` | `npppd` |
| Authoritative DNS | `nsd(8)` | `nsd` |
| Internet super-server | `inetd(8)` | `inetd` |
| Interface state machine | `ifstated(8)` | `ifstated` |
| DHCPv4 / DHCPv6-PD / SLAAC / resolvd clients | `dhcpleased(8)`, `dhcp6leased(8)`, `slaacd(8)`, `resolvd(8)` | `dhcpclient` |
| DHCPv4 / DHCPv6 relay agents | `dhcrelay(8)`, `dhcrelay6(8)` | `dhcrelay` |
| HTTP server | `httpd(8)` | `httpd` |
| Validating local DNS resolver | `unwind(8)` | `unwind` |
| SNMPv2c / SNMPv3 agent | `snmpd(8)` | `snmpd` |
| Link Layer Discovery Protocol | `lldpd(8)` | `lldpd` |
| SMTP server | `smtpd(8)` | `smtpd` |
| Transparent FTP / TFTP proxies | `ftp-proxy(8)`, `tftp-proxy(8)` | `proxies` |
| FTP server / reverse ARP (`ftpd`, `rarpd`) | `ftpd(8)`, `rarpd(8)` | `ftpd`, `rarpd` |
| Web filtering, block pages, category updates and traffic shaping | Squid proxy, PF `queue`/limiters | `squid`, `webfilter`, `shaper` |
| Optional antivirus scanning | ClamAV + c-icap via Squid ICAP | `antivirus` |

No shell is ever invoked: every external action is an argument-vector `CommandSpec` executed
through an `CommandExecutor` abstraction (real system executor in production, deterministic
mock/simulated executors in tests and `--simulate` demo mode). Configuration files are rendered,
validated with the real daemon config tests (`pfctl -nf`, `dhcpd -n`, `unbound-checkconf`,
`rad -n`, `ntpd -n`, `bgpd -n`, `ospfd -n`) and activated transactionally with automatic rollback.

## Screenshots

These screenshots show the installed OpenBSD 8.0 instance with the Dark theme and the Forest green primary colour preset. Theme, primary colour and interface density are browser-local preferences. Click a screenshot to open it at full size.

| Dashboard | Firewall rules |
|---|---|
| [![Dashboard with live charts in dark theme](docs/screenshots/dashboard.png)](docs/screenshots/dashboard.png) | [![Firewall rules list in dark theme](docs/screenshots/firewall-rules.png)](docs/screenshots/firewall-rules.png) |

| Live interface status | Unbound DNS settings |
|---|---|
| [![Live interface status in dark theme](docs/screenshots/status-interfaces.png)](docs/screenshots/status-interfaces.png) | [![Unbound DNS resolver settings in dark theme](docs/screenshots/services-dns.png)](docs/screenshots/services-dns.png) |

| Documentation drawer with local man page | Appearance controls (dark theme, Forest green) |
|---|---|
| [![Documentation drawer showing the trunk(4) manual page](docs/screenshots/documentation.png)](docs/screenshots/documentation.png) | [![Account menu with theme, primary colour and density controls](docs/screenshots/appearance.png)](docs/screenshots/appearance.png) |

## Features

| Area | Capabilities |
|---|---|
| Web UI | Server-rendered Axum and Askama interface with a searchable collapsible sidebar, responsive mobile drawer, light, dark and System themes, six primary colour presets plus a custom colour picker, Standard and Compact density, live dashboard charts, and a per-plugin documentation drawer that renders local OpenBSD manual pages. |
| REST API and automation | `/api/v1` JSON API with session and API token authentication, admin, operator and viewer roles, per-user section permissions, CSRF protection, audit events, configuration export and import, revision history and rollback. |
| Firewall and NAT | PF filter rules with IPv4/IPv6, TCP flags, ICMP types, schedules, aliases and queues; port forwarding, outbound NAT, 1:1 NAT and NPTv6; state policies, timeouts, limits, syncookies, DDoS protection and overload tables; GeoIP country tables; live pf states, tables, logs, neighbors and packet capture. |
| Network | Interface assignments, VLAN and svlan, bridges, trunks and LACP aggregation, MPLS, PPPoE, GIF/GRE/MGRE/EGRE/NVGRE/VXLAN tunnels, wireless hostap access points, routing domains and per-service rtables, gateways, static routes, gateway groups, multi-WAN policy routing and CARP/pfsync high availability. |
| Services | DHCPv4 server, DHCP/DHCPv6-PD/SLAAC clients, DHCP relays, Unbound DNS with TLS upstream and blocklist subscriptions, NSD authoritative DNS, IPv6 router advertisements, NTP, unwind resolver, HTTP server, SNMP, LLDP, SMTP, inetd, ifstated, relayd, spamd, RADIUS server, TFTP server, BGP looking glass, RPKI-to-Router, ftpd, rarpd, proxy configuration, ACME, dynamic DNS, captive portal, Prometheus metrics, pflow export, remote syslog, Squid proxy, web filtering, optional ClamAV/c-icap antivirus, Suricata IDS/IPS and OpenVPN. |
| Routing and VPN | BGP, OSPFv2/OSPFv3, RIP/RIPng, EIGRP, LDP, DVMRP and mrouted; WireGuard, IPsec IKEv1/IKEv2 with sasyncd failover and PPTP/L2TP npppd. |
| Security | Argon2id password hashing, password policy, hashed session and API tokens, TOTP, LDAP and RADIUS administrator authentication, RADIUS accounting, encrypted backups, optional TLS with optional or required mTLS, strict CSP, secret redaction in the UI, logs and API, and OpenBSD unveil/pledge sandboxing. |
| Operations | Transactional apply with pre-apply backup, daemon config validation, reload and automatic rollback on failure; startup logging banner to console and file sinks; plugin dependency management; System pages for users, tokens, plugins, backups and audit; OpenBSD install script, rc.d service, port recipe and bootable appliance ISO with first-boot wizard. |

## Implementation highlights

- **OpenBSD-only, pure Rust** workspace (`crates/opnrs-*`), edition 2021, release profile strips symbols.
- **OPNsense-like UI**: white top navbar, fixed collapsible sidebar with menu search, `#C03E14`
  primary accent, panels/tables, flash/apply banners, dark theme, responsive mobile drawer.
  Includes unified pages for IPv4/IPv6 paired daemons (OSPFv2/v3, RIP/RIPng, dual-stack LDP/EIGRP/BGP)
  and Start/Stop/Restart runtime service control on Status -> Services (plus `/api/v1/services`).
  Disabling a plugin hides its sidebar entries, direct UI pages/forms and API endpoints (404) until
  it is enabled again; disabled plugins also stop contributing validation, artifacts and services.
- **Server-rendered Axum + Askama templates** (auto-escaped, strict CSP with no inline scripts/styles)
  and a **full `/api/v1` JSON REST API** with the same validation, persistence, audit and apply engine.
- **Dashboard with charts**: interface traffic rate (RX/TX line chart), pf state-table history and
  per-interface traffic volume bars, fed by an in-memory sampler (5 s) and `netstat -i -b -n`.
- **Security**: Argon2id password hashes, random session tokens stored only as SHA-256, session-bound
  CSRF, HttpOnly/SameSite=Strict host-only cookies, RBAC (admin/operator/viewer) with per-user
  section page privileges, last-admin protection, login throttling with lockout, hashed API tokens,
  secret redaction everywhere, RADIUS accounting for admin and portal sessions, audit log
  (JSONL, 0600), strict validation against config/template/command/option injection, optional TLS
  (rustls) with optional or required mTLS client certificates, HSTS + Secure cookies, OpenBSD
  `unveil`/`pledge` sandbox.
- **Revision history & backups**: every config change is stored as a private revision; apply takes
  a 0700/0600 snapshot of replaced files and restores them on any validator/reload failure.
- **Plugin architecture**: dependency-resolved registry (topological order, cycle detection),
  per-plugin rendered artifacts/validators/reload commands/rc.d services/menus/pf anchors.
- **48 built-in plugins** cover the router/gateway base daemons above plus native parity
  features: CARP/pfsync/HA config sync, multi-WAN gateway groups and policy routing,
  virtual IPs/full PPPoE/GIF/GRE/MGRE/EGRE/NVGRE/VXLAN/MPLS, routing domains and per-service
  rtables, relayd load balancing with all scheduling modes/checks/TLS/proxy-protocol/redirects/
  routers, spamd with `spamd.conf`/allowed domains/PF diversion, RADIUS/TFTP/RPKI-RTR/BGP
  looking-glass daemons, NAT reflection and 1:1/NPTv6, OpenBSD 8.0 native PF bandwidth queues,
  shaping policies and state/source limiters plus DDoS protection (syncookies,
  state table limits, per-rule connection and rate limits with overload tables),
  firewall visibility (live
  pflog/states/tables/neighbors/capture), GeoIP country tables from local CSV exports,
  wireless hostap access points with restored OpenBSD wireless drivers, persistent non-RRD
  monitoring with Prometheus and webhook/SMTP alerts, pflow export, remote syslog, ACME
  (acme-client), dynamic DNS (DynDNS2/HTTP/RFC2136), DNS security blocklist subscriptions and
  threat feeds, customizable multi-method captive portal (local users, LDAP, Active Directory,
  RADIUS, password, voucher, click-through) with MAC/IP/network bypass entries, encrypted
  backups, LDAP/RADIUS/TOTP administrator
  authentication, FTP server (`ftpd`) and reverse ARP (`rarpd`) legacy services, web filtering
  policies/categories/block pages/category source updates, and package-backed Squid proxy with
  proxy users, SSL bump settings and delay pools plus Suricata IDS/IPS, optional ClamAV/c-icap
  antivirus integration and OpenVPN features whose
  packages install or remove automatically when the plugin is toggled. System > Packages and
  System > Firmware Update provide dedicated management pages. Runtime worker and blocking
  thread counts are configurable (`--threads`, `--blocking-threads`, `OPNRS_THREADS`,
  `OPNRS_BLOCKING_THREADS`, `[web] worker_threads`/`blocking_threads`) for small VMs. See
  [docs/PARITY.md](docs/PARITY.md) for the feature-by-feature parity table and remaining gaps.
- **Very comprehensive tests**: Rust unit/integration/adversarial suites per crate, CLI/binary
  tests, a headless Playwright end-to-end suite covering every UI page, API flow and security control
  (72 tests across 20 specs), 74 single-VM live OpenBSD scripts and 23 multi-VM
  scripts under `scripts/lab/live/`, `scripts/lab/multi/` and `scripts/lab/multi-vpn/`.

All crates log through the `tracing` facade. `opnrs-logging` owns the subscriber, text or JSON
output, stderr console and append-only 0600 file sinks, redaction helpers and the `serve` startup
banner.

## Workspace layout

```
crates/
  opnrs-core/       ids, validation reports, shell-free exec, atomic fs, artifacts, crypto, audit
  opnrs-pf/         pf model, aliases, schedules, DDoS/state limits, overload tables, filter/NAT rendering, validation, shadow analysis
  opnrs-net/        interfaces, VLAN/svlan, bridges, trunks, aggr LACP, MPLS, tunnels, PPPoE, rdomains/rtables, gateways, routes, hostname.if, status parsers
  opnrs-services/   dhcpd, unbound, rad, ntpd, wg(4), bgpd, ospfd/ospf6d, ripd/route6d, dvmrpd, ldpd, mrouted, eigrpd, ipsec (iked/isakmpd/sasyncd), relayd, npppd, nsd, inetd, ifstated, spamd, radiusd, tftpd, ftpd, rarpd, rtrd, bgplgd, squid, webfilter, antivirus, suricata, openvpn, geoip, package catalog models/validation/renderers
  opnrs-auth/       Argon2id, password policy, sessions, CSRF, API tokens, login limiter, clocks
  opnrs-config/     root Config, cross-validation, revisions/rollback, backups, versioning
  opnrs-plugins/    Plugin trait, dependency registry, built-in plugins, pf stack assembly
  opnrs-apply/      system files (rc.conf.local, sysctl.conf), transactional apply + rollback
  opnrs-web/        Axum router, REST API, Askama UI, templates, static assets, simulated executor
  opnrs-logging/    subscriber setup, text/JSON formatting, console and file sinks, redaction, banner
  opnrsd/           daemon + CLI (init, validate, render, apply, serve, version, sandbox-check)
docs/               LAB, ARCHITECTURE, SECURITY, API, UI, OPERATIONS, PLUGIN_GUIDE,
                    LOGGING, PHYSICAL_TESTS, PARITY, WEB_FILTERING, LEGACY_SERVICES,
                    PERL_REMOVAL, CODE_REVIEW
e2e/                Playwright end-to-end tests, screenshots, reports
packaging/openbsd/  rc.d script, install.sh, installation guide
packaging/iso/      bootable OpenBSD appliance ISO recipe, OPNRS kernel config, first-boot setup
packaging/ports/    OpenBSD port recipe (net/opnrs) for installing opnrsd from ports
scripts/lab/        OpenBSD physical/lab test scripts
```

## Quick start (Linux/macOS demo or CI)

```sh
CARGO_BUILD_JOBS=2 cargo build -p opnrsd
./target/debug/opnrsd init --root /tmp/opnrs-demo --hostname fw01 --domain home.arpa \
    --listen 127.0.0.1:8080 --admin-password 'Demo-Secure-Passw0rd!42'
./target/debug/opnrsd serve --root /tmp/opnrs-demo --simulate --listen 127.0.0.1:8080
# open http://127.0.0.1:8080 (admin / Demo-Secure-Passw0rd!42)
```

`--simulate` emulates OpenBSD command output (interfaces, routes, traffic counters, pf states,
ping/traceroute/dns) and lets `apply` succeed without OpenBSD binaries. It is for demos, UI work
and Playwright tests only — **never use `--simulate` on a real firewall**.

## Quick start on OpenBSD

```sh
# Build (4 jobs max; release binary is stripped)
CARGO_BUILD_JOBS=2 cargo build --release -p opnrsd

doas sh packaging/openbsd/install.sh ./target/release/opnrsd
doas /usr/local/sbin/opnrsd init --hostname fw01 --domain home.arpa --listen 0.0.0.0:8443
# edit /etc/opnrs/config.toml to set [web.tls] cert_path/key_path (recommended)
doas /usr/local/sbin/opnrsd validate
OUT=$(mktemp -d /tmp/opnrs-render.XXXXXX)
doas /usr/local/sbin/opnrsd render --output-dir "$OUT"
doas /usr/local/sbin/opnrsd apply --dry-run
doas /usr/local/sbin/opnrsd apply
doas rcctl start opnrsd     # apply writes opnrsd_flags and pkg_scripts (opnrsd plus package services) for boot
```

See [docs/OPERATIONS.md](docs/OPERATIONS.md) and [packaging/openbsd/README.md](packaging/openbsd/README.md).
The default web listener is `127.0.0.1:8080` (safe local-only default); set TLS before binding a LAN
address. `opnrsd serve` applies `unveil(2)`/`pledge(2)` on OpenBSD automatically.

## Appliance ISO and OpenBSD port

`packaging/iso/build.sh` builds a bootable OpenBSD 8.0 amd64 appliance ISO
from an official install ISO and the current source tree. The image boots the
normal interactive OpenBSD installer with OPNrs branding, so the operator
chooses the hostname, DNS domain, root password, network settings, disk
layout, sets, timezone and console. It omits the X, games, compiler, manual
and relink sets, prunes the compiler/linker/sound userland from the base set,
and boots a minimal `OPNRS` kernel with audio, wireless, DRM and other
non-firewall drivers disabled. `site80.tgz` is selected by default and carries
`opnrsd`, `/etc/rc.local`, the application banner, documentation and the
first-boot wizard. On first boot, the wizard prompts for the OPNrs
administrator username and password, web listen address and optional
self-signed TLS certificate, then starts opnrsd. The application banner is
printed on the console after the OS boots and on every later boot.

```sh
# On an OpenBSD 8.0 amd64 build host or VM, as root:
doas sh packaging/iso/build.sh --iso /path/to/install80.iso \
    --work /var/tmp/opnrs-iso-build --out dist/opnrs-8.0-amd64.iso
```

The recipe, options and first-boot details are in
[packaging/iso/README.md](packaging/iso/README.md); recorded VirtualBox
install and port verification is in
[docs/ISO_VERIFICATION.md](docs/ISO_VERIFICATION.md).

The OpenBSD port in `packaging/ports/net/opnrs/` builds and installs the same
source through the ports framework (`MODULES=devel/cargo`):

```sh
DISTDIR=/usr/ports/distfiles sh packaging/ports/net/opnrs/update-port.sh
doas cp -R packaging/ports/net/opnrs /usr/ports/net/opnrs
cd /usr/ports/net/opnrs && make install
```

See [packaging/ports/net/opnrs/README.md](packaging/ports/net/opnrs/README.md)
for details.

## CLI

| Command | Purpose |
|---|---|
| `opnrsd init [--force] [--hostname H] [--domain D] [--timezone TZ] [--listen ADDR] [--admin-user U] [--admin-password P]` | Create config + initial admin (generates and prints a password if omitted). |
| `opnrsd validate` | Validate config schema, typed sections, cross-references and plugin graph. |
| `opnrsd render [--output-dir DIR]` | Print the apply plan JSON; optionally write artifacts below `DIR`. |
| `opnrsd apply [--dry-run] [--backup-dir DIR]` | Transactionally apply to `--root` (default `/`): backup → write → validate → reload → rollback on error. |
| `opnrsd serve [--listen ADDR] [--tls-cert PEM --tls-key PEM] [--no-sandbox] [--simulate]` | Run web UI + API + sampler + sandbox. |
| `opnrsd version`, `opnrsd sandbox-check` | Version info; print the unveil/pledge specification. |

Global options: `--root DIR` (deployment root, default `/`) and `--config PATH`.

Global logging options are accepted before or after the subcommand. Console logs go to stderr so
CLI stdout JSON stays clean.

| Flag | Environment | Default |
|---|---|---|
| `--log-level FILTER` | `OPNRS_LOG` | `info` |
| `--log-format text\|json` | `OPNRS_LOG_FORMAT` | `text` |
| `--log-color auto\|always\|never` | `OPNRS_LOG_COLOR` | `auto` |
| `--log-file PATH` | `OPNRS_LOG_FILE` | `<root>/var/log/opnrs/opnrsd.log` for `serve`; none for other commands |
| `--no-log-file` | none | unset (disables the file sink) |
| `--no-log-console` | none | unset (disables the stderr sink) |

Precedence is CLI flag, then environment variable, then default. `serve` logs a startup banner at
info level to every enabled sink. See [docs/LOGGING.md](docs/LOGGING.md) for the full guide.

## Testing

```sh
CARGO_BUILD_JOBS=2 cargo test --workspace      # Rust unit, integration, security & CLI suites
CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings
cd e2e && npx playwright test --workers=1      # E2E (headless by default; screenshots in e2e/screenshots)
```

- Rust: **2,091 tests** across 128 test binaries plus 11 doc-test groups: core, pf, net, services, auth, config, plugins, apply, web (API/UI/
  adversarial security) and opnrsd CLI/binary tests. `cargo clippy --workspace --all-targets -- -D warnings` is clean.
- E2E: 20 Playwright spec files (72 tests) run headless against `opnrsd serve --simulate` with fresh
  state per file; see [e2e/RESULTS.md](e2e/RESULTS.md) and screenshots in `e2e/screenshots/`.
- OpenBSD lab tests: the single-VM live suite has **74 scripts** (`scripts/lab/live/test_*.sh`).
  On 2026-12-21 the six new feature scripts for web filtering, optional antivirus, `ftpd`, `rarpd`,
  native PF queues and runtime threads, plus extended captive portal bypass checks, passed live on
  the OpenBSD 8.0 VM (see [docs/PHYSICAL_TESTS.md](docs/PHYSICAL_TESTS.md)). An earlier full
  57-script run passed 57/57; multi-VM suites **10/10** LAN/DMZ/service tests and **10/10**
  routing/VPN/HA scripts (14 phases) pass on the minimal four-VM lab. Rendered configurations are
  validated with real OpenBSD 8.0 tools (`pfctl -nf`, `dhcpd -n`, `unbound-checkconf`, `rad -n`,
  `ntpd -n`, `bgpd -n`, `ospfd -n`, `httpd -n`, `unwind -n`, `snmpd -n`, `smtpd -n`,
  `dhcpleased -n`, `dhcp6leased -n`); live checks cover HTTP/relayd, SNMPv2c/v3, SMTP banner,
  unwind/unbound/NSD, ftp/tftp proxy anchors, Squid/Suricata/OpenVPN, pf allow/block and
  NAT/port-forward, DHCP/DNS/RA/SLAAC, routing adjacencies, IPsec IKEv2/IKEv1 SAs with tunnel ping,
  WireGuard handshake/ping, CARP/sasyncd failover and package lifecycle. `opnrsd` also builds and
  runs natively on the VM (interactive lab copy uses the real `SystemExecutor`, no `--simulate`).
  See [docs/MULTI_VM_LAB.md](docs/MULTI_VM_LAB.md) for the lab topology and results.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — crates, data flow, pf stack, plugin lifecycle, apply engine
- [docs/SECURITY.md](docs/SECURITY.md) — threat model, authn/authz, secret handling, hardening
- [docs/API.md](docs/API.md) — `/api/v1` reference and examples
- [docs/UI.md](docs/UI.md) — OPNsense-like layout, templates, charts, assets
- [docs/OPERATIONS.md](docs/OPERATIONS.md) — OpenBSD deployment, daemon flags, TLS, backup/rollback
- [docs/LOGGING.md](docs/LOGGING.md): centralized logging, flags and env vars, banner, redaction, rotation
- [docs/PLUGIN_GUIDE.md](docs/PLUGIN_GUIDE.md) — writing and registering plugins
- [docs/WEB_FILTERING.md](docs/WEB_FILTERING.md) — web filtering, shaping, block pages, portal bypass, caching proxy and optional antivirus implementation and research
- [docs/LEGACY_SERVICES.md](docs/LEGACY_SERVICES.md) — FTP server (`ftpd`) and reverse ARP (`rarpd`) implementation and research notes
- [docs/PHYSICAL_TESTS.md](docs/PHYSICAL_TESTS.md) — lab topology, data-plane tests, compatibility findings
- [docs/PERL_REMOVAL.md](docs/PERL_REMOVAL.md): Perl inventory, size measurements and Rust rewrite plan for removing Perl
- [docs/ISO_VERIFICATION.md](docs/ISO_VERIFICATION.md) — appliance ISO build, VirtualBox install and port verification
- [packaging/iso/README.md](packaging/iso/README.md) — appliance ISO build recipe and first-boot behavior
- [packaging/ports/net/opnrs/README.md](packaging/ports/net/opnrs/README.md) — OpenBSD port recipe
- [docs/CODE_REVIEW.md](docs/CODE_REVIEW.md) — review findings and resolved issues
- [docs/LAB.md](docs/LAB.md) — lab VM inventory and access notes (lab-only credentials)
- [docs/MULTI_VM_LAB.md](docs/MULTI_VM_LAB.md) — how to create additional OpenBSD VMs for peer/data-plane tests
- [scripts/lab/live/README.md](scripts/lab/live/README.md) — repeatable live acceptance suite, test matrix, safety/restore rules

## Known limitations / roadmap

- **Package-based services**: Squid, Suricata and OpenVPN ship as package-backed plugins with
  control-plane renderers, validators, UI/API and automatic package install/remove. The appliance
  ISO bundles their OpenBSD packages and dependencies under `/usr/local/share/opnrs/packages/`;
  a vanilla OpenBSD installation without that bundle falls back to online `pkg_add` from the
  configured OpenBSD mirror. Offline-bundle install/remove, daemon startup and live Squid,
  Suricata and OpenVPN data paths are verified in the lab suites (`docs/PARITY.md`). Pruning Perl
  and rewriting the package tools in Rust remains planned in [docs/PERL_REMOVAL.md](docs/PERL_REMOVAL.md).
- **Traffic shaping**: OpenBSD 8.0 pf removed ALTQ/HFSC bandwidth queues. OPNrs exposes the native
  8.0 mechanisms instead: PF `queue` trees (root/child bandwidth, min/max, burst, flows, qlimit and
  default leaf), shaping policies that generate `pol_<name>` queues and `match out ... set queue`
  rules, rule-level `queue` assignment, reusable priority/delay classes, packet priorities
  (`set prio`), packet delay (`set delay`) and state/source limiters with rates and overload
  protection. The original pfsync/pf state options are preserved across failover reloads.
- **Wireless AP mode**: hostap access points are implemented with all OpenBSD 8.0 wireless
  drivers restored in the OPNRS kernel. OpenBSD 8.0 `ifconfig` supports WPA1/WPA2 PSK only, so
  WPA3 and enterprise 802.1X are not offered. **DHCPv6 address assignment** is not available in the
  OpenBSD 8.0 base system; OPNrs supports SLAAC, static IPv6 and DHCPv6 prefix delegation through
  `dhcp6leased`. There is no base DHCPv6 server.
- **IPsec certificates**: certificate/key/CA path fields are validated and rendered into policy
  metadata, but files must live in the standard `/etc/iked/` locations (or be written there by ACME);
  iked.conf has no certificate path directive.
- **AAA**: LDAP and RADIUS administrator authentication, group-to-role mapping, TOTP, external
  sessions, per-user section page privileges, optional/required mTLS client certificates and
  RFC 2866 RADIUS accounting are supported. Local users remain available for fallback. Sessions
  remain in memory (a restart logs out UI sessions).
- **DNS/DHCP depth**: Unbound supports TLS upstream, DNS64, local blocklists, DHCP-lease local
  data and remote blocklist/threat-feed subscriptions with a background sync task. DHCPv4 supports
  domain-search, next-server, boot-file, TFTP server and leases view; custom raw DHCP option
  definitions are not supported by OpenBSD dhcpd.
- **User-space and kernel pruning**: the base set removes non-router tools (compilers, audio/sndio,
  host vmd, man pages) and the kernel removes debug/diagnostic options, X/DRM, audio, laptop
  consumer extras and unsupported server extras as documented in `packaging/iso/kernel/OPNRS` and
  `packaging/iso/base-prune.exclude`; wireless drivers, CardBus/PCMCIA, SD/MMC, legacy storage
  controllers, hardware sensors (PCI/ISA/I2C/USB), IPMI, TPM, GPIO, serial/USB
  serial/wwan/mass-storage drivers, the `hotplug(4)` event device, `fw_update` and CD9660 remain
  enabled for unknown hardware. The stock OpenBSD installer (`bsd.rd`) still handles installation.
- `/etc/rc.conf.local` and `/etc/sysctl.conf` are fully managed on a dedicated appliance. Firmware
  updates, a package/plugin marketplace UI and ZFS boot environments are not applicable to the
  OpenBSD/UFS appliance image; use config revisions, encrypted backups and the signed appliance ISO
  for lifecycle management.
