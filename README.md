# OPNrs

> **Early alpha.** OPNrs is in active early development and has not been security audited or validated for production use. Test it in a lab or disposable virtual machine, keep backups, and do not expose it to untrusted networks. Interfaces, configuration formats and APIs may change without notice.

OPNrs is an OpenBSD firewall, router and gateway control plane written in Rust. It includes an OPNsense-style web UI, a REST API and a plugin architecture.

OPNrs is a clean-room rebuild of the OPNsense idea for OpenBSD. Instead of importing FreeBSD
packages or third-party daemons, it drives the native OpenBSD base system directly and renders
configuration for the base daemons:

| Function | Native OpenBSD base daemon or tool | OPNrs plugin |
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

OPNrs never invokes a shell. Every external action is an argument-vector `CommandSpec` run through
a `CommandExecutor`: the real system executor in production, and deterministic mock or simulated
executors in tests and `--simulate` demo mode. OPNrs renders configuration files, validates them
with real daemon config tests (`pfctl -nf`, `dhcpd -n`, `unbound-checkconf`, `rad -n`, `ntpd -n`,
`bgpd -n`, `ospfd -n`), and activates them in a transaction that rolls back on failure.

## Screenshots

These screenshots show the installed OpenBSD 8.0 instance with the Dark theme and the Forest green primary colour preset. The theme, primary colour and interface density are browser-local preferences. Click a screenshot to open the full-size image.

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
| Web UI | <ul><li>Server-rendered Axum and Askama interface</li><li>Searchable collapsible sidebar and responsive mobile drawer</li><li>Light, dark and System themes</li><li>Six primary colour presets plus a custom colour picker</li><li>Standard and Compact interface density</li><li>Live dashboard charts</li><li>Per-plugin documentation drawer that renders local OpenBSD manual pages</li></ul> |
| REST API and automation | <ul><li>`/api/v1` JSON API</li><li>Session and API token authentication</li><li>Admin, operator and viewer roles with per-user section permissions</li><li>CSRF protection and audit events</li><li>Configuration export and import</li><li>Revision history and rollback</li></ul> |
| Firewall and NAT | <ul><li>PF filter rules with IPv4 and IPv6, TCP flags, ICMP types, schedules, aliases and queues</li><li>Port forwarding, outbound NAT, 1:1 NAT and NPTv6</li><li>State policies, timeouts, limits, syncookies, DDoS protection and overload tables</li><li>GeoIP country tables</li><li>Live pf states, tables, logs, neighbors and packet capture</li></ul> |
| Network | <ul><li>Interface assignments, VLAN and svlan, bridges, trunks and LACP aggregation</li><li>MPLS, PPPoE and GIF/GRE/MGRE/EGRE/NVGRE/VXLAN tunnels</li><li>Wireless hostap access points</li><li>Routing domains and per-service rtables</li><li>Gateways, static routes, gateway groups, multi-WAN policy routing and CARP/pfsync high availability</li></ul> |
| Services | <ul><li>DHCPv4 server; DHCP, DHCPv6-PD and SLAAC clients; DHCP relays</li><li>Unbound DNS with TLS upstream and blocklist subscriptions; NSD authoritative DNS; unwind resolver</li><li>IPv6 router advertisements, NTP, HTTP server, SNMP, LLDP, SMTP, inetd, ifstated, relayd and spamd</li><li>RADIUS server, TFTP server, BGP looking glass, RPKI-to-Router, ftpd, rarpd and proxy configuration</li><li>ACME, dynamic DNS, captive portal, Prometheus metrics, pflow export and remote syslog</li><li>Squid proxy, web filtering, optional ClamAV/c-icap antivirus, Suricata IDS/IPS and OpenVPN</li></ul> |
| Routing and VPN | <ul><li>BGP, OSPFv2/OSPFv3, RIP/RIPng, EIGRP, LDP, DVMRP and mrouted</li><li>WireGuard</li><li>IPsec IKEv1/IKEv2 with sasyncd failover</li><li>PPTP/L2TP npppd</li></ul> |
| Security | <ul><li>Argon2id password hashing and password policy</li><li>Hashed session and API tokens</li><li>TOTP, LDAP and RADIUS administrator authentication</li><li>RADIUS accounting and encrypted backups</li><li>Optional TLS with optional or required mTLS</li><li>Strict CSP and secret redaction in the UI, logs and API</li><li>OpenBSD unveil/pledge sandboxing</li></ul> |
| Operations | <ul><li>Transactional apply with pre-apply backup, daemon config validation, reload and automatic rollback on failure</li><li>Startup logging banner to console and file sinks</li><li>Plugin dependency management</li><li>System pages for users, tokens, plugins, backups, packages, firmware and audit</li><li>Configurable worker and blocking thread counts (`--threads`, `--blocking-threads`, `OPNRS_THREADS`, `OPNRS_BLOCKING_THREADS`, `[web] worker_threads`/`blocking_threads`) for small VMs</li><li>OpenBSD install script, rc.d service, port recipe and bootable appliance ISO with first-boot wizard</li></ul> |

## Implementation highlights

- The workspace is pure Rust for OpenBSD only (`crates/opnrs-*`), uses edition 2021, and strips symbols in release builds.
- The interface follows OPNsense's layout: a white top navbar, a fixed collapsible sidebar with menu search, panels and tables, flash and apply banners, a dark theme and a responsive mobile drawer. The primary accent defaults to `#C03E14`. The appearance controls let each browser change theme, primary colour and density. Unified pages cover IPv4/IPv6 paired daemons (OSPFv2/v3, RIP/RIPng, dual-stack LDP, EIGRP and BGP), and Status -> Services provides Start, Stop and Restart controls plus `/api/v1/services`. Disabling a plugin hides its sidebar entries, direct UI pages and forms, and API endpoints (404) until it is enabled again. Disabled plugins also stop contributing validation, artifacts and services.
- The UI uses server-rendered Axum and Askama templates with auto-escaping and a strict CSP that forbids inline scripts and styles. The `/api/v1` JSON REST API shares the same validation, persistence, audit and apply engine.
- The dashboard shows interface traffic rate (RX/TX line chart), pf state-table history and per-interface traffic volume bars, fed by an in-memory sampler (5 s) and `netstat -i -b -n`.
- Security covers Argon2id password hashes, random session tokens stored as SHA-256 only, session-bound CSRF, HttpOnly/SameSite=Strict host-only cookies, RBAC (admin/operator/viewer) with per-user section page privileges, last-admin protection, login throttling with lockout, hashed API tokens, secret redaction, RADIUS accounting for admin and portal sessions, an audit log (JSONL, 0600), strict validation against config/template/command/option injection, optional TLS (rustls) with optional or required mTLS client certificates, HSTS and Secure cookies, and the OpenBSD `unveil`/`pledge` sandbox.
- Every config change is stored as a private revision. Apply takes a 0700/0600 snapshot of replaced files and restores them when any validator or reload fails.
- The plugin architecture resolves dependencies in topological order, detects cycles, and supports per-plugin rendered artifacts, validators, reload commands, rc.d services, menus and pf anchors.
- 48 built-in plugins cover the base daemons above and the parity features:
  - Firewall and traffic control: `firewall`, `nat`, `shaper`, `multiwan` and `geoip` cover rules, aliases, schedules, state limits, DDoS protection and overload tables, NAT reflection and 1:1/NPTv6, native PF bandwidth queues, shaping policies, state/source limiters, gateway groups and policy routing, and local GeoIP country tables.
  - Network and HA: `network`, `wireless` and `ha` add virtual IPs, full PPPoE, GIF/GRE/MGRE/EGRE/NVGRE/VXLAN/MPLS, routing domains and per-service rtables, hostap access points using restored OpenBSD wireless drivers, CARP/pfsync and config sync.
  - Core services: `dhcp`, `dns`, `rad`, `ntp`, `dhcpclient`, `dhcrelay`, `inetd`, `ifstated`, `relayd`, `npppd`, `proxies`, `httpd`, `unwind`, `nsd`, `lldpd`, `snmpd`, `smtpd`, `pflow`, `syslog`, `ftpd`, `rarpd`, `radiusd`, `tftpd`, `rtrd`, `bgplgd` and `spamd` cover the base daemons. Relayd supports all scheduling modes, health checks, TLS, proxy protocol, redirects and routers. Spamd supports `spamd.conf`, allowed domains, PF diversion, `spamd-setup` and `spamlogd`.
  - Routing and VPN: `routing`, `wireguard`, `ipsec` and `openvpn` cover BGP, OSPF, RIP, EIGRP, LDP, DVMRP, mrouted, WireGuard, IPsec and OpenVPN.
  - Proxy and filtering: `squid`, `webfilter`, `antivirus` and `suricata` add Squid proxy users, SSL bump settings and delay pools, web filtering policies, categories, block pages and category source updates, optional ClamAV/c-icap antivirus integration and Suricata IDS/IPS. The package-backed `squid`, `suricata` and `openvpn` plugins install or remove their OpenBSD packages automatically when toggled.
  - Administration and automation: `monitoring`, `acme`, `ddns`, `captiveportal`, `aaa` and `backup` add persistent non-RRD monitoring with Prometheus and webhook/SMTP alerts, ACME (`acme-client`), dynamic DNS (DynDNS2/HTTP/RFC2136), DNS blocklist subscriptions and threat feeds, a multi-method captive portal (local users, LDAP, Active Directory, RADIUS, password, voucher and click-through) with MAC/IP/network bypass entries, LDAP/RADIUS/TOTP administrator authentication and encrypted backups.
- System > Packages and System > Firmware Update have dedicated management pages.
- Rust unit, integration and adversarial suites cover every crate, along with CLI and binary tests. A headless Playwright suite covers every UI page, API flow and security control (72 tests across 20 specs). Under `scripts/lab/live/`, `scripts/lab/multi/` and `scripts/lab/multi-vpn/` there are 74 single-VM live OpenBSD scripts and 23 multi-VM scripts.
- Runtime worker and blocking thread counts are configurable (`--threads`, `--blocking-threads`, `OPNRS_THREADS`, `OPNRS_BLOCKING_THREADS`, `[web] worker_threads`/`blocking_threads`) for small VMs. See [docs/PARITY.md](docs/PARITY.md) for the feature-by-feature parity table and remaining gaps.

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
ping/traceroute/dns) and lets `apply` succeed without OpenBSD binaries. Use it for demos, UI work
and Playwright tests only. Never enable `--simulate` on a real firewall.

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

`packaging/iso/build.sh` builds a bootable OpenBSD 8.0 amd64 appliance ISO from an official
install ISO and the current source tree. The image boots the normal interactive OpenBSD installer
with OPNrs branding, so the operator chooses the hostname, DNS domain, root password, network
settings, disk layout, sets, timezone and console. It omits the X, games, compiler, manual and
relink sets, prunes the compiler/linker/sound userland from the base set, and boots a minimal
`OPNRS` kernel with audio, wireless, DRM and other non-firewall drivers disabled. `site80.tgz` is
selected by default and carries `opnrsd`, `/etc/rc.local`, the application banner, documentation
and the first-boot wizard. On first boot, the wizard prompts for the OPNrs administrator username
and password, web listen address and optional self-signed TLS certificate, then starts opnrsd.
The application banner prints on the console after the OS boots and on every later boot.

```sh
# On an OpenBSD 8.0 amd64 build host or VM, as root:
doas sh packaging/iso/build.sh --iso /path/to/install80.iso \
    --work /var/tmp/opnrs-iso-build --out dist/opnrs-8.0-amd64.iso
```

The recipe, options and first-boot details are in [packaging/iso/README.md](packaging/iso/README.md).
Recorded VirtualBox install and port verification is in [docs/ISO_VERIFICATION.md](docs/ISO_VERIFICATION.md).

The OpenBSD port in `packaging/ports/net/opnrs/` builds and installs the same source through the
ports framework (`MODULES=devel/cargo`):

```sh
DISTDIR=/usr/ports/distfiles sh packaging/ports/net/opnrs/update-port.sh
doas cp -R packaging/ports/net/opnrs /usr/ports/net/opnrs
cd /usr/ports/net/opnrs && make install
```

See [packaging/ports/net/opnrs/README.md](packaging/ports/net/opnrs/README.md) for details.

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

The Rust suite has 2,091 tests across 128 test binaries plus 11 doc-test groups covering core, pf,
net, services, auth, config, plugins, apply, web (API/UI/adversarial security) and the opnrsd CLI
and binary tests. `cargo clippy --workspace --all-targets -- -D warnings` is clean.

The Playwright suite has 20 spec files (72 tests) and runs headless against `opnrsd serve --simulate`
with fresh state per file. See [e2e/RESULTS.md](e2e/RESULTS.md) and the screenshots in `e2e/screenshots/`.

The single-VM live suite under `scripts/lab/live/` has 74 scripts. On 2026-12-21, the six new
feature scripts for web filtering, optional antivirus, `ftpd`, `rarpd`, native PF queues and runtime
threads, plus extended captive portal bypass checks, passed live on the OpenBSD 8.0 VM (see
[docs/PHYSICAL_TESTS.md](docs/PHYSICAL_TESTS.md)). An earlier full 57-script run passed 57/57.
The multi-VM suites passed 10/10 LAN/DMZ/service tests and 10/10 routing/VPN/HA scripts (14 phases)
on the minimal four-VM lab. Rendered configurations are validated with real OpenBSD 8.0 tools
(`pfctl -nf`, `dhcpd -n`, `unbound-checkconf`, `rad -n`, `ntpd -n`, `bgpd -n`, `ospfd -n`,
`httpd -n`, `unwind -n`, `snmpd -n`, `smtpd -n`, `dhcpleased -n`, `dhcp6leased -n`). Live checks
cover HTTP/relayd, SNMPv2c/v3, the SMTP banner, unwind/unbound/NSD, ftp/tftp proxy anchors,
Squid/Suricata/OpenVPN, pf allow/block and NAT/port-forward, DHCP/DNS/RA/SLAAC, routing
adjacencies, IPsec IKEv2/IKEv1 SAs with tunnel ping, WireGuard handshake/ping, CARP/sasyncd failover
and package lifecycle. `opnrsd` also builds and runs natively on the VM; the interactive lab copy
uses the real `SystemExecutor` without `--simulate`. See
[docs/MULTI_VM_LAB.md](docs/MULTI_VM_LAB.md) for the lab topology and results.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): crates, data flow, pf stack, plugin lifecycle and apply engine
- [docs/SECURITY.md](docs/SECURITY.md): threat model, authn/authz, secret handling and hardening
- [docs/API.md](docs/API.md): `/api/v1` reference and examples
- [docs/UI.md](docs/UI.md): OPNsense-like layout, templates, charts and assets
- [docs/OPERATIONS.md](docs/OPERATIONS.md): OpenBSD deployment, daemon flags, TLS and backup/rollback
- [docs/LOGGING.md](docs/LOGGING.md): centralized logging, flags and env vars, banner, redaction and rotation
- [docs/PLUGIN_GUIDE.md](docs/PLUGIN_GUIDE.md): writing and registering plugins
- [docs/WEB_FILTERING.md](docs/WEB_FILTERING.md): web filtering, shaping, block pages, portal bypass, caching proxy and optional antivirus implementation and research
- [docs/LEGACY_SERVICES.md](docs/LEGACY_SERVICES.md): FTP server (`ftpd`) and reverse ARP (`rarpd`) implementation and research notes
- [docs/PHYSICAL_TESTS.md](docs/PHYSICAL_TESTS.md): lab topology, data-plane tests and compatibility findings
- [docs/PERL_REMOVAL.md](docs/PERL_REMOVAL.md): Perl inventory, size measurements and Rust rewrite plan for removing Perl
- [docs/ISO_VERIFICATION.md](docs/ISO_VERIFICATION.md): appliance ISO build, VirtualBox install and port verification
- [packaging/iso/README.md](packaging/iso/README.md): appliance ISO build recipe and first-boot behavior
- [packaging/ports/net/opnrs/README.md](packaging/ports/net/opnrs/README.md): OpenBSD port recipe
- [docs/CODE_REVIEW.md](docs/CODE_REVIEW.md): review findings and resolved issues
- [docs/LAB.md](docs/LAB.md): lab VM inventory and access notes
- [docs/MULTI_VM_LAB.md](docs/MULTI_VM_LAB.md): how to create additional OpenBSD VMs for peer and data-plane tests
- [scripts/lab/live/README.md](scripts/lab/live/README.md): repeatable live acceptance suite, test matrix and safety/restore rules

## Known limitations and roadmap

- Package-based services: Squid, Suricata and OpenVPN ship as package-backed plugins with
  control-plane renderers, validators, UI/API and automatic package install/remove. The appliance
  ISO bundles their OpenBSD packages and dependencies under `/usr/local/share/opnrs/packages/`;
  a vanilla OpenBSD installation without that bundle falls back to online `pkg_add` from the
  configured OpenBSD mirror. Offline-bundle install/remove, daemon startup and live Squid,
  Suricata and OpenVPN data paths are verified in the lab suites (`docs/PARITY.md`). Pruning Perl
  and rewriting the package tools in Rust remains planned in [docs/PERL_REMOVAL.md](docs/PERL_REMOVAL.md).
- Traffic shaping: OpenBSD 8.0 pf removed ALTQ/HFSC bandwidth queues. OPNrs exposes the native
  8.0 mechanisms instead: PF `queue` trees (root/child bandwidth, min/max, burst, flows, qlimit and
  default leaf), shaping policies that generate `pol_<name>` queues and `match out ... set queue`
  rules, rule-level `queue` assignment, reusable priority/delay classes, packet priorities
  (`set prio`), packet delay (`set delay`) and state/source limiters with rates and overload
  protection. The original pfsync/pf state options are preserved across failover reloads.
- Wireless AP mode: hostap access points are implemented with all OpenBSD 8.0 wireless drivers
  restored in the OPNRS kernel. OpenBSD 8.0 `ifconfig` supports WPA1/WPA2 PSK only, so WPA3 and
  enterprise 802.1X are not offered. DHCPv6 address assignment is not available in the OpenBSD 8.0
  base system; OPNrs supports SLAAC, static IPv6 and DHCPv6 prefix delegation through `dhcp6leased`.
  There is no base DHCPv6 server.
- IPsec certificates: certificate/key/CA path fields are validated and rendered into policy
  metadata, but files must live in the standard `/etc/iked/` locations (or be written there by ACME);
  iked.conf has no certificate path directive.
- AAA: LDAP and RADIUS administrator authentication, group-to-role mapping, TOTP, external sessions,
  per-user section page privileges, optional/required mTLS client certificates and RFC 2866 RADIUS
  accounting are supported. Local users remain available for fallback. Sessions remain in memory
  (a restart logs out UI sessions).
- DNS/DHCP depth: Unbound supports TLS upstream, DNS64, local blocklists, DHCP-lease local data and
  remote blocklist/threat-feed subscriptions with a background sync task. DHCPv4 supports
  domain-search, next-server, boot-file, TFTP server and leases view; custom raw DHCP option
  definitions are not supported by OpenBSD dhcpd.
- User-space and kernel pruning: the base set removes non-router tools (compilers, audio/sndio,
  host vmd, man pages) and the kernel removes debug/diagnostic options, X/DRM, audio, laptop
  consumer extras and unsupported server extras as documented in `packaging/iso/kernel/OPNRS` and
  `packaging/iso/base-prune.exclude`. Wireless drivers, CardBus/PCMCIA, SD/MMC, legacy storage
  controllers, hardware sensors (PCI/ISA/I2C/USB), IPMI, TPM, GPIO, serial/USB
  serial/wwan/mass-storage drivers, the `hotplug(4)` event device, `fw_update` and CD9660 remain
  enabled for unknown hardware. The stock OpenBSD installer (`bsd.rd`) still handles installation.
- `/etc/rc.conf.local` and `/etc/sysctl.conf` are fully managed on a dedicated appliance. Firmware
  updates, a package/plugin marketplace UI and ZFS boot environments are not applicable to the
  OpenBSD/UFS appliance image; use config revisions, encrypted backups and the signed appliance ISO
  for lifecycle management.
