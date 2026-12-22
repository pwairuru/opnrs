# Physical / lab tests on OpenBSD

This page records real-OS validation of generated configurations, native daemons and pf(4)
data-plane behaviour on the lab VM (`192.168.100.140`, OpenBSD 8.0 amd64; see [LAB.md](LAB.md) for
access and layout). Scripts live in [`scripts/lab/`](../scripts/lab/), use POSIX `sh` and run as
root (`doas sh ...`).

## Lab inventory (verified)

| Item | Value |
|---|---|
| OS / arch | OpenBSD 8.0 amd64 |
| VM hardware | 3 vCPU, Intel i7-1165G7 (virtualised), 31 GiB host RAM shared |
| Interfaces | `lo0`, `em0` (WAN/lab, IP 192.168.100.140/24), `enc0`, `pflog0`; `ifconfig -C` lists `vether`, `wg`, `vlan`, `bridge`, `trunk`, `carp`, `pfsync`, ... |
| Default route | `192.168.100.1` via `em0` |
| Filesystems | `/` 986 MB (~787 MB free), `/usr/local` 7.3 GB free, `/home` 16.1 GB free |
| Base tools present | `pfctl`, `ifconfig`, `route`, `sysctl`, `dhcpd`, `dhcpleased`, `dhcp6leased`, `unbound`, `unbound-checkconf`, `unbound-anchor`, `rad`, `ntpd`, `bgpd`, `ospfd`, `ripd`, `nsd` 4.15.2, `nsd-checkconf`, `nsd-checkzone`, `rcctl`, `dig`, `nc`, `openssl`, `cc`/`clang`, `make` |
| Absent from base | `authd` (use `sshd`/BSD auth/`doas`/`authpf`/`radiusd`/`ldapd`), `git`, `python3` |
| Services on at test time | `cron dhcpleased library_aslr ntpd pf pflogd resolvd slaacd smtpd sndiod sshd syslogd` |
| External probe host | workstation `192.168.100.139` (wlp0s20f3) → VM via `em0` |

The lab run of `scripts/lab/00_preflight.sh` printed this inventory: all listed base tools present,
`authd` absent, pf enabled.

## Test procedure

Copy the scripts and a rendered tree to the VM:

```sh
# On workstation: render the full-feature config
./target/debug/opnrsd render --root /tmp/opnrs-render-root --output-dir /tmp/opnrs-render-out
tar czf /tmp/opnrs-render-check.tgz -C /tmp/opnrs-render-out .
scp scripts/lab/*.sh /tmp/opnrs-render-check.tgz wairuru@192.168.100.140:/tmp/

# On VM (via ssh wairuru@192.168.100.140):
mkdir -p /tmp/opnrs-lab-scripts && mv /tmp/*.sh /tmp/opnrs-lab-scripts/
mkdir -p /tmp/opnrs-render-check && tar xzf /tmp/opnrs-render-check.tgz -C /tmp/opnrs-render-check
doas sh /tmp/opnrs-lab-scripts/00_preflight.sh
doas sh /tmp/opnrs-lab-scripts/01_validate_generated_configs.sh /tmp/opnrs-render-check/etc
doas sh /tmp/opnrs-lab-scripts/03_dns_unbound.sh /tmp/opnrs-render-check/etc/opnrs/unbound.conf
doas sh /tmp/opnrs-lab-scripts/04_ntp.sh /tmp/opnrs-render-check/etc/opnrs/ntpd.conf
doas sh /tmp/opnrs-lab-scripts/05_nsd_authoritative.sh
# Optional smoke if opnrsd binary is present: doas sh /tmp/opnrs-lab-scripts/05_opnrsd_smoke.sh /path/to/opnrsd
```

`01` stages the rendered anchors under `/etc/opnrs/pf` only during `pfctl -nf` and restores any
pre-existing directory afterwards. `03` rewrites a private copy of `unbound.conf` to
`127.0.0.1:15353` so the system resolver is untouched.

## Results (latest run on VM)

### 1. Native daemon configuration acceptance

`01_validate_generated_configs.sh` on the full-feature rendered tree:

| Check | Result |
|---|---|
| `pfctl -nf pf.conf` (with NAT/filter anchors staged) | **PASS** (exit 0) |
| `dhcpd -n -c dhcpd.conf` | **PASS** (exit 0) |
| `unbound-checkconf unbound.conf` (after `unbound-anchor -a` bootstrap) | **PASS**, "no errors" |
| `rad -n -f rad.conf` | **PASS**, "configuration OK" |
| `ntpd -n -f ntpd.conf` | **PASS**, "configuration OK" |
| `bgpd -n -f bgpd.conf` | **PASS**, "configuration OK" |
| `ospfd -n -f ospfd.conf` | **PASS**, "configuration OK" (stub-router warning only, forwarding sysctl applied by OPNrs) |

### 2. Unbound live query test

`03_dns_unbound.sh` ran real `unbound 1.26.1` with the generated config (loopback high port):

- `unbound-checkconf` accepted the rewritten config.
- Local data `nas.home.arpa A` returned `192.168.1.20`.
- Static local zone `missing.home.arpa A` returned `NXDOMAIN` (proves `local-zone: ... static`).
- Reverse `192.168.1.20` returned `nas.home.arpa.` (`local-data-ptr`).
- Upstream `forward-addr: 9.9.9.9@853` could not be reached from the lab VM
  (`example.com` resolution timed out). The resolver started, listened and answered local zones;
  outbound DNS-over-TLS is blocked or absent on this lab network. This is an environment
  limitation, not a config rejection (the same `forward-addr` syntax is accepted by
  `unbound-checkconf`).

### 3. NTP

`04_ntp.sh` confirmed that `ntpd -n -f` accepted the generated config. The system `ntpd` was
running, and `ntpctl -s peers` showed reachable pool peers (`196.10.55.57`, `155.232.19.6`,
`41.223.244.123`, `196.49.100.58` from `pool.ntp.org`, plus `162.159.200.1 time.cloudflare.com`)
with poll/offset state. Offsets were large (about 15 to 34 s), which points to the VM's
long-suspended clock/step state rather than a config problem; ntpd was tracking multiple peers.

### 4. NSD authoritative DNS (native base capability)

`05_nsd_authoritative.sh` (private config under `/tmp/opnrs-lab/nsd`, high port 15354, chroot
disabled, user `_nsd`):

- `nsd-checkzone` accepted the zone (`zone lab.example is ok`).
- `nsd 4.15.2` started and answered `fw.lab.example A` with `192.168.100.140`.

At the time of the initial run OPNrs had no NSD plugin; NSD is now a built-in plugin and the live
acceptance suite below verifies it. The first attempt failed because nsd's default chroot
`/var/nsd/` rejected a `/tmp` zonesdir; the script now sets `chroot: ""` for the private test.

### 5. pf(4) data-plane test (allow / default-deny / table updates)

The test backed up `/etc/pf.conf`, then `02_pf_dataplane.sh` loaded an OPNrs-layout ruleset into
the live kernel pf:

```
set skip on lo0 / block-policy drop / state-policy floating / optimization normal
table <LAB_CLIENTS> persist { 192.168.100.139 }
anchor "opnrs-nat"  -> empty NAT anchor
anchor "opnrs-filter" ->
  pass in quick on em0 inet proto tcp from any to any port = 22 ... label "lab-ssh"
  pass in quick on em0 inet proto tcp from <LAB_CLIENTS> to any port = 18081 ... label "lab-allow"
  pass out quick on em0 inet from any to any ... label "lab-out"
  block drop log quick all label "opnrs-default-deny"
```

The test ran a listener on the VM (`nc -lk 18081`) and probed it from the external workstation
(`nc -z -w 2 192.168.100.140 18081`), while SSH stayed usable throughout because the SSH rule comes
first:

| Step | Table `<LAB_CLIENTS>` | External probe result |
|---|---|---|
| start | `192.168.100.139` | **succeeded** (`Connection ... succeeded!`, exit 0) |
| `block` | empty | **blocked** (probe failed/timeout, exit 1) |
| `allow` | `192.168.100.139` added | **succeeded** again (exit 0) |
| `stop` | table removed | original `/etc/pf.conf` restored, anchors/rules flushed, listener stopped |

The test confirms real kernel rule evaluation with anchors, `pass in quick`, table matching and
default-deny blocking for the test port, without locking out SSH. Notes:
- `pfctl -f /etc/pf.conf` with the original config does not unload anchors it no longer references;
  the script explicitly flushes the `opnrs-filter` / `opnrs-nat` anchors and deletes `<LAB_CLIENTS>`
  on `stop`. This matters when restoring a `pf.conf` manually.
- The script stopped the test port listener and restored `/etc/pf.conf`; `pfctl -sr` on the VM
  showed the stock rules and `pfctl -s Tables` was empty.

## Findings that required code fixes

Real-tool config tests exposed four OpenBSD 8.0 incompatibilities that unit tests had not caught
(all fixed and covered by regression tests; see [CODE_REVIEW.md](CODE_REVIEW.md)):

1. Legacy pf NAT syntax became `pass in ... rdr-to` / `match out ... nat-to`, with the NAT anchor
   before the filter anchor.
2. OpenBSD unbound rejected the `dnssec-validation` keyword, so the renderer uses
   `auto-trust-anchor-file` + `unbound-anchor` bootstrap (or the iterator-only module when DNSSEC
   is disabled).
3. `rad.conf` abbreviated options became full `autonomous address-configuration` / `managed
   address configuration` / `other configuration`.
4. `hostname.if` `up` ordering and the unsupported `inet6 dhcp` mode changed: directives were
   reordered, validation rejects DHCPv6 address mode with `ipv6_dhcp6_unsupported`, and the UI no
   longer offers it.

Also confirmed `authd` is not part of OpenBSD 8.0 base; authentication documentation points to
`sshd`/BSD auth/`doas`/`authpf`/`radiusd`/`ldapd` instead.

## What is not covered by this lab run

Port-forward and outbound NAT forwarding between two subnets need a second NIC or internal client
VM to test end-to-end translated traffic. `pfctl -nf` and the filter/NAT anchor data-plane test
above validate the syntax and anchor order, and the router/dhcpd/rad config tests pass. A future
two-VM lab can reuse `02_pf_dataplane.sh` plus a client on an internal vether.

DHCPv4, SLAAC and RAD clients need a client on a second interface. Daemon config tests pass, but
live daemon startup was not performed because the lab VM has a single physical NIC shared with
SSH.

Live routed BGP, OSPF and WireGuard sessions are not covered: config tests pass, but this lab has
no BGP/OSPF peers or WireGuard peers. Unit, API and E2E tests cover WireGuard `ifconfig wg*`
command construction and key redaction.

Firewall and sandbox checks on OpenBSD are covered in the native build and sandbox section below.

The lab run intentionally skipped full live `opnrsd apply` on the shared SSH-only VM, because it
would rewrite the VM's root filesystem (`/etc/pf.conf`, `/etc/rc.conf.local`, `/etc/sysctl.conf`,
`/etc/hostname.em0`). Rust tests cover staged apply and rollback, and the rendered artifacts are
the ones validated above.

## Native OpenBSD build, smoke test and sandbox validation

The setup installed `rustc/cargo 1.98.1` on the VM with `doas pkg_add -I rust` (plus `nghttp2`/`curl`;
`/usr/local` 6.8 GB free). It copied the workspace source to `/home/wairuru/opnrs` and built it
natively:

```sh
CARGO_BUILD_JOBS=2 cargo build -p opnrsd   # first build ~6.5 min on 3 vCPU under shared load
```

The build succeeded (`build_rc=0`) and produced a debug ELF 64-bit OpenBSD shared object
(`target/debug/opnrsd`, ~117 MB with debug info). Incremental rebuilds after the sandbox fixes
took about 20 s. This compiles `#[cfg(target_os = "openbsd")]` unveil/pledge code that is not
compiled on Linux.

The smoke test ran `scripts/lab/05_opnrsd_smoke.sh /home/wairuru/opnrs/target/debug/opnrsd` as root
with a throwaway root `/tmp/opnrs-lab/opnrs-smoke`:

| Step | Result |
|---|---|
| `opnrsd version` | `opnrsd 0.1.0 (openbsd)` |
| `opnrsd sandbox-check` | `supported: true`; unveil list + promises printed |
| `init`, `validate` (0 warnings), `render` (pf.conf/anchors/rc.conf.local/sysctl.conf), `apply --dry-run` | **PASS** |
| `serve --simulate` on 127.0.0.1:18090; `/api/v1/health` | **PASS** (`status: ok`) |
| `serve` (real `SystemExecutor`) with unveil/pledge sandbox on 127.0.0.1:18091; health endpoint | **PASS**: sandbox setup succeeded; listener served |
| 7 s later (> one 5 s sampler tick), login + `GET /api/v1/status` | **PASS**: `command_errors: []`; real `uname`, `ifconfig`, `route`, `rcctl ls on`, `pfctl -s info`, `netstat -i -b -n` all executed successfully under pledge/unveil |
| Equivalent sandbox C harness (same unveil permissions/pledge, fork+exec) probing exec: `uname`, `ifconfig -a`, `pfctl -s info`, `rcctl ls on`, `rcctl restart pflogd` | **PASS**: `/sbin/pfctl` read the state table; `pflogd` restarted and `rcctl check pflogd` = ok (no SSH impact) |

This native validation caught and fixed two runtime sandbox findings:

1. `unveil(2)` returns `ENOENT` for missing paths on OpenBSD 8.0. Optional entries
   (`/etc/opnrs/pf`, `/usr/local/etc/opnrs`, fresh-root `var/log/opnrs` before init) made
   `serve` abort at sandbox setup. `existing_unveil()` now skips absent paths (parents are already
   unveiled), and unit test `existing_unveil_skips_missing_paths` covers this. The live fresh-root
   smoke test confirms it (root's `etc/opnrs/pf` was absent at serve start).
2. Real operations needed sandbox paths that were missing: `/dev/pf` (`rw`, required by `pfctl`)
   and root-relative `/var/unbound` (`rwc`, DNSSEC trust anchor / Unbound runtime state). Before
   this, `pfctl` could not open `/dev/pf` under unveil; after the fix, the sampler's `pfctl -s info`
   succeeded under the sandbox (`command_errors: []`).

Scope caveat: the lab run did not execute full `opnrsd apply` on the shared SSH-only lab VM
because of lockout risk; that command rewrites the live VM's `/etc` and reloads system daemons.
The real tools above validated the rendered artifacts, and Rust tests cover staged apply and
rollback. The sandbox inherits into `rcctl` child daemons; the `rcctl restart pflogd` probe
succeeded, but a dedicated lab VM should validate restarts of every managed daemon
(unbound/dhcpd/rad/ntpd/bgpd/ospfd) before production use.

## Live acceptance suite (real apply + daemon verification)

Beyond the initial configuration and data-plane checks above, `scripts/lab/live/` contains a
repeatable suite that applies each feature through the real `opnrsd apply` binary on the OpenBSD
VM and verifies the running native daemon/pf state. See `scripts/lab/live/README.md` for
prerequisites, safety/restore behavior, the full test matrix and the external workstation pf probe.

Run on the VM as root (after syncing the repo and building natively with `CARGO_BUILD_JOBS=2`):

```sh
doas sh scripts/lab/live/run-live.sh
```

The suite writes results to `scripts/lab/live/results/latest.txt`; run
`sh scripts/lab/live/pf_external.sh` from the workstation for the external allow/block probe
(`scripts/lab/live/results/pf-external-latest.txt`).

### Earlier full single-VM live run (OpenBSD 8.0 minimal lab, 2026-12-17)

The single-VM suite passed 57/57 scripts, 0 failed (`scripts/lab/live/results/latest.txt`): 48 original
single-VM scripts plus the 9 native parity/package scripts, run sequentially on `opnrs-gw`
(`192.168.100.144`) as root with the final release `opnrsd` binary (sha256
`436f150ee848ea8e06e4976accbe81f7e9db4598ed294e62e453b5a71f59d099`). This includes
`test_dhcpclient`, `test_inetd`, `test_isakmpd`, `test_rip`,
`test_parity_packages`, `test_parity_squid`, `test_parity_suricata`, `test_parity_openvpn`,
`test_parity_dns_feeds`, `test_parity_geoip`, `test_parity_wireless`,
`test_parity_captiveportal_advanced` and `test_parity_aaa_security`.

The multi-VM LAN/DMZ/services suite passed 10/10 tests, 0 failed (`scripts/lab/multi/results/latest.txt`):
`test_captiveportal_client_live`, `test_carp_failover_live`, `test_dhcrelay_live`,
`test_dns_live`, `test_multwan_ha_live`, `test_pf_nat_lan_dmz`, `test_rad_slaac_live`,
`test_relayd_live`, `test_shaper_geoip_live` and `test_squid_suricata_client_live`. All tests ran
serially on the four-VM minimal lab (`opnrs-gw`/`opnrs-client`/`opnrs-peer`, plus the untouched
demo VM).

The multi-VM routing/VPN/HA suite passed 10/10 scripts, 0 failed (14 phases)
(`scripts/lab/multi-vpn/results/latest.txt`): BGP IPv4/IPv6, OSPFv2/v3, RIP/RIPng, EIGRPv4/v6
control plane, LDP, DVMRP/mrouted, WireGuard handshake/ping, IKEv2/IKEv1 ESP SAs with tunnel ping,
npppd L2TPv2 control connection, OpenVPN tunnel ping and CARP/sasyncd failover with peer synced
SAD. See [MULTI_VM_LAB.md](MULTI_VM_LAB.md) and `scripts/lab/multi-vpn/README.md`.

The external pf probe passed (`scripts/lab/live/results/pf-external-latest.txt`). The workstation
TCP probe to VM `192.168.100.140:18081` succeeded with `pf_allow.toml` applied via real
`opnrsd apply`, and was blocked after reapplying `pf_deny.toml` (rule disabled, default-deny).
SSH stayed reachable throughout, and the original VM state was restored. `pf_external_phase.sh`
now always takes a fresh backup on `up-allow` instead of reusing a stale backup directory left by
prior tests.

### Web filtering, antivirus, legacy services, shaping queues and runtime threads (2026-12-21)

The single-VM live suite now contains 74 scripts. On the OpenBSD 8.0 amd64 lab VM
`192.168.100.140` (native debug `opnrsd` with the real `SystemExecutor`), the six new
feature scripts and the extended captive portal bypass checks passed:

| Script | Result | Live verification |
|---|---|---|
| `test_webfilter.sh` | PASS | Squid accepts the generated config; APR1-MD5 proxy user file authenticates through `basic_ncsa_auth`; policy tester returns allow/deny and authentication-required decisions; `updates` category source sync caches sorted domains; bad SHA-256 source returns 502 and keeps last-good `keep.live.test`; synced categories apply and render; real proxied requests return 407 without auth, 200 for authenticated allowed traffic, 403 for blocked category, suffix and synced domains with the custom `ERR_OPNRS_*` block page; class 4 delay pool parses and starts. |
| `test_antivirus.sh` | PASS | Rendered `clamd.conf`, `c-icap.conf`, `squidclamav.conf`; `squid -k parse` accepts ICAP lines; `/api/v1/antivirus/status` reports enabled/package/ICAP port; `/services/antivirus` renders the status panel and settings form; memory below 1536 MiB returns 422. |
| `test_ftpd.sh` | PASS | Real apply starts `ftpd`, writes `ftpd_flags` and both passive port sysctls; kernel PF anchor allows control port 21 and passive range 49152:49160; live TCP/21 connection returns 220 banner and 530 for invalid login. |
| `test_rarpd.sh` | PASS | `/etc/ethers` normalized MAC and hostname; marked `/etc/hosts` block merged without touching a sentinel line; `rarpd_flags`, running process and listening interface verified; second apply replaces the block idempotently. |
| `test_shaper_queues.sh` | PASS | Root, default leaf, bulk and `pol_alice` queue definitions render; `pfctl -nf` accepts the config; `pfctl -s queue` lists all four queues; kernel filter anchor contains policy match and rule queue clauses. |
| `test_threads.sh` | PASS | CLI, environment and `[web]` thread precedence and invalid ranges verified; runtime log reports `worker_threads` and `blocking_threads`; `serve --threads 1 --blocking-threads 4` answers `/api/v1/health`. |
| `test_captiveportal.sh` (extended) | PASS | Existing click-through, table and kick checks pass; bypass API creates IPv4, MAC and expired entries; portal anchor orders IPv4 and `<opnrs_cp_bypass>` pass rules and skips expired entries; bypass table is declared and refreshed from live ARP into the kernel. |

Regression checks on the same binary: `test_parity_captiveportal_advanced.sh` (50 assertions,
including custom template escaping and RADIUS accounting) and `test_parity_squid.sh` (12 assertions,
including live proxied allow/deny traffic) passed. The targeted run wrote its results to
`scripts/lab/live/results/new3-tests.txt` and `regression-webfilter.txt` on the VM.

Live findings fixed during this verification:

- OpenBSD 8.0 `basic_ncsa_auth` accepts APR1-MD5 crypt hashes (`$apr1$...`) and rejects SHA-512
  crypt hashes (`$6$...`); proxy password hashing, validation, fixtures and docs now use APR1-MD5.
- Squid only loads custom `deny_info` templates whose names begin with `ERR_` from
  `error_directory`; `deny_info file:/path` was treated as a 302 redirect to a `file:` location.
  The renderer now writes `ERR_OPNRS_<policy>.html`, emits `error_directory
  /etc/opnrs/webfilter/block_pages` and references the template name in `deny_info`; block pages
  return 403 with the custom HTML.
- PF kernel output normalizes `port 21` to `port = 21` and `set queue` to `set (queue ...)`;
  the live assertions match the kernel format.
- Squid runs as `_squid`. `/etc/opnrs` must be traversable by `_squid` (the live test sets mode
  0711 with `config.toml` still 0600) and rendered block/category directories must be readable.
- The lab VM package pair `squid-7.7p0v0-krb5` and `nettle-4.0p0` rejects every Basic credential
  inside Squid before invoking `basic_ncsa_auth`: Squid 7.7 passes a zero `dst_length` to Nettle
  4.0 `base64_decode_update`, which now interprets that argument as destination capacity. Direct
  `basic_ncsa_auth` checks and the OPNrs configuration are correct; the test gave the VM Squid
  binary a local capacity fix for verification. Hosts with this package combination need an
  updated or rebuilt Squid package (see `docs/WEB_FILTERING.md`).

### DDoS protection live tests

The live suite adds a `ddos` fixture from `scripts/lab/live/gen_fixtures.py` and two DDoS test scripts. No live result is claimed here yet. The scripts run on the lab VM after syncing the repository and building `opnrsd`.

| Script | Run command | What it verifies |
|---|---|---|
| `scripts/lab/live/test_ddos.sh` | On the VM: `doas sh scripts/lab/live/test_ddos.sh` (also part of `doas sh scripts/lab/live/run-live.sh`) | Real `opnrsd apply` of the DDoS fixture, rendered `pf.conf` and `pfctl -a opnrs-filter -sr` state options, the overload auto-block rule and its placement, and existence of the persistent overload table in the kernel. The fixture uses `max-src-conn 2` on port 18082, `max-src-states 2` on port 18084, `max-src-conn-rate 3/30` with overload table `ddos_overloaded` and flush global on port 18083, a `source-track global` rule on port 18086 and a `synproxy` state rule with `no-sync` on port 18085. |
| `scripts/lab/live/ddos_external.sh` with `scripts/lab/live/ddos_external_phase.sh` | From the workstation: `sh scripts/lab/live/ddos_external.sh` | Starts holding TCP listeners on the VM and probes them from the workstation: `max-src-conn` rejects a third concurrent connection, `max-src-states` rejects a third state, a connection-rate flood adds the workstation IP to `<ddos_overloaded>` and blocks further connections while SSH stays alive, flushing clears the table, and a `synproxy` connection succeeds. |

The live run records results under `scripts/lab/live/results/` and updates the live test matrix in `scripts/lab/live/README.md`.

### Phase-3 live data-plane checks

The running lab copy in real OpenBSD mode (no simulation) passed these checks:

- `httpd(8)` served the generated `/var/www/opnrs/index.html` over HTTP on `127.0.0.1:18084`
  (`OPNRS_HTTPD_LIVE`) and returned `302` for the configured redirect location.
- `unwind(8)` validated and resolved a local override through the forced forwarder
  (`unbound` on `127.0.0.1:15353`, `force accept bogus forwarder { home.arpa }`), refused a
  blocklisted domain, and reported resolver histograms via `unwindctl status`.
- `snmpd(8)` answered both SNMPv2c (`snmp get ... 1.3.6.1.4.1.30155.42.1.0 = STRING: ok`) and
  SNMPv3 `authPriv` (HMAC-SHA256 + AES) queries on `127.0.0.1:10161`; config is mode 0600.
- `smtpd(8)` listened on `127.0.0.1:2525`, returned the configured `mail.live.example` SMTP
  banner, and `smtpd -n -f` accepted the generated config.
- `ftpproxy`/`tftpproxy` ran with configured `rc.conf.local` flags; tftp-proxy bound UDP
  `127.0.0.1:16969`; PF anchor `opnrs-plugin-proxies` contained both FTP and TFTP divert rules.
- `dhcpleased`, `dhcp6leased`, `slaacd`, `resolvd` ran with generated client/PD configs;
  `dhcpleased -n`/`dhcp6leased -n` passed and control tools responded.
- `dhcrelay` and `dhcrelay6` ran with generated dual-stack relay flags and validated IPv6
  destinations requiring `%interface`.
- `lldpd(8)` ran and its control socket `/var/run/lldp.sock`/`lldp` tool responded.

Additional phase-3 live findings fixed during testing:
- `snmpd(8)` on OpenBSD 8.0 replaces the default SNMPv3-only listener when any subsystem flag is
  present, so `listen on ... snmpv2c` silently disabled SNMPv3. The renderer now emits
  `snmpv2c snmpv3` when a community is configured.
- `dhcrelay6(8)` rejects unicast IPv6 destinations without an output interface
  (`doesn't specify an output interface`); validation now requires `address%interface` or an
  interface name, and the live fixture uses `fd10:250::2%vether0`.
- `unwind(8)` only honors `force ... forwarder` once the forwarder probe succeeds; the live
  fixture forwards unbound to the lab gateway DNS (`192.168.100.1`) and uses a forced
  `accept bogus` local zone so the test is deterministic without relying on outbound DNS.
- `httpd.toml` fixture generation needed a literal `\n` escape; the relayd live test now starts
  the local backend before apply and polls, which makes it deterministic; `service_control` curls
  now allow loaded-VM latency and retry the services listing.

Notable live findings fixed during the original live phase:
- `dvmrpd` on OpenBSD 8.0 rejects `mfc-update yes|no` despite its man page (parser returns syntax
  error). OPNrs omits the directive (default enabled) and validation rejects `mfc_update=false`.
  `dvmrpd` requires its config file to be private (0600); the renderer now writes all routing
  daemon configs 0600 (bgpd also holds optional neighbor passwords).
- `dvmrpd -n` also rejects virtual `vether` interfaces with "index too large" on the lab VM, so
  the live fixture uses `em0` in passive mode; other routing daemons worked on `vether0`.
- NSD running as `_nsd` cannot read zone files below the private `/etc/opnrs` (0700) directory;
  NSD config/zones now live under `/var/nsd/opnrs/` (world-readable, no secrets), and live `dig`
  A/AAAA plus `nsd-control status` pass.
- `ifstated` requires quoted state names (`state "up"`, `init-state "up"`, `set-state "down"`);
  the renderer now quotes them and live start passes.
- Routing daemons require configs that are not group- or world-readable; all routing artifacts
  use 0600. IPsec and NPPPD secrets use private 0600 artifacts and API redaction.
- `relayd` requires named tables for HTTP checks/multiple backends; live relay test forwards a
  real HTTP request through `127.0.0.1:18082` to a local `127.0.0.1:18083` backend (`relayctl`
  reports `liveweb` host up).

### Running lab copy (real OpenBSD mode, no simulation)

The interactive lab copy on the VM runs the native `opnrsd` with the real `SystemExecutor`
(`--root / --no-sandbox --listen 0.0.0.0:8080`, no `--simulate`) using the final native release
build installed at `/usr/local/sbin/opnrsd` (2026-12-17, sha256
`436f150ee848ea8e06e4976accbe81f7e9db4598ed294e62e453b5a71f59d099`). The service restarted, and
`/api/v1/health` reports `status:ok`, `simulated:false`, `dirty:false`; `/api/v1/status` shows real
OpenBSD 8.0 data and the real interface list. The deployed config includes guard rules in PF for
SSH (IPv4/IPv6), outbound traffic, web UI port 8080 and WireGuard UDP 51820, loaded through the
running API and kept intact across applies. The lab checked end-to-end real apply through that
server: the WireGuard `wg0` interface is a real kernel interface (verified with `ifconfig wg0`:
wgpubkey, wgpeer, wgendpoint, 10.200.0.1/24) and appears in `/api/v1/status` alongside `lo0`,
`em0`, `enc0` and `pflog0` (`command_errors: []`). The running copy was updated to the latest
binary with all 34 built-in plugins enabled; `/api/v1/health` reports `simulated:false` and
`/api/v1/status` reports `OpenBSD 8.0`. The eight new UI pages
(`/services/{dhcpclient,dhcrelay,httpd,unwind,snmpd,lldpd,smtpd,proxies}`) return 200 with no
simulation banner. Live enable/disable check on the running copy: disabling `lldpd` returned
`200`, removed its sidebar link, and made `/services/lldpd` and `/api/v1/lldpd` return 404
(message "plugin lldpd is disabled"); re-enabling restored the page/API and apply returned
`applied:true` with `dirty:false`. Backups of pre-deployment VM files are at
`/home/wairuru/opnrs-pre-real-backup.tgz` and `/home/wairuru/opnrs-final-predeploy.tgz`.

### Native parity live suite (2026-12-17)

The live acceptance suite contains 57 scripts (`scripts/lab/live/test_*.sh`, 48 original
single-VM scripts plus 9 native parity/package scripts; see
`scripts/lab/live/README-parity-additions.md`).
The complete suite ran on the OpenBSD 8.0 lab VM as root with the real
`opnrsd apply`/`serve` debug binary (no simulation, `--no-sandbox` only where a
test needs to bind a private root or port): 57 passed, 0 failed. The full
transcript is in `scripts/lab/live/results/latest.txt`.

Native parity scripts and their live evidence:

| Script | Evidence |
|---|---|
| `test_visibility.sh` | Live pf table add/delete, state kill, `tcpdump` capture on `lo0`, activity and log APIs |
| `test_schedule.sh` | Scheduler 30 s tick removes the inactive scheduled rule from the filter anchor file and kernel anchor while preserving SSH guard and default-deny; reload audited |
| `test_shaper.sh` | `set delay`/`set prio`, state/source limiter clauses, kernel limiter IDs 1/2 via `pfctl -s Stlimiter`/`Srclimiter`, definitions in main `pf.conf` |
| `test_nat_full.sh` | Port forward, reflection/hairpin (`received-on`/`nat-to`), 1:1 and NPTv6 normalized `nat-to`/`rdr-to` pairs, outbound NAT `static-port` |
| `test_ha.sh` | Live `carp0` state/vhid/carpdev, `pfsync0` syncdev, `net.inet.carp.preempt=1`, HA pf anchor |
| `test_ha_sync.sh` | Sender pushes full config to receiver over authenticated API; receiver validates/saves/applies a new revision; peer token never appears in API/audit |
| `test_wan_types.sh` | Live virtual IP alias on `vether0`, `pppoe0` attached to `em0`, `gif0` and `vxlan0` with vnetid 42, hostname files with PPPoE credentials 0600 |
| `test_acme.sh` | Rendered `acme-client.conf` accepted by `acme-client -n` |
| `test_pflow.sh` | Live `pflow0` with configured sender/receiver/IPFIX version 10 and pf `state (pflow)` rule |
| `test_syslog.sh` | Generated remote `syslog.conf`, `syslogd -f` flags and running daemon |
| `test_monitoring.sh` | Persistent JSONL metric day file, public Prometheus `/metrics`, series API samples |
| `test_captiveportal.sh` | pf redirect/block anchor and table, public `/portal` on port 18088, click-through adds `127.0.0.1` to table, API lists and kicks session removing the entry |
| `test_auth_backup.sh` | Encrypted backup export/decrypt-import, wrong passphrase rejected, TOTP enrollment and login enforced |
| `test_aaa_radius.sh` | Real OpenBSD `radiusd(8)` file module authenticates a user through the login API, role mapping, wrong password rejected, AAA test endpoint reports RADIUS backend, local admin fallback |
| `test_ddns.sh` | Live mock HTTP endpoint receives the percent-encoded update and status API records success |
| `test_ipsec_native.sh` | Private 0600 `iked.conf` with certificate identities, config pool and EAP-RADIUS, accepted by `iked -n`, `iked` running |
| `test_dns_dhcp_advanced.sh` | Unbound blocklist NXDOMAIN, DNS64 config, background DHCP lease sync resolves the leased hostname, dhcpd domain-search/next-server/boot-file/TFTP options rendered and daemon running |

Live findings fixed during this stage:

- OpenBSD 8.0 `pfctl` resolves limiter names while loading an anchor, so a loaded
  anchor that references a state/source limiter must define the limiter itself.
  The filter anchor now carries the limiter definitions as well as the main
  `pf.conf`; both copies load cleanly and `pfctl -s Stlimiter`/`Srclimiter`
  show the kernel limiters.
- `pfctl` normalizes `binat-to` rules into `match ... nat-to` + `match ...
  rdr-to` pairs and prints `flags S/SA` / `round-robin` in filtered rules; the
  NAT live assertions match the kernel's normalized output.
- `ifconfig pflow0` prints `pflow: sender: ... receiver: ... version: 10` and
  `ifconfig pppoe0` prints `dev: em0 state: ...`; the pflow and WAN script
  assertions match those formats, and tunnel fixtures use non-loopback
  endpoints.
- The dedicated captive portal listener now serves with connection info and
  the request logging/peer middleware, so `/portal/auth` learns the real client
  IP; click-through adds the client to `<opnrs_cp_authed>` and an API kick
  removes it.
- The schedule fixture uses a valid identifier (`past_window`), and the
  advanced DNS/DHCP script cleans up `unbound`/`dhcpd` so the next script in
  full-suite order does not find port 15353 occupied.

### Multi-VM live data-plane coverage

The four-VM minimal lab (`opnrs-base` clean base, `opnrs-gw` 512 MB/1 vCPU, `opnrs-client`
256 MB/1 vCPU, `opnrs-peer` 256 MB/1 vCPU) runs the 10 LAN/DMZ/service tests in
`scripts/lab/multi/` and the 10 routing/VPN/HA scripts in `scripts/lab/multi-vpn/`. These verify
real DHCP leases and relay, LAN→DMZ/port-forward/SNAT, relayd HTTP forwarding, RAD/SLAAC clients,
GeoIP/shaper data path, captive portal client methods/kick, Squid and Suricata data paths,
BGP/OSPF/RIP/RIPng/LDP/DVMRP/mrouted adjacencies, WireGuard handshake/ping, IKEv2/IKEv1 ESP SAs
with bidirectional tunnel ping, npppd L2TPv2 control connection, OpenVPN tunnel ping, CARP
failover and sasyncd IKEv2 SA sync. The suites save results under
`scripts/lab/multi/results/` and `scripts/lab/multi-vpn/results/`;
[MULTI_VM_LAB.md](MULTI_VM_LAB.md) documents installation, wiring and run commands. Known base
limitations are the OpenBSD 8.0 `eigrpd`
byte-swapped checksum (EIGRP adjacency blocked; control plane verified) and the absence of a
base PPP L2TP/PPTP client (L2TPv2 control connection verified).

### Live findings fixed during the final multi-VM pass

- `packages.rs` uses `pkg_info -e "<name>-*"` because bare package stems are rejected as invalid
  specs on OpenBSD 8.0; package plugin lifecycle now reports installed/removed state correctly.
- Suricata's `ServiceSpec` includes `--pcap`; OpenVPN's per-instance rc.d wrapper uses
  `#!/bin/ksh`, runs as root for `/dev/tun3` and passes `--daemon --config`.
- Captive portal render/applies flush `<opnrs_cp_authed>` before loading rules so stale persisted
  auth entries from earlier runs cannot bypass policy after restart.
- IPsec IKEv1 renders the private config at `/etc/isakmpd/isakmpd.conf` (isakmpd unveils only
  `/etc/isakmpd` and silently ignores `-c /etc/opnrs/isakmpd.conf`) and includes an explicit
  `AUTHENTICATION_METHOD= PRE_SHARED` Phase 1 transform (the default only offers RSA_SIG), plus an
  empty `/etc/isakmpd/isakmpd.policy`. The test fixture uses `vether0` for route6d `-N` because
  `route6d` rejects an ignored interface that has no IPv6 (`em0`), and waits for startup; the
  inetd daytime probe retries briefly for daemon readiness.
- RIP/EIGRP/LDP, BGP/OSPF, multicast, WireGuard, IPsec, npppd and OpenVPN peer scripts snapshot
  and restore `/etc/isakmpd` artifacts and all transient interfaces/routes/services.
