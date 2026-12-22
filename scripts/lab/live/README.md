# Live OpenBSD acceptance tests

These tests verify OPNrs end to end on a real OpenBSD 8.0 host: they install a
TOML fixture as `/etc/opnrs/config.toml`, run the real `opnrsd apply` with the
real `SystemExecutor`, check the generated native configs/validators/reloads,
and verify live daemon/pf state with native OpenBSD tools. Unit tests and
configtest-only checks are not a substitute for this suite.

## Safety and repeatability

Every test script sources `lib.sh` and calls `backup_system` before touching
anything. The harness refuses to run when `/etc/opnrs/config.toml` is missing
or when `opnrsd` is not running and enabled, and it takes an exclusive lock at
`/var/run/opnrs-live.lock` so overlapping runs cannot restore each other's test
state. The harness writes each fixture to a temporary file beside `config.toml` and renames it
atomically, so `opnrsd` or a CLI invocation can never read a half-written config.

Tests that start/restart baseline-enabled daemons (`dhcpleased`, `slaacd`, `resolvd`,
`smtpd`, `pflogd`) list them in `CLEANUP_SERVICES` so restore stops them and restarts them with
the restored `/etc/rc.conf.local` flags. `restore_system` runs from an `EXIT` trap (success or
failure) and:

- stops background probes and test services listed in `CLEANUP_SERVICES`;
- destroys disposable test interfaces (`vether0`, `vether1`, `wg0`, `carp0`);
- restores `/etc/opnrs` by staging a complete copy and swapping it into place; if a baseline
  snapshot is absent, it leaves `/etc/opnrs` in place instead of deleting the firewall
  configuration;
- restores `/etc/npppd`, `/var/nsd/opnrs`, `/etc/pf.conf`, `/etc/rc.conf.local`,
  `/etc/sysctl.conf`, `/etc/hosts`, `/etc/ethers`, `/etc/inetd.conf`, `/etc/myname`,
  `/etc/resolv.conf` and `/etc/mygate` from the snapshot using atomic renames;
- restores runtime sysctls (`net.inet.ip.mforwarding`, `net.pipex.enable`,
  IPv4/IPv6 forwarding) and reloads the original `/etc/pf.conf`;
- restarts services that were running before the test and verifies `opnrsd` is running when its
  baseline configuration and enable flag were restored; `run-live.sh` aborts if the baseline
  config or `opnrsd` is missing after any test.

Every fixture includes a first `pass in quick on em0 inet proto tcp ... port 22`
rule (`live-ssh`) and an outbound pass rule (`live-out`), so SSH over the lab LAN
is preserved even when OPNrs loads its default-deny filter anchor. Test
interfaces are disposable `vether(4)` devices; the live `em0` address and routes
are never reconfigured. `opnrsd apply` may write `/etc/hostname.em0` and test
`/etc/hostname.vether*` files, which the snapshot restores.

Each run uses a `/tmp/opnrs-live.XXXXXX` directory for logs and state; logs stay under
`logs/` and tests prune stale state directories when they take the lock. Once
restore succeeds, `restore_system` deletes the verified backup copy to avoid exhausting `/tmp`
inodes across repeated runs.

## Prerequisites

- OpenBSD 8.0 lab VM (`192.168.100.140`), root/doas access, base daemons present
  (`pfctl`, `dhcpd`, `unbound`, `rad`, `ntpd`, `bgpd`, `ospfd`, `ospf6d`, `ripd`,
  `route6d`, `dvmrpd`, `ldpd`, `mrouted`, `eigrpd`, `iked`, `isakmpd`, `sasyncd`,
  `relayd`, `npppd`, `nsd`, `inetd`, `ifstated`, `dhcpleased`, `dhcp6leased`, `slaacd`,
  `resolvd`, `dhcrelay`, `dhcrelay6`, `httpd`, `unwind`, `snmpd`, `lldpd`, `smtpd`, `ftp-proxy`,
  `tftp-proxy`, `radiusd`, `acme-client`), `dig`, `nc`, `curl`, `perl`, `snmp` (installed
  with Rust package on the lab VM).
- A running and boot-enabled `opnrsd` service with a valid `/etc/opnrs/config.toml`
  baseline. The harness refuses destructive tests when that baseline is absent.
- Native `opnrsd` debug build at
  `/home/wairuru/opnrs/target/debug/opnrsd` (or set `OPNRSD=/path/to/opnrsd`).
- Sync the repo to `/home/wairuru/opnrs` and build on the VM with the thread cap:

```sh
# From workstation:
tar czf /tmp/opnrs-src.tgz --exclude='opnrs/target' --exclude='opnrs/.git' \
  --exclude='opnrs/e2e/node_modules' opnrs
scp /tmp/opnrs-src.tgz wairuru@192.168.100.140:/home/wairuru/
# On VM:
cd /home/wairuru && tar xzf opnrs-src.tgz
cd /home/wairuru/opnrs
nice -n 10 env CARGO_BUILD_JOBS=2 cargo build -p opnrsd
```

Keep `CARGO_BUILD_JOBS=2` (`.cargo/config.toml` also sets `jobs = 2`). Do not
run `cargo clean`, and do not build while the lab VM is being used interactively.

## Running

On the VM as root:

```sh
doas sh scripts/lab/live/run-live.sh                 # all tests
doas sh scripts/lab/live/run-live.sh test_bgp.sh     # one test
doas sh scripts/lab/live/run-live.sh bgp ospf        # names without test_/.sh
```

The runner writes results to `scripts/lab/live/results/latest.txt` (override with
`RESULTS_FILE`). Each test prints `PASS:`/`FAIL:` lines and exits non-zero on
failure. Fixtures live in `scripts/lab/live/configs/`; `scripts/lab/live/gen_fixtures.py`
generates them (run it on the workstation, not the VM). To add a fixture, edit the
generator, rerun it, and commit the generated TOML.

Known lab package issue (not an OPNrs configuration problem): on the 2026-12-21 VM package set,
`squid-7.7p0v0-krb5` linked with `nettle-4.0p0` rejects Basic credentials inside Squid because
Squid passes a zero `dst_length` where Nettle 4.0 expects destination capacity. A direct
`basic_ncsa_auth` check succeeds. The VM Squid binary was patched locally for the live run; see
[`docs/PHYSICAL_TESTS.md`](../../../docs/PHYSICAL_TESTS.md) and update or rebuild Squid on a fresh
VM before expecting proxy authentication to work.

### Running against another lab host

Fixtures contain the lab management address (default `192.168.100.140`). To run
the same suite against a VM with a different management address, generate a
host-specific fixture directory on the workstation and pass both variables:

```sh
LAB_HOST_IP=192.168.100.144 \
LAB_FIXTURE_DIR="$PWD/scripts/lab/live/configs-192.168.100.144" \
  python3 scripts/lab/live/gen_fixtures.py
# On the VM:
doas env OPNRSD=/usr/local/sbin/opnrsd REPO_DIR=/home/wairuru/opnrs \
  LAB_HOST_IP=192.168.100.144 \
  sh scripts/lab/live/run-live.sh
```

`lib.sh` selects `configs-$LAB_HOST_IP` automatically when it exists. Rerun fixture
generation after editing the generator; the pre-generated `configs/`
directory targets the default lab VM.

### External pf probe (run on the workstation)

The VM-side `test_pf.sh` verifies the kernel has the rules loaded. The actual
allow/block data-plane probe comes from the workstation, where packets really
enter `em0` from outside the VM:

```sh
sh scripts/lab/live/pf_external.sh
```

The VM phase always takes a fresh backup on `up-allow` (never reusing a stale `/tmp/opnrs-live/backup`
from an earlier live test). It SSHes to the VM, applies `pf_allow.toml` through real `opnrsd apply`, probes
TCP/18081 from the workstation (expects reachable), applies `pf_deny.toml`
(disabled rule, default-deny, expects blocked), verifies SSH stays alive at
every step, then restores the VM. Results go to
`scripts/lab/live/results/pf-external-latest.txt`.

### External DDoS probe (run on the workstation)

The VM-side `test_ddos.sh` verifies the rendered settings, anchor options and
kernel table. The connection-limit, overload and synproxy data-plane checks
come from the workstation:

```sh
sh scripts/lab/live/ddos_external.sh
```

The VM phase always takes a fresh backup on `up`. It applies `ddos.toml`
through real `opnrsd apply` and starts holding TCP listeners on ports 18082
through 18086 with `scripts/lab/live/ddos_listener.pl`. From the workstation,
python3 sockets verify that `max-src-conn 2` on 18082 and `max-src-states 2`
on 18084 reject a third connection, that exceeding `max-src-conn-rate 3/30` on
18083 adds the workstation IP to `<ddos_overloaded>` and blocks further
connections while SSH stays alive, that flushing the table empties it, and
that a synproxy connection on 18085 completes the TCP handshake. The `down`
phase stops the listeners, flushes the table and restores the VM snapshot.
Results go to `scripts/lab/live/results/ddos-external-latest.txt`. Defaults are
`VM_HOST=192.168.100.144` and `VM_USER=root`; override `VM_HOST`, `VM_USER`,
`VM_SCRIPT_DIR`, `SSH_KEY`, `KNOWN_HOSTS` or `WORKSTATION_IP` in the
environment when needed.

## Test matrix

| Script | Fixture | OPNrs feature / daemon(s) | Live verification |
|---|---|---|---|
| `test_pf.sh` | `pf_allow.toml`, `pf_deny.toml` | firewall filter anchors + default-deny | `pfctl -a opnrs-filter -sr` contains/excludes `live-allow`, SSH guard present, default-deny present, PF enabled |
| `pf_external.sh` + `pf_external_phase.sh` | same | pf data plane (external) | workstation TCP probe reachable with allow rule, blocked after deny/default-deny; SSH preserved |
| `test_ddos.sh` | `ddos.toml` | OpenBSD 8.0 pf DDoS controls: syncookies, state defaults, reassembly, global limits, rule state limits, overload table | `/etc/pf.conf` directives and persistent overload table, `pfctl -a opnrs-filter -sr` options and overload block rule, kernel table exists, SSH guard loaded, `pfctl -nf` accepted |
| `ddos_external.sh` + `ddos_external_phase.sh` | `ddos.toml` | pf DDoS data plane (external) | workstation TCP probes: max-src-conn and max-src-states reject third connection, rate flood adds IP to `<ddos_overloaded>` and blocks further connections while SSH stays alive, flush empties table, synproxy handshake succeeds |
| `test_network.sh` | `rad.toml` | network hostname.if renderer/apply | `/etc/hostname.vether0` has static IPv4+IPv6 lines |
| `test_dhcpd.sh` | `dhcpd.toml` | `dhcpd(8)` | apply validation succeeds, service running, config subnet present, UDP/67 listening |
| `test_unbound.sh` | `unbound.toml` | `unbound(8)` | service running, `dig` local override returns `10.250.0.1` |
| `test_rad.sh` | `rad.toml` | `rad(8)` | service running, config generated |
| `test_ntpd.sh` | `ntpd.toml` | `ntpd(8)` | service running, generated config has server |
| `test_wireguard.sh` | `wireguard.toml` | `wg(4)` via `ifconfig` | `wg0` exists with `wgpeer`, address, listen port from failed/successful apply |
| `test_bgp.sh` | `bgp.toml` | `bgpd(8)` IPv4+IPv6 | service running, `bgpctl show summary` lists both neighbors, networks rendered |
| `test_ospf.sh` | `ospf.toml` | `ospfd(8)` + `ospf6d(8)` unified OSPF | both services running, `ospfctl`/`ospf6ctl show interfaces` include `vether0`, both configs emitted |
| `test_rip.sh` | `rip.toml` | `ripd(8)` + `route6d(8)` unified RIP | both services running, `ripctl` shows `vether0`, `route6d_flags` applied in rc.conf.local |
| `test_dvmrp.sh` | `dvmrp.toml` | `dvmrpd(8)` | service running, `net.inet.ip.mforwarding=1`, `dvmrpctl` shows `vether0` |
| `test_ldp.sh` | `ldp.toml` | `ldpd(8)` dual-stack | service running, `ldpctl show interfaces` includes `vether0` |
| `test_mrouted.sh` | `mrouted.toml` | `mrouted(8)` | service running with 2 vifs, mforwarding=1, `phyint` lines rendered |
| `test_eigrp.sh` | `eigrp.toml` | `eigrpd(8)` dual-stack | service running, `eigrpctl` shows IPv4 and IPv6 interfaces |
| `test_iked.sh` | `iked.toml` | IPsec IKEv2 `iked(8)` | validator passes, service running, private 0600 config, policy present |
| `test_isakmpd.sh` | `isakmpd.toml` | IPsec IKEv1 `isakmpd(8)` | apply starts daemon, service running, private 0600 config |
| `test_sasyncd.sh` | `sasyncd.toml` | `sasyncd(8)` + `iked` | service running, private 0600 config, `control iked`, iked running |
| `test_relayd.sh` | `relayd.toml` | `relayd(8)` HTTP relay | service running, real HTTP request through relay to local backend returns `ok`, `relayctl` shows relay |
| `test_npppd.sh` | `npppd.toml` | `npppd(8)` L2TP | validator passes, service running, pipex sysctl enabled, users file 0600, `npppctl` responds |
| `test_nsd.sh` | `nsd.toml` | `nsd(8)` authoritative DNS | service running, `dig` A and AAAA records answered on 127.0.0.1:15353, `nsd-control status` works |
| `test_inetd.sh` | `inetd.toml` | `inetd(8)` | service running, real TCP connection to internal `daytime` returns data |
| `test_ifstated.sh` | `ifstated.toml` | `ifstated(8)` | configtest passes, service running, state machine config generated |
| `test_service_control.sh` | none (temp root) | `/api/v1/services` + `opnrsd serve` | login, API restart `pflogd`, `rcctl check` running, `/api/v1/services` lists enabled + managed services |
| `test_dhcpclient.sh` | `dhcpclient.toml` | `dhcpleased(8)`, `dhcp6leased(8)`, `slaacd(8)`, `resolvd(8)` | both validators accepted; all four services running; generated v4/PD config; `rc.conf.local` flags; control tools respond |
| `test_dhcrelay.sh` | `dhcrelay.toml` | `dhcrelay(8)`, `dhcrelay6(8)` | both services running with validated v4/v6 flags in rc.conf.local (destination requires `%interface`) |
| `test_httpd.sh` | `httpd.toml` | `httpd(8)` | validator passes, service running, generated `httpd.conf` + `/var/www/opnrs/index.html`, real curl returns content, redirect location returns 302 |
| `test_unwind.sh` | `unwind.toml` | `unwind(8)` + unbound forwarder | validator passes, service running, forwarder probe ready, forced forwarder resolves local override via unbound, blocklist returns REFUSED, `unwindctl status` works |
| `test_snmpd.sh` | `snmpd.toml` | `snmpd(8)` | validator passes, private 0600 config, service running, live SNMPv2c query returns custom OID value, live SNMPv3 authPriv (HMAC-SHA256/AES) query succeeds |
| `test_lldpd.sh` | `lldpd.toml` | `lldpd(8)` | service running, `/var/run/lldp.sock` exists, `lldp` tool responds |
| `test_smtpd.sh` | `smtpd.toml` | `smtpd(8)` | validator passes, service running, generated config, live TCP 2525 returns `220 mail.live.example` banner |
| `test_proxies.sh` | `proxies.toml` | `ftp-proxy(8)`, `tftp-proxy(8)` | services running with configured flags, PF anchor has FTP/TFTP divert rules, ftp-proxy TCP port and tftp-proxy UDP port bound |
| `test_visibility.sh` | `visibility.toml` | firewall visibility API: pflog, states, tables, neighbors, capture, activity, logs | live `pfctl` table add/delete reaches kernel, state kill, live tcpdump capture on lo0, activity/log APIs |
| `test_schedule.sh` | `schedule.toml` | firewall schedule enforcement daemon | inactive scheduled rule removed from `/etc/opnrs/pf/opnrs-filter.anchor` and kernel anchor within a 30s tick; unscheduled SSH guard and default-deny preserved; reload audited |
| `test_shaper.sh` | `shaper.toml` | OpenBSD 8.0 native pf priorities, delay, state and source limiters | `pfctl` filter anchor contains `delay 50`, `set prio 2`, limiter clauses; `pfctl -s Stlimiter`/`Srclimiter` show loaded IDs; `/etc/pf.conf` definitions |
| `test_nat_full.sh` | `nat_full.toml` | NAT modes, reflection, 1:1 binat-to, NPTv6 | `pfctl -a opnrs-nat -sr` contains port forward, reflection hairpin rules, `binat-to` IPv4/IPv6 and outbound NAT |
| `test_ha.sh` | `ha.toml` | CARP `carp(4)` + pfsync `pfsync(4)` + sysctl preempt | live `ifconfig carp0` state/vhid/carpdev, `pfsync0 syncdev`, `net.inet.carp.preempt=1`, HA pf anchor contains carp/pfsync rules |
| `test_ha_sync.sh` | `ha_sync.toml` | HA config sync over HTTP with API token | sender posts full config to receiver on same host, receiver validates/saves/applies new revision, token redacted in API/audit |
| `test_wan_types.sh` | `wan_types.toml` | virtual IP aliases, PPPoE `pppoe(4)`, GIF and VXLAN tunnels | live `ifconfig` shows alias, pppoe0 attached em0, gif0, vxlan0 vnetid 42; hostname files written (pppoe 0600) |
| `test_acme.sh` | `acme.toml` | ACME `acme-client(1)` config | rendered `acme-client.conf` accepts `acme-client -n` |
| `test_pflow.sh` | `pflow.toml` | pflow `pflow(4)` IPFIX export + pf `state (pflow)` | live `pflow0` interface has flowsrc/flowdst/pflowproto 10; filter rule contains pflow |
| `test_syslog.sh` | `syslog.toml` | remote `syslogd(8)` forwarding | config + rc.conf.local flags, syslogd running after apply |
| `test_monitoring.sh` | `monitoring.toml` | persistent metrics store, Prometheus `/metrics`, series API | day JSONL file written, public `/metrics` exposes pf states/load/interface metrics, series API returns samples |
| `test_captiveportal.sh` | `captiveportal.toml` | captive portal pf anchor/tables, public portal listener, auth/kick, bypass entries | redirect/block rules loaded, portal served on 18088, click-through adds client to `<opnrs_cp_authed>`, API lists and kicks session removing table entry; bypass API CRUD, anchor rules, expiry filtering and background ARP/NDP refresh into `<opnrs_cp_bypass>` |
| `test_auth_backup.sh` | none (temp root serve) | TOTP RFC 6238 login, encrypted backup API | encrypted export/import restore, wrong passphrase 400, TOTP required and accepted, password-only rejected |
| `test_aaa_radius.sh` | none (temp root serve + base `radiusd`) | LDAP/RADIUS AAA against real OpenBSD `radiusd(8)` | raddb file module user authenticates through OPNrs login API, role mapping, wrong password rejected, AAA test endpoint, local fallback |
| `test_ddns.sh` | `ddns_http.toml` | DDNS HTTP provider updates via runtime HTTP client | mock `nc` endpoint receives percent-encoded GET update with supplied IP; status API records success |
| `test_ipsec_native.sh` | `ipsec_native.toml` | IPsec certificate policy, mobile config pool, EAP-RADIUS `iked(8)` | private 0600 iked.conf with radius server/identities/EAP/config address/name-server, `iked -n` accepted, service running |
| `test_dns_dhcp_advanced.sh` | `dns_advanced.toml`, `dhcpd_advanced.toml` | Unbound blocklist/DNS64/DHCP-lease DNS + dhcpd domain-search/boot options | live dig NXDOMAIN for blocklist, background lease sync resolves DHCP hostname, dhcpd options rendered and running |
| `test_network_advanced.sh` | `network_advanced.toml` | rdomain/rtable, VLAN/SVLAN priorities, all trunk protocols, aggr LACP, MPE/MPW/MPIP MPLS, full PPPoE options, GIF/GRE/MGRE/EGRE/NVGRE/VXLAN tunnel modes, `service_rtables` | hostname/ifconfig state, rtable route, PF rdomain/rtable anchor, PPPoE credentials mode 0600, tunnel and MPLS interfaces, GRE/IPIP sysctl |
| `test_ldp_advanced.sh` | `ldp_advanced.toml` | full `ldpd.conf(5)`: MD5 signatures, hello timers, targeted neighbors, neighbor block, VPLS l2vpn/pseudowire | `ldpd -n` accepted, `ldpd` running, `ldpctl show interfaces` includes `vether0` |
| `test_relayd_full.sh` | generated | relayd all scheduling modes, checks, TLS/proxy-protocol, redirects, routers | `relayd -n`, daemon, two loopback backends, roundrobin/random distribution, deterministic hash/loadbalance/source-hash, `relayctl show hosts/summary` |
| `test_spamd.sh` | `spamd.toml` | `spamd(8)` greylisting, `spamd.conf`, allowed domains, sync key, PF diversion anchor | private 0600 key, `spamd-setup -n`, daemon listening, SMTP tarpit banner, applied PF anchor |
| `test_radiusd.sh` | `radiusd.toml` | OpenBSD RADIUS server config and service | 0600 config with shared secrets, `radiusd` running, UDP auth/accounting listeners active |
| `test_tftpd.sh` | `tftpd.toml` | OpenBSD TFTP server flags, directory marker and service | `tftpd` running, UDP listener active, tftp client download of test file |
| `test_ftpd.sh` | `ftpd.toml` | OpenBSD `ftpd(8)` standalone flags, passive sysctls, PF anchor | `ftpd` running, flags in `rc.conf.local`, PF anchor allows port 21/passive range, passive sysctls applied, live FTP control connection returns 220 banner and rejects invalid login |
| `test_rarpd.sh` | `rarpd.toml` | OpenBSD `rarpd(8)`, `/etc/ethers`, managed `/etc/hosts` block, flags | `rarpd` running with configured flags, `/etc/ethers` and managed hosts block rendered, unrelated `/etc/hosts` lines preserved, idempotent re-apply |
| `test_shaper_queues.sh` | `shaper_queues.toml` | OpenBSD 8.0 native PF bandwidth queues and shaping policies | `pf.conf` queue definitions and policy/rule queue assignments loaded, `pfctl -s queue` shows queues and kernel filter anchor contains match rules |
| `test_webfilter.sh` | `parity_webfilter.toml` | Squid proxy users, web filter policies/categories/sources, block pages, delay pools, local feed sync | `squid -k parse` accepts config, NCSA hash authenticates, policy tester decisions, category sync/checksum failure keeps last good list, real proxy traffic returns 407/200/403 with custom block page |
| `test_antivirus.sh` | `parity_antivirus.toml` | Optional ClamAV/c-icap/SquidClamAV config and capability status | Generated configs present, Squid ICAP config parses, `/api/v1/antivirus/status` and `/services/antivirus` render capability state, invalid memory setting rejected |
| `test_threads.sh` | temp root | Configurable Tokio worker/blocking thread pools | CLI/env/config precedence and range validation, runtime log event, `serve --simulate` health with 1 worker and 4 blocking threads |
| `test_rtrd_bgplgd.sh` | `rtrd.toml`, `bgplgd.toml` | RPKI-to-Router cache and BGP looking-glass FastCGI daemons | flags in rc.conf.local, both daemons running, control and FastCGI sockets created |

## Peer-dependent features

The tests above are the complete single-VM acceptance bar. The suite verifies
features that need real peers at the apply/daemon/control/data-plane level where
one VM suffices, and the matrix documents them explicitly: DHCP lease
acquisition (`dhcpleased` client), DHCPv6 PD/SLAAC client leases, DHCP relay
forwarding with a real client/server, BGP/OSPF/RIP/EIGRP/LDP/DVMRP adjacencies,
IPsec SA establishment, NPPPD L2TP/PPTP tunnel sessions, real FTP/TFTP payload
transfers through proxies, real L2/DMZ/port-forward traffic and CARP failover.
`docs/MULTI_VM_LAB.md` explains how to create the extra OpenBSD VMs and internal
networks required to run those peer-dependent checks.

## Latest results

See `results/latest.txt` (VM suite), `results/pf-external-latest.txt` (pf
workstation probe) and `results/ddos-external-latest.txt` (DDoS workstation
probe). A summary is also kept in `docs/PHYSICAL_TESTS.md`.
