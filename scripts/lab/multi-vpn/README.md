# Multi-VM peer-dependent live tests

These tests exercise OPNrs features that need a second real OpenBSD host.
They run from the workstation, drive the gateway through the real `opnrsd`
binary with `apply`, run native OpenBSD peer daemons on `opnrs-peer`, verify
control state, kernel routing or tunnel data plane, and restore both VMs.

The tests never reboot or power off VMs and never modify management
networking. The gateway tests intentionally omit `em0` from the generated
`network.interfaces` list, so `opnrsd apply` does not run `ifconfig` on the
management NIC. This produces two harmless `unknown_interface` validation
warnings for the SSH guard rules on `em0` in routing fixtures.

## VM wiring

| VM | Management | Transit / peer networking | Role |
|---|---|---|---|
| `opnrs-gw` | `em0` `192.168.100.144/24` | `em3` intnet `opnrs-transit` `10.30.0.1/24`; transient `vether0`, `wg0`, `carp0`, `tun3` | Gateway under test, SSH as `wairuru` with passwordless `doas`, `/usr/local/sbin/opnrsd` with offline bundle in `/usr/local/share/opnrs/packages` |
| `opnrs-peer` | `em0` `192.168.100.142/24` | `em1` intnet `opnrs-transit` `10.30.0.2/24`; transient `vether0`, `wg1`, `carp0`, `tun3` | Native OpenBSD daemons and client endpoints, SSH as `wairuru` with passwordless `doas` |
| `opnrs-client` | `192.168.100.141` | `em1` LAN DHCP, `em2` DMZ | Owned by another agent; these tests do not connect to or modify it |
| `firewall` | `192.168.100.140` | live user VM | Never touched by these tests |

IPv6 uses manually added global addresses on the transit link. The gateway
gets `fd10:30::1/64` on `em3` and the peer gets `fd10:30::2/64` on `em1`.
Gateway advertised IPv6 networks are `fd10:31::/64`; peer advertised IPv6
networks are `fd10:32::/64` except BGP, where the peer advertises
`fd10:32::/48` so the gateway renderer's fixed `allow from any inet6 prefixlen
16 - 48` filter accepts it. IPv4 advertised networks are `10.31.0.0/24` on
the gateway and `10.32.0.0/24` on the peer.

## Files

| Path | Purpose |
|---|---|
| `lib-vpn.sh` | Workstation SSH, deploy, backup/restore, package, assertion and wait helpers |
| `vm_gw.sh` | Gateway-side helper: backup/restore snapshot, fixture apply, package snapshot/removal, OpenVPN plugin enable API helper, OpenVPN PKI generation |
| `vm_peer.sh` | Peer-side helper: backup/restore, tracked interface/alias/route/pid/service setup, offline bundle install, package snapshot/removal |
| `l2tp_probe.pl` | Minimal RFC 2661 L2TPv2 SCCRQ, SCCRP, SCCCN and StopCCN probe |
| `configs/*.toml` | Gateway fixtures applied through `opnrsd apply` |
| `peer/*` | Peer daemon configurations and start scripts plus shared peer helper |
| `test_bgp_live.sh` | BGP IPv4 and IPv6 adjacency and route exchange |
| `test_ospf_live.sh` | OSPFv2 and OSPFv3 adjacency and route exchange |
| `test_rip_eigrp_ldp_live.sh` | Three isolated RIP/RIPng, EIGRPv4/v6 and LDP phases |
| `test_multicast_live.sh` | Two isolated DVMRP and mrouted phases |
| `test_wireguard_live.sh` | Gateway `wg0` via `opnrsd apply` and peer `wg1` via `ifconfig`, handshake and ping |
| `test_ipsec_ikev2_live.sh` | IKEv2 PSK `iked` SA and tunnel ping |
| `test_ipsec_ikev1_live.sh` | IKEv1 PSK `isakmpd` SA and tunnel ping |
| `test_npppd_l2tp_live.sh` | npppd listen socket, control socket, users file and real L2TPv2 control connection |
| `test_openvpn_live.sh` | OpenVPN package enable, PKI, gateway apply, peer client, tunnel ping and cleanup |
| `test_ha_failover_sasyncd.sh` | CARP MASTER/BACKUP failover via HA plugin plus sasyncd and IKEv2 phase |
| `run-multi-vpn.sh` | Optional sequential runner from the workstation |

## How to run

From the workstation in the repository root:

```sh
sh scripts/lab/multi-vpn/test_bgp_live.sh
sh scripts/lab/multi-vpn/test_ospf_live.sh
sh scripts/lab/multi-vpn/test_rip_eigrp_ldp_live.sh
sh scripts/lab/multi-vpn/test_multicast_live.sh
sh scripts/lab/multi-vpn/test_wireguard_live.sh
sh scripts/lab/multi-vpn/test_ipsec_ikev2_live.sh
sh scripts/lab/multi-vpn/test_ipsec_ikev1_live.sh
sh scripts/lab/multi-vpn/test_npppd_l2tp_live.sh
sh scripts/lab/multi-vpn/test_openvpn_live.sh
sh scripts/lab/multi-vpn/test_ha_failover_sasyncd.sh
```

Or run all sequentially with:

```sh
sh scripts/lab/multi-vpn/run-multi-vpn.sh
```

Per-test logs and the aggregate transcript from the latest full run (10 passed, 0 failed)
are saved in `scripts/lab/multi-vpn/results/` (`latest.txt` plus `<test>.log`).

Do not run these tests concurrently with each other or with the existing
single-VM suite on `opnrs-gw`. Both suites copy files to `/tmp`, modify
`/etc/opnrs`, `pf`, rc.conf.local and running services. Wait until the
baseline suite has finished before starting these tests.

Each script sources `lib-vpn.sh`, copies this directory to
`/tmp/opnrs-multi-vpn` on both VMs over SSH using `tar`, snapshots both VMs,
applies fixtures on the gateway, starts peer configuration through
`vm_peer.sh`, verifies live state, and restores both VMs from an exit trap.
Output uses `PASS:` and `FAIL:` lines. Gateway apply logs are in
`/tmp/opnrs-multi-vpn-state/logs` on the gateway until the next test takes a
fresh backup.

Requirements on the workstation: `ssh` access with `~/.ssh/id_rsa` to
`wairuru@192.168.100.144` and `wairuru@192.168.100.142`, passwordless `doas`
on both VMs, and a POSIX `sh`, `tar`, `awk`, `sed`, `grep` and `scp` style
toolchain. The peer needs no Rust toolchain. The gateway must have
`/usr/local/sbin/opnrsd` and the offline bundle in
`/usr/local/share/opnrs/packages`. Override `GW_HOST`, `PEER_HOST`,
`VM_USER`, `SSH_KEY`, `KNOWN_HOSTS`, `REMOTE_DIR`, `OPNRSD` or
`OPNRS_BUNDLE_DIR` in the environment if the lab addressing changes.

## Backup and restore behavior

`gw_backup` and `peer_backup` take fresh snapshots before every phase.
Gateway restore replaces the files covered by the single-VM live harness:
`/etc/opnrs`, `/etc/npppd`, `/var/nsd/opnrs`, `/etc/pf.conf`,
`/etc/rc.conf.local`, `/etc/sysctl.conf`, `/etc/hostname.*`,
`/etc/rc.d/opnrs_*`, and the live lib extra paths. It also saves
`net.inet.carp.preempt`, `net.inet.carp.log`, `net.inet.gre.allow` and the
original `ifconfig em3` output. Restore stops tracked test services, flushes
IPsec SAs only when a test started `iked` or `isakmpd`, destroys tracked test
interfaces, removes added aliases and routes, restores files and sysctls,
reloads `/etc/pf.conf`, and restarts services that were running before the
test.

Peer restore is narrower by design. It never writes `/etc/hostname.*`,
`/etc/mygate`, `em0` or other management configuration. It stops services
recorded in `/tmp/opnrs-multi-vpn-peer-state/started-services`, kills recorded
pidfiles, removes tracked aliases and routes, clears `inet6` on interfaces
where this test enabled IPv6 for the first time, destroys tracked interfaces,
restores `/etc/rc.conf.local` and the saved sysctls, and restarts baseline
running services. Test interfaces are `vether0`, `wg1`, `carp0` and `tun3` on
the peer; test interfaces on the gateway are `vether0`, `wg0`, `carp0` and
`tun3`. Tests assume the gateway has none of these interfaces in use before
the suite runs.

Every test sets explicit `GW_CLEANUP_SERVICES`, `GW_CLEANUP_IFACES`,
`GW_CLEANUP_ALIASES`, `GW_CLEANUP_INET6_CLEAR`, `GW_CLEANUP_ROUTES`,
`PEER_CLEANUP_SERVICES`, `PEER_CLEANUP_IFACES` and `PEER_CLEANUP_ROUTES` where
needed. Route cleanup uses `route delete` after daemons stop, which is safe
when the route was already withdrawn. `GW_CLEANUP_ALIASES` format is
`iface,family,address`; `GW_CLEANUP_ROUTES` format is
`family,prefix` tuples separated by spaces.

## Gateway fixtures and tests

BGP uses `configs/bgp.toml`. The test creates gateway `vether0` with
`10.31.0.1/24` and `fd10:31::1/64`, adds `fd10:30::1/64` to `em3`, applies
the fixture, starts peer `bgpd` with `peer/bgpd_peer.conf`, waits for
`Established` on both `10.30.0.2` and `fd10:30::2`, checks kernel routes for
`10.32.0.0/24` and `fd10:32::/48` on the gateway and `10.31.0.0/24` and
`fd10:31::/64` on the peer, and checks the peer RIB.

OSPF uses `configs/ospf.toml`. The gateway `ospfd` and `ospf6d` and peer
daemons use `em3` and `em1` as non-passive transit interfaces plus `vether0`
as a passive advertised interface. The test checks both control tools report
the transit interfaces, both neighbors reach `Full` for IPv4 and IPv6, and the
kernel routing tables contain the remote networks.

RIP, EIGRP and LDP run as three isolated phases in
`test_rip_eigrp_ldp_live.sh`, each taking a fresh backup and restore. RIP
checks `ripd` and `route6d` services, `ripctl show interfaces`, IPv4 routes
learned from `10.30.0.2` and `10.30.0.1`, and IPv6 routes `fd10:32::/64` and
`fd10:31::/64` on the expected transit interfaces. EIGRP checks the service,
`eigrpctl show interfaces` for IPv4 and IPv6, and that the rendered config
advertises `vether0`; it attempts the IPv4 neighbor/routes check, falling back
to the dual-stack control-plane assertion with a clear log when the OpenBSD 8.0
base `eigrpd` byte-swapped checksum bug prevents adjacency (see limitations).
LDP checks `ldpctl show interfaces`
and an `OPERATIONAL` LDP neighbor session to `10.30.0.2` on the gateway and
`10.30.0.1` on the peer. The LDP fixture also enables IPv6 transport on
`fd10:30::1` and `fd10:30::2`; the explicit session assertion is on the
neighbor table state.

Multicast runs as two isolated phases in `test_multicast_live.sh`. DVMRP
starts `dvmrpd` on `em3` and `em1` with robustness 4, checks
`net.inet.ip.mforwarding=1` on both VMs, `dvmrpctl show interfaces`, and
neighbor entries for `10.30.0.2` and `10.30.0.1`. mrouted creates `vether0`
on both sides, applies the gateway fixture, starts peer mrouted with
the peer mrouted configuration copied to the peer run directory, checks both daemons, multicast forwarding sysctl,
rendered `phyint` lines and the running process arguments. OpenBSD mrouted has
no control tool, so the mrouted phase verifies daemon start, configuration and
forwarding state rather than a neighbor table.

WireGuard uses `configs/wireguard.toml`. The fixture and peer use a matching
X25519 key pair generated for the lab. The gateway `opnrsd apply` creates
`wg0` with `10.40.0.1/24`, UDP 51820 and peer endpoint `10.30.0.2:51821`. The
peer script creates `wg1` with `10.40.0.2/24` and UDP 51821. The test verifies
`ifconfig` addresses, peers and ports, then pings `10.40.0.2` from the gateway
and `10.40.0.1` from the peer with retries. Successful ping proves the
WireGuard handshake completed.

IPsec IKEv2 uses `configs/ipsec_ikev2.toml` with a PSK tunnel between
`10.30.0.1` and `10.30.0.2` protecting `10.30.0.0/24` to `10.31.0.0/24`.
The peer starts `peer/iked_peer.conf` as a passive responder, listens on
`10.30.0.2:500/4500`, and adds `10.31.0.2/32` to `lo0`. The gateway applies
`iked.conf` as an active policy. The test waits for `ikectl show sa` to
report established state and ESP entries in `ipsecctl -s sa` on both sides,
adds a gateway route to `10.31.0.0/24` via `10.30.0.2`, and pings
`10.31.0.2` from the gateway and `10.30.0.1` from `10.31.0.2` on the peer.

IPsec IKEv1 uses `configs/ipsec_ikev1.toml` with an IKEv1 PSK tunnel.
The peer starts `isakmpd` with `peer/isakmpd_peer.conf` installed at
`/etc/isakmpd/isakmpd.conf`. isakmpd has no native configtest mode, so
validation is through the live startup, kernel SAD entries (`ipsecctl -s sa`),
SPD flow check for `10.31.0.0/24`, and ping in both directions. The test also
checks `/etc/isakmpd/isakmpd.conf` is mode 0600 and contains the explicit
PRE_SHARED Phase 1 transform. Both configs must live under `/etc/isakmpd/`
because OpenBSD `isakmpd` unveils only that directory and ignores `-c` paths
outside it.

npppd uses `configs/npppd.toml` with L2TP listening on `10.30.0.1:1701`,
local user `labuser`, pool `10.41.0.2-10.41.0.10`, and `pppx0`. The test
checks the service, `net.pipex.enable=1`, users file mode 0600, rendered
`tunnel L2TP` and `listen on 10.30.0.1`, `npppctl session all`, and a bound
UDP `10.30.0.1.1701` socket. It then runs `l2tp_probe.pl` from the peer
source address `10.30.0.2`. The probe sends a real SCCRQ with the required
Message Type, Protocol Version, Framing Capabilities, Host Name and Assigned
Tunnel ID AVPs, validates the SCCRP (message type 2, protocol version 0x0100,
non-zero Assigned Tunnel ID), sends SCCCN, and sends StopCCN.

The peer tool check documents whether `l2tp`, `l2tpd`, `xl2tpd`, `pptp`,
`pppd` or `pppoe` exist. On OpenBSD 8.0 base `pppd` exists but is PPPoE and
serial only, and there is no L2TP or PPTP client binary. The control
connection is therefore verified end to end, while PPP LCP, authentication,
IPCP address assignment and data forwarding are a documented data-plane gap.
The fixture uses local npppd users; npppd RADIUS is not configured by this
renderer and is not exercised by this test.

OpenVPN uses `configs/openvpn.toml` with the opt-in `openvpn` plugin listed in
`[plugins] enabled` and a server instance on `tun3`, UDP 1194, network
`10.40.9.0/24`. The test first snapshots packages, installs `openvpn` on the
gateway through a temporary `opnrsd serve` rooted in
`/tmp/opnrs-multi-vpn-state/api-openvpn-root` and the real
`POST /api/v1/plugins/openvpn/enable` endpoint, copies only the offline bundle
to the peer, installs the openvpn dependency closure there with `pkg_add -I`,
generates a CA, server certificate and client certificate with base
`openssl(1)` under `/etc/opnrs/openvpn-lab/pki`, copies the client files to
the peer, applies the gateway fixture, starts the peer client on `tun3`, waits
for `Initialization Sequence Completed`, extracts the peer tunnel address,
pings both tunnel addresses, and logs any OpenVPN syslog lines. Cleanup
removes packages not present in the snapshot and removes the `_openvpn` user
and group if the package created them. The rendered wrapper uses `/bin/ksh`,
starts OpenVPN as root so it can configure `tun3`, and passes `--daemon` with
`--config`.

HA runs two phases in `test_ha_failover_sasyncd.sh`. The CARP phase starts
peer `carp0` on `em1` first so it becomes MASTER, then applies
`configs/ha_failover.toml` on the gateway with `carp0` on `em3`, VHID 100,
VIP `10.30.0.100/24`, advskew 10 and preemption enabled. It verifies gateway
MASTER, peer BACKUP, hostname and pf anchor entries, and VIP ping, then runs
`ifconfig carp0 down` on the gateway to force peer MASTER and `ifconfig carp0
up` to verify preemption back to gateway MASTER and peer BACKUP. The sasyncd
phase pre-creates a manual `carp0` on both sides, applies
`configs/sasyncd_live.toml` (sasyncd peer `10.30.0.2`, interface `carp0`,
shared key, control `iked` on the gateway and control `none` on the peer so
peer iked remains a responder while sasyncd receives synced SAs, active IKEv2
tunnel), starts peer iked before sasyncd, checks both services and rendered
sasyncd configuration, triggers a gateway ping to generate matching traffic
with passive `iked`, waits for the
gateway IKEv2 SA, waits for peer kernel ESP entries as a best-effort sync
observation, and repeats the CARP down/up transition. If the peer does not
show a synced ESP SA in the wait window, the test logs a clear `NOTE` and
continues because the test still asserts CARP, the sasyncd daemon, the rendered
configuration and the gateway master IKEv2 SA, while on-wire SA synchronization
remains a follow-up observation.

## Control and verification notes

The tests verify control state with native OpenBSD tools: `bgpctl`, `ospfctl`,
`ospf6ctl`, `ripctl`, `eigrpctl`, `ldpctl`, `dvmrpctl`, `ikectl`,
`ipsecctl`, `npppctl`, `rcctl`, `ifconfig`, `netstat`, `route`, `pfctl`,
`sysctl` and `ps`. The tests exercise control sockets through those tools; they
do not assert a specific socket filename because OpenBSD uses `sock.0` variants
for some routing daemons.

Peer phase scripts install private configurations with `install -m 600` where
the daemon requires it (`iked`, `isakmpd`, `sasyncd`). Daemon configs that
need an existing interface are validated after creating the transient
`vether0` / IPv6 addresses in the real test. All gateway fixtures pass local `opnrsd validate` and `opnrsd render` on the
workstation before commit.

## Notes and known limitations

The OpenVPN renderer fix uses `/bin/ksh`, runs OpenVPN as root (required for
`/dev/tun3`), and passes `--daemon --config ...`. `tun3` is used because the
base system provides device nodes only for `tun0` through `tun3`.

For the gateway OpenVPN API test, `vm_gw.sh` temporarily creates
`/usr/local/sbin/pkg_add` as a wrapper that exports `TRUSTED_PKG_PATH` and
`PKG_PATH` to the local offline bundle before execing `/usr/sbin/pkg_add`;
`api_stop` removes it on success or failure. The peer bundle installer sets
the same variables directly. This avoids `pkg_add` trying to reach
`cdn.openbsd.org` for unsigned local bundle archives when `SystemExecutor`
clears the environment.

`pkg_info -e` requires a versioned spec or glob; OPNrs `package_installed`
uses `pkg_info -e "<name>-*"`.

EIGRP live adjacency is blocked by the OpenBSD 8.0 base `eigrpd` daemon:
captured Hellos carry a byte-swapped header checksum (field `e6f4`, computed
`f4e6`), so both daemons log `eigrp_hdr_sanity_check: invalid checksum` and
drop received Hellos even though packets cross the transit link. The test
verifies the service, dual-stack interfaces and rendered/advertised config and
logs the base-daemon limitation rather than failing the suite.

No OpenBSD base L2TP/PPTP PPP client exists on the peer, so the npppd test
verifies the L2TPv2 control connection with the Perl probe and does not
establish a PPP session. npppd RADIUS authentication is not rendered by the
current plugin and is not tested live.

sasyncd IPsec SA synchronization on the wire is checked best effort after the
gateway SA appears. If the peer does not show a synced ESP entry within the
wait window, the test logs a note but still asserts CARP transitions, sasyncd
services, control configuration and the gateway master SA. In the latest full
run the peer backup SAD also contained the synchronized ESP SA.

IKEv1 (`isakmpd`) artifacts live under `/etc/isakmpd/` because OpenBSD unveils
only `/etc/isakmpd/` for the daemon; `-c` pointing at `/etc/opnrs/` is silently
ignored. The renderer also emits an explicit `AUTHENTICATION_METHOD= PRE_SHARED`
Phase 1 transform because the built-in `Default-phase-1-configuration` uses
RSA signature authentication.

The tests assume a clean lab gateway and peer with no pre-existing `vether0`,
`wg0`/`wg1`, `carp0`, `tun3` or baseline IPsec SAs, and no concurrent package
changes. Package cleanup uses a before/after `pkg_info -q` diff and deletes
only packages absent before the test. Always run these tests serially.
