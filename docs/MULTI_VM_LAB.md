# Minimal multi-VM OpenBSD lab

The single lab VM (`firewall`, `192.168.100.140`) runs the 57-script live
acceptance suite in `scripts/lab/live/`, covering renderers, validators,
daemons, control sockets and single-host data paths. Features that need a real
peer, client or second gateway are verified by two additional serial suites on
a four-VM minimal lab:

- `scripts/lab/multi/` — LAN/DMZ/WAN data plane, DHCP/DNS/relayd/RAD/SLAAC,
  forwarding, HA/multi-WAN, captive portal and package-backed Squid/Suricata.
- `scripts/lab/multi-vpn/` — routing protocol adjacencies and route exchange,
  IPsec IKEv2/IKEv1 SAs with tunnel ping, WireGuard handshake/ping, npppd L2TP
  control connection, OpenVPN tunnel/ping, CARP failover and sasyncd.

All VMs are minimal OpenBSD 8.0 amd64 (`512 MB / 1 vCPU` for the gateway,
`256 MB / 1 vCPU` for client and peer). The existing interactive `firewall` VM
is left untouched by the multi-VM suites.

## VM inventory and wiring

| VM | Memory / CPUs | NICs | Role |
|---|---|---|---|
| `opnrs-base` | 512 MB / 1 | `em0` NAT (install only) | Powered-off clean OpenBSD 8.0 base used to clone the lab VMs |
| `opnrs-gw` | 512 MB / 1 | `em0` bridged `wlp0s20f3` (management/WAN), `em1` intnet `opnrs-lan`, `em2` intnet `opnrs-dmz`, `em3` intnet `opnrs-transit` | Gateway under test |
| `opnrs-client` | 256 MB / 1 | `em0` bridged `wlp0s20f3` (management), `em1` intnet `opnrs-lan`, `em2` intnet `opnrs-dmz` | LAN DHCP client and DMZ HTTP/DNS/DHCP server |
| `opnrs-peer` | 256 MB / 1 | `em0` bridged `wlp0s20f3` (management), `em1` intnet `opnrs-transit` | Routing/IPsec/L2TP peer and second gateway for HA tests |
| `firewall` | existing | existing | Interactive demo VM; single-VM live suite only |

### Addressing plan

| Network | Prefix | Gateway | Client | Peer |
|---|---|---|---|---|
| Management/WAN (`wlp0s20f3` bridge) | `192.168.100.0/24` | `.144` | `.141` | `.142` |
| LAN (`opnrs-lan`) | `10.10.0.0/24` | `10.10.0.1` | DHCP `10.10.0.100+` (or static) | — |
| DMZ (`opnrs-dmz`) | `10.20.0.0/24` | `10.20.0.1` | `10.20.0.10` | — |
| Transit (`opnrs-transit`) | `10.30.0.0/24` | `10.30.0.1` | — | `10.30.0.2` |

Transient test interfaces (`vether0`, `wg0`/`wg1`, `carp0`, `tun3`) and IPv6
addresses (`fd10:30::/64` on transit, advertised `fd10:31::/64`/`fd10:32::/64`)
are created and removed by tests. Each VM uses the standard lab credentials:
SSH user `wairuru`, key `~/.ssh/id_rsa`, passwordless `doas`. The gateway also
has `/root/.ssh/id_rsa` from `scripts/lab/multi/setup_access.sh` for SSH to
client and peer.

## Reproducing the lab

`opnrs-base` was installed unattended from OpenBSD 8.0 `amd64` `bsd.rd` with a
local autoinstall HTTP server, then configured with the lab SSH key, `doas`,
`curl`, `python3` and `perl`. The three test VMs were cloned from it while it
was powered off:

```sh
VBoxManage clonevm opnrs-base --name opnrs-gw --mode machine --register \
  --basefolder /run/media/wairuru/filos/vms
VBoxManage clonevm opnrs-base --name opnrs-client --mode machine --register \
  --basefolder /run/media/wairuru/filos/vms
VBoxManage clonevm opnrs-base --name opnrs-peer --mode machine --register \
  --basefolder /run/media/wairuru/filos/vms

for n in opnrs-gw opnrs-client opnrs-peer; do
  VBoxManage modifyvm "$n" --audio none --usb off --nic1 bridged --bridgeadapter1 wlp0s20f3
done
VBoxManage modifyvm opnrs-gw --memory 512 --cpus 1 \
  --nic2 intnet --intnet2 opnrs-lan \
  --nic3 intnet --intnet3 opnrs-dmz \
  --nic4 intnet --intnet4 opnrs-transit
VBoxManage modifyvm opnrs-client --memory 256 --cpus 1 \
  --nic2 intnet --intnet2 opnrs-lan --nic3 intnet --intnet3 opnrs-dmz
VBoxManage modifyvm opnrs-peer --memory 256 --cpus 1 \
  --nic2 intnet --intnet2 opnrs-transit

for n in opnrs-gw opnrs-client opnrs-peer; do
  VBoxManage startvm "$n" --type headless
done
```

Inside each clone set `/etc/myname`, regenerate SSH host keys and configure
`em0` with its static management address using `/etc/hostname.em0` and
`sh /etc/netstart em0`. The extra interfaces are configured by the tests as
needed; their persistent addresses are `10.10.0.1/24`, `10.20.0.1/24` and
`10.30.0.1/24` on the gateway, `em2` `10.20.0.10/24` on the client, and
`em1` `10.30.0.2/24` on the peer.

The gateway needs the release `opnrsd` binary at `/usr/local/sbin/opnrsd` and
the offline package bundle installed at `/usr/local/share/opnrs/packages/`
(`manifest.txt` plus 29 `*.tgz` files, including Squid, Suricata and OpenVPN
with dependencies). `scripts/lab/multi/setup_access.sh` installs the gateway's
root key on the client and peer.

## Running the suites

Run the suites serially from the repository root; each test takes a backup of
the VM state and restores it from an `EXIT` trap.

```sh
# 1. Single-VM live/parity suite (57 scripts) on the gateway .144:
#    fixtures for .144 are generated into scripts/lab/live/configs-192.168.100.144.
ssh wairuru@192.168.100.144 \
  'cd /home/wairuru/opnrs && doas env OPNRSD=/usr/local/sbin/opnrsd \
   REPO_DIR=/home/wairuru/opnrs LAB_HOST_IP=192.168.100.144 \
   sh scripts/lab/live/run-live.sh'

# 2. Multi-VM LAN/DMZ/services suite (10 tests):
sh scripts/lab/multi/run-multi.sh

# 3. Multi-VM routing/VPN/HA suite (10 scripts with 14 phases):
sh scripts/lab/multi-vpn/run-multi-vpn.sh
```

The workstation runners sync their scripts to the gateway. `scripts/lab/live/`
and `scripts/lab/multi/` write results to `results/latest.txt`; the multi-VPN
runner writes per-test logs and `results/latest.txt` under
`scripts/lab/multi-vpn/results/`.

Do not run the suites concurrently or while another `opnrsd` apply/serve is
active on `opnrs-gw`. Every fixture includes an explicit SSH pass rule for
`em0`; the gateway fixtures omit or disable `em0` in `network.interfaces` so
`opnrsd apply` never reconfigures the management NIC.

## Suite coverage

### `scripts/lab/multi/` (10 tests)

| Test | Live verification |
|---|---|
| `test_pf_nat_lan_dmz.sh` | Client DHCP lease from gateway `dhcpd`; client→gateway LAN ping; WAN port-forward from peer to DMZ HTTP on client; outbound SNAT source seen by peer; LAN→DMZ isolation with labeled PF block counter |
| `test_dhcrelay_live.sh` | Gateway `dhcrelay` relays to temporary `dhcpd` on client DMZ; client obtains a lease from the remote pool; server lease file records it |
| `test_dns_live.sh` | Client `dig` resolves Unbound local overrides and blocklist NXDOMAIN on `10.10.0.1`, and NSD authoritative A/AAAA on `10.20.0.1`; `nsd-control status` succeeds |
| `test_rad_slaac_live.sh` | Gateway `rad` advertises prefix, RDNSS and DNSSL; client `slaacd`/`resolvd` gets an IPv6 address and resolver DNS data, pings gateway IPv6; `dhcp6leased` control check |
| `test_relayd_live.sh` | HTTP request to gateway relayd on `192.168.100.144:8080` reaches client DMZ backend; `relayctl` shows host up |
| `test_shaper_geoip_live.sh` | PF state/source limiters and priority/delay loaded; GeoIP CSV populates `GEO_BLOCK`; shaped client traffic increments labeled rule counter |
| `test_multwan_ha_live.sh` | Multi-WAN failover/load-balance `route-to`/`reply-to` rules; CARP VIP MASTER/BACKUP transitions with client as second node; pfsync config |
| `test_carp_failover_live.sh` | Focused CARP preemption/failover cycles and hostname/pf artifacts |
| `test_captiveportal_client_live.sh` | Unauthenticated client blocked, HTTP redirect to portal; click-through, local user and voucher auth add client to `opnrs_cp_authed`; admin kick blocks again |
| `test_squid_suricata_client_live.sh` | Package-backed Squid and Suricata enabled through API; client fetches allowed DMZ content via Squid, blocked domain returns 403; Suricata EVE alert for custom rule; API disable removes plugins and packages |
| `test_relayd_algorithms_live.sh` | Gateway relayd five algorithm ports (roundrobin, hash, loadbalance, random, source-hash) forwarding to two real DMZ backends on the client, distribution/determinism probes from the peer, `relayd -n`, and `relayctl` hosts/table checks |
| `test_tunnels_live.sh` | OPNrs-applied GIF, GRE and VXLAN point-to-point tunnels from gateway transit 10.30.0.1 to peer 10.30.0.2, real ICMP across 10.40/10.41/10.42 tunnel subnets, and `net.inet.gre.allow`/`net.inet.ipip.allow` sysctl verification |
| `test_rdomain_live.sh` | Gateway transit interface moved into rdomain 1 with PF `on rdomain 1` rules, `route -T 1` reaching the peer, default rdomain 0 isolated, `<service>_rtable` rc.conf rendering, and peer-to-gateway reply |

### VirtualBox link aggregation raw matrix

`scripts/lab/multi/lag_raw_check.sh` is run from the workstation (uses
`VBoxManage` for `nicpromisc2/3` on em1/em2 only) and tests two real links
between `opnrs-gw` and `opnrs-client` without touching em0 or default routes.
It exercises every `trunk(4)` protocol (`failover`, `loadbalance`,
`roundrobin`, `broadcast`, `none`), `aggr(4)` LACP (`active/active` slow and
fast, observed `active/passive` and `passive/passive`), and `trunkproto lacp`
rejection. Observed results are recorded in
`scripts/lab/multi/results/lag_raw_notes.txt`. On the OpenBSD 8.0 VirtualBox
lab, trunk roundrobin split frames 5/5, loadbalance hashed a flow to one
member, broadcast duplicated frames on both members, failover moved traffic
when both ends downed the master member, and LACP active/active formed full
collecting/distributing aggregation; active/passive and passive/passive
exchanged partner information but did not reach forwarding state.

### `scripts/lab/multi-vpn/` (10 scripts)

| Test | Live verification |
|---|---|
| `test_bgp_live.sh` | IPv4 and IPv6 BGP Established, route exchange and peer RIB |
| `test_ospf_live.sh` | OSPFv2 and OSPFv3 Full adjacencies and routes learned on both sides |
| `test_rip_eigrp_ldp_live.sh` | Isolated RIP/RIPng, EIGRPv4/v6 and LDP phases; RIP/RIPng and LDP adjacencies/routes; EIGRP control plane (see base daemon limitation below) |
| `test_multicast_live.sh` | Isolated DVMRP and mrouted phases: interfaces, multipliers/neighbors and forwarding sysctl |
| `test_wireguard_live.sh` | Gateway `wg0` via `opnrsd apply`, peer `wg1`, handshake and ping |
| `test_ipsec_ikev2_live.sh` | Gateway `iked` via `opnrsd apply`, peer `iked`, ESP SA and tunnel ping |
| `test_ipsec_ikev1_live.sh` | Gateway `isakmpd` via `opnrsd apply`, peer `isakmpd`, ESP SA and tunnel ping |
| `test_npppd_l2tp_live.sh` | `npppd` listen/control sockets, private files and real L2TPv2 SCCRQ/SCCRP/SCCCN/StopCCN probe (`l2tp_probe.pl`) |
| `test_openvpn_live.sh` | Offline package install, PKI generation, gateway apply, peer OpenVPN client handshake and tunnel ping, cleanup |
| `test_ha_failover_sasyncd.sh` | CARP MASTER/BACKUP failover and preemption phase; sasyncd + passive `iked` IKEv2 SA/tunnel phase with CARP failover |

Single-VM live scripts added for the new features include
`test_spamd.sh`, `test_relayd_full.sh`, `test_radiusd.sh`, `test_tftpd.sh`,
`test_rtrd_bgplgd.sh`, `test_network_advanced.sh` and `test_ldp_advanced.sh`.

## Backup, restore and safety

`scripts/lab/live/lib.sh` snapshots `/etc/opnrs`, `/etc/npppd`, `/var/nsd/opnrs`,
`/etc/pf.conf`, `/etc/rc.conf.local`, `/etc/sysctl.conf`, `/etc/hostname.*`,
temporary `/etc/rc.d/opnrs_*` wrappers, `/var/db/opnrs` and extra paths such as
`/etc/isakmpd/isakmpd.conf` + `isakmpd.policy` and `/etc/ssl/opnrs`, then stops tracked services,
destroys tracked test interfaces, removes aliases/routes and restarts the
restored baseline services.

`scripts/lab/multi-vpn/lib-vpn.sh` adds peer/client snapshotting: peer restore
never touches management networking (`em0`, `/etc/myname`, `/etc/mygate`), stops
tracked services and pidfiles, removes tracked interfaces/aliases/routes and
restores files, sysctls and baseline services. `test_cleanup` hooks remove
temporary daemons, policy files and package changes. `scripts/lab/multi/`
packages `remote.sh` to the client/peer over SSH for bounded remote setup and
restore.

## Latest full verification (2026-12-17)

Run serially on the minimal four-VM lab with the final release `opnrsd` binary (sha256
`436f150ee848ea8e06e4976accbe81f7e9db4598ed294e62e453b5a71f59d099`):

| Suite | Result | Results file |
|---|---|---|
| Single-VM live/parity (`scripts/lab/live/`) | **57 passed, 0 failed** | `scripts/lab/live/results/latest.txt` |
| Multi-VM LAN/DMZ/services (`scripts/lab/multi/`) | **10 passed, 0 failed** | `scripts/lab/multi/results/latest.txt` |
| Multi-VM routing/VPN/HA (`scripts/lab/multi-vpn/`) | **10 passed, 0 failed** (14 phases) | `scripts/lab/multi-vpn/results/latest.txt` |

The multi-VPN run verifies BGP IPv4/IPv6 Established and route exchange, OSPFv2/v3 Full and
route exchange, RIP/RIPng routes, EIGRP dual-stack control plane (base daemon checksum bug),
LDP session, DVMRP/mrouted, WireGuard handshake/ping, IKEv2 and IKEv1 ESP SAs with bidirectional
tunnel ping, npppd L2TPv2 control connection, OpenVPN tunnel ping, CARP failover/preemption and
sasyncd-controlled IKEv2 with peer SAD synchronization.

## Known base-system limitations observed

- **EIGRP adjacency**: OpenBSD 8.0 `eigrpd` writes the EIGRP header checksum
  byte-swapped (captured hello field `e6f4`, computed `f4e6`), so both base
  daemons log `eigrp_hdr_sanity_check: invalid checksum` and drop received
  Hellos despite packets crossing the transit link. The test verifies the full
  dual-stack control plane (daemon, `eigrpctl` interfaces, rendered and
  advertised `vether0` config) and logs the base-daemon adjacency limitation.
- **L2TP/PPTP session**: OpenBSD base has no PPP L2TP/PPTP client (`pppd`
  handles PPPoE/serial), so full PPP session establishment is not available
  without a package; `test_npppd_l2tp_live.sh` verifies the real L2TPv2 control
  connection with `l2tp_probe.pl`.
- **sasyncd SA sync**: on-wire SA synchronization to the backup node is checked
  best effort; CARP transitions, sasyncd control configuration, passive `iked`
  behavior and the master IKEv2 SA/tunnel are asserted.
- **DHCPv6 server**, **wireless WPA3/802.1X** and **FRR-class routing policy**
  remain out of scope as documented in `docs/PARITY.md`.
