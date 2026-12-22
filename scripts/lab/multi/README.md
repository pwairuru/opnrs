# Multi-VM OpenBSD lab tests

These scripts exercise OPNrs network, firewall, DNS, HA, captive portal, proxy and IDS
features across real OpenBSD 8.0 peers. They complement the single-VM tests in
`scripts/lab/live/`, where several peer-dependent checks can only inspect rendered configs,
daemon startup or loopback control state. The multi-VM suite installs fixtures with the real
`opnrsd apply` on the gateway, runs native daemons and tools on all three VMs, checks the real
data path and restores every VM on exit.

## VM topology

The lab uses three already-provisioned OpenBSD 8.0 VMs. Do not reboot, power off or change the
static management networking of these VMs during tests. The user's live `firewall` VM at
192.168.100.140 is not used by this suite.

| VM | Management `em0` | Internal NICs | Role |
|---|---|---|---|
| `opnrs-gw` | 192.168.100.144/24, lab LAN | `em1` intnet `opnrs-lan` 10.10.0.1/24, `em2` intnet `opnrs-dmz` 10.20.0.1/24, `em3` intnet `opnrs-transit` 10.30.0.1/24 | OPNrs gateway under test. Runs `opnrsd apply`, gateway daemons, `opnrsd serve` for portal/package tests and local curl/native checks from root. |
| `opnrs-client` | 192.168.100.141/24, lab LAN | `em1` intnet `opnrs-lan` DHCP client (`dhcpleased`), `em2` intnet `opnrs-dmz` static 10.20.0.10/24 | LAN client, SLAAC/DHCP client and DMZ HTTP server. |
| `opnrs-peer` | 192.168.100.142/24, lab LAN | `em1` intnet `opnrs-transit` static 10.30.0.2/24 | External HTTP/curl probe, transit HTTP backend and optional proxy client. |

Management `em0` is the SSH path into each VM. Gateway fixtures omit `em0` from
`network.interfaces` except in the HA fixtures, where `em0` is listed with `enabled = false` so
gateway validation can resolve the name without applying any `ifconfig` command to it. Validation
may print `unknown_interface` warnings for firewall or NAT rules that reference `em0`; those
warnings do not fail apply and are intentional because reconfiguring management `em0` is avoided.
The live guard rules `multi-ssh` and `multi-out` in every fixture keep SSH reachable and allow
gateway outbound management traffic.

Gateway `/etc/opnrs` is absent on the baseline lab VM. `opnrsd apply` runs with the real
`SystemExecutor`, enables IPv4 and IPv6 forwarding and writes `/etc/sysctl.conf`,
`/etc/rc.conf.local` and `/etc/hostname.*`; the live backup/restore helpers restore those files
and runtime forwarding sysctls after each test.

## Provisioning

### Already-provisioned lab

The current lab VMs already have the topology above, `wairuru` in `wheel`, passwordless `doas`,
OpenBSD 8.0 base tools (`pfctl`, `dhcpd`, `dhcpleased`, `dhcp6leased`, `slaacd`, `resolvd`, `rad`,
`unbound`, `nsd`, `relayd`, `dig`, `nc`, `curl`, `perl`, `tcpdump`) and the workstation lab key
authorized for `wairuru`. The gateway has `/usr/local/sbin/opnrsd` and the offline package bundle
at `/usr/local/share/opnrs/packages` containing Squid, Suricata, OpenVPN and dependencies.

If `/home/wairuru/opnrs/target/debug/opnrsd` exists it is used by default; otherwise the runner
uses `/usr/local/sbin/opnrsd`. Override with `OPNRSD=/path/to/opnrsd` when testing a different
build.

### Creating VMs from scratch

The full VirtualBox 7.2 recipe is in `docs/MULTI_VM_LAB.md`. The essential steps, run on the
workstation as `wairuru` after cloning a powered-off OpenBSD 8.0 firewall VM, are:

```sh
for name in opnrs-gw opnrs-client opnrs-peer; do
  VBoxManage clonevm firewall --name "$name" \
    --basefolder /run/media/wairuru/filos/vms --mode machine --register
  VBoxManage modifyvm "$name" --memory 2048 --cpus 2 --audio none --usb off
  VBoxManage modifyvm "$name" --nic1 bridged --bridgeadapter1 wlp0s20f3
done
VBoxManage modifyvm opnrs-gw \
  --nic2 intnet --intnet2 opnrs-lan \
  --nic3 intnet --intnet3 opnrs-dmz \
  --nic4 intnet --intnet4 opnrs-transit
VBoxManage modifyvm opnrs-client \
  --nic2 intnet --intnet2 opnrs-lan \
  --nic3 intnet --intnet3 opnrs-dmz
VBoxManage modifyvm opnrs-peer \
  --nic2 intnet --intnet2 opnrs-transit
for name in opnrs-gw opnrs-client opnrs-peer; do
  VBoxManage startvm "$name" --type headless
done
```

Inside each VM set the management address in `/etc/myname` and `/etc/hostname.em0`, add
`wairuru` to `wheel` with `doas nopass :wheel`, authorize the workstation `~/.ssh/id_rsa.pub`
for `wairuru`, and configure the internal NIC hostname files:

```sh
# opnrs-gw
printf 'inet 192.168.100.144 255.255.255.0\nup\n' > /etc/hostname.em0
printf 'inet 10.10.0.1 255.255.255.0\nup\n' > /etc/hostname.em1
printf 'inet 10.20.0.1 255.255.255.0\nup\n' > /etc/hostname.em2
printf 'inet 10.30.0.1 255.255.255.0\nup\n' > /etc/hostname.em3
# opnrs-client
printf 'inet 192.168.100.141 255.255.255.0\nup\n' > /etc/hostname.em0
printf 'dhcp\nup\n' > /etc/hostname.em1
printf 'inet 10.20.0.10 255.255.255.0\nup\n' > /etc/hostname.em2
# opnrs-peer
printf 'inet 192.168.100.142 255.255.255.0\nup\n' > /etc/hostname.em0
printf 'inet 10.30.0.2 255.255.255.0\nup\n' > /etc/hostname.em1
```

On the gateway install `opnrsd` and the offline package bundle as described in
`docs/OPERATIONS.md` and `packaging/iso/`, and keep the single-VM live scripts in
`/home/wairuru/opnrs/scripts/lab/live`. The multi-VM directory is copied to
`/home/wairuru/opnrs/scripts/lab/multi`.

## SSH assumptions and access setup

The workstation key `~/.ssh/id_rsa` is authorized for `wairuru` on all three VMs. Tests are
written to run as root on the gateway. Gateway-side scripts drive the client and peer over SSH as
`wairuru` with `doas`, using the gateway root key `/root/.ssh/id_rsa`. On a fresh lab, copy the
workstation lab key to the gateway root account once from the workstation:

```sh
sh scripts/lab/multi/setup_access.sh
```

`setup_access.sh` copies the workstation key to `/root/.ssh/id_rsa` on `opnrs-gw`, mode 0600, and
verifies that gateway root can SSH to the client and peer as `wairuru` and run `doas true`. This
key copy is a lab-only convenience. Do not reuse these machines, keys or passwords outside the
lab. Override hosts or keys with `MULTI_GW`, `MULTI_CLIENT`, `MULTI_PEER`, `MULTI_SSH_USER`,
`MULTI_SSH_KEY` (gateway-side remote key), `MULTI_WORKSTATION_KEY` (workstation setup key) and
`MULTI_KNOWN_HOSTS`.

## Running tests

From the workstation, the runner syncs this directory to the gateway, runs it there as root over
SSH and copies the results file back:

```sh
sh scripts/lab/multi/run-multi.sh                 # all multi tests
sh scripts/lab/multi/run-multi.sh pf_nat_lan_dmz   # one test by name
sh scripts/lab/multi/run-multi.sh test_dns_live.sh # full filename also accepted
```

On the gateway directly, as root:

```sh
doas sh scripts/lab/multi/run-multi.sh
doas sh scripts/lab/multi/run-multi.sh test_dhcrelay_live.sh
```

Results are written to `scripts/lab/multi/results/latest.txt` (override with `RESULTS_FILE`).
Each test prints `PASS:` or `FAIL:` lines and exits non-zero on failure. The runner records the
same summary format as `run-live.sh`. Tests share the gateway, client and peer VMs and internal
intnets, so run them serially. Do not run the single-VM live suite or another OPNrs apply/serve
session on `opnrs-gw` at the same time as this suite.

Useful environment variables: `OPNRSD` selects the gateway binary;
`MULTI_SKIP_PACKAGES=1` skips the package-backed Squid/Suricata test; `STATE_DIR` changes the
gateway state directory (default `/tmp/opnrs-multi`); `RESULTS_FILE` changes the results path.
From the workstation the runner forwards `MULTI_SKIP_PACKAGES` and `OPNRSD` to the gateway through
`doas env`. On the gateway directly, use `doas env MULTI_SKIP_PACKAGES=1 sh scripts/lab/multi/run-multi.sh`
because plain `doas` resets the environment.

## Cleanup and restore semantics

Every gateway test sources `lib.sh`, which sources `scripts/lab/live/lib.sh` and uses
`backup_system` and `restore_system`. Before changing anything it snapshots `/etc/opnrs`,
`/etc/pf.conf`, `/etc/rc.conf.local`, `/etc/sysctl.conf`, `/etc/hostname.*`, `/var/nsd/opnrs`,
`/var/db/opnrs`, `/var/db/dhcpd.leases`, `/var/log/pflog`, enabled and running services, and
IPv4/IPv6 forwarding and multicast sysctls. On exit, success or failure, it stops background
probes and test services listed in `CLEANUP_SERVICES`, destroys test interfaces in
`CLEANUP_IFACES` (for example `carp0 pfsync0`), restores the snapshotted files and directories,
reloads the original `/etc/pf.conf`, restores runtime forwarding sysctls and restarts services
that were running before the test. HA tests additionally restore the runtime
`net.inet.carp.preempt` and `net.inet.carp.log` values. The RAD test removes the fixture-added
IPv6 address from gateway `em1` with `ifconfig em1 -inet6` after applying restore. `opnrsd serve`
test processes are killed before restore.

Client and peer safety uses `remote.sh`, pushed to `/tmp/opnrs-multi-remote.sh` on the remote VM.
Before changing a client or peer, a test calls `remote_backup`, which snapshots
`/etc/hostname.*`, `/etc/rc.conf.local`, `/etc/resolv.conf`, `/etc/myname`, `/etc/sysctl.conf`,
`/etc/dhcp6leased.conf`, `/etc/opnrs`, `/var/db/dhcpleased`, `/var/db/slaacd`,
`/var/db/dhcp6leased`, `/var/db/dhcpd.leases`, enabled/running services, original IPv4 addresses
on `em1`/`em2` and original default routes. Background listeners start through `start_bg` and
record a PID under the remote state directory. On restore, `remote_restore` kills recorded PIDs,
removes added IPv4 addresses and default routes on `em1`/`em2`, restores files and lease
directories, restarts originally running `dhcpleased`/`slaacd`/`resolvd` and restores
`/etc/resolv.conf` last. Tests also remove their temporary host routes, temp files, client
`carp0`/`pfsync0` nodes and temporary daemons such as client `dhcpd` and `dhcp6leased` before
calling `remote_restore`. Management static networking is never changed. The RAD test uses
`ifconfig em1 inet6 autoconf` and `ifconfig em1 -inet6` at runtime on the client and reverts it.

The package test snapshots installed package names before enabling plugins, disables both plugins
through the API at the end, stops their services before package removal and removes any newly
installed packages left in the offline dependency closure during cleanup. It also restores or
removes the temporary Suricata rule file, `/var/db/suricata` and `/var/log/opnrs/suricata` if
they did not exist before the test.

Logs are written under `/tmp/opnrs-multi/logs/` on the gateway, with apply JSON and stderr files
per test. Remote background logs are under `/tmp/opnrs-multi-remote/logs/` on the client or peer.

## Fixtures and tests

All fixtures live in `scripts/lab/multi/configs/`. They use the real OPNrs TOML schema and were
validated locally with `opnrsd validate` and `opnrsd render`. The full suite was run sequentially
on the minimal four-VM lab; results are saved in `results/latest.txt` (10 passed, 0 failed).
Fixtures with `em0` omitted from `network.interfaces` produce expected `unknown_interface`
warnings in validation. The HA fixtures include `em0` with `enabled = false` only so gateway
entries resolve without runtime commands.

| Script | Fixture | What it proves | Notes |
|---|---|---|---|
| `test_pf_nat_lan_dmz.sh` | `pf_nat_lan_dmz.toml` | Real client DHCP lease from gateway `dhcpd` (address, default route, lease file, resolver), client to gateway LAN ping, WAN port-forward from peer curl to DMZ HTTP server on client `em2`, outbound NAT/SNAT visible as gateway WAN source address in peer packet capture, and LAN to DMZ isolation proven with a temporary host route to gateway DMZ address plus the labeled PF block counter. | Verified live. Uses temporary host routes on the client and a peer `tcpdump` capture; cleanup removes both. |
| `test_dhcrelay_live.sh` | `dhcrelay_live.toml` | Gateway `dhcrelay` on LAN forwards to a temporary `dhcpd` server on client `em2`; client LAN `dhcpleased` obtains a lease in the remote pool `10.10.0.150-180`, gateway has no local `dhcpd`, and server lease file records the client. | Verified live. Temporary route to giaddr and client daemon are removed on cleanup. |
| `test_dns_live.sh` | `dns_live.toml` | Client `dig` queries Unbound on gateway LAN 10.10.0.1 for local A/AAAA overrides and blocklist NXDOMAIN, and NSD on gateway DMZ 10.20.0.1 for authoritative A/AAAA records; `nsd-control status` succeeds. | Verified live. Requires DHCP lease on client for the LAN query. |
| `test_rad_slaac_live.sh` | `rad_slaac_live.toml` | Gateway `rad` advertises `fd10:10::/64`, RDNSS `fd10:10::1` and DNSSL `lab.test`; client `slaacd`/`resolvd` gets an IPv6 address, resolver DNS data, `ndp -rn` default router and pings gateway IPv6. Also verifies client `dhcp6leased` configtest, daemon start with private socket and `dhcp6leasectl` response. | Verified live (SLAAC/RDNSS/DNSSL). DHCPv6-PD server is not available in OpenBSD base; the test notes this and validates the client daemon. |
| `test_relayd_live.sh` | `relayd_live.toml` | Gateway relayd listens on 192.168.100.144:8080, forwards HTTP to client DMZ backend 10.20.0.10:80 with HTTP check path `/`, real peer curl returns backend body, `relayctl show summary` lists the relay and `relayctl show hosts` reports backend up. | Verified live. |
| `test_shaper_geoip_live.sh` | `shaper_geoip_live.toml` | PF state and source limiters loaded in kernel with `delay 50` and `prio 2`, GeoIP CSV populates `GEO_BLOCK` table and persistent kernel table, and shaped client traffic matching `<GEO_BLOCK>` reaches peer HTTP service with label packet counter increase. | Verified live. Temporary CSV lives under `/tmp/opnrs-multi/` and is removed. |
| `test_multwan_ha_live.sh` | `multwan_ha_live.toml` | Multi-WAN failover and weighted load-balance gateway groups render into PF `route-to` and `reply-to` rules; CARP VIP on shared LAN with client second CARP node enters MASTER/BACKUP, fails over when gateway carp0 goes down, fails back with preemption, and pfsync is configured on both nodes. | Verified live (CARP failover/failback and pfsync). Cross-VM HA config sync is covered on one host by `scripts/lab/live/test_ha_sync.sh`. |
| `test_captiveportal_client_live.sh` | `captiveportal_client_live.toml` | Client on LAN gets DHCP lease, is blocked from peer 10.30.0.2:8080 before auth while port 80 requests redirect to gateway portal, authenticates with click-through, local user `guest` and voucher `MULTI2026` in turn, each adds client IP to `opnrs_cp_authed` and allows peer traffic; admin API session kick removes the IP and blocks traffic again. | Verified live with the `opnrsd serve` portal listener, table checks and admin API login/kick. |
| `test_squid_suricata_client_live.sh` | `squid_suricata_live.toml` | Package-backed test. `opnrsd serve` API enable for `squid` and `suricata` installs offline bundle packages and saves plugin config, CLI apply renders/starts both services, client uses explicit Squid proxy `10.10.0.1:3128` to fetch allowed DMZ backend and gets HTTP 403 for `blocked.lab.test`, a custom Suricata rule produces an EVE JSON alert from client proxy traffic, then API disable removes plugins and packages. | Verified live with the offline bundle and `opnrsd serve` API. Skips cleanly when `MULTI_SKIP_PACKAGES=1` or bundle manifest lacks `squid`/`suricata`. Cleanup removes newly installed packages and temporary files. |
| `test_carp_failover_live.sh` | `carp_failover_live.toml` | Focused CARP failover test separable from multi-WAN: mode 0600 `hostname.carp0`/`pfsync0`, live gateway MASTER and client BACKUP, gateway down promotes client to MASTER, gateway up returns preemption to MASTER/BACKUP, second transition repeats. | Verified live. |
| `test_tunnels_live.sh` | `tunnels_live.toml` | GIF, GRE and VXLAN point-to-point tunnels between gateway and peer over the real transit network; applies GRE/IPIP sysctls, verifies rendered hostname.if and pings each tunnel remote address. | Verified live. |
| `test_rdomain_live.sh` | `rdomain_live.toml` | Moves gateway transit `em3` into rdomain 1, verifies `hostname.em3`, `route -T 1 show` transit route, PF `on rdomain 1` anchor, `ntpd_rtable=1`, peer reachability from rdomain 1 and isolation from rdomain 0. | Verified live. |
| `test_relayd_algorithms_live.sh` | generated | Gateway relayd on five WAN ports fronts two client-VM DMZ HTTP backends with roundrobin, hash, loadbalance, source-hash and random modes; peer curl checks each port, distribution/determinism, `relayctl` health and summary. | Verified live. |
