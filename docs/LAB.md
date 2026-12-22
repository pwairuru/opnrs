# OpenBSD lab VM

This page describes the lab VM used for live OpenBSD tests. Test-fixture passwords and addresses under
`scripts/lab/` are for isolated lab networks only. Do not reuse them anywhere else.

| Field | Value |
|---|---|
| Host | `192.168.100.140` |
| OS | OpenBSD 8.0 amd64 (GENERIC.MP), 3 vCPU, Intel i7-1165G7 |
| Disk | `/` 986 MB (787 MB free), `/home` 16.9 GB free |
| SSH user | `wairuru` (in `wheel`), authenticate with the workstation key |
| root | `doas` is configured for `wheel`; credentials are not stored in this repository |
| SSH key | workstation `~/.ssh/id_rsa` is authorized on the lab VM |
| Network | `em0` 192.168.100.140/24, gateway 192.168.100.1 |

## Quick access

```sh
ssh -i ~/.ssh/id_rsa wairuru@192.168.100.140
ssh -i ~/.ssh/id_rsa wairuru@192.168.100.140 'doas pfctl -s info'
```

The workstation helper `/tmp/opencode/ssh-vm.sh` (non-persistent) uses an askpass script for
password logins; key auth is preferred.

## Native OpenBSD 8.0 base daemons available

`pf`/`pfctl`, `ifconfig`, `route`, `dhcpd`, `dhcpleased`, `slaacd`, `rad`, `unbound` +
`unbound-checkconf`, `nsd` + `nsd-checkconf`, `ntpd` + `ntpctl`, `bgpd` + `bgpctl`, `ospfd` +
`ospfctl`, `ospf6d`, `ripd` + `ripctl`, `dvmrpd`, `eigrpd`, `ldpd`, `relayd`, `smtpd`,
`httpd`, `sshd`, `radiusd` + `radiusctl`, `ldapd` + `ldapctl`, `ypldap`, `snmpd`, `smtpd`,
`vmd`, `isakmpd`/`iked`, `sasyncd`, `carp`, `trunk`/`aggr`, `vlan`, `vether`, `bridge`, `pf
anchors`, `unwind`, `resolvd`, `slaacd`.

Notes:
- OpenBSD 8.0 uses `dhcpleased(8)` (`inet autoconf` in `hostname.if`, with `dhcp` accepted as
  shorthand) and `slaacd(8)`. There is no `authd` binary in the OpenBSD 8.0 base system; system
  authentication is BSD Authentication (`login`/`sshd`/`authpf`/`smtpd`/`radiusd`/`ldapd`/`ypldap`).
- Rust 1.98.1 is installed on the VM (`doas pkg_add -I rust`) and `/home/wairuru/opnrs` has a
  native debug build; build with `CARGO_BUILD_JOBS=2` (the repo `.cargo/config.toml` caps jobs at 2).
- The interactive lab copy runs the real `SystemExecutor` on `http://192.168.100.140:8080`
  (`/usr/local/sbin/opnrsd serve --root / --no-sandbox --listen 0.0.0.0:8080`), no simulation.
  Logs are under `/var/log/opnrs/` and configuration is `/etc/opnrs/config.toml`; use the lab-only admin password created with `opnrsd init` (see the current lab handoff notes).
- Build threads are limited to 2 (`CARGO_BUILD_JOBS=2`, `.cargo/config.toml` sets `jobs = 2`).

## Build/run on the VM

```sh
doas pkg_add rust git   # if packages are reachable
git clone/copy the repository into /home/wairuru/opnrs
cd /home/wairuru/opnrs
CARGO_BUILD_JOBS=2 cargo build --release -p opnrsd
doas ./target/release/opnrsd init --admin-password '...' --hostname fw01 --domain home.arpa --listen 127.0.0.1:8080
doas ./target/release/opnrsd validate
doas ./target/release/opnrsd render --output-dir /tmp/opnrs-render
doas ./target/release/opnrsd apply --dry-run
```
