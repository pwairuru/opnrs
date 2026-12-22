# OpenBSD daemon coverage, live acceptance tests and service control: Design

Date: 2026-12-15
Status: Approved in conversation ("Yes. Do that.") with added requirements for multi-VM lab docs,
repeatable documented tests and service start/stop controls.

## Intent and why

OPNrs aims to be a complete OpenBSD-native firewall/router control plane. The first delivery
covered 9 plugins and validated rendered configs against OpenBSD 8.0 tools plus a small pf data-plane
test. This phase closes the remaining base-daemon gap and raises verification to real acceptance
tests: every feature must be applied with the real `opnrsd` binary on OpenBSD and verified against
the live pf/daemon/control socket state, not only unit tests or configtest output. It also adds a
web/API way to start/stop/restart rc.d services and documents how to provision additional VMs for
full multi-host network/DMZ/DHCP/DNS/peer testing.

## Scope

### Daemons / features to add or complete

Routing (existing `routing` plugin expands; `network` dependency):
- `ospfd` (OSPFv2 IPv4) + `ospf6d` (OSPFv3 IPv6) through one unified OSPF config/UI/API.
- `bgpd` (existing BGP) extended/validated for IPv4 + IPv6, preserving secrets redaction.
- `ripd` (RIPv2 IPv4) + `route6d` (RIPng IPv6) through one unified RIP config/UI/API.
- `dvmrpd` (DVMRP), `ldpd` (LDP), `mrouted` (multicast routing), `eigrpd` (EIGRP).
- `rad` remains the OpenBSD 8.0 replacement for `rtadvd`; document that `rtadvd` is not in base
  8.0 and no fake daemon is added.

VPN / security (new `ipsec` plugin):
- `iked` (IKEv2) + `isakmpd` (IKEv1 legacy) + `sasyncd` (IPsec/CARP failover) through one IPsec
  configuration with structured tunnels/gateways/PSKs or certificates; secret fields redacted.

Edge / network services (new plugins):
- `relayd` (HTTP/TCP/L7 relay, redirects, checks, tables).
- `npppd` (PPTP/L2TP PPP access concentrator; users/radius config).
- `nsd` (authoritative DNS; server/remote-control/zone/zonefile).
- `inetd` (inetd.conf service lines, internal echo/discard/daytime tests).
- `ifstated` (interface state machine).
- `rad` (existing) remains; no duplicate rtadvd.

### Common IPv4/IPv6 interface

Paired daemons share one typed config section, one API resource and one UI page:
- OSPF page edits IPv4 (`ospfd`) and IPv6 (`ospf6d`) areas/interfaces together; plugin emits
  `/etc/opnrs/ospfd.conf` and `/etc/opnrs/ospf6d.conf` and starts only enabled families.
- RIP page edits IPv4 (`ripd`) and IPv6 (`route6d`) together.
- BGP uses one config for both address families (`neighbor <ipv6>` / networks with `IpNet`).
- pf already supports `any/inet/inet6`; other daemons carry explicit family fields where needed.

### Service runtime control (web + API)

- Extend Status ▸ Services (and plugin/manager surface) with Start / Stop / Restart actions per
  service, plus current status from `rcctl check`/`rcctl ls on`.
- REST API:
  - `GET /api/v1/services` → list rc.d services with enabled/running state and managed flag.
  - `POST /api/v1/services/{name}/start|stop|restart` (operator+; CSRF for sessions; audited)
    validates service name (`^[a-z][a-z0-9_]{0,31}$`), runs `rcctl <action> <name>` shell-free,
    returns status/stdout/stderr; 502 on non-zero rcctl exit.
- UI forms on `/status/services` use CSRF + confirm, render flash/error; viewer read-only.
- Plugin pages continue to show their managed rc.d services; starting/restarting via apply remains.

### Live OpenBSD acceptance tests (repeatable, documented)

- New `scripts/lab/live/` suite run on the VM as root (`doas sh run-live.sh`), using the native
  `opnrsd` binary built on OpenBSD:
  - Global snapshot/restore around each test: `/etc/opnrs`, `/etc/pf.conf`, `/etc/rc.conf.local`,
    `/etc/sysctl.conf`, `/etc/hostname.*` (only touched names), service state (`rcctl ls on` and
    known previously running services). Preserve SSH: all pf fixtures allow `em0` TCP 22 first and
    keep traffic to the management subnet reachable.
  - Each test writes a repeatable TOML fixture (generated/committed under `scripts/lab/live/configs/`)
    using real typed sections, runs `opnrsd apply` (real filesystem/executor) or `opnrsd serve` API
    for service control, then verifies with real native tools:
    - pf/firewall/NAT/aliases: `pfctl -sr/-a/-t`, external workstation probe (allowed/blocked) and
      default-deny; NAT anchor presence; label/table checks.
    - routing: `bgpd -n`, apply, `rcctl check bgpd`, `bgpctl show ...` configured AS/neighbors;
      same for `ospfd`/`ospf6d` (`ospfctl`/`ospf6ctl`), `ripd`, `route6d`, `dvmrpd`, `ldpd`,
      `mrouted`, `eigrpd`; control-socket/state verification; isolated vether/rdomain peers where
      supported; peer-dependent dataplane limitations documented.
    - IPsec: `iked -n`, `isakmpd -n`/configtest, `sasyncd -n`, apply, daemons running, config
      loaded/control state (`ikectl show ...`, `ipsecctl -sa`, `sasyncd` process/status); note real
      tunnel needs a peer VM.
    - relayd: live local HTTP relay on high port forwarding to local backend; `relayctl show
      summary` shows host up; real request through relay.
    - nsd: live authoritative query on loopback/high port (`dig`) for a test zone; `nsd-control`
      status; `nsd-checkconf`/`nsd-checkzone`.
    - inetd: temporary `inetd` instance on high port with internal echo/daytime service; real TCP
      connect (e.g. `nc`) gets data; stop/restore.
    - npppd: `npppd -n` configtest, apply, daemon running, `npppdctl` status/socket (tunnel
      dataplane needs peer/pppac test, documented).
    - ifstated: `ifstated -n` configtest, apply/start, control/process check; state trigger test
      via safe test interface/state if feasible, documented.
    - existing services (dhcpd/unbound/rad/ntpd/wireguard/bgp/ospf) receive live acceptance
      checks where not already covered: unbound/nsd dig, relay, inetd, daemon control tools;
      unsafe interface operations use vether test interfaces or backup/restore.
  - `run-live.sh` outputs per-test PASS/FAIL and writes `scripts/lab/live/results/latest.txt`; each
    test is documented in `scripts/lab/live/README.md` with prerequisites, exact run command,
    verification, cleanup and known peer-dependent gaps.
- Update `docs/PHYSICAL_TESTS.md` and `docs/CODE_REVIEW.md` with results/evidence.

### Multi-VM lab documentation

- New `docs/MULTI_VM_LAB.md` (and optional helper notes under `scripts/lab/vm/`) explaining how the
  user can create additional OpenBSD VMs for full tests:
  - Host VirtualBox `VBoxManage` clone/NIC/network commands; OpenBSD install/autoinstall, SSH keys,
    doas, network config.
  - Required assets for full data-plane matrix: gateway VM with multiple NICs (WAN/management,
    LAN, DMZ/OPT), LAN client VM, DMZ client/server VM, peer router VM; internal-network names and
    addressing; how to use DHCP/DNS/pf/NAT/DMZ/port-forward/relayd/IPsec/BGP/OSPF tests.
  - Exact list of what the user needs to provide so agent can run the peer-dependent tests
    (VM names, NICs/networks, IPs, SSH user/key, OpenBSD version, doas).
  - Security/isolation notes and repeatable provisioning checklist.

### Build resource limit

- Change `.cargo/config.toml` `jobs = 2` and use `CARGO_BUILD_JOBS=2` for all builds/tests in this
  phase and in subagent instructions. Do not run `cargo clean`; avoid concurrent heavy builds.

## Approaches considered

1. One umbrella routing plugin plus focused new plugins, with shared config/API/UI patterns (chosen).
   Keep the existing `routing` plugin id and expand it to all routing daemons; add plugins `ipsec`,
   `relayd`, `npppd`, `nsd`, `inetd`, `ifstated`. Typed models in `opnrs-services`, sections in
   `Config`, renderers/validators/reloads/services in plugins, new API/UI modules merged into
   existing routers. This preserves backward compatibility and lets IPv4/IPv6 paired daemons share
   config naturally.
2. One plugin per daemon (rejected for now). This needs more plugin enable/disable wiring, and old
   configs would need every new plugin enabled before use. It also adds UI/plugin duplication. The
   design can be split later without changing service models because plugin boundaries are
   independent.
3. Minimal generic raw-config templates (rejected). This violates typed validation/security goals,
   is hard to turn into a consistent UI and is weak against injection; OPNsense-like structured forms
   are required.

## Key design decisions

- Every new daemon gets: typed `Serialize/Deserialize/Default` model with validation, native
  renderer in `opnrs-services`, secrets never returned in GET/UI (redacted placeholders; PUT
  preserves when placeholder sent), artifacts with explicit mode (private 0600 for PSKs), validator
  commands using `-n`/`-c` where supported (temp-tested exact flags), reload via `rcctl restart`,
  service flags in `/etc/rc.conf.local` via `ServiceSpec`.
- OpenBSD 8.0 syntax validated from man pages/`/etc/examples`/real configtest commands on VM before
  finalizing renderers. Unknown/unsupported daemon (rtadvd) explicitly documented, not faked.
- API/UI modules: add new files (`api_extra` or submodules, `ui/*.rs`, templates) and merge into
  existing routers; avoid breaking existing endpoints. Existing `/api/v1/bgp` and `/api/v1/ospf`
  remain; add `/api/v1/ospf6`, `/api/v1/rip`, `/api/v1/dvmrp`, `/api/v1/ldp`, `/api/v1/mrouted`,
  `/api/v1/eigrp`, `/api/v1/ipsec`, `/api/v1/relayd`, `/api/v1/npppd`, `/api/v1/nsd`,
  `/api/v1/inetd`, `/api/v1/ifstated`.
- Service runtime control lives in new web module + state executor (shell-free `rcctl`); validation
  of service names/actions; audit events; UI status page forms; Playwright E2E + Rust tests.
- Live tests apply real config via real binary on VM with snapshot/restore; peer-dependent
  features verified at daemon/control state level and clearly marked, with multi-VM lab guide for
  full dataplane follow-up. Tests are repeatable shell scripts with fixtures and docs.
- Parallel implementation: subagents own new backend service modules/tests, then integration/UI/API/
  live-test agents; shared files integrated by orchestrator; Cargo jobs=2.

## Non-goals

- No new third-party daemons/ports; OpenBSD base only.
- No full BGP/OSPF/IPsec multi-router adjacency lab in this phase (documented multi-VM guide
  instead; single-VM live apply + control state + isolated peers where feasible).
- No rewrite of existing 9 plugins except routing expansion and service-control/UI additions.
- No scheduler daemon/time-scheduled rules automation.
