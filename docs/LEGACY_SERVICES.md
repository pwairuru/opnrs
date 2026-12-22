# FTP server and reverse ARP: research and implementation notes

This document records what OpenBSD `ftpd(8)` and `rarpd(8)` do, how other
firewalls treat them, and how they are implemented in OPNrs. The implementation
adds a managed FTP server plugin and a managed reverse ARP plugin; `tftpd`,
`route6d`, `mrouted` and `dvmrpd` were already implemented, and `rtadvd` is
intentionally not added because OpenBSD replaced it with `rad(8)`.

## Coverage of the requested daemons

| Daemon | Status in OPNrs | Where |
|---|---|---|
| `tftpd(8)` | Implemented | `crates/opnrs-services/src/tftpd.rs`, plugin in `crates/opnrs-plugins/src/gateway_extra.rs`, UI `/services/tftpd` |
| `ftpd(8)` | Implemented | `crates/opnrs-services/src/ftpd.rs`, plugin `ftpd` in `crates/opnrs-plugins/src/legacy.rs`, config `[ftpd]`, API `/api/v1/ftpd`, UI `/services/ftpd` |
| `rtadvd(8)` | Not present by design | OpenBSD removed it in 6.4 and `rad(8)` replaced it. `rad` is implemented: `crates/opnrs-services/src/rad.rs`, UI `/services/rad`. |
| `rarpd(8)` | Implemented | `crates/opnrs-services/src/rarpd.rs`, plugin `rarpd` in `crates/opnrs-plugins/src/legacy.rs`, config `[rarpd]`, API `/api/v1/rarpd`, UI `/services/rarpd` |
| `route6d(8)` | Implemented | Part of the unified RIP plugin: `crates/opnrs-services/src/rip.rs` renders `ripd.conf` plus `route6d` flags. |
| `mrouted(8)` | Implemented | `crates/opnrs-services/src/mrouted.rs`, UI `/routing/mrouted`. |
| `dvmrpd(8)` | Implemented | `crates/opnrs-services/src/dvmrp.rs`, UI `/routing/dvmrp`. |

`rtadvd` deserves no separate plugin. The OpenBSD 6.4 upgrade guide states that
`rtadvd(8)` was removed and replaced by `rad(8)`, and this repository already
documents that decision in `docs/superpowers/plans/2026-12-15-openbsd-daemon-coverage.md`.
Adding a second router advertisement daemon would create conflicting RA sources.

`ftpd` and `rarpd` are managed services with typed models, validation,
configuration rendering, PF anchors, API and UI. Both are disabled by default and
both plugins are enabled in the default plugin list so their pages and API are
available without enabling a package.

## ftpd

### What OpenBSD ftpd does

`ftpd(8)` is the FTP server in the OpenBSD base system, `/usr/libexec/ftpd`.
The synopsis is:

```
ftpd [-46ADdlMnPSUW] [-m minuid] [-T maxtimeout] [-t timeout] [-u mask]
```

It normally runs from `inetd(8)` as:

```
ftp stream tcp nowait root /usr/libexec/ftpd ftpd -l
```

The OpenBSD default `inetd.conf` ships that entry commented out. With `-D` the
daemon detaches and listens on the FTP port itself, which avoids inetd overhead on
busy servers.

The options that matter for a firewall UI:

| Flag | Meaning |
|---|---|
| `-4`, `-6` | With `-D`, force IPv4 or IPv6 only. |
| `-A` | Anonymous logins only, unless `-n` is also given. Users in `/etc/ftpchroot` or in a class with `ftp-chroot` are still allowed. |
| `-D` | Run as a standalone daemon instead of from inetd. |
| `-d` | Debug logging to syslog, facility `LOG_FTP`. |
| `-l` | Log successful and failed sessions. Twice logs file operations and their names. |
| `-M` | Multihomed mode, using a per-address directory under `~ftp`. |
| `-m minuid` | Reject accounts below this UID. Default 1000. |
| `-n` | Disable anonymous logins. |
| `-P` | Allow reserved ports and foreign source addresses in PORT commands. This reopens FTP bounce attacks, so it should stay off. |
| `-S` | Log anonymous downloads to `/var/log/ftpd`. |
| `-T maxtimeout` | Maximum client-requested timeout, default 2 hours. |
| `-t timeout` | Inactivity timeout, default 15 minutes. |
| `-U` | Log concurrent sessions to `utmp`. |
| `-W` | Do not write `wtmp` records. `-U` and `-W` conflict. |
| `-u mask` | Force the umask and disable chmod. |

Authentication goes through `login.conf(5)` with the `ftp` service. Anonymous
access chroots into the home directory of the `ftp` user, which must be built
carefully: root-owned `~ftp`, `~ftp/etc` with `pwd.db` and `group`, and a
write-protected `~ftp/pub`. Real users can be chrooted through `/etc/ftpchroot`
or the `ftp-chroot` login class variable.

Relevant files:

- `/etc/ftpchroot`: normal users who should be chrooted.
- `/etc/ftpusers`: users refused FTP access.
- `/etc/ftpwelcome`: printed before the ready message.
- `/etc/motd`: printed after login unless a welcome path overrides it.
- `/etc/nologin`: refuses all non-root logins while it exists.
- `/var/log/ftpd`: anonymous download log.
- `/var/log/wtmp`, `/var/run/utmp`: session records.

Passive mode data connections use a random high port. The range is controlled by
`net.inet.ip.porthifirst` and `net.inet.ip.porthilast`, which a firewall UI should
expose or at least document, because PF rules must allow the same range.

### OPNrs implementation

`FtpdConfig` in `crates/opnrs-services/src/ftpd.rs` models every synopsis flag
plus `standalone`, `anonymous_root`, `passive_port_first`, `passive_port_last`,
`allowed_networks`, `description` and `confirm_anonymous`. The default is
disabled, standalone mode true, no anonymous opt-in, minimum UID 1000, maximum
timeout 7200 seconds, inactivity timeout 900 seconds and anonymous root
`/var/ftp`.

Validation rejects conflicting flags (`-4` and `-6`, `-U` and `-W`, `-A` and
`-n`), invalid timeouts, umask values above `0777`, incomplete or reserved
passive port ranges, malformed allowed networks and invalid paths. Enabling
anonymous access requires `confirm_anonymous`; `permit_port` (`-P`) produces a
security warning and `min_uid` below 1000 warns.

`render_ftpd_flags` emits flags in synopsis order:
`-4 -6 -A -D -d -l... -M -m min -n -P -S -T timeout -t timeout -U -W -u mask`.
`render_inetd_entry` renders `ftp stream tcp|tcp6 nowait root /usr/libexec/ftpd
ftpd ...` without `-D`. In standalone mode the plugin provides the `ftpd` rc.d
service and its flags; in inetd mode it renders `/etc/inetd.conf` when the inetd
plugin is inactive, or appends the ftpd line to `etc/opnrs/inetd.conf` when the
inetd plugin is active. Configured passive ports are applied with
`sysctl net.inet.ip.porthifirst` and `net.inet.ip.porthilast` before the service
reload. Allowed client networks render a PF anchor `opnrs-plugin-ftpd` with
control port 21 and passive data range pass rules. The `ftpd` plugin has the
menu page `/services/ftpd`, API `/api/v1/ftpd` and settings form.

The `ftpd` plugin defaults to disabled; forms and tests live in
`crates/opnrs-services/tests/ftpd.rs` and `crates/opnrs-web/tests/legacy_services.rs`.

### Original OPNrs assessment (before implementation)

There was no `FtpConfig`, `/services/ftpd` page, API endpoint or plugin. The
`inetd` model (`crates/opnrs-services/src/inetd.rs`) has an external service
variant with `program` and `args`, so the daemon could already be launched as an
inetd child. The `proxies` plugin (`crates/opnrs-services/src/proxies.rs`) runs
`ftp-proxy(8)` and `tftp-proxy(8)` with PF anchors, which is a transparent proxy
for clients behind the firewall, not a server.

### How other firewalls handle it

OPNsense and pfSense do not ship an FTP server. OPNsense offers `os-ftp-proxy`
for clients behind the firewall, and its TFTP plugin for the server side. pfSense
offers a TFTP server package and community guidance for FTP is to install a
server in a separate VM and port forward to it. The common firewall pattern is to
keep the general purpose file server off the firewall, expose only the proxy or
the TFTP service, and use HTTP or SCP for configuration distribution.

These notes therefore recommend a small, conservative ftpd plugin rather than an
anonymous public FTP server.

### Proposed configuration model

```rust
pub struct FtpdConfig {
    pub enabled: bool,
    pub standalone: bool,        // -D, otherwise render an inetd entry
    pub ipv4_only: bool,         // -4
    pub ipv6_only: bool,         // -6
    pub anonymous_only: bool,    // -A
    pub no_anonymous: bool,      // -n
    pub debug: bool,             // -d
    pub log_sessions: u8,        // -l, 0, 1 or 2
    pub multihomed: bool,        // -M
    pub min_uid: u32,            // -m, default 1000
    pub permit_port: bool,       // -P, default false and warned
    pub log_anonymous_downloads: bool, // -S
    pub max_timeout_secs: u32,   // -T, default 7200
    pub idle_timeout_secs: u32,  // -t, default 900
    pub log_utmp: bool,          // -U
    pub no_wtmp: bool,           // -W
    pub umask: Option<u16>,      // -u, octal mask
    pub anonymous_root: String,  // ~ftp home, default /var/ftp
    pub passive_port_first: Option<u16>,
    pub passive_port_last: Option<u16>,
}
```

Validation rules:

- `ipv4_only` and `ipv6_only` conflict.
- `log_utmp` and `no_wtmp` conflict.
- `anonymous_only` with `no_anonymous` is contradictory in intent and should be rejected or explained.
- `min_uid` must fit a UID and values below 1000 deserve a warning.
- Timeouts must be positive and `max_timeout_secs >= idle_timeout_secs`.
- The umask must be octal and no broader than 0o777.
- Passive ports must be a valid ordered range and not overlap reserved ports.
- `anonymous_root` must be an absolute path below the configured root, and enabling anonymous access should require that the directory exists with safe ownership.
- `permit_port` should default to false and show a security warning when enabled.

### Rendering and apply

Standalone mode writes an `rc.conf.local` entry `ftpd_flags=...` and restarts the
service wrapper. Inetd mode renders an `inetd.conf` entry, for example
`ftp stream tcp nowait root /usr/libexec/ftpd ftpd -l`, and reloads inetd. Both
paths need PF rules for control and passive data ports, scoped to the intended
client networks only.

On OpenBSD the sandbox must unveil `/etc/ftpchroot`, `/etc/ftpusers`,
`/etc/ftpwelcome`, `/etc/motd`, `/etc/nologin`, `/etc/login.conf`,
`/var/log/ftpd`, `/var/log/wtmp`, `/var/run/utmp` and the anonymous root, or the
daemon must run outside the sandbox as a separate rc.d service. The existing
sandbox list already unveils `/etc/hosts` read-only.

### Security notes

FTP sends credentials and data in clear text. OpenBSD ftpd has no FTPS support.
The secure alternatives are SFTP through `sshd` or HTTPS file distribution. A
firewall UI should say this plainly, default to disabled, refuse anonymous access
unless the operator confirms it, and log every session. `-P` must never be on by
default.

### Tests for a later implementation

- Unit tests for flag rendering order and every conflict rule.
- Inetd entry rendering and reload in the mock executor.
- PF rule rendering for port 21 and the passive range.
- UI and API tests for CSRF, RBAC, secret-free display and round trips.
- A live lab script that logs in as an anonymous test user and transfers a file,
  then restores `/etc/inetd.conf`, `/etc/ftpchroot`, PF and the service state.

## rarpd

### What OpenBSD rarpd does

`rarpd(8)` answers Reverse ARP requests, the predecessor of BOOTP and DHCP. A
client that knows its Ethernet address but not its IP address broadcasts a RARP
request. The daemon maps the hardware address to a hostname through
`/etc/ethers`, then to an IP address through `/etc/hosts`, and replies.

```
rarpd [-adflt] if0 [...] ifN
```

| Flag | Meaning |
|---|---|
| `-a` | Listen on all attached Ethernet interfaces. Without it, interfaces must be listed. |
| `-d` | Debug to stderr. Implies `-f`. |
| `-f` | Stay in the foreground. |
| `-l` | Log every request to syslog. |
| `-t` | Only answer if the server can boot the target: `/tftpboot/<IP in uppercase hex>` exists. |

Files: `/etc/ethers` and `/etc/hosts`. The daemon needs root, a BPF device and a
directly attached layer 2 segment.

`diskless(8)` explains the use case. Older PROMs, notably Sun and Motorola
machines, use RARP in phase 1 to learn their address and then download a boot
program with TFTP. The rest of the boot uses BOOTPARAMS and NFS. Newer clients,
including amd64 and i386, use DHCP and BOOTP instead, where `dhcpd.conf` supplies
`hardware ethernet`, `fixed-address`, `filename` and `option root-path`.

### OPNrs implementation

`RarpdConfig` and `RarpEntry` in `crates/opnrs-services/src/rarpd.rs` model
interface selection, flags and entries. The friendly layout is used: each entry
holds a MAC, hostname, IPv4 address and optional description. Applying the
plugin writes `/etc/ethers` with the normalized MAC to hostname mapping and
merges a marked `# BEGIN OPNRS RARPD` / `# END OPNRS RARPD` block into
`/etc/hosts` while preserving all unrelated lines. The managed-block merge is
implemented by `Artifact::managed_block` in `opnrs-core` and the apply engine.

Validation rejects duplicate MAC, hostname or IPv4 addresses, multicast or
broadcast MACs, invalid interface names, explicit interfaces combined with
`all_interfaces`, and an enabled configuration without entries. `check_tftp`
requires the tftpd plugin and an enabled TFTP server. `render_rarpd_flags` emits
`-a`, `-d`, `-f`, `-l`, `-t` and interface names in order. `hex_boot_filename`
returns the uppercase eight-digit hex address used under `/tftpboot`. The
`rarpd` plugin provides service flags, restarts `rarpd`, and exposes
`/services/rarpd` and `/api/v1/rarpd`.

### Original OPNrs assessment (before implementation)

Nothing was implemented: no model, plugin, UI or API, and `/etc/ethers` was not
rendered or unveiled. `tftpd` and `dhcpd` were implemented, so the modern
diskless path was already covered for clients that speak DHCP.

### How other firewalls handle it

OPNsense and pfSense do not expose `rarpd` in their interfaces. Diskless and
PXE boot service on those platforms is done through their DHCP server, with
`next-server` and boot filename options, plus a TFTP server package. The OpenBSD
`diskless(8)` manual still documents `rarpd` because it must support legacy
PROMs, not because RARP is a good modern design. The honest framing is that this
is a compatibility feature for old hardware, not a general service.

### Proposed configuration model

```rust
pub struct RarpdConfig {
    pub enabled: bool,
    pub all_interfaces: bool,   // -a
    pub interfaces: Vec<String>,
    pub log_requests: bool,     // -l
    pub check_tftp: bool,       // -t
    pub debug: bool,            // -d
    pub foreground: bool,       // -f
    pub entries: Vec<RarpEntry>,
}

pub struct RarpEntry {
    pub mac: String,            // 00:11:22:33:44:55
    pub hostname: String,       // must resolve in /etc/hosts
}
```

`rarpd` reads `/etc/hosts` to resolve a requested address to a hostname. The implementation chose the friendly option: an entry carries MAC, hostname and IPv4 address, the plugin renders `/etc/ethers`, and the apply engine merges a marked `# BEGIN OPNRS RARPD` block into `/etc/hosts` while preserving unrelated lines. The earlier faithful option would have rendered only `/etc/ethers` and required hostnames to resolve already; it avoids owning a shared system file but asks the operator to edit `/etc/hosts` separately.

Validation rules:

- MAC addresses must parse, be unicast, and be unique.
- Hostnames must be valid DNS names, unique, and resolve to exactly one IPv4 address.
- Duplicate IP addresses across entries are errors.
- Interface names must match the OpenBSD naming pattern and exist at apply time.
- `all_interfaces` with an explicit list is contradictory and should be rejected.
- `check_tftp` requires `tftpd` to be enabled and the directory to be configured.
- The resolved IP should belong to the subnet of one of the selected interfaces, otherwise a warning explains that the client is probably on another segment.

### Rendering and apply

Render `/etc/ethers`, set `rarpd_flags` in `rc.conf.local`, and restart `rarpd`
through `rcctl`. There is no config test flag. Validation is static, and a failed
start must be reported from `rcctl`. Unveil `/etc/ethers`, `/etc/hosts` (already
present), `/dev/bpf*` and `/tftpboot` when `-t` is used. The daemon needs root.

### Security notes

RARP has no authentication. Anyone on the same segment can spoof a MAC and claim an address, and the daemon itself can be abused to hand out addresses to rogue clients. It should be disabled by default, restricted to internal interfaces, and logged. It should never be exposed on WAN. DHCP with fixed leases and TFTP access controls is the recommended replacement.

### Tests implemented

- Unit tests cover `/etc/ethers` rendering, flag order, hex filename generation for `-t`, validation errors and the managed `/etc/hosts` block.
- Plugin, API/UI and fixture tests cover the `rarpd` plugin and parities.
- The live OpenBSD `test_rarpd.sh` applies a fixture, verifies the running `rarpd` process and configured flags, checks `/etc/ethers` and the marked `/etc/hosts` block, confirms unrelated lines survive and re-applies to check idempotence. A real RARP client exchange still requires a legacy client on the same L2 segment; the lab VM verifies daemon startup and rendered configuration.

## rtadvd

No work is needed. `rtadvd(8)` was removed from OpenBSD in 6.4 and `rad(8)` is the replacement. The `rad` plugin already models interfaces, prefixes, RDNSS, DNSSL and the required autonomous address configuration flag. A UI should keep pointing users at Router Advertisements under `/services/rad` and should not offer a second daemon.

## Live verification (OpenBSD 8.0 lab VM, 2026-12-21)

`test_ftpd.sh` applied the FTP fixture through the real `opnrsd apply` on
`192.168.100.140`, verified the standalone daemon, `rc.conf.local` flags,
passive port sysctls and PF anchor, and returned the real 220 banner and 530
invalid-login response over TCP/21. `test_rarpd.sh` verified `/etc/ethers`,
the marked `/etc/hosts` block with unrelated lines preserved, daemon flags and
process state, and idempotent re-apply. Both appear in the live matrix and
[PHYSICAL_TESTS.md](PHYSICAL_TESTS.md).

## Implementation checklist for later

The checklist below was completed by this implementation:

- [x] Add `crates/opnrs-services/src/ftpd.rs` and `rarpd.rs` with models, defaults, validation and renderers.
- [x] Add `Config` fields, default plugin list entries and cross-validation (`check_tftp` requires `tftpd`).
- [x] Register `FtpdPlugin` and `RarpdPlugin` in `crates/opnrs-plugins/src/legacy.rs`.
- [x] Add `/api/v1/ftpd` and `/api/v1/rarpd` handlers and `/services/ftpd` and `/services/rarpd` UI pages, templates and docs entries.
- [x] Add PF rules for FTP control and passive ports, and managed `/etc/hosts` block merging for rarpd.
- [x] Update the sandbox unveil list for `/etc/ethers` writable and `/etc/hosts` read/write.
- [x] Add unit, plugin, API/UI and live tests; follow the repository rule that no test is skipped or weakened.

## Sources

- ftpd(8): https://man.openbsdhandbook.com/ftpd.8
- rarpd(8): https://man.openbsdhandbook.com/rarpd.8
- diskless(8): https://man.openbsdhandbook.com/diskless.8
- OpenBSD 6.4 upgrade notes, rtadvd replaced by rad: https://www.openbsd.org/faq/upgrade64.html
- rad(8): https://man.openbsd.org/rad.8
- OpenBSD rc.conf defaults, including `rarpd_flags`: https://github.com/openbsd/src/blob/master/etc/rc.conf
- OPNsense FTP proxy discussion: https://forum.opnsense.org/?topic=3868.0
- OPNsense TFTP plugin template: https://github.com/opnsense/plugins/tree/master/ftp/tftp
- pfSense TFTP package mention: https://www.reddit.com/r/PFSENSE/comments/ga0xud/install_vsftpd_or_pureftpd_on_pfsense/
