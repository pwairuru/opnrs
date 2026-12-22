# OPNrs appliance ISO

`packaging/iso/build.sh` builds a bootable OpenBSD 8.0 amd64 appliance image
with OPNrs preinstalled. The ISO boots the normal interactive OpenBSD
installer with OPNrs branding. The operator supplies the hostname, DNS domain,
root password, network settings, disk layout, sets, timezone and console
during installation. The image includes a reduced base set and uses a minimal
kernel configuration kept in `kernel/OPNRS`.

## What the image contains

The ISO is built from an official OpenBSD 8.0 amd64 install ISO. The media
includes only the base set and a custom site set:

| Item | Treatment |
|---|---|
| `base80.tgz` | Pruned copy of the official base set |
| `site80.tgz` | `opnrsd`, rc.d script, first-boot wizard, banner, `rc.local`, documentation, `install.site`, `/etc/motd`, offline package bundle under `/usr/local/share/opnrs/packages/` |
| `bsd`, `bsd.mp` | The same minimal `OPNRS` kernel, built from OpenBSD 8.0 sys sources |
| `bsd.rd` | Official installer ramdisk kernel with OPNrs branding, site-set default and signing key |
| `SHA256`, `SHA256.sig` | Manifest for the replacement sets, signed with a build-time signify key embedded in `bsd.rd` |
| `INSTALL.amd64` | OPNrs installation notes |
| `comp80`, `man80`, `game80`, `xbase80`, `xfont80`, `xserv80`, `xshare80` | Not included |
| `cdbr`, `cdboot`, `eficdboot` | Stock boot loaders copied from the official ISO |

The base set is pruned using `base-prune.exclude`. The largest removed pieces
are the kernel/userland relink data (`/usr/share/relink`, about 380 MiB
uncompressed), the Clang/LLVM compiler toolchain (about 240 MiB uncompressed),
the linker, archiver, strip and LLVM utilities (about 90 MiB uncompressed),
the sound userland (`sndiod`, `sndioctl`, `aucat`, `cdio`, `midicat`,
`mixerctl`, `libsndio`). Perl, package tools, `fw_update` with
`firmware_patterns`, all wired network drivers, base daemons, libraries and
console tools remain, so `pkg_add`, `fw_update` and the rest of the base
userland keep working.

The `OPNRS` kernel is derived from `GENERIC.MP` and removes options and drivers
not used on a wired firewall or router, while keeping broad hardware support for
unknown deployments. The top of `kernel/OPNRS` documents the exact list. It
removes the in-kernel debugger and diagnostic
options, boot-time kernel patching, X/DRM graphics, all audio devices, all
802.11 wireless drivers, laptop and consumer HID extras, webcams, printers,
tape/floppy, one-wire, NFS, EXT2FS, UDF, MSDOSFS, NTFS, FUSE, SYSV IPC,
suspend/hibernate, vmm(4), vscsi, multipath and PC speaker. It keeps
multi-processor support, all wired Ethernet (PCI, CardBus/PCMCIA and USB) and
MII PHY drivers, CardBus/PCMCIA hotplug buses, SATA/AHCI, NVMe, legacy
SCSI/RAID/ATA controllers, SD/MMC card readers, CD9660, USB HID/serial/wwan
modems and USB mass storage, PCI/ISA/I2C/USB hardware monitoring sensors,
IPMI, TPM, GPIO, the `hotplug(4)` event device for `hotplugd(8)` (userland
tools remain in base), NMEA/MSTS/EndRun serial time disciplines, serial and
VGA consoles, VirtIO, Xen, Hyper-V, VMware guest devices, crypto, pf, IPsec,
WireGuard, routing, bridging, VLAN, trunk/aggr,
CARP, pfsync, PPP/PPPoE, MPLS and the daemons OPNrs manages. Two small pieces
are kept because other kernel code references them: `MTRR` is required by the
multiprocessor hatch path, and the `piixpm`/`iic` bus is kept because ACPI
SMBus access references `iic_exec`. The `cpu0` and `cpu*` attachments keep
`cpu0 at mainbus?` before the wildcard so multiprocessor APIC IDs map to the
right `cpu_info` slots.

## Build requirements

Run the build as root on OpenBSD 8.0 amd64. A full OpenBSD install or the
OpenBSD lab VM works. The build needs:

- Official OpenBSD 8.0 amd64 install ISO (`install80.iso`). The script
  downloads it from `OPENBSD_MIRROR` if `--iso` is not given and the cached
  copy is missing.
- OpenBSD 8.0 `sys.tar.gz` source tree. If `/usr/src/sys` is missing the script
  downloads and extracts `sys.tar.gz` into `/usr/src`.
- Rust and Cargo (`pkg_add rust`) unless `--binary` supplies a prebuilt
  `opnrsd`.
- About 2 GiB free space in the work directory for the stock set copy, base
  extraction, staging tree and output ISO (more if Cargo compiles from
  scratch). Kernel objects are written under `/usr/obj` or the resolved
  compile directory.
- Root privileges for `config`, `vnconfig`, `mount`, `rdsetroot` and file
  ownership preservation.

The build does not need the ports tree. The OpenBSD port recipe is in
`packaging/ports/net/opnrs/` and is described below.

## Measured result

The verification build in `docs/ISO_VERIFICATION.md` produced these sizes:

| Item | Official OpenBSD 8.0 amd64 media | OPNrs appliance |
|---|---|---|
| Install media | 794 MiB (`install80.iso`) | 186.8 MiB (`opnrs-8.0-amd64.iso`, 195,825,664 bytes), including the offline package bundle |
| `base80.tgz` on media | 530.4 MiB | 61.4 MiB (64,427,383 bytes) |
| Installed kernel | 31.9 MiB (`bsd.mp`) | 12.7 MiB (`OPNRS`, 13,291,892 bytes) |
| Offline package bundle | n/a | 29 `.tgz` files, 91,861,229 bytes (`squid`, `suricata`, `openvpn` and dependencies) |

The set list on the media is `bsd`, `bsd.mp`, `bsd.rd`, `base80.tgz`,
`site80.tgz`, `SHA256`, `SHA256.sig`, `INSTALL.amd64`, `BUILDINFO`, `cdbr`,
`cdboot` and `eficdboot`. The installed system has no `/usr/X11R6`, no X or
game set files, no compiler/linker/LLVM, no relink data and no sound userland;
`fw_update` and the firmware files/patterns remain for hardware support, and
no sndiod process runs.

## Build the ISO

From the repository root on the OpenBSD 8.0 build host or lab VM:

```sh
doas sh packaging/iso/build.sh \
    --iso /home/wairuru/iso-work/install80.iso \
    --work /home/wairuru/iso-build \
    --out /home/wairuru/iso-build/out/opnrs-8.0-amd64.iso \
    --binary /home/wairuru/opnrs/target/release/opnrsd
```

On a fresh tree, omit `--binary` to compile the current source with Cargo
instead:

```sh
doas sh packaging/iso/build.sh --work /var/tmp/opnrs-iso-build
```

The first build downloads `install80.iso` and `sys.tar.gz` when needed,
compiles the `OPNRS` kernel (objects stay under `/usr/obj`), and repacks the
pruned base set. Later builds reuse kernel objects and the Cargo target
directory in the work directory. To rebuild after changing `opnrsd`, update
the source tree and run the same command again.

The build generates a signify keypair in `WORK/opnrs-80-base.pub` and
`WORK/opnrs-80-base.sec` (mode 0600). It replaces the installer's set
verification key with the public key and signs the replacement `SHA256` file.
The public key is copied next to the ISO as `<iso>.signify.pub`. Treat the
private key in the work directory as sensitive; a fresh work directory gets a new
keypair.

Useful options and environment variables:

| Option | Environment | Meaning |
|---|---|---|
| `--iso PATH` | `OPENBSD_ISO` | Official OpenBSD 8.0 amd64 install ISO |
| `--out PATH` | `OPNRS_ISO_OUT` | Output ISO path |
| `--work DIR` | `OPNRS_ISO_WORK` | Work, cache, log and staging directory |
| `--binary PATH` | `OPNRS_BINARY` | Prebuilt `opnrsd` release binary |
| `--kernel PATH` | `OPNRS_KERNEL` | Prebuilt `OPNRS` kernel; skips the kernel compile |
| `--sys-src DIR` | `OPNRS_SYS_SRC` | OpenBSD sys source tree |
| `--jobs N` | `CARGO_BUILD_JOBS` | Build parallelism, default 2 |
| `--console vga\|com0` | `OPNRS_CONSOLE` | Installer boot console, default `vga`; `com0` uses 115200 8N1 |
| `--mirror URL` | `OPENBSD_MIRROR` | Mirror base URL for automatic downloads, including packages |
| `--packages "LIST"` | `OPENBSD_PACKAGES` | Space-separated package stems to bundle, default from `packaging/iso/packages.list` |
| `--package-dir DIR` | `OPNRS_PACKAGE_DIR` | Copy pre-downloaded `*.tgz` and `manifest.txt` instead of downloading packages |
| `--no-packages` | | Build the ISO without the offline package bundle |

Outputs next to the ISO are `<iso>.sha256`, `<iso>.manifest` and
`<iso>.signify.pub`.

`--console` selects the console used by the installer ramdisk and the boot
configuration on the ISO. The default `vga` build keeps the installer on the
VGA display. The normal OpenBSD installer still asks whether to change the
installed system's default console, so the operator chooses the console for
the installed system. A `com0` build writes `stty com0` and `set tty com0` to
the ISO `etc/boot.conf`; the VGA screen prints `switching console to com0`
and then all installer output moves to the serial port at 115200 8N1. Use
`--console com0` only when a serial console is attached; otherwise use the default
`vga` build.

## Offline package bundle

By default `build.sh` bundles the OpenBSD packages listed in
`packaging/iso/packages.list` (`squid`, `suricata` and `openvpn`) and their
binary dependencies into the site set under
`/usr/local/share/opnrs/packages/`. The helper script
`packaging/iso/tools/bundle-packages.sh` fetches the package catalog from
`<mirror>/8.0/packages/amd64/index.txt`, where `<mirror>` is the base mirror
URL from `--mirror` or `OPENBSD_MIRROR` (default
`https://cdn.openbsd.org/pub/OpenBSD`). The bundle consists of the package
`.tgz` files and `manifest.txt`. `build.sh` stores it inside `site80.tgz`, so the
signed `SHA256` manifest covers it as part of the site set.

You can also run the helper script by hand on an OpenBSD host or any system
with `sh`, `awk`, `tar` and `curl` or `ftp`:

```sh
sh packaging/iso/tools/bundle-packages.sh \
    --mirror https://cdn.openbsd.org/pub/OpenBSD \
    --out /tmp/opnrs-package-bundle \
    --cache /tmp/opnrs-package-cache \
    --packages "squid suricata openvpn"
```

The script uses `curl` when available and falls back to `ftp`. It parses the
`ls -l` style lines in `index.txt`, matches a requested stem against
`<stem>-<digit>...tgz` filenames, reads `@depend` lines from each package
`+CONTENTS` and follows
those dependencies recursively. It ignores `@wantlib` lines because they name
base system libraries. It writes downloads to `.part` files in the cache,
checks them with `tar -tzf`, then moves them into the cache atomically. The output
directory receives only the resolved package archives and `manifest.txt`.

The manifest has one line per bundled package in the form
`name<TAB>file<TAB>comma,separated,dependency-file-names`. Blank lines and
lines starting with `#` are ignored, and the file field is always a bare
filename. The dependency field lists the bundled dependency archive filenames,
including transitive dependencies, so `pkg_add` can install a package from the
local directory without network access. `crates/opnrs-services/src/packages.rs`
parses this manifest format.

`bundle-packages.sh` exits non-zero when a requested package, dependency,
download or package archive is unavailable or unreadable. Pass
`--allow-missing` to downgrade missing packages and dependencies to warnings.
`build.sh` runs the helper in strict mode and stops the build on failure unless
`--no-packages` is given. Setting `--packages ""` or an empty
`packages.list` also disables the bundle.

To reuse packages downloaded elsewhere, pass `--package-dir DIR` or set
`OPNRS_PACKAGE_DIR`. The directory must contain the package `.tgz` files and
should contain `manifest.txt`. `build.sh` copies both into the site set. If
`manifest.txt` is missing, it copies the archives and generates manifest
entries from the archive filename stems with empty dependency lists; prefer
providing a manifest with dependency filenames so offline `pkg_add` can
install dependencies automatically.

An installed appliance finds the bundle in
`/usr/local/share/opnrs/packages/` and installs catalog packages from there
without network access. The bundle exists only in the OPNrs site set. A
standard OpenBSD installation without that site set has no bundle directory and
keeps using the normal online `pkg_add` path to install `squid`, `suricata`
or `openvpn` from the configured OpenBSD package mirror. On an installed OPNrs
appliance, `ISO-RELEASE` records the package bundle summary and the site set
contents include `/usr/local/share/opnrs/packages/` when the bundle is
present.

Check the installed bundle with:

```sh
ls /usr/local/share/opnrs/packages
cat /usr/local/share/opnrs/packages/manifest.txt
```

## Installation

1. Boot the ISO. The installer starts with the OPNrs banner and a normal
   interactive OpenBSD prompt: `(I)nstall, (U)pgrade or (S)hell?`. There is no
   automatic installation response file. The ISO itself has BIOS
   (`cdbr`/`cdboot`) and UEFI (`eficdboot`) El Torito boot entries.
2. Answer the standard OpenBSD installer prompts. You choose the hostname,
   DNS domain, network interfaces and addresses, root password, sshd and root
   SSH login policy, optional user account, timezone, target disk and
   partitioning, default console and optional encryption. The installer keeps
   these values in the installed system.
3. At `Set name(s)?`, the OPNrs site set (`site80.tgz`) is preselected along
   with `bsd`, `bsd.mp`, `bsd.rd` and `base80.tgz`. Accept the defaults or use
   `all` so `site80.tgz` stays selected. The replacement `SHA256` manifest is
   signed with the build key embedded in `bsd.rd`, so the installer verifies
   the sets without asking you to skip verification.
4. At the end of installation, `install.site` prepares `/etc/opnrs`,
   `/var/db/opnrs`, `/var/log/opnrs` and `/etc/ssl/opnrs`, sets
   `library_aslr=NO` and `sndiod_flags=NO` in `/etc/rc.conf`, and replaces
   `/etc/rc.firsttime` with the OPNrs first-boot hook. It removes the
   installer's automatic `fw_update` and `syspatch` first-boot actions;
   `fw_update` and `firmware_patterns` remain in the base set for manual use.
5. Choose `reboot` to boot the installed `OPNRS` kernel.

OPNrs keeps the normal installer's `CONGRATULATIONS` message and extends it with
an OPNrs completion note. The OPNrs installer welcome, set-selection note and
completion text live in the patched ramdisk `.profile` and `install.sub`
scripts. `packaging/iso/banner.template` and
`packaging/iso/installer-welcome.txt` hold the branded text.

## First boot and login

After the first reboot, `/usr/local/libexec/opnrs-firstboot` runs once from
`/etc/rc.firsttime` and opens an interactive setup wizard on the console. It
keeps the hostname, DNS domain and timezone chosen in the OpenBSD installer.
The wizard asks for:

- the OPNrs administrator username (default `admin`);
- the OPNrs administrator password twice, without echo (minimum 12
  characters, must not contain the username);
- the web UI listen address (default `0.0.0.0:8443`);
- whether to generate a self-signed TLS certificate for
  `<hostname>.<domain>` (default yes).

The wizard runs `opnrsd init` with those values, writes
`/etc/opnrs/config.toml` (mode 0600), adds the certificate paths to
`[web.tls]` when TLS is enabled, validates the configuration, enables
`opnrsd` for boot with `rcctl enable opnrsd` (`pkg_scripts=opnrsd` in
`/etc/rc.conf.local`) and starts the service. It does not write a password to
disk. The first-boot log is `/var/log/opnrs/firstboot.log`; the password is
never written to that log. `opnrsd apply` writes `opnrsd_flags=""` and
`pkg_scripts=opnrsd` into `/etc/rc.conf.local`, so the daemon keeps starting
on later boots after the firewall configuration is applied.

When the wizard finishes, `/etc/rc.local` prints the OPNrs application banner
from `/etc/opnrs/banner` on the console. Every later boot prints the same banner
just before the login prompt. `/etc/motd` also carries the OPNrs
appliance notes after the kernel version line inserted by OpenBSD `/etc/rc`.

The initial web UI listens on `https://<hostname>.<domain>:8443/` (or
`https://<host-ip>:8443/`) when TLS is enabled. The certificate is
self-signed; the browser shows a warning until a trusted certificate is
configured in `/etc/opnrs/config.toml`. If TLS was disabled at the prompt, the
wizard warns you to configure `[web.tls]` before exposing the UI. The wizard
does not apply OPNrs firewall rules; review the configuration with
`opnrsd validate`, `opnrsd render --output-dir /tmp/opnrs-render`,
`opnrsd apply --dry-run` and then apply it with `opnrsd apply`.

When you use `--console com0`, the installer ramdisk boots on the serial console
at 115200 8N1. The normal installer asks whether to change the installed
system's default console; answer yes to keep the installed system and the
first-boot wizard on `com0`. With the default `vga` build, boot messages,
the first-boot wizard and login stay on VGA.

The installer's automatic first-boot `fw_update` and `syspatch` checks are
replaced by the OPNrs wizard: `install.site` overwrites `/etc/rc.firsttime`,
while `fw_update` and `firmware_patterns` stay in the base set for manual
firmware updates, and `library_aslr=NO` avoids the KARL library relink step
because the pruned set has no relink data. Run update tools explicitly only
after reviewing what they would change.

## Rebuilding after OPNrs changes

The source repository is the input to the image; there is no checked-in
binary. After pulling or editing the OPNrs source:

1. If you use a prebuilt binary path, rebuild it with
   `doas pkg_add rust` followed by `CARGO_BUILD_JOBS=2 cargo build --release -p opnrsd`
   on OpenBSD, or let `build.sh` run Cargo for you.
2. Run `packaging/iso/build.sh` again with the same `--work` directory. Kernel
   objects and the Cargo target cache are reused.
3. Verify the new ISO with `sha256 -c` against `<iso>.sha256` or boot it in a
   VM.

Kernel changes only require rebuilding when `kernel/OPNRS` or the OpenBSD sys
source changes; the build script detects a changed config hash and runs
`make clean` in the kernel compile directory.

## OpenBSD port

`packaging/ports/net/opnrs/` is a standard OpenBSD ports recipe using
`MODULES=devel/cargo` and `CONFIGURE_STYLE=cargo`. It installs
`/usr/local/sbin/opnrsd`, `/etc/rc.d/opnrsd`, the OPNrs docs and a package
README. See `packaging/ports/net/opnrs/README.md` for the port workflow,
`update-port.sh` for regenerating `crates.inc`, the source distfile and
`distinfo`, and `pkg/README` for post-install instructions.

The appliance ISO includes the compiled release binary in `site80.tgz`; it does
not install the compiler toolchain on the firewall. Build the port on a full
OpenBSD host with the compiler set installed.

## Verification

On the build host, inspect and checksum the ISO:

```sh
sha256 -c dist/opnrs-8.0-amd64.iso.sha256
ls -lh dist/opnrs-8.0-amd64.iso
cat dist/opnrs-8.0-amd64.iso.manifest
```

On an installed VM or appliance:

```sh
uname -a                         # OPNRS kernel, not GENERIC.MP
opnrsd version
rcctl check opnrsd
ls /etc/ssl/opnrs/               # cert.pem, key.pem
test -f /etc/opnrs/config.toml
test ! -f /root/opnrs-initial-admin.txt
cat /etc/opnrs/banner
test ! -d /usr/X11R6             # X sets were not installed
test ! -d /usr/local/lib/games   # games set was not installed
test ! -d /usr/share/relink      # relink data was pruned
curl -kI https://127.0.0.1:8443/ # UI reachable (from the guest)
```

The recorded build and VirtualBox interactive install verification is in
[../../docs/ISO_VERIFICATION.md](../../docs/ISO_VERIFICATION.md).
