# Appliance ISO and OpenBSD port verification

Date: 2026-12-17 (initial ISO/port verification 2026-12-16; native parity ISO rebuild 2026-12-17)

This record covers the OpenBSD 8.0 amd64 appliance ISO and the `net/opnrs`
OpenBSD port built from this repository. The verification ran commands on the
OpenBSD 8.0 amd64 lab VM (VirtualBox guest, 3 vCPU, 4 GiB RAM) and in a separate
VirtualBox 7.2.6 virtual machine on the Linux workstation.

## ISO build on OpenBSD 8.0

The build extracted the OpenBSD 8.0 sys source (`sys.tar.gz`) to `/usr/src` and
built `opnrsd` with:

```sh
CARGO_BUILD_JOBS=2 cargo build --release -p opnrsd
```

The final ISO uses the release binary and the `OPNRS` kernel built from
`packaging/iso/kernel/OPNRS`. The build command was:

```sh
doas sh packaging/iso/build.sh \
    --iso /home/wairuru/iso-work/install80.iso \
    --work /home/wairuru/iso-interactive-final2 \
    --out /home/wairuru/iso-interactive-final2/out/opnrs-8.0-amd64.iso \
    --kernel /home/wairuru/iso-build/bsd.OPNRS \
    --binary /home/wairuru/opnrs-logging/target/release/opnrsd
```

The delivered image uses the default `vga` console. A verification build
produced an image with the same components and `--console com0` at
`/home/wairuru/iso-interactive-test2/out/opnrs-8.0-amd64-test2.iso`
(95,424,512 bytes, SHA-256
`9475a72ac7a6c0bc095e11382ee699a3c229ce79860db076f5b35c9cff961b23`) so the
interactive install and first boot could be captured over serial.

The build log for the delivered image:

```text
==> OPNrs 0.1.0 OpenBSD 8.0/amd64 ISO build
==> work directory: /home/wairuru/iso-interactive-final2
==> output ISO: /home/wairuru/iso-interactive-final2/out/opnrs-8.0-amd64.iso
==> jobs: 2; installer console: vga
==> extracted stock files from official ISO
==> using prebuilt kernel: /home/wairuru/iso-build/bsd.OPNRS
==> using prebuilt opnrsd: /home/wairuru/opnrs-logging/target/release/opnrsd
==> rendering OPNrs application banner
==> pruning base80.tgz (removes X/compiler/relink/unused files)
==> base set: 556114868 bytes -> 65606482 bytes compressed
==> compiling rdsetroot helper
==> generating OPNrs signing key for the installer manifest
==> patched installer bsd.rd with OPNrs branding (interactive mode)
==> building site set (opnrsd, rc.d, docs, banner, first-boot wizard)
==> signing installer SHA256 manifest
Signature Verified
==> creating bootable ISO with mkhybrid
==> signed manifest key: /home/wairuru/iso-interactive-final2/out/opnrs-8.0-amd64.iso.signify.pub
==> ISO built: /home/wairuru/iso-interactive-final2/out/opnrs-8.0-amd64.iso
==>   size: 95424512 bytes; sha256: 29c84cd39d735e4d4f56dd5b2e4b2bb5297a501f602407725d4b79b43a07e222
==> log files: /home/wairuru/iso-interactive-final2/logs
```

The generated manifest next to the ISO (`dist/opnrs-8.0-amd64.iso.manifest`,
together with `dist/opnrs-8.0-amd64.iso.sha256` and
`dist/opnrs-8.0-amd64.iso.signify.pub`) records the final image hash:

```text
OPNrs appliance ISO manifest
version: 0.1.0
openbsd: 8.0
arch: amd64
installer_mode: interactive
console: vga
iso_sha256: 29c84cd39d735e4d4f56dd5b2e4b2bb5297a501f602407725d4b79b43a07e222
iso_bytes: 95424512
kernel_config_sha256: 58b48cbad558dd7b2e55695511ce9c2c2acf1b0bec4b908fafb5abfbb5664689
kernel_bytes: 9677989
opnrsd_bytes: 12707928
official_base_tgz_bytes: 556114868
pruned_base_tgz_bytes: 65606482
signing_public_key_sha256: 42b333eea7f8bb3289f42e0ed407abb0b722356b2f1bf6170b189101e782ec36
```

The build generated a signify keypair in
`WORK/opnrs-80-base.pub`/`WORK/opnrs-80-base.sec`, replaced
`/etc/signify/openbsd-80-base.pub` in the installer ramdisk with the public
key, and signed the replacement `SHA256` manifest. The build self-check
verified the signature and compared the extracted message with `SHA256`. On
the build host, `signify -C -p opnrs-80-base.pub -x SHA256.sig` reported every
staged file as `OK`. The build did not generate a root password.

## Native parity ISO rebuild (2026-12-17)

The appliance ISO rebuild included the full parity additions: stripped release
`opnrsd` (22,569,512 bytes), the `OPNRS` kernel with the restored OpenBSD 8.0
wireless driver set plus the native parity hardware compatibility drivers, and
the offline package bundle containing Squid, Suricata, OpenVPN and their
dependencies. The restored kernel configuration is documented in
`packaging/iso/kernel/OPNRS` (SHA-256
`06289441fdfffa1d21b0e1a02cba5dce341e1c511ac4eda3f66e82a2cd508249`).
The kernel build completed with the config source and produced a 13,291,892
byte kernel (12.7 MiB). Earlier non-router pruning remains (debug/diagnostic
options, X/DRM, audio, laptop consumer extras, extra filesystems, VMM host,
suspend/hibernate, etc.), while wireless drivers, hardware monitoring sensors,
legacy storage/SCSI/ATA controllers, USB serial/wwan/modem and mass-storage
devices, serial line disciplines, CD9660, `bpe`, `wsmux`, I2C SMBus
controllers and sensor chips, USB sensors, IPMI, TPM, GPIO, CardBus/PCMCIA
hotplug buses, SD/MMC card readers and `hotplug(4)` are included.

The workstation downloaded the package bundle from the OpenBSD 8.0 amd64
package mirror and copied it to the lab VM at `/home/wairuru/pkg-bundle`.
`packaging/iso/build.sh` embeds it under
`/usr/local/share/opnrs/packages/` in `site80.tgz` with its `manifest.txt`.
The build command was:

```sh
doas sh packaging/iso/build.sh \
    --iso /home/wairuru/iso-work/install80.iso \
    --work /home/wairuru/iso-native \
    --out /home/wairuru/iso-native/out/opnrs-8.0-amd64.iso \
    --kernel /home/wairuru/iso-build/bsd.OPNRS \
    --binary /home/wairuru/opnrs/target/release/opnrsd \
    --package-dir /home/wairuru/pkg-bundle
```

Build log summary:

```text
==> OPNrs 0.1.0 OpenBSD 8.0/amd64 ISO build
==> work directory: /home/wairuru/iso-native
==> output ISO: /home/wairuru/iso-native/out/opnrs-8.0-amd64.iso
==> jobs: 2; installer console: vga
==> extracted stock files from official ISO
==> using prebuilt kernel: /home/wairuru/iso-build/bsd.OPNRS
==> using prebuilt opnrsd: /home/wairuru/opnrs/target/release/opnrsd
==> rendering OPNrs application banner
==> pruning base80.tgz (removes X/compiler/relink/unused files)
==> base set: 556114868 bytes -> 64427383 bytes compressed
==> compiling rdsetroot helper
==> patched installer bsd.rd with OPNrs branding (interactive mode)
==> using pre-downloaded package directory: /home/wairuru/pkg-bundle
==> offline package bundle: pre-downloaded packages; 29 package files, 91861229 bytes, 29 manifest entries
==> building site set (opnrsd, rc.d, docs, banner, first-boot wizard)
==> signing installer SHA256 manifest
Signature Verified
==> creating bootable ISO with mkhybrid
==> ISO built: /home/wairuru/iso-native/out/opnrs-8.0-amd64.iso
==>   size: 195825664 bytes; sha256: 727a7a50ecf07402bcae0657ea6444a4751c1821cef67879a6c38d80041904e1
==>   packages: pre-downloaded packages; 29 package files, 91861229 bytes, 29 manifest entries
```

The generated manifest at
`/home/wairuru/iso-native/out/opnrs-8.0-amd64.iso.manifest` records:

```text
OPNrs appliance ISO manifest
version: 0.1.0
openbsd: 8.0
arch: amd64
installer_mode: interactive
console: vga
iso_sha256: 727a7a50ecf07402bcae0657ea6444a4751c1821cef67879a6c38d80041904e1
iso_bytes: 195825664
kernel_config_sha256: 06289441fdfffa1d21b0e1a02cba5dce341e1c511ac4eda3f66e82a2cd508249
kernel_bytes: 13291892
opnrsd_bytes: 22569512
official_base_tgz_bytes: 556114868
pruned_base_tgz_bytes: 64427383
signing_public_key_sha256: 7660dbd4eab2550fa42bd351b1a07d65f2c8d974568102cc3c4967d6b1c5515f
```

Mounting the rebuilt ISO with `vnconfig`/`mount -t cd9660` showed that it
contains `bsd`, `bsd.mp`, `bsd.rd`, `base80.tgz`, `site80.tgz`, `SHA256`,
`SHA256.sig`, `INSTALL.amd64`, `BUILDINFO`, `cdbr`, `cdboot`, `eficdboot` and
no `auto_install.conf` or `auto_upgrade.conf`; the signed manifest self-check
passed. The image size is 195,825,664 bytes (186.8 MiB), the pruned base set is
61.4 MiB compressed, and the installed kernel is 12.7 MiB. Extracting
`site80.tgz` confirmed 29 package `.tgz` files under
`/usr/local/share/opnrs/packages/` and the bundle manifest with SHA-256
`1d8eeb3671f2af8f679b9999cd9734362fd6d96632fc7becda1355dbf9e69ebd` (29 entries
covering `squid`, `suricata`, `openvpn` and their dependencies). The bundled
`opnrsd sandbox-check` reports the root-relative `/usr/local` and `/var` unveil
entries required for UI package installation, removal and package daemon
execution under the OpenBSD sandbox. The interactive installation and
first-boot transcript below comes from the earlier build of the same appliance
layout before the native parity additions; the rebuilt image keeps the same
installer and first-boot components.

## Interactive installation in VirtualBox

The test VM used VirtualBox BIOS firmware, an IDE disk of 4 GiB, an IDE CD-ROM
holding the ISO, one Intel PRO/1000 (`em0`) NIC on NAT with host port
forwarding, and serial port 1 attached to a TCP server. The test used the
`--console com0` verification image so installer prompts and output could be
captured and driven over the serial console.

The ISO booted the normal interactive OpenBSD installer. The ramdisk had no
`auto_install.conf` or `auto_upgrade.conf` files, and the installer prompt no
longer offered an automatic install option. The serial transcript recorded the
OPNrs installer banner and the normal prompt:

```text
   ___  ____  _   _ ____  ____
  / _ \|  _ \| \ | |  _ \/ ___|
 | | | | |_) |  \| | |_) \___ \
 | |_| |  __/| |\  |  _ < ___) |
  \___/|_|   |_| \_|_| \_\____/

  OPNrs 0.1.0 - firewall, router and gateway control plane
  OpenBSD 8.0 amd64

========================================================================

This is the normal interactive OpenBSD installer with OPNrs additions.
Answer each prompt with your own values.  You will choose the hostname,
DNS domain, root password, network settings, disk layout, timezone,
console and optional user account.

The OPNrs site set (site80.tgz) is selected by default.  Keep it
selected so the installed system includes opnrsd, the rc.d service,
documentation and the first-boot setup wizard.

After installation and reboot, OPNrs runs a one-time console wizard to
create the web administrator password and configure the web listener and
optional self-signed TLS certificate.


Welcome to the OPNrs installation program based on OpenBSD/amd64 8.0.
(I)nstall, (U)pgrade or (S)hell?
```

The test answered every normal installer prompt: hostname `opnrs-test`, a
static IPv4 address and gateway on `em0`, DNS domain `home.arpa`, UDP/TCP
nameserver `10.0.2.3`, a root password chosen at the password prompt, sshd and
`prohibit-password` root SSH login, no X Window System, the installed console
changed to `com0`, no extra user, timezone `UTC`, root disk `wd0`, whole-disk
MBR with automatic layout, and sets from `cd0` in `8.0/amd64`.

The set selection showed the OPNrs site set preselected by the patched
`install.sub`:

```text
OPNrs note: keep site80.tgz selected. It contains opnrsd, the rc.d
service script, documentation and the first-boot setup wizard.

Select sets by entering a set name, a file name pattern or 'all'. De-select
sets by prepending a '-', e.g.: '-game*'. Selected sets are labelled '[X]'.
    [X] bsd           [X] bsd.rd        [X] site80.tgz
    [X] bsd.mp        [X] base80.tgz
Set name(s)? (or 'abort' or 'done') [done]
```

The replacement manifest verified against the build key embedded in
`bsd.rd`. The installer printed `Signature Verified` for `SHA256.sig` and
never asked whether to continue without verification.

`install.site` then prepared `/etc/opnrs`, `/var/db/opnrs`, `/var/log/opnrs`
and `/etc/ssl/opnrs`, set `library_aslr=NO` and `sndiod_flags=NO`, wrote the
first-boot hook to `/etc/rc.firsttime`, and printed the OPNrs completion note.
The patched installer also printed the normal OpenBSD completion message with
an OPNrs line about the first-boot wizard. The transcript showed:

```text
OPNrs installation complete.

CONGRATULATIONS! Your OpenBSD install has been successfully completed!

The first boot starts the interactive OPNrs setup wizard on the console.
```

Inspection of the built ramdisk confirmed that `/auto_install.conf` and
`/auto_upgrade.conf` were absent, `/opnrs-banner` was present, `.profile`
printed the banner and removed `(A)utoinstall` from the prompt,
`install.sub` preselected `site$VERSION.tgz`, and
`/etc/signify/openbsd-80-base.pub` matched the build's public key.

## First boot, banner and service startup

After the installer rebooted the VM, `/usr/local/libexec/opnrs-firstboot` ran
from `/etc/rc.firsttime` and opened the interactive wizard on the serial
console:

```text
================================================================================
  OPNrs first-boot setup
  Host: opnrs-test.home.arpa    Timezone: UTC
================================================================================
Set the OPNrs web administrator credentials and web UI options below.
Press Enter to accept the value shown in brackets.

OPNrs administrator username [admin]: fwadmin
OPNrs administrator password (minimum 12 characters):
Repeat password:
Web UI listen address (host:port) [0.0.0.0:8443]:
Generate a self-signed TLS certificate for opnrs-test.home.arpa? (yes/no) [yes]:
OPNrs setup complete.
  Web UI:   https://opnrs-test.home.arpa:8443/  (self-signed certificate)
  TLS:      enabled with /etc/ssl/opnrs/cert.pem
  Username: fwadmin
  Config:   /etc/opnrs/config.toml
  Logs:     /var/log/opnrs/opnrsd.log
Log in with the administrator password you entered.
```

The password prompts did not echo the typed values. The first-boot log
`/var/log/opnrs/firstboot.log` recorded the non-secret choices and validation
result, and a search for the chosen password returned `0` matches:

```text
2026-12-16T14:16:03Z creating configuration host=opnrs-test.home.arpa timezone=UTC listen=0.0.0.0:8443 user=fwadmin tls=yes
INFO opnrsd: created initial administrator admin_user=fwadmin generated_password=false
INFO opnrsd: configuration validation passed config=/etc/opnrs/config.toml errors=0 warnings=0
```

The wizard kept the hostname, DNS domain and timezone from the normal
OpenBSD installer, wrote the chosen listen address and TLS certificate paths,
enabled `opnrsd` for boot with `rcctl enable opnrsd`, and started the daemon.
Serial checks on the installed system:

```text
opnrs-test# grep -E 'hostname|domain|timezone|listen|cert_path|key_path' /etc/opnrs/config.toml
hostname = "opnrs-test"
domain = "home.arpa"
timezone = "UTC"
listen = "0.0.0.0:8443"
cert_path = "/etc/ssl/opnrs/cert.pem"
key_path = "/etc/ssl/opnrs/key.pem"

opnrs-test# ls -l /root/opnrs-initial-admin.txt
ls: /root/opnrs-initial-admin.txt: No such file or directory

opnrs-test# rcctl check opnrsd; rcctl ls on | grep -x opnrsd
opnrsd(ok)
opnrsd

opnrs-test# cat /etc/rc.conf.local
pkg_scripts="opnrsd"

opnrs-test# /usr/local/sbin/opnrsd render --root / --output-dir /tmp/opnrs-render >/dev/null
opnrs-test# grep -n pkg_scripts /tmp/opnrs-render/etc/rc.conf.local
3:pkg_scripts="opnrsd"

opnrs-test# ls -l /etc/opnrs/banner /etc/rc.local /etc/opnrs/config.toml /var/log/opnrs/firstboot.log /var/log/opnrs/opnrsd.log
-rw-r--r--  1 root  wheel   240 Dec 16 13:10 /etc/opnrs/banner
-rw-------  1 root  wheel  3111 Dec 16 14:16 /etc/opnrs/config.toml
-rwxr-xr-x  1 root  wheel   260 Dec 16 13:10 /etc/rc.local
-rw-------  1 root  wheel  1313 Dec 16 14:16 /var/log/opnrs/firstboot.log
-rw-------  1 root  wheel  2282 Dec 16 14:16 /var/log/opnrs/opnrsd.log
```

After the wizard completed, `/etc/rc.local` printed the OPNrs application
banner from `/etc/opnrs/banner` on the console before the login prompt. The
first login prompt showed the banner above `OpenBSD/amd64 (opnrs-test.home.arpa)
(tty00)` and `login:`.

HTTPS and API checks from the workstation through the VM NAT port forward
(`127.0.0.1:18443` to guest `8443`):

```text
GET /api/v1/health
{"data":{"dirty":false,"product":"opnrs","status":"ok","version":"0.1.0"}}

POST /api/v1/auth/login (username fwadmin, password chosen in the wizard)
{"data":{"csrf_token":"...","expires_at":...,"role":"admin","username":"fwadmin","via":"session"}}

GET / (authenticated)
HTTP 200 bytes 28726
<title>Dashboard | OPNrs</title>
```

A login attempt with the old default username `admin` returned HTTP 401,
confirming that the wizard created the administrator with the supplied name
and password.

A second boot verified that the banner and service persist. The serial
transcript showed the package daemon start line, the application banner, and
the login prompt:

```text
starting package daemons: opnrsd.
   ___  ____  _   _ ____  ____
  / _ \|  _ \| \ | |  _ \/ ___|
 | | | | |_) |  \| | |_) \___ \
 | |_| |  __/| |\  |  _ < ___) |
  \___/|_|   |_| \_|_| \_\____/

  OPNrs 0.1.0 - firewall, router and gateway control plane
  OpenBSD 8.0 amd64
starting local daemons: cron.

OpenBSD/amd64 (opnrs-test.home.arpa) (tty00)

login:
```

The second-boot transcript did not contain the first-boot setup wizard. The
API health check returned HTTP 200 and login as `fwadmin` returned HTTP 200
after the reboot.

The installed system checks from the earlier kernel/base pruning verification
still apply: no `/usr/X11R6`, no `/usr/share/relink`, no compiler, linker or
sound userland. `/usr/sbin/fw_update` and `/usr/share/misc/firmware_patterns`
remain in the base set for firmware updates. The system reports
`OpenBSD 8.0 (OPNRS)` from `uname -a`.

## OpenBSD port verification

The port verification on the OpenBSD 8.0 amd64 lab VM used the port at
`packaging/ports/net/opnrs` and a ports tree containing `infrastructure`,
`devel/cargo`, `devel/cargo-generate-vendor`, `lang/rust`, `lang/clang`,
`lang/python` and `net/opnrs`, plus `cargo-generate-vendor-1.1` installed. The
verification generated the port metadata with:

```sh
DISTDIR=/home/wairuru/distfiles sh packaging/ports/net/opnrs/update-port.sh
```

The source distfile `opnrs-0.1.0.tar.gz` is rebuilt by `update-port.sh`; its
current size and hash are recorded at the top of
`packaging/ports/net/opnrs/distinfo`. All 178 Cargo crates in `crates.inc`
fetched and verified. Results:

```text
$ make checksum
>> (SHA256) all files: OK

$ make
Finished `release` profile [optimized] target(s) in 27m 34s

$ doas make install
Creating package opnrs-0.1.0
...
The following new rcscripts were installed: /etc/rc.d/opnrsd
opnrs-0.1.0: ok

$ pkg_info | grep opnrs
opnrs-0.1.0         OpenBSD firewall, router and gateway control plane

$ /usr/local/sbin/opnrsd version
opnrsd 0.1.0 (openbsd)
```

The package landed at `/usr/ports/packages/amd64/all/opnrs-0.1.0.tgz`
(6.0 MiB). The first install attempt collided with files already present on
the lab VM from an earlier `install.sh` deployment; moving those old files
aside and rerunning `doas make install` succeeded. On a clean OpenBSD host no
collision exists.

The native parity stage later regenerated `crates.inc` for 185 Cargo crates.
Refresh the port `distinfo` and source distfile with `update-port.sh` on a ports
host before publishing a new package; the port build results above predate the
native parity additions.
