# Removing Perl from the appliance

This note records the Perl inventory in the OpenBSD 8.0 base set and the work
needed to remove Perl from the OPNrs appliance image by rewriting the required
tools in Rust. The current image still ships Perl and the scripts listed here.
Do not add these paths to `packaging/iso/base-prune.exclude` until the Rust
replacements are built, installed in the site set and tested on a live VM.

## Why remove Perl

Perl is the largest removable userland component left in the image after the
compiler, X, audio, wireless and man page pruning. The official `base80.tgz`
contains a full Perl distribution, including CPAN, HTTP, Unicode tables,
ExtUtils, pod documentation and modules used only by package tooling.

Measured from the official OpenBSD 8.0 `base80.tgz` on the lab VM:

| Item | Installed size | Files |
|---|---:|---:|
| Perl runtime (`libperl.so.27.1`, `perl`, `perlbug`, `perldoc`, `perlivp`) | 4,018,509 bytes (3.83 MiB) | 5 |
| All `/usr/libdata/perl5` modules | 57,651,493 bytes (54.98 MiB) | 1,957 |
| Embedded `.pod` documentation in those modules | 10,709,001 bytes (10.21 MiB) | 257 |
| Non-pod module code | 46,942,492 bytes (44.77 MiB) | 1,700 |
| `OpenBSD::*` modules used by the package and firmware tools | 520,007 bytes (508 KiB) | 62 |
| `pkg_*` scripts | 7,545 bytes | 1,494-byte `pkg_add` hardlink group plus 6,051-byte `pkg_mklocatedb` |
| Other base scripts that run Perl (`adduser`, `rmuser`, `security`, `vi.recover`, CVS contrib, toolchain commands) | 456,939 bytes (446 KiB) | 38 entries |
| Full Perl and related script subset | 62,134,486 bytes (59.26 MiB) | 2,007 |
| Same subset compressed with gzip `-9n` | 14,944,204 bytes (14.25 MiB) | 2,007 |

The current pruned `base80.tgz` is 64,427,503 bytes and the current ISO is
98,086,912 bytes. Removing the measured Perl subset should lower the base set
by roughly 14 to 15 MB compressed, with a similar drop in ISO size before
accounting for the Rust replacement binaries added to `site80.tgz`. The final
saving must be measured again after those binaries are added.

Removing Perl also removes a large amount of rarely used code from the
installed system. That includes network-facing modules, archive parsers,
CPAN tooling and the interpreter's dynamic loader surface. The tradeoff is
that the base scripts listed below must be ported first.

## What uses Perl in the base system

The scan covered `#!/usr/bin/perl` and `#!/usr/bin/env perl` scripts in
`/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/etc` and `/usr/share`, plus scripts
that invoke Perl through a shell heredoc.

| Component | Current form | Required action |
|---|---|---|
| `/usr/sbin/pkg_add`, `pkg_delete`, `pkg_info`, `pkg_create`, `pkg_check`, `pkg_sign`, `pkg_mklocatedb` | Perl scripts. `pkg_check`, `pkg_create`, `pkg_delete`, `pkg_info` and `pkg_sign` are hard links to `pkg_add`. These tools read and write `/var/db/pkg`, parse `.tgz` package archives and use the `OpenBSD::*` modules. | Rewrite in Rust as a package tool. Keep the executable names and expected OpenBSD package format so existing repositories and local packages remain usable. |
| `/usr/libdata/perl5/OpenBSD/*` | 62 Perl modules, 520,007 bytes, including package, signature, packing list, dependency, repository and `FwUpdate` modules. | Replace with Rust package and firmware support code. No Perl module copies should remain. |
| `/usr/libexec/security` | 980-line Perl script with taint mode. `/etc/daily` runs it from cron. It uses `Digest::SHA` and other core modules. | Rewrite as a Rust binary at the same path so `/etc/daily` and existing cron output stay compatible. Capture the current output on the lab VM before removing Perl and compare the Rust output against it. |
| `/usr/libexec/vi.recover` | 138-line Perl script. `/etc/rc` calls it during boot for editor recovery files. | Rewrite as a Rust binary at the same path so `/etc/rc` does not need a path change. Test the cleanup and message output with sample recovery files. |
| `/usr/sbin/sysmerge` | `ksh` wrapper with one embedded Perl step around line 93. OPNrs manages its own configuration, but an administrator may still run `sysmerge`. | Port the Perl merge step to a Rust helper, or replace the whole tool with a Rust implementation. Removing the tool is an option only after confirming the ISO lifecycle does not depend on it. |
| `/usr/sbin/fw_update` | `ksh` script. Its main update logic uses `ftp`, `tar` and shell code, not `pkg_add`. The only Perl use is the `lock_db` function, which runs an inline Perl script against `OpenBSD::PackageInfo` and returns early when `/usr/bin/perl` is missing. | Keep the script working without Perl in the short term. For a full Rust rewrite, port the firmware lookup, download, archive handling, `/var/db/pkg` registration and lock to Rust. If the `ksh` script stays, replace the inline Perl lock with a Rust lock helper or confirm that its no-Perl fallback is acceptable. |
| `/usr/sbin/adduser`, `/usr/sbin/rmuser` | Perl scripts, 42,885 bytes and 11,969 bytes. The non-interactive C tools `useradd`, `userdel`, `usermod` and `userinfo` remain in base. | Rewrite both interactive tools in Rust, or provide Rust equivalents under the same names. Keep account database updates compatible with `pwd_mkdb` and `/etc/master.passwd`. |
| `/usr/bin/corelist`, `cpan`, `enc2xs`, `encguess`, `h2ph`, `h2xs`, `instmodsh`, `libnetcfg`, `perlbug`, `perldoc`, `perlivp`, `piconv`, `pl2pm`, `pod2html`, `pod2man`, `pod2text`, `pod2usage`, `podchecker`, `prove`, `skeyprune`, `splain`, `streamzip`, `xsubpp` | Perl scripts that belong to the Perl toolchain or one small S/Key helper. | Remove from the image. They are not needed on the firewall appliance. If `skeyprune` is still wanted, rewrite it as a small Rust applet; otherwise prune it with the Perl distribution. |
| `/usr/libexec/cvs/contrib/*` | Perl helper scripts for CVS. | Remove with the Perl distribution. CVS itself is not part of the OPNrs runtime. |
| `/usr/sbin/pkg-config` | C binary, unrelated to Perl. | Keep. |
| `/usr/sbin/syspatch` | `ksh` script. OPNrs uses a custom `OPNRS` kernel, so syspatch is not part of the appliance update path. | Keep or remove separately; it does not require Perl. |

The kernel configuration and Rust `opnrsd` crates do not depend on Perl.
Removing Perl from userland does not affect `hotplug`, CardBus, USB, sensor or
storage support added to the kernel.

## Replacement design

Use one multicall Rust binary for the small base applets, with executable names
or symlinks for `pkg_add`, `pkg_delete`, `pkg_info`, `pkg_create`, `pkg_check`,
`pkg_sign`, `pkg_mklocatedb`, `adduser`, `rmuser`, `security`, `vi.recover` and
any `sysmerge` helper. A single stripped binary keeps the site set small and
avoids repeating the Rust runtime in each tool. Put shared package logic in a
library crate so `fw_update` and the package commands use the same archive,
signature and `/var/db/pkg` code.

Suggested workspace layout:

```text
crates/opnrs-pkg/          OpenBSD package format, /var/db/pkg, repository,
                           dependency solver, signing and archive handling
crates/opnrs-base-tools/   applet dispatch, adduser/rmuser, security,
                           vi.recover, sysmerge helper and fw_update lock
```

`opnrs-pkg` needs to cover the behavior of the OpenBSD tools the appliance
expects, not a simplified private package format. At minimum it needs to:

- read and write gzip-compressed OpenBSD package archives (`.tgz`) with
  `+CONTENTS`, `+DESC`, `+COMMENT`, `+INSTALL`, `+DEINSTALL`, `+REQUIRED_BY`
  and packing list directives used by OpenBSD 8.0 packages;
- verify and create package signatures using the base `signify` tool (through
  `CommandSpec`) or the workspace Ed25519 crypto code, and keep SHA-256
  checksum handling compatible with `pkg_add`;
- parse dependencies, `@pkgpath`, conflict and replacement metadata, and keep
  `/var/db/pkg` metadata in a layout the rest of the system can read;
- handle file extraction, ownership, modes, symlinks and hard links, and
  remove files safely when a package is deleted;
- support local packages and HTTP(S) repositories. `opnrs-runtime` already has
  HTTP/TLS and gzip dependencies that can be reused;
- use argument-vector command execution through `opnrs-core::exec`, not shell
  interpolation, when it calls base tools such as `signify` or `pwd_mkdb`.

Before implementing the package tool, read the OpenBSD 8.0 `pkg_add` sources and
record the exact command-line options and packing list directives needed by
tests. Capture the current tool's output and filesystem effects on the lab VM
so the Rust version has a reference. Do not promise full compatibility with
every historical package directive until those fixtures exist.

`fw_update` installs firmware by downloading packages and registering their
contents itself. The Rust rewrite can reuse the package archive reader and
`/var/db/pkg` writer from `opnrs-pkg`. Its lock should use a file lock or the
same database lock mechanism as `opnrs-pkg`. Keep `/usr/share/misc/firmware_patterns`
in the base set and keep firmware files under `/etc/firmware`.

`/usr/libexec/security` needs a direct port rather than a wrapper around a
different tool. It checks file permissions, setuid files, configuration files
and other system state. Save the current output for the lab VM configuration
and compare every check after the Rust port. Use the workspace SHA-256 support
in place of `Digest::SHA`. Replace `/usr/libexec/vi.recover` with a small Rust
binary that keeps the same path and behavior expected by `/etc/rc`.

`adduser` and `rmuser` can use the existing C `useradd`, `usermod`, `userdel`
and `pwd_mkdb` commands through `opnrs-core::exec`, or write the account files
directly. The first option keeps OpenBSD account database rules in one place;
the Rust programs remain responsible for prompts, defaults, validation and
error messages. The C tools stay in base because they do not use Perl.

## Integration with the ISO build

Add the Rust binaries to the site set from `packaging/iso/build.sh`. Install
the replacement applets at the paths called by the base scripts:
`/usr/sbin/pkg_add`, `/usr/sbin/pkg_delete`, `/usr/sbin/pkg_info`,
`/usr/sbin/pkg_create`, `/usr/sbin/pkg_check`, `/usr/sbin/pkg_sign`,
`/usr/sbin/pkg_mklocatedb`, `/usr/sbin/adduser`, `/usr/sbin/rmuser`,
`/usr/libexec/security` and `/usr/libexec/vi.recover`. The installer unpacks
the site set after the base set, so these files can replace the pruned originals
without editing `/etc/daily` or `/etc/rc`.

After the replacements are installed and tested, extend
`packaging/iso/base-prune.exclude` with these paths. The exact list can be
generated from the base archive, but the expected groups are:

```text
usr/bin/perl
usr/bin/perlbug
usr/bin/perldoc
usr/bin/perlivp
usr/bin/corelist
usr/bin/cpan
usr/bin/enc2xs
usr/bin/encguess
usr/bin/h2ph
usr/bin/h2xs
usr/bin/instmodsh
usr/bin/libnetcfg
usr/bin/piconv
usr/bin/pl2pm
usr/bin/pod2html
usr/bin/pod2man
usr/bin/pod2text
usr/bin/pod2usage
usr/bin/podchecker
usr/bin/prove
usr/bin/skeyprune
usr/bin/splain
usr/bin/streamzip
usr/bin/xsubpp
usr/lib/libperl.so.*
usr/libdata/perl5
usr/libexec/cvs/contrib
usr/libexec/security
usr/libexec/vi.recover
usr/sbin/adduser
usr/sbin/rmuser
usr/sbin/pkg_add
usr/sbin/pkg_check
usr/sbin/pkg_create
usr/sbin/pkg_delete
usr/sbin/pkg_info
usr/sbin/pkg_mklocatedb
usr/sbin/pkg_sign
```

Remove `/usr/libexec/security` and `/usr/libexec/vi.recover` from this list
only if the replacement binaries are not installed at those paths and the
callers are patched instead. Keep `usr/sbin/fw_update` and
`usr/share/misc/firmware_patterns`; both are shell or data files, not Perl.
Update `packaging/iso/README.md`, `docs/ISO_VERIFICATION.md`, `README.md` and
`docs/PARITY.md` after the prune so the documented package tools, firmware
updater, security script and sizes match the new image.

## Implementation order

1. Capture reference behavior on the OpenBSD 8.0 lab VM before touching the
   base prune list. Save real package fixtures, `pkg_add`/`pkg_info` output,
   `/usr/libexec/security` output, `vi.recover` output with test files, and
   `fw_update` lock behavior.
2. Create `crates/opnrs-pkg` with archive, checksum, signature, metadata and
   `/var/db/pkg` tests. Build local test packages with the existing tools and
   compare extraction and removal results.
3. Add the package CLI applets in `crates/opnrs-base-tools`, test dependency,
   conflict, update and remove cases, then replace `pkg_*` in the site set.
4. Port `adduser` and `rmuser`, then `security` and `vi.recover`. Test each on
   the live VM with backups and restore the VM state after the test.
5. Port the `sysmerge` Perl step, or remove `sysmerge` if the appliance lifecycle
   does not need it. Port the `fw_update` lock or rewrite `fw_update` fully.
6. Extend `base-prune.exclude`, rebuild the ISO, boot it on the lab VM and run
   the base checks. Confirm `/usr/bin/perl`, `libperl` and `/usr/libdata/perl5`
   are absent, while the replacement tools run and `/etc/daily` and `/etc/rc`
   produce no missing-command errors.
7. Run Rust tests, Playwright tests and the live OpenBSD suite. Record the new
   ISO size, `base80.tgz` size and compressed Perl savings in
   `docs/ISO_VERIFICATION.md`.

## Test requirements

Add tests before removing Perl. They should use real files and the live
OpenBSD environment, not mocked package extraction or mocked account files.

| Area | Tests |
|---|---|
| Package format and database | Unit tests for `.tgz` parsing, `+CONTENTS` directives, checksums, hard links and symlinks; integration tests that install, list, update and remove local packages and compare `/var/db/pkg` metadata and file trees with reference results. |
| Signatures and repositories | Verify signed packages with `signify` or the Rust verifier; reject bad signatures and wrong checksums; install from a local HTTP repository and a local directory. |
| `fw_update` | Run firmware package selection and registration against a local repository fixture; test concurrent lock handling and the no-Perl path. |
| `adduser`/`rmuser` | Create and remove a temporary user on a scratch root and on the lab VM, check `/etc/master.passwd`, `/etc/group`, home directory and `pwd_mkdb` results, then restore. |
| `security` | Compare Rust output with saved OpenBSD Perl output for the same VM state, including file permission, setuid and configuration checks. Run `/etc/daily` through cron or a forced daily run. |
| `vi.recover` | Run with sample recovery directories and confirm files are cleaned or preserved as before. Reboot or simulate `/etc/rc` invocation and check for no Perl error. |
| `sysmerge` | If kept, run dry-run and merge cases against sample `/etc` files; if removed, confirm no OPNrs or base path calls it. |
| ISO and live suite | Build ISO with manifest self-check, mount it, check the base tar has no Perl paths, confirm site replacements exist, boot on the OpenBSD VM, check `/api/v1/health`, and run the live OpenBSD acceptance suite. Compare measured sizes with the 14.9 MB estimate. |

## Risks and stop conditions

Stop and keep Perl in the image if the package rewrite cannot preserve the
package install, update and removal behavior used by the appliance, if the
daily security script output changes without review, or if boot scripts call a
missing `/usr/libexec/vi.recover` or other Perl path. Keep the previous ISO and
base set until the new image passes the live checks. `fw_update` still has a
working path without Perl, but packages installed by users will stop working
when `pkg_add` is removed, so the Rust package tools must ship in the same ISO
as the Perl prune.
