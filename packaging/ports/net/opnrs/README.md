# OpenBSD port for OPNrs

This directory contains the OpenBSD port recipe for opnrsd. The port builds
the Rust release binary from the repository snapshot and installs
/usr/local/sbin/opnrsd, the opnrsd rc.d script and the OPNrs documentation.

## Install from the ports tree

On an OpenBSD 8.0 or newer amd64 host with the ports tree and compiler set
installed (/usr/ports and /usr/src or the comp set):

```sh
# 1. Refresh crates.inc, build the source distfile and update its distinfo hash.
DISTDIR=/usr/ports/distfiles sh packaging/ports/net/opnrs/update-port.sh

# 2. Install the port directory into the ports tree.
doas cp -R packaging/ports/net/opnrs /usr/ports/net/opnrs

# 3. Build and install, or build a binary package.
cd /usr/ports/net/opnrs
make install
# or: make package
```

make install runs as root and uses the normal OpenBSD ports workflow. The
first build compiles all crates listed in crates.inc from the distfiles in
/usr/ports/distfiles; make fetch downloads any missing crates from crates.io.
If Cargo.lock changes, run update-port.sh and then make makesum (or make clean
&& make) in the port directory so the port fetches and checksums new crates.

After installation, create the configuration and start the service:

```sh
doas /usr/local/sbin/opnrsd init --hostname fw01 --domain home.arpa \
    --listen 127.0.0.1:8080 --admin-user admin
doas rcctl enable opnrsd
doas rcctl start opnrsd
```

The package message (pkg/README) contains the full post-install steps,
including TLS setup.

## Files

| File | Purpose |
|---|---|
| Makefile | OpenBSD port recipe using devel/cargo (CONFIGURE_STYLE=cargo) |
| crates.inc | MODCARGO_CRATES list generated from Cargo.lock |
| distinfo | Source and crates.io distfile checksums and sizes |
| update-port.sh | Regenerates crates.inc, source tarball and source distinfo entry |
| pkg/DESCR | Package description |
| pkg/PLIST | Package file list (@rcscript, @bin, docs) |
| pkg/README | Message shown by pkg_add and make install |
| pkg/opnrsd.rc | rc.d script installed as /etc/rc.d/opnrsd |

The appliance ISO build (packaging/iso/build.sh) does not require the ports
tree or compiler on the installed appliance; it compiles opnrsd on the build
host and embeds the stripped release binary.
