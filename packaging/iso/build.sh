#!/bin/sh
# Build the OPNrs appliance ISO from an official OpenBSD 8.0 amd64 install ISO.
#
# The ISO boots the normal interactive OpenBSD installer with OPNrs branding.
# No autoinstall response file is embedded: the operator answers every installer
# prompt (hostname, root password, network, disk, sets, timezone, console).
#
# Run as root on OpenBSD 8.0/amd64.  See packaging/iso/README.md for details,
# prerequisites, environment variables and verification steps.

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

OPENBSD_VERSION=8.0
OPENBSD_ARCH=amd64
OSREV=80
PKG_VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$REPO_ROOT/Cargo.toml" | head -n 1)
[ -n "$PKG_VERSION" ] || PKG_VERSION=0.1.0

ISO=${OPENBSD_ISO:-}
WORK=${OPNRS_ISO_WORK:-}
OUT=${OPNRS_ISO_OUT:-$REPO_ROOT/dist/opnrs-${OPENBSD_VERSION}-${OPENBSD_ARCH}.iso}
SYS_SRC=${OPNRS_SYS_SRC:-/usr/src/sys}
JOBS=${CARGO_BUILD_JOBS:-2}
MIRROR=${OPENBSD_MIRROR:-https://cdn.openbsd.org/pub/OpenBSD}
CONSOLE=${OPNRS_CONSOLE:-vga}
BINARY=${OPNRS_BINARY:-}
KERNEL=${OPNRS_KERNEL:-}
PACKAGES=${OPENBSD_PACKAGES:-}
PACKAGES_SET=0
[ -z "$PACKAGES" ] || PACKAGES_SET=1
PACKAGE_DIR=${OPNRS_PACKAGE_DIR:-}
NO_PACKAGES=0

usage() {
	cat <<EOF
Usage: doas sh packaging/iso/build.sh [options]

Options:
  --iso PATH             Official OpenBSD ${OPENBSD_VERSION} ${OPENBSD_ARCH} install ISO
  --out PATH             Output ISO (default: dist/opnrs-${OPENBSD_VERSION}-${OPENBSD_ARCH}.iso)
  --work DIR             Work/cache directory (default: private mktemp directory)
  --sys-src DIR          OpenBSD sys source tree (default: /usr/src/sys; extracted if missing)
  --jobs N               Parallel build jobs (default: 2)
  --binary PATH          Use this prebuilt opnrsd instead of building with cargo
  --kernel PATH          Use this prebuilt kernel instead of compiling OPNRS
  --console vga|com0     Installer boot console (default: vga)
  --mirror URL           OpenBSD mirror base URL (env: OPENBSD_MIRROR)
  --packages "LIST"      Space-separated package stems to bundle offline
                         (default: packaging/iso/packages.list; env: OPENBSD_PACKAGES)
  --package-dir DIR      Copy pre-downloaded packages (*.tgz and manifest.txt)
                         instead of downloading them (env: OPNRS_PACKAGE_DIR)
  --no-packages          Build ISO without the offline package bundle
  -h, --help             Show this help

Environment:
  OPENBSD_ISO            Same as --iso
  OPENBSD_SYS_TARBALL    Pre-downloaded sys.tar.gz (otherwise fetched from mirror)
  OPENBSD_MIRROR         OpenBSD mirror base URL (default: https://cdn.openbsd.org/pub/OpenBSD)
  OPENBSD_PACKAGES       Same as --packages
  OPNRS_PACKAGE_DIR      Same as --package-dir
  OPNRS_ISO_WORK         Same as --work (default: private mktemp directory)
  OPNRS_ISO_OUT          Same as --out
  CARGO_BUILD_JOBS       Same as --jobs
  CARGO_TARGET_DIR       Cargo target directory (default: WORK/cargo-target)

The ISO uses the normal interactive OpenBSD installer.  You choose the
hostname, DNS domain, root password, network settings, disk layout, sets,
timezone and console during installation.  The OPNrs site set is selected by
default.  After the first reboot, an interactive OPNrs first-boot wizard asks
for the web administrator username and password, the web listener and whether
to generate a self-signed TLS certificate.
EOF
}

die() {
	echo "build.sh: error: $*" >&2
	exit 1
}

log() {
	echo "==> $*"
}

file_bytes() {
	wc -c < "$1" | tr -d '[:space:]'
}

package_stem() {
	printf '%s\n' "$1" | awk '{
		n = $0
		sub(/\.tgz$/, "", n)
		for (i = 2; i <= length(n); i++) {
			if (substr(n, i, 1) == "-" && substr(n, i + 1, 1) ~ /^[0-9]$/) {
				n = substr(n, 1, i - 1)
				break
			}
		}
		print n
	}'
}

while [ $# -gt 0 ]; do
	case "$1" in
	--iso) ISO=${2:?missing value for --iso}; shift 2 ;;
	--out) OUT=${2:?missing value for --out}; shift 2 ;;
	--work) WORK=${2:?missing value for --work}; shift 2 ;;
	--sys-src) SYS_SRC=${2:?missing value for --sys-src}; shift 2 ;;
	--jobs) JOBS=${2:?missing value for --jobs}; shift 2 ;;
	--binary) BINARY=${2:?missing value for --binary}; shift 2 ;;
	--kernel) KERNEL=${2:?missing value for --kernel}; shift 2 ;;
	--console) CONSOLE=${2:?missing value for --console}; shift 2 ;;
	--mirror) MIRROR=${2:?missing value for --mirror}; shift 2 ;;
	--packages) PACKAGES=${2?missing value for --packages}; PACKAGES_SET=1; shift 2 ;;
	--package-dir) PACKAGE_DIR=${2:?missing value for --package-dir}; shift 2 ;;
	--no-packages) NO_PACKAGES=1; shift ;;
	-h|--help) usage; exit 0 ;;
	*) die "unknown option: $1 (try --help)" ;;
	esac
done

if [ -z "$WORK" ]; then
	WORK=$(mktemp -d "${TMPDIR:-/tmp}/opnrs-iso-build.XXXXXX")
	chmod 700 "$WORK"
fi
CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$WORK/cargo-target}
export CARGO_TARGET_DIR

[ "$(id -u)" -eq 0 ] || die "must run as root (use doas)"
[ "$(uname -s)" = "OpenBSD" ] || die "must run on OpenBSD (kernel build and ISO tools are OpenBSD-only)"
case "$(uname -r)" in
"$OPENBSD_VERSION"|"$OPENBSD_VERSION".*) ;;
*) die "this recipe targets OpenBSD $OPENBSD_VERSION (found $(uname -r))" ;;
esac
[ "$(uname -m)" = "$OPENBSD_ARCH" ] || die "this recipe targets $OPENBSD_ARCH (found $(uname -m))"
[ "$CONSOLE" = "vga" ] || [ "$CONSOLE" = "com0" ] || die "--console must be vga or com0"

for tool in config make cc vnconfig mount umount mkhybrid tar gzip sha256 signify; do
	command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done

[ -n "$ISO" ] || ISO="$WORK/cache/install$OSREV.iso"
case "$ISO" in
/*) ;;
*) ISO="$(pwd)/$ISO" ;;
esac
case "$OUT" in
/*) ;;
*) OUT="$(pwd)/$OUT" ;;
esac
case "$WORK" in
/*) ;;
*) WORK="$(pwd)/$WORK" ;;
esac

mkdir -p "$WORK/cache" "$WORK/stock" "$WORK/logs" "$(dirname "$OUT")"
rm -rf "$WORK/stage"
LOG_DIR="$WORK/logs"

fetch_url() {
	_url=$1
	_dest=$2
	_tmp="$_dest.part"
	rm -f "$_tmp"
	if command -v curl >/dev/null 2>&1; then
		curl -fL --retry 3 -o "$_tmp" "$_url" || { rm -f "$_tmp"; return 1; }
	else
		ftp -o "$_tmp" "$_url" || { rm -f "$_tmp"; return 1; }
	fi
	mv "$_tmp" "$_dest"
}

log "OPNrs $PKG_VERSION OpenBSD $OPENBSD_VERSION/$OPENBSD_ARCH ISO build"
log "work directory: $WORK"
log "output ISO: $OUT"
log "jobs: $JOBS; installer console: $CONSOLE"
if [ "$CONSOLE" = "com0" ]; then
	log "warning: --console com0 switches installer output to serial com0; attach a serial console or omit --console for VGA"
fi

# --- Cleanup for mounts and vnode devices ------------------------------------
ISO_VND=""
ISO_MNT=""
RD_VND=""
RD_MNT=""
cleanup() {
	if [ -n "$RD_MNT" ]; then
		umount "$RD_MNT" 2>/dev/null || true
	fi
	if [ -n "$RD_VND" ]; then
		vnconfig -u "$RD_VND" 2>/dev/null || true
	fi
	if [ -n "$ISO_MNT" ]; then
		umount "$ISO_MNT" 2>/dev/null || true
	fi
	if [ -n "$ISO_VND" ]; then
		vnconfig -u "$ISO_VND" 2>/dev/null || true
	fi
	rm -rf "$WORK/rdmnt" "$WORK/isomnt" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# --- Official OpenBSD install ISO and stock files ----------------------------
if [ ! -f "$ISO" ]; then
	log "official ISO not found; downloading OpenBSD $OPENBSD_VERSION install ISO"
	mkdir -p "$(dirname "$ISO")"
	fetch_url "$MIRROR/$OPENBSD_VERSION/$OPENBSD_ARCH/install$OSREV.iso" "$ISO" \
		|| die "failed to download official install ISO"
fi
[ -f "$ISO" ] || die "official install ISO not found: $ISO"

mkdir -p "$WORK/isomnt" "$WORK/isosrc"
ISO_VND=vnd0
vnconfig "$ISO_VND" "$ISO" || die "cannot attach $ISO to $ISO_VND"
mount -t cd9660 -o ro "/dev/${ISO_VND}c" "$WORK/isomnt" || die "cannot mount official ISO"
ISO_MNT="$WORK/isomnt"
ISO_ARCH_DIR=""
for d in "$WORK/isomnt/$OPENBSD_VERSION/$OPENBSD_ARCH" "$WORK/isomnt/$OPENBSD_VERSION/${OPENBSD_ARCH}" "$WORK/isomnt/$OPENBSD_VERSION/AMD64"; do
	if [ -d "$d" ]; then ISO_ARCH_DIR="$d"; break; fi
done
[ -n "$ISO_ARCH_DIR" ] || die "unexpected official ISO layout (no $OPENBSD_VERSION/$OPENBSD_ARCH directory)"
for f in base$OSREV.tgz bsd.rd cdbr cdboot eficdboot BUILDINFO; do
	if [ -f "$ISO_ARCH_DIR/$f" ]; then
		cp -p "$ISO_ARCH_DIR/$f" "$WORK/isosrc/$f"
	else
		upper=$(printf '%s' "$f" | tr 'a-z' 'A-Z')
		[ -f "$ISO_ARCH_DIR/$upper" ] || die "official ISO is missing $f"
		cp -p "$ISO_ARCH_DIR/$upper" "$WORK/isosrc/$f"
	fi
done
umount "$ISO_MNT" || die "cannot unmount official ISO"
ISO_MNT=""
vnconfig -u "$ISO_VND" || true
ISO_VND=""
log "extracted stock files from official ISO"

# --- OpenBSD sys source and minimal OPNRS kernel -----------------------------
if [ -n "$KERNEL" ]; then
	[ -f "$KERNEL" ] || die "kernel not found: $KERNEL"
	cp "$KERNEL" "$WORK/bsd.OPNRS"
	log "using prebuilt kernel: $KERNEL"
else
	if [ ! -f "$SYS_SRC/arch/$OPENBSD_ARCH/conf/GENERIC" ]; then
		SYS_TARBALL=${OPENBSD_SYS_TARBALL:-$WORK/cache/sys.tar.gz}
		if [ ! -f "$SYS_TARBALL" ]; then
			log "downloading OpenBSD $OPENBSD_VERSION sys.tar.gz"
			fetch_url "$MIRROR/$OPENBSD_VERSION/sys.tar.gz" "$SYS_TARBALL" \
				|| die "failed to download sys.tar.gz"
		fi
		log "extracting sys.tar.gz into $(dirname "$SYS_SRC")"
		mkdir -p "$(dirname "$SYS_SRC")"
		tar -xzf "$SYS_TARBALL" -C "$(dirname "$SYS_SRC")" \
			|| die "failed to extract sys.tar.gz"
	fi
	[ -f "$SYS_SRC/arch/$OPENBSD_ARCH/conf/GENERIC" ] || die "sys source tree not found at $SYS_SRC"

	log "building minimal OPNRS kernel (log: $LOG_DIR/kernel-build.log)"
	install -m 0644 "$SCRIPT_DIR/kernel/OPNRS" "$SYS_SRC/arch/$OPENBSD_ARCH/conf/OPNRS"
	opnrs_conf_sha=$(sha256 -q "$SYS_SRC/arch/$OPENBSD_ARCH/conf/OPNRS")
	if [ -f "$SYS_SRC/arch/$OPENBSD_ARCH/conf/OPNRS" ]; then
		(cd "$SYS_SRC/arch/$OPENBSD_ARCH/conf" && config OPNRS) > "$LOG_DIR/kernel-config.log" 2>&1 \
			|| { tail -n 30 "$LOG_DIR/kernel-config.log" >&2; die "config OPNRS failed"; }
	fi
	KOBJ="$SYS_SRC/arch/$OPENBSD_ARCH/compile/OPNRS"
	STATE="$KOBJ/.opnrs-config.sha256"
	if [ -f "$STATE" ] && [ "$(cat "$STATE")" != "$opnrs_conf_sha" ]; then
		log "kernel config changed; cleaning old kernel objects"
		(cd "$KOBJ" && make clean) > "$LOG_DIR/kernel-clean.log" 2>&1 || true
	fi
	(cd "$KOBJ" && make -j"$JOBS") > "$LOG_DIR/kernel-build.log" 2>&1 \
		|| { tail -n 40 "$LOG_DIR/kernel-build.log" >&2; die "kernel build failed"; }
	KBIN=""
	for candidate in "$KOBJ/bsd" "$KOBJ/obj/bsd"; do
		if [ -f "$candidate" ]; then KBIN=$candidate; break; fi
	done
	[ -n "$KBIN" ] || die "kernel build did not produce bsd under $KOBJ"
	printf '%s\n' "$opnrs_conf_sha" > "$STATE"
	cp "$KBIN" "$WORK/bsd.OPNRS"
	log "built minimal OPNRS kernel: $(file_bytes "$WORK/bsd.OPNRS") bytes"
fi
cp -p "$SCRIPT_DIR/kernel/OPNRS" "$WORK/OPNRS.config"
cp -p "$LOG_DIR/kernel-build.log" "$WORK/OPNRS-build.log" 2>/dev/null || true

# --- opnrsd release binary ---------------------------------------------------
if [ -n "$BINARY" ]; then
	[ -x "$BINARY" ] || die "binary not executable: $BINARY"
	cp "$BINARY" "$WORK/opnrsd"
	log "using prebuilt opnrsd: $BINARY"
else
	command -v cargo >/dev/null 2>&1 || die "cargo not found (install lang/rust or pass --binary)"
	log "building opnrsd release binary with cargo (log: $LOG_DIR/cargo-build.log)"
	mkdir -p "$CARGO_TARGET_DIR"
	(cd "$REPO_ROOT" && CARGO_BUILD_JOBS="$JOBS" cargo build --release --locked -p opnrsd) \
		> "$LOG_DIR/cargo-build.log" 2>&1 \
		|| { tail -n 40 "$LOG_DIR/cargo-build.log" >&2; die "cargo build failed"; }
	[ -x "$CARGO_TARGET_DIR/release/opnrsd" ] || die "cargo did not produce $CARGO_TARGET_DIR/release/opnrsd"
	cp "$CARGO_TARGET_DIR/release/opnrsd" "$WORK/opnrsd"
	log "built opnrsd: $(file_bytes "$WORK/opnrsd") bytes"
fi
chmod 0755 "$WORK/opnrsd"

# --- Render the OPNrs application banner -------------------------------------
log "rendering OPNrs application banner"
awk \
	-v ver="$PKG_VERSION" \
	-v oval="$OPENBSD_VERSION" \
	-v arch="$OPENBSD_ARCH" '
	function rep(s, pat, val,   i) {
		while ((i = index(s, pat)) > 0)
			s = substr(s, 1, i - 1) val substr(s, i + length(pat))
		return s
	}
	{
		line = $0
		line = rep(line, "@@PKG_VERSION@@", ver)
		line = rep(line, "@@OPENBSD_VERSION@@", oval)
		line = rep(line, "@@OPENBSD_ARCH@@", arch)
		print line
	}
' "$SCRIPT_DIR/banner.template" > "$WORK/banner.txt"
cp "$WORK/banner.txt" "$WORK/opnrs-banner"
sed "s/@@OSREV@@/$OSREV/g" "$SCRIPT_DIR/installer-welcome.txt" >> "$WORK/opnrs-banner"
chmod 0644 "$WORK/banner.txt" "$WORK/opnrs-banner"

# --- Prune the official base set ---------------------------------------------
log "pruning base$OSREV.tgz (removes X/compiler/relink/unused files)"
BASE_ROOT="$WORK/base-root"
rm -rf "$BASE_ROOT"
mkdir -p "$BASE_ROOT"
tar -xzpf "$WORK/isosrc/base$OSREV.tgz" -C "$BASE_ROOT"
while IFS= read -r rel; do
	case "$rel" in
	''|'#'*) continue ;;
	esac
	set +f
	for path in "$BASE_ROOT"/$rel; do
		if [ -e "$path" ] || [ -L "$path" ]; then
			chmod -R u+w "$path" 2>/dev/null || true
			rm -rf "$path"
		fi
	done
	set -f
done < "$SCRIPT_DIR/base-prune.exclude"
# The loop disables pathname expansion per entry; restore it for the package
# bundle globs and the remaining staging steps.
set +f
BASE_SIZE_BEFORE=$(file_bytes "$WORK/isosrc/base$OSREV.tgz")
mkdir -p "$WORK/stage/iso/$OPENBSD_VERSION/$OPENBSD_ARCH"
( cd "$BASE_ROOT" && tar -cf - . ) | gzip -9n > "$WORK/stage/iso/$OPENBSD_VERSION/$OPENBSD_ARCH/base$OSREV.tgz"
BASE_SIZE_AFTER=$(file_bytes "$WORK/stage/iso/$OPENBSD_VERSION/$OPENBSD_ARCH/base$OSREV.tgz")
rm -rf "$BASE_ROOT"
log "base set: $BASE_SIZE_BEFORE bytes -> $BASE_SIZE_AFTER bytes compressed"

# --- Brand the interactive installer ramdisk ---------------------------------
# The stock bsd.rd is patched to show OPNrs messages, keep the OPNrs site set
# selected by default, and trust the build-time signify key that signs the
# replacement SHA256 manifest.  No auto_install.conf or auto_upgrade.conf is
# embedded, so the installer asks every normal interactive question.
log "compiling rdsetroot helper"
cc -O2 -o "$WORK/rdsetroot" "$SCRIPT_DIR/tools/rdsetroot.c" -lelf \
	|| die "failed to compile rdsetroot"
gzip -dc "$WORK/isosrc/bsd.rd" > "$WORK/bsd.rd.raw"
"$WORK/rdsetroot" -x "$WORK/bsd.rd.raw" "$WORK/disk.fs" \
	|| die "rdsetroot -x failed"

SIGN_KEY="$WORK/opnrs-${OSREV}-base"
if [ ! -f "$SIGN_KEY.sec" ] || [ ! -f "$SIGN_KEY.pub" ]; then
	log "generating OPNrs signing key for the installer manifest"
	rm -f "$SIGN_KEY.pub" "$SIGN_KEY.sec"
	signify -G -n -c "OPNrs ${OPENBSD_VERSION} ${OPENBSD_ARCH} appliance signing key" \
		-p "$SIGN_KEY.pub" -s "$SIGN_KEY.sec" \
		|| die "failed to generate signing key"
	chmod 600 "$SIGN_KEY.sec"
	chmod 644 "$SIGN_KEY.pub"
fi

# Patch the extracted ramdisk directly: mount it once, edit .profile and
# install.sub in place, add the banner and replace the signify public key.
RD_VND=vnd1
mkdir -p "$WORK/rdmnt"
vnconfig "$RD_VND" "$WORK/disk.fs" || die "cannot attach ramdisk image"
RD_MNT="$WORK/rdmnt"
mount -o nodev,nosuid "/dev/${RD_VND}a" "$RD_MNT" \
	|| die "cannot mount installer ramdisk"

awk '
	{
		line = $0
		if (line == "\tcat <<__EOT") {
			print "\tcat /opnrs-banner"
			print line
			next
		}
		if (line == "Welcome to the $OBSD installation program.") {
			print "Welcome to the OPNrs installation program based on $OBSD."
			next
		}
		if (line ~ /\/autoinstall && break;;/) next
		if (line ~ /\(A\)utoinstall or /) {
			sub(/\(A\)utoinstall or /, "", line)
			print line
			next
		}
		print line
	}
' "$RD_MNT/.profile" > "$WORK/profile.new" || die "failed to patch installer profile"
install -m 0644 -o root -g wheel "$WORK/profile.new" "$RD_MNT/.profile"

awk -v osrev="$OSREV" '
	{
		line = $0
		if (line == "Select sets by entering a set name, a file name pattern or '\''all'\''. De-select") {
			print "OPNrs note: keep site" osrev ".tgz selected. It contains opnrsd, the rc.d"
			print "service script, documentation and the first-boot setup wizard."
			print ""
			print line
			next
		}
		if (line == "\t\tisin \"$_f\" $DEFAULTSETS \"site$VERSION-$(hostname -s).tgz\" &&") {
			print "\t\tisin \"$_f\" $DEFAULTSETS \"site$VERSION.tgz\" \"site$VERSION-$(hostname -s).tgz\" &&"
			next
		}
		if (line == "CONGRATULATIONS! Your OpenBSD $MODE has been successfully completed!") {
			print "OPNrs installation complete."
			print ""
			print line
			print ""
			print "The first boot starts the interactive OPNrs setup wizard on the console."
			next
		}
		print line
	}
' "$RD_MNT/install.sub" > "$WORK/install.sub.new" || die "failed to patch installer script"
chmod 0755 "$WORK/install.sub.new"
install -m 0755 -o root -g wheel "$WORK/install.sub.new" "$RD_MNT/install.sub"

install -m 0644 -o root -g wheel "$WORK/opnrs-banner" "$RD_MNT/opnrs-banner"
rm -f "$RD_MNT/auto_install.conf" "$RD_MNT/auto_upgrade.conf"
[ -f "$RD_MNT/etc/signify/openbsd-${OSREV}-base.pub" ] \
	|| die "installer ramdisk is missing /etc/signify/openbsd-${OSREV}-base.pub"
install -m 0644 -o root -g wheel "$SIGN_KEY.pub" "$RD_MNT/etc/signify/openbsd-${OSREV}-base.pub"

umount "$RD_MNT" || die "cannot unmount installer ramdisk"
RD_MNT=""
vnconfig -u "$RD_VND" || die "cannot detach ramdisk image"
RD_VND=""
"$WORK/rdsetroot" "$WORK/bsd.rd.raw" "$WORK/disk.fs" \
	|| die "rdsetroot update failed"
gzip -9n -c "$WORK/bsd.rd.raw" > "$WORK/stage/iso/$OPENBSD_VERSION/$OPENBSD_ARCH/bsd.rd"
chmod 0644 "$WORK/stage/iso/$OPENBSD_VERSION/$OPENBSD_ARCH/bsd.rd"
rm -f "$WORK/bsd.rd.raw" "$WORK/disk.fs" "$WORK/profile.new" "$WORK/install.sub.new"
log "patched installer bsd.rd with OPNrs branding (interactive mode)"

# --- Offline package bundle --------------------------------------------------
PACKAGE_BUNDLE_DIR="$WORK/packages-bundle"
PACKAGES_BUNDLED=0
PACKAGE_SUMMARY="none (disabled with --no-packages)"
PACKAGE_BUNDLE_COUNT=0
PACKAGE_BUNDLE_BYTES=0
PACKAGE_BUNDLE_MANIFEST_ENTRIES=0

if [ "$NO_PACKAGES" -eq 1 ]; then
	log "offline package bundle disabled (--no-packages)"
elif [ -n "$PACKAGE_DIR" ]; then
	[ -d "$PACKAGE_DIR" ] || die "package directory not found: $PACKAGE_DIR"
	rm -rf "$PACKAGE_BUNDLE_DIR"
	mkdir -p "$PACKAGE_BUNDLE_DIR"
	_pkg_found=0
	for _pkg in "$PACKAGE_DIR"/*.tgz; do
		[ -f "$_pkg" ] || continue
		_pkg_found=1
		install -m 0644 "$_pkg" "$PACKAGE_BUNDLE_DIR/$(basename "$_pkg")"
	done
	[ "$_pkg_found" -eq 1 ] || die "no .tgz packages found in --package-dir $PACKAGE_DIR"
	if [ -f "$PACKAGE_DIR/manifest.txt" ]; then
		install -m 0644 "$PACKAGE_DIR/manifest.txt" "$PACKAGE_BUNDLE_DIR/manifest.txt"
		log "using pre-downloaded package directory: $PACKAGE_DIR"
	else
		log "warning: $PACKAGE_DIR/manifest.txt not found; generating manifest from package filenames"
		{
			echo "# OPNrs offline package bundle (generated from package filenames)"
			echo "# name<TAB>file<TAB>dependency-files"
			for _pkg in "$PACKAGE_BUNDLE_DIR"/*.tgz; do
				[ -f "$_pkg" ] || continue
				_pkg_name=$(basename "$_pkg")
				printf '%s\t%s\t\n' "$(package_stem "$_pkg_name")" "$_pkg_name"
			done
		} > "$PACKAGE_BUNDLE_DIR/manifest.txt.part"
		mv "$PACKAGE_BUNDLE_DIR/manifest.txt.part" "$PACKAGE_BUNDLE_DIR/manifest.txt"
		chmod 0644 "$PACKAGE_BUNDLE_DIR/manifest.txt"
	fi
	PACKAGES_BUNDLED=1
	PACKAGE_SOURCE_SUMMARY="pre-downloaded packages"
else
	if [ "$PACKAGES_SET" -eq 1 ]; then
		PKG_LIST=$PACKAGES
	else
		[ -f "$SCRIPT_DIR/packages.list" ] || die "default package list not found: $SCRIPT_DIR/packages.list"
		PKG_LIST=$(awk '
			{
				sub(/#.*/, "")
				for (i = 1; i <= NF; i++)
					printf "%s%s", (n++ ? " " : ""), $i
			}
			END { if (n) print "" }
		' "$SCRIPT_DIR/packages.list")
	fi
	if [ -z "$PKG_LIST" ]; then
		log "offline package bundle disabled (empty package list)"
		PACKAGE_SUMMARY="none (empty package list)"
	else
		log "bundling offline packages: $PKG_LIST"
		rm -rf "$PACKAGE_BUNDLE_DIR"
		mkdir -p "$WORK/cache"
		sh "$SCRIPT_DIR/tools/bundle-packages.sh" \
			--mirror "$MIRROR" \
			--out "$PACKAGE_BUNDLE_DIR" \
			--cache "$WORK/cache/packages" \
			--packages "$PKG_LIST" \
			|| die "offline package bundle failed (use --no-packages to build an ISO without bundled packages)"
		PACKAGES_BUNDLED=1
		PACKAGE_SOURCE_SUMMARY="requested: $PKG_LIST"
	fi
fi

if [ "$PACKAGES_BUNDLED" -eq 1 ]; then
	[ -f "$PACKAGE_BUNDLE_DIR/manifest.txt" ] || die "package bundle is missing manifest.txt"
	for _pkg in "$PACKAGE_BUNDLE_DIR"/*.tgz; do
		[ -f "$_pkg" ] || continue
		PACKAGE_BUNDLE_COUNT=$((PACKAGE_BUNDLE_COUNT + 1))
		_pkg_bytes=$(file_bytes "$_pkg")
		PACKAGE_BUNDLE_BYTES=$((PACKAGE_BUNDLE_BYTES + _pkg_bytes))
	done
	[ "$PACKAGE_BUNDLE_COUNT" -gt 0 ] || die "package bundle contains no .tgz packages"
	PACKAGE_BUNDLE_MANIFEST_ENTRIES=$(awk '
		/^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
		{ n++ }
		END { print n + 0 }
	' "$PACKAGE_BUNDLE_DIR/manifest.txt")
	[ "$PACKAGE_BUNDLE_MANIFEST_ENTRIES" -gt 0 ] || die "package bundle manifest has no entries: $PACKAGE_BUNDLE_DIR/manifest.txt"
	PACKAGE_SUMMARY="$PACKAGE_SOURCE_SUMMARY; $PACKAGE_BUNDLE_COUNT package files, $PACKAGE_BUNDLE_BYTES bytes, $PACKAGE_BUNDLE_MANIFEST_ENTRIES manifest entries"
	log "offline package bundle: $PACKAGE_SUMMARY"
fi

# --- Build site80.tgz --------------------------------------------------------
log "building site set (opnrsd, rc.d, docs, banner, first-boot wizard)"
SITE_ROOT="$WORK/site-root"
rm -rf "$SITE_ROOT"
mkdir -p "$SITE_ROOT/usr/local/sbin" "$SITE_ROOT/usr/local/share/doc/opnrs" \
	"$SITE_ROOT/etc/rc.d" "$SITE_ROOT/etc/opnrs"
install -m 0755 "$WORK/opnrsd" "$SITE_ROOT/usr/local/sbin/opnrsd"
install -m 0555 "$REPO_ROOT/packaging/openbsd/rc.d/opnrsd" "$SITE_ROOT/etc/rc.d/opnrsd"
install -m 0755 "$SCRIPT_DIR/site/install.site" "$SITE_ROOT/install.site"
mkdir -p "$SITE_ROOT/usr/local/libexec"
install -m 0555 "$SCRIPT_DIR/site/usr/local/libexec/opnrs-firstboot" "$SITE_ROOT/usr/local/libexec/opnrs-firstboot"
install -m 0644 "$SCRIPT_DIR/site/etc/motd" "$SITE_ROOT/etc/motd"
install -m 0755 "$SCRIPT_DIR/site/etc/rc.local" "$SITE_ROOT/etc/rc.local"
install -m 0644 "$WORK/banner.txt" "$SITE_ROOT/etc/opnrs/banner"
[ -f "$REPO_ROOT/README.md" ] && install -m 0644 "$REPO_ROOT/README.md" "$SITE_ROOT/usr/local/share/doc/opnrs/README.md"
for f in ARCHITECTURE.md API.md SECURITY.md OPERATIONS.md LOGGING.md PLUGIN_GUIDE.md PHYSICAL_TESTS.md PARITY.md LAB.md MULTI_VM_LAB.md UI.md WEB_FILTERING.md LEGACY_SERVICES.md CODE_REVIEW.md; do
	[ -f "$REPO_ROOT/docs/$f" ] && install -m 0644 "$REPO_ROOT/docs/$f" "$SITE_ROOT/usr/local/share/doc/opnrs/$f"
done
SET_CONTENTS="/usr/local/sbin/opnrsd, /usr/local/libexec/opnrs-firstboot, /etc/rc.d/opnrsd, /etc/motd, /etc/rc.local, /etc/opnrs/banner, /usr/local/share/doc/opnrs/, /install.site"
if [ "$PACKAGES_BUNDLED" -eq 1 ]; then
	SITE_PACKAGE_DIR="$SITE_ROOT/usr/local/share/opnrs/packages"
	mkdir -p "$SITE_PACKAGE_DIR"
	for _pkg in "$PACKAGE_BUNDLE_DIR"/*.tgz; do
		[ -f "$_pkg" ] || continue
		install -m 0644 "$_pkg" "$SITE_PACKAGE_DIR/$(basename "$_pkg")"
	done
	install -m 0644 "$PACKAGE_BUNDLE_DIR/manifest.txt" "$SITE_PACKAGE_DIR/manifest.txt"
	SET_CONTENTS="$SET_CONTENTS, /usr/local/share/opnrs/packages/"
fi
{
	echo "OPNrs $PKG_VERSION appliance image"
	echo "OpenBSD $OPENBSD_VERSION/$OPENBSD_ARCH"
	echo "Installer mode: interactive OpenBSD installer with OPNrs branding"
	echo "Kernel profile: OPNRS (minimal firewall/router)"
	echo "Build date: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
	echo "Kernel config sha256: $(sha256 -q "$WORK/OPNRS.config")"
	echo "Source: OPNrs repository snapshot used by packaging/iso/build.sh"
	echo "Set contents: $SET_CONTENTS"
	echo "Package bundle: $PACKAGE_SUMMARY"
} > "$SITE_ROOT/usr/local/share/doc/opnrs/ISO-RELEASE"
chmod 0644 "$SITE_ROOT/usr/local/share/doc/opnrs/ISO-RELEASE"
chown -R root:wheel "$SITE_ROOT"
( cd "$SITE_ROOT" && tar -czf "$WORK/stage/iso/$OPENBSD_VERSION/$OPENBSD_ARCH/site$OSREV.tgz" . )
rm -rf "$SITE_ROOT"

# --- Stage ISO tree ----------------------------------------------------------
ARCH_DIR="$WORK/stage/iso/$OPENBSD_VERSION/$OPENBSD_ARCH"
mkdir -p "$WORK/stage/iso/etc"
if [ "$CONSOLE" = "com0" ]; then
	cat > "$WORK/stage/iso/etc/boot.conf" <<EOF
stty com0 115200
set tty com0
set image /$OPENBSD_VERSION/$OPENBSD_ARCH/bsd.rd
EOF
else
	cat > "$WORK/stage/iso/etc/boot.conf" <<EOF
set image /$OPENBSD_VERSION/$OPENBSD_ARCH/bsd.rd
EOF
fi
chmod 0644 "$WORK/stage/iso/etc/boot.conf"

install -m 0644 "$WORK/bsd.OPNRS" "$ARCH_DIR/bsd"
install -m 0644 "$WORK/bsd.OPNRS" "$ARCH_DIR/bsd.mp"
for f in cdbr cdboot eficdboot BUILDINFO; do
	install -m 0644 "$WORK/isosrc/$f" "$ARCH_DIR/$f"
done
install -m 0644 "$SCRIPT_DIR/INSTALL.${OPENBSD_ARCH}" "$ARCH_DIR/INSTALL.${OPENBSD_ARCH}"
chmod 0755 "$ARCH_DIR/cdbr" "$ARCH_DIR/cdboot" "$ARCH_DIR/eficdboot"

# Generate and sign the OPNrs SHA256 manifest.  The matching public key is
# embedded in bsd.rd so the stock installer verifies the replacement sets
# without asking the operator to skip verification.
( cd "$ARCH_DIR" && sha256 bsd bsd.mp bsd.rd base$OSREV.tgz \
	site$OSREV.tgz cdbr cdboot eficdboot INSTALL.${OPENBSD_ARCH} BUILDINFO > SHA256 )
chmod 0644 "$ARCH_DIR/SHA256"
log "signing installer SHA256 manifest"
( cd "$ARCH_DIR" && signify -S -e -s "$SIGN_KEY.sec" -m SHA256 -x SHA256.sig ) \
	|| die "failed to sign SHA256 manifest"
chmod 0644 "$ARCH_DIR/SHA256.sig"
: > "$WORK/SHA256.check"
signify -Vep "$SIGN_KEY.pub" -x "$ARCH_DIR/SHA256.sig" -m "$WORK/SHA256.check" \
	|| die "signed manifest self-check failed"
cmp -s "$WORK/SHA256.check" "$ARCH_DIR/SHA256" \
	|| die "signed manifest self-check mismatch"
rm -f "$WORK/SHA256.check"

# --- Create bootable ISO -----------------------------------------------------
log "creating bootable ISO with mkhybrid"
OUT_TMP="${OUT}.tmp"
rm -f "$OUT_TMP"
mkhybrid -a -R -T -L -l -d -D -N -o "$OUT_TMP" \
	-A "OPNrs $PKG_VERSION OpenBSD $OPENBSD_VERSION $OPENBSD_ARCH appliance" \
	-P "Copyright (c) 2026 OPNrs contributors" \
	-p "OPNrs build script" \
	-V "OPNRS_${OSREV}_${OPENBSD_ARCH}" \
	-b "$OPENBSD_VERSION/$OPENBSD_ARCH/cdbr" \
	-c "$OPENBSD_VERSION/$OPENBSD_ARCH/boot.catalog" \
	-e "$OPENBSD_VERSION/$OPENBSD_ARCH/eficdboot" \
	"$WORK/stage/iso" || die "mkhybrid failed"
mv "$OUT_TMP" "$OUT"
sha256 "$OUT" > "$OUT.sha256"
cp "$SIGN_KEY.pub" "$OUT.signify.pub"
chmod 0644 "$OUT.signify.pub"
ISO_SIZE=$(file_bytes "$OUT")
ISO_SHA=$(sha256 -q "$OUT")
KERNEL_SIZE=$(file_bytes "$WORK/bsd.OPNRS")
BIN_SIZE=$(file_bytes "$WORK/opnrsd")
cat > "$OUT.manifest" <<EOF
OPNrs appliance ISO manifest
version: $PKG_VERSION
openbsd: $OPENBSD_VERSION
arch: $OPENBSD_ARCH
installer_mode: interactive
console: $CONSOLE
iso_sha256: $ISO_SHA
iso_bytes: $ISO_SIZE
kernel_config_sha256: $(sha256 -q "$WORK/OPNRS.config")
kernel_bytes: $KERNEL_SIZE
opnrsd_bytes: $BIN_SIZE
official_base_tgz_bytes: $BASE_SIZE_BEFORE
pruned_base_tgz_bytes: $BASE_SIZE_AFTER
signing_public_key_sha256: $(sha256 -q "$SIGN_KEY.pub")
EOF
chmod 0644 "$OUT.manifest" "$OUT.sha256" "$OUT"
log "signed manifest key: $OUT.signify.pub"
log "ISO built: $OUT"
log "  size: $ISO_SIZE bytes; sha256: $ISO_SHA"
log "  packages: $PACKAGE_SUMMARY"
log "log files: $LOG_DIR"
