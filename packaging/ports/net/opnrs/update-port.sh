#!/bin/sh
# Refresh the OpenBSD port metadata and source distfile for the current OPNrs
# source tree.
#
# Run from anywhere on OpenBSD (or another Unix with a compatible tar/awk):
#   sh packaging/ports/net/opnrs/update-port.sh
#
# Environment:
#   DISTDIR   distfiles directory (default: ${PORTSDIR:-/usr/ports}/distfiles)
#   PORTSDIR  ports tree (default: /usr/ports)
#
# The script:
#   1. regenerates crates.inc from Cargo.lock;
#   2. builds opnrs-<version>.tar.gz from the current repository snapshot;
#   3. updates the source SHA256/SIZE entries in distinfo.
# If Cargo.lock gained crates whose distinfo entries are missing, run
# `make makesum` in the port directory with a configured ports tree to fetch
# and checksum them.

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../../../.." && pwd)
PORTSDIR=${PORTSDIR:-/usr/ports}
DISTDIR=${DISTDIR:-$PORTSDIR/distfiles}
V=$(sed -n 's/^V[[:space:]]*=[[:space:]]*//p' "$SCRIPT_DIR/Makefile" | head -n 1 | tr -d '[:blank:]')
[ -n "$V" ] || { echo "update-port.sh: cannot read V from Makefile" >&2; exit 1; }
DISTNAME="opnrs-$V"
TARBALL="$DISTDIR/$DISTNAME.tar.gz"

mkdir -p "$DISTDIR"

# 1. crates.inc from Cargo.lock.
awk '
	/^name = / { n=$3; gsub(/"/, "", n) }
	/^version = / { v=$3; gsub(/"/, "", v) }
	/^source = "registry\+https:\/\/github\.com\/rust-lang\/crates\.io-index"/ {
		print "MODCARGO_CRATES +=\t" n "\t" v
	}
' "$REPO_ROOT/Cargo.lock" > "$SCRIPT_DIR/crates.inc.new"
mv "$SCRIPT_DIR/crates.inc.new" "$SCRIPT_DIR/crates.inc"
echo "updated $SCRIPT_DIR/crates.inc"

# 2. Source tarball rooted at opnrs-$V/.
WORK=$(mktemp -d "${TMPDIR:-/tmp}/opnrs-port.XXXXXX")
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT INT TERM
mkdir -p "$WORK/$DISTNAME"
(
	cd "$REPO_ROOT"
	find . \( \
		-path './target' -o -path './.git' -o -path './dist' \
		-o -path './e2e' -o -path './scripts' \
		-o -path './packaging/ports' -o -path './packaging/iso' \
	\) -prune -o ! -name '.' -print | pax -w -d -x pax -f "$WORK/tree.tar"
)
tar -xf "$WORK/tree.tar" -C "$WORK/$DISTNAME"
rm -f "$WORK/tree.tar"
chmod 0755 "$WORK/$DISTNAME"
( cd "$WORK" && tar -czf "$TARBALL.tmp" "$DISTNAME" )
mv "$TARBALL.tmp" "$TARBALL"
echo "built $TARBALL"

# 3. Update the source entry in distinfo.
# OpenBSD sha256 -b prints base64; fall back to openssl for other hosts.
if sha256 -b /dev/null >/dev/null 2>&1; then
	B64=$(sha256 -b "$TARBALL" | awk '{print $4}')
else
	B64=$(openssl dgst -sha256 -binary "$TARBALL" | openssl enc -base64 -A)
fi
SIZE=$(wc -c < "$TARBALL" | tr -d ' ')
DISTINFO="$SCRIPT_DIR/distinfo"
if [ -f "$DISTINFO" ]; then
	awk -v f="$DISTNAME.tar.gz" '
		$0 == "SHA256 (" f ") = " || $0 == "SIZE (" f ") = " { next }
		index($0, "SHA256 (" f ") = ") == 1 { next }
		index($0, "SIZE (" f ") = ") == 1 { next }
		{ print }
	' "$DISTINFO" > "$DISTINFO.new"
else
	: > "$DISTINFO.new"
fi
{
	printf 'SHA256 (%s) = %s\n' "$DISTNAME.tar.gz" "$B64"
	printf 'SIZE (%s) = %s\n' "$DISTNAME.tar.gz" "$SIZE"
	cat "$DISTINFO.new"
} > "$DISTINFO"
rm -f "$DISTINFO.new"
echo "updated $DISTINFO source entry"

# Warn about crates that do not have distinfo entries yet.
awk '/^MODCARGO_CRATES/ { print "SHA256 (cargo/" $3 "-" $4 ".tar.gz) = " }' "$SCRIPT_DIR/crates.inc" | \
while IFS= read -r prefix; do
	if ! grep -Fq "$prefix" "$DISTINFO"; then
		printf '%s\n' "$prefix"
	fi
done > "$WORK/missing-crates.txt"
if [ -s "$WORK/missing-crates.txt" ]; then
	echo "NOTE: crates without distinfo entries (run 'make makesum' in the port):" >&2
	sed 's/^SHA256 (cargo\///; s/\.tar\.gz) = $//' "$WORK/missing-crates.txt" | sed 's/^/  /' >&2
fi
