#!/bin/sh
# Test packaging/iso/tools/bundle-packages.sh against a fake file:// mirror.
# Checks recursive @depend resolution, @wantlib exclusion, manifest format,
# cache reuse, strict failure and --allow-missing behavior.

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ISO_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
BUNDLE="$ISO_DIR/tools/bundle-packages.sh"
BUILD="$ISO_DIR/build.sh"

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

sh -n "$BUNDLE" || fail "bundle-packages.sh syntax"
sh -n "$BUILD" || fail "build.sh syntax"
sh "$BUILD" --help >/dev/null || fail "build.sh --help"
sh "$BUNDLE" --help >/dev/null || fail "bundle-packages.sh --help"

if ! command -v curl >/dev/null 2>&1; then
	echo "SKIP: curl not available for file:// fixture mirror" >&2
	exit 0
fi

ROOT=$(mktemp -d "${TMPDIR:-/tmp}/opnrs-bundle-test.XXXXXX")
trap 'rm -rf "$ROOT"' 0 1 2 3 15
PKGDIR="$ROOT/mirror/8.0/packages/amd64"
mkdir -p "$PKGDIR" "$ROOT/build"

make_pkg() {
	_pkg=$1
	shift
	_dir="$ROOT/build/$_pkg"
	mkdir -p "$_dir"
	{
		printf '@name %s\n' "$_pkg"
		for _line in "$@"; do
			printf '%s\n' "$_line"
		done
		printf '@wantlib libc.so.100.1\n'
		printf '@wantlib libcrypto.so.53.1\n'
	} > "$_dir/+CONTENTS"
	printf 'Fixture package %s\n' "$_pkg" > "$_dir/+DESC"
	printf 'payload\n' > "$_dir/payload"
	(cd "$_dir" && tar -czf "$PKGDIR/$_pkg.tgz" +CONTENTS +DESC payload)
}

add_index_line() {
	_tgz="$PKGDIR/$1.tgz"
	_size=$(wc -c < "$_tgz" | tr -d '[:space:]')
	printf '%s\n' "-rw-r--r--  1 0 0 $_size Jan  1 00:00 $1.tgz" >> "$PKGDIR/index.txt"
}

make_pkg squid-6.10p0 '@depend devel/libfoo:libfoo-1.2.3'
make_pkg suricata-7.0.0 '@depend devel/libfoo:libfoo-1.2.3'
make_pkg openvpn-2.6.0 \
	'@depend security/openssl:openssl-*' \
	'@depend lang/python%3.12:python-3.12.*'
make_pkg libfoo-1.2.3 '@depend devel/libbar'
make_pkg libbar-4.0
make_pkg openssl-3.5.1
make_pkg python-3.12.8
make_pkg unrelated-1.0

: > "$PKGDIR/index.txt"
for _tgz in "$PKGDIR"/*.tgz; do
	_name=$(basename "$_tgz" .tgz)
	add_index_line "$_name"
done

sh "$BUNDLE" \
	--mirror "file://$ROOT/mirror" \
	--out "$ROOT/out" \
	--cache "$ROOT/cache" \
	--packages "squid suricata openvpn" > "$ROOT/run1.log" 2>&1 \
	|| { cat "$ROOT/run1.log"; fail "initial bundle run failed"; }

for _f in squid-6.10p0.tgz suricata-7.0.0.tgz openvpn-2.6.0.tgz \
	libfoo-1.2.3.tgz libbar-4.0.tgz openssl-3.5.1.tgz python-3.12.8.tgz; do
	[ -f "$ROOT/out/$_f" ] || fail "missing bundled package $_f"
	tar -tzf "$ROOT/out/$_f" >/dev/null 2>&1 || fail "bundled archive is not readable: $_f"
done
[ ! -e "$ROOT/out/unrelated-1.0.tgz" ] || fail "unrelated package was bundled"
[ -f "$ROOT/out/manifest.txt" ] || fail "missing manifest.txt"
[ -f "$ROOT/cache/index.txt" ] || fail "missing cached index.txt"

for _f in "$ROOT/out"/*; do
	_bn=$(basename "$_f")
	case " squid-6.10p0.tgz suricata-7.0.0.tgz openvpn-2.6.0.tgz libfoo-1.2.3.tgz libbar-4.0.tgz openssl-3.5.1.tgz python-3.12.8.tgz manifest.txt " in
	*" $_bn "*) ;;
	*) fail "unexpected file in bundle: $_bn" ;;
	esac
done

manifest_field() {
	awk -F '\t' -v n="$1" -v f="$2" '
		$1 == n { print $f; found = 1; exit }
		END { if (!found) exit 1 }
	' "$ROOT/out/manifest.txt"
}

_squid_file=$(manifest_field squid 2) || fail "no squid manifest entry"
[ "$_squid_file" = "squid-6.10p0.tgz" ] || fail "wrong squid file: $_squid_file"
_squid_deps=$(manifest_field squid 3) || fail "no squid dependency field"
case ",$_squid_deps," in
*,libfoo-1.2.3.tgz,*) ;;
*) fail "squid deps missing libfoo: $_squid_deps" ;;
esac
case ",$_squid_deps," in
*,libbar-4.0.tgz,*) ;;
*) fail "squid deps missing transitive libbar: $_squid_deps" ;;
esac

_suricata_file=$(manifest_field suricata 2) || fail "no suricata manifest entry"
[ "$_suricata_file" = "suricata-7.0.0.tgz" ] || fail "wrong suricata file: $_suricata_file"
_suricata_deps=$(manifest_field suricata 3) || fail "no suricata dependency field"
case ",$_suricata_deps," in
*,libfoo-1.2.3.tgz,*) ;;
*) fail "suricata deps missing libfoo: $_suricata_deps" ;;
esac

_openvpn_file=$(manifest_field openvpn 2) || fail "no openvpn manifest entry"
[ "$_openvpn_file" = "openvpn-2.6.0.tgz" ] || fail "wrong openvpn file: $_openvpn_file"
_openvpn_deps=$(manifest_field openvpn 3) || fail "no openvpn dependency field"
case ",$_openvpn_deps," in
*,openssl-3.5.1.tgz,*) ;;
*) fail "openvpn deps missing openssl: $_openvpn_deps" ;;
esac
case ",$_openvpn_deps," in
*,python-3.12.8.tgz,*) ;;
*) fail "openvpn deps missing python: $_openvpn_deps" ;;
esac

_libfoo_file=$(manifest_field libfoo 2) || fail "no libfoo manifest entry"
[ "$_libfoo_file" = "libfoo-1.2.3.tgz" ] || fail "wrong libfoo file: $_libfoo_file"
_libfoo_deps=$(manifest_field libfoo 3) || fail "no libfoo dependency field"
case ",$_libfoo_deps," in
*,libbar-4.0.tgz,*) ;;
*) fail "libfoo deps missing libbar: $_libfoo_deps" ;;
esac

awk -F '\t' '
	/^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
	$2 ~ /\// || $2 ~ /\.\./ || $2 == "" { bad = 1 }
	END { exit bad }
' "$ROOT/out/manifest.txt" || fail "manifest contains a non-bare package filename"
if grep -Eq 'libc\.so|libcrypto\.so' "$ROOT/out/manifest.txt"; then
	fail "@wantlib entry leaked into manifest"
fi

for _f in "$ROOT"/out/*.part "$ROOT"/cache/*.part; do
	[ ! -e "$_f" ] || fail "leftover partial download: $_f"
done

# A second run with a corrupt mirror copy must reuse the valid cached archive.
printf 'not a package archive\n' > "$PKGDIR/libfoo-1.2.3.tgz"
sh "$BUNDLE" \
	--mirror "file://$ROOT/mirror" \
	--out "$ROOT/out2" \
	--cache "$ROOT/cache" \
	--packages "squid suricata openvpn" > "$ROOT/run2.log" 2>&1 \
	|| { cat "$ROOT/run2.log"; fail "cached bundle re-run failed"; }
tar -tzf "$ROOT/out2/libfoo-1.2.3.tgz" >/dev/null 2>&1 \
	|| fail "cached libfoo archive is invalid"

# Strict mode must fail for a missing package or dependency.
if sh "$BUNDLE" \
	--mirror "file://$ROOT/mirror" \
	--out "$ROOT/out-missing" \
	--cache "$ROOT/cache" \
	--packages "nosuchpkg" > "$ROOT/run3.log" 2>&1; then
	fail "strict missing package unexpectedly succeeded"
fi

make_pkg broken-1.0 '@depend devel/missingdep:missingdep-1.0'
add_index_line broken-1.0
if sh "$BUNDLE" \
	--mirror "file://$ROOT/mirror" \
	--out "$ROOT/out-missing-dep" \
	--cache "$ROOT/cache" \
	--packages "broken" > "$ROOT/run4.log" 2>&1; then
	fail "strict missing dependency unexpectedly succeeded"
fi

# --allow-missing skips missing packages without failing.
sh "$BUNDLE" \
	--mirror "file://$ROOT/mirror" \
	--out "$ROOT/out-allow" \
	--cache "$ROOT/cache" \
	--packages "squid nosuchpkg" \
	--allow-missing > "$ROOT/run5.log" 2>&1 \
	|| { cat "$ROOT/run5.log"; fail "allow-missing run failed"; }
awk -F '\t' 'END { exit !found } $1 == "squid" { found = 1 }' \
	"$ROOT/out-allow/manifest.txt" || fail "allow-missing run lost squid"
if awk -F '\t' '$1 == "nosuchpkg" { bad = 1 } END { exit !bad }' \
	"$ROOT/out-allow/manifest.txt"; then
	fail "allow-missing run included missing package"
fi

echo "PASS: offline package bundle tests"
