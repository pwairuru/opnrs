#!/bin/sh
# Fetch OpenBSD packages and their binary dependencies into an offline bundle.
#
# Usage:
#   sh bundle-packages.sh [--mirror URL] [--out DIR] [--cache DIR]
#                         [--packages "squid suricata openvpn"]
#                         [--allow-missing]
#
# --mirror is the base OpenBSD mirror URL, for example
# https://cdn.openbsd.org/pub/OpenBSD (or $OPENBSD_MIRROR).  Packages are
# fetched from <mirror>/8.0/packages/amd64.
#
# The output directory receives the package .tgz files (bare filenames) and
# manifest.txt.  Each manifest line has the form:
#   name<TAB>file<TAB>comma,separated,dependency-file-names
# where the dependency field lists the transitive dependency files present in
# the bundle.  crates/opnrs-services/src/packages.rs reads this format.
#
# The script works with OpenBSD 8.0 sh/ksh, awk, tar and curl or ftp.  curl is
# preferred when available; otherwise ftp is used.

set -eu

OPENBSD_VERSION=8.0
OPENBSD_ARCH=amd64

MIRROR=${OPENBSD_MIRROR:-https://cdn.openbsd.org/pub/OpenBSD}
OUT=${OPNRS_PACKAGE_OUT:-./packages-bundle}
CACHE=${OPNRS_PACKAGE_CACHE:-}
PACKAGES=${OPENBSD_PACKAGES:-squid suricata openvpn}
ALLOW_MISSING=0

usage() {
	cat <<EOF
Usage: sh bundle-packages.sh [options]

Options:
  --mirror URL           OpenBSD mirror base URL (default: $MIRROR)
                         Packages come from <URL>/$OPENBSD_VERSION/packages/$OPENBSD_ARCH
                         (env: OPENBSD_MIRROR)
  --out DIR              Output bundle directory, must be writable
                         (default: ./packages-bundle)
  --cache DIR            Package download cache (default: private mktemp cache directory under TMPDIR)
  --packages "LIST"      Space-separated package stems to bundle
                         (default: "squid suricata openvpn")
  --allow-missing        Warn and skip packages or dependencies that cannot be
                         found or downloaded instead of exiting non-zero
  -h, --help             Show this help

Output:
  DIR/<file>.tgz         Package archives copied from the cache
  DIR/manifest.txt       name<TAB>file<TAB>dependency-files lines

The script resolves versioned filenames from the mirror index.txt, reads
@depend entries from each package +CONTENTS, follows dependencies recursively
and ignores @wantlib base library entries.  Downloads are written atomically to
<file>.part files, verified as readable gzip tar archives and moved into the cache.
EOF
}

die() {
	echo "bundle-packages.sh: error: $*" >&2
	exit 1
}

warn() {
	echo "bundle-packages.sh: warning: $*" >&2
}

log() {
	echo "==> $*"
}

valid_stem() {
	case "$1" in
	''|-*|*[!A-Za-z0-9._+-]*) return 1 ;;
	esac
	return 0
}

valid_filename() {
	case "$1" in
	''|*/*|*..*) return 1 ;;
	esac
	return 0
}

while [ $# -gt 0 ]; do
	case "$1" in
	--mirror) MIRROR=${2:?missing value for --mirror}; shift 2 ;;
	--out) OUT=${2:?missing value for --out}; shift 2 ;;
	--cache) CACHE=${2:?missing value for --cache}; shift 2 ;;
	--packages) PACKAGES=${2:?missing value for --packages}; shift 2 ;;
	--allow-missing) ALLOW_MISSING=1; shift ;;
	-h|--help) usage; exit 0 ;;
	*) die "unknown option: $1 (try --help)" ;;
	esac
done

case "$OUT" in
/*) ;;
*) OUT="$(pwd)/$OUT" ;;
esac
[ "$OUT" != "/" ] || die "refusing to use / as the output directory"

for tool in awk tar gzip sed tr grep mktemp; do
	command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done
AUTO_CACHE=0
if [ -z "$CACHE" ]; then
	CACHE=$(mktemp -d "${TMPDIR:-/tmp}/opnrs-pkg-cache.XXXXXX") \
		|| die "cannot create private cache directory"
	AUTO_CACHE=1
fi
case "$CACHE" in
/*) ;;
*) CACHE="$(pwd)/$CACHE" ;;
esac
if command -v curl >/dev/null 2>&1; then
	FETCH=curl
elif command -v ftp >/dev/null 2>&1; then
	FETCH=ftp
else
	die "curl or ftp is required to download packages"
fi

MIRROR=${MIRROR%/}
[ -n "$MIRROR" ] || die "empty mirror URL"
PKG_BASE="$MIRROR/$OPENBSD_VERSION/packages/$OPENBSD_ARCH"
INDEX_URL="$PKG_BASE/index.txt"
INDEX_TXT="$CACHE/index.txt"

mkdir -p "$CACHE" || die "cannot create cache directory: $CACHE"
mkdir -p "$OUT" || die "cannot create output directory: $OUT"
rm -f "$OUT"/*.tgz "$OUT"/*.part "$OUT/manifest.txt" 2>/dev/null || true

WORK=$(mktemp -d "${TMPDIR:-/tmp}/opnrs-pkg-bundle.XXXXXX") \
	|| die "cannot create temporary directory"
trap 'rm -rf "$WORK"; [ "$AUTO_CACHE" = 0 ] || rm -rf "$CACHE"' 0 1 2 3 15

fetch_to_part() {
	_url=$1
	_part=$2
	rm -f "$_part"
	if [ "$FETCH" = curl ]; then
		curl -fsSL --retry 3 -o "$_part" "$_url" || { rm -f "$_part"; return 1; }
	else
		ftp -o "$_part" "$_url" || { rm -f "$_part"; return 1; }
	fi
	[ -f "$_part" ] || return 1
	return 0
}

resolve_stem() {
	awk -v stem="$1" '
		{
			name = $0
			if (substr(name, 1, length(stem) + 1) == stem "-" &&
			    substr(name, length(stem) + 2, 1) ~ /^[0-9]$/) {
				print name
				found = 1
				exit
			}
		}
		END { if (!found) exit 1 }
	' "$WORK/index.names"
}

resolve_exact() {
	_base=$1
	[ -n "$_base" ] || return 1
	awk -v base="$_base" '
		$0 == base ".tgz" || index($0, base ".tgz") == 1 {
			print
			found = 1
			exit
		}
		END { if (!found) exit 1 }
	' "$WORK/index.names"
}

enqueue_entry() {
	_stem=$1
	_pref=${2-}
	_key="$_stem	$_pref"
	if grep -Fxq "$_key" "$WORK/seen_entries"; then
		return 0
	fi
	printf '%s\n' "$_key" >> "$WORK/seen_entries"
	printf '%s\n' "$_stem	$_pref" >> "$WORK/queue"
}

: > "$WORK/seen_entries"
: > "$WORK/queue"
: > "$WORK/packages.tsv"
: > "$WORK/edges.tsv"

log "fetching package index: $INDEX_URL"
fetch_to_part "$INDEX_URL" "$INDEX_TXT.part" || {
	rm -f "$INDEX_TXT.part"
	die "failed to fetch package index: $INDEX_URL"
}
if [ ! -s "$INDEX_TXT.part" ]; then
	rm -f "$INDEX_TXT.part"
	die "package index is empty: $INDEX_URL"
fi
tr -d '\r' < "$INDEX_TXT.part" > "$WORK/index.clean"
awk '$1 ~ /^-/ {
	name = $NF
	sub(/^\.\//, "", name)
	if (name != "") print name
}' "$WORK/index.clean" > "$WORK/index.names"
if [ ! -s "$WORK/index.names" ]; then
	rm -f "$INDEX_TXT.part"
	die "package index lists no package files: $INDEX_URL"
fi
mv "$INDEX_TXT.part" "$INDEX_TXT"

PACKAGES=$(printf '%s' "$PACKAGES" | tr ',' ' ')
set -f
for _req in $PACKAGES; do
	valid_stem "$_req" || die "invalid package name: $_req"
	enqueue_entry "$_req" ""
done
set +f
if [ ! -s "$WORK/queue" ]; then
	die "no packages requested"
fi

while [ -s "$WORK/queue" ]; do
	entry=$(sed -n '1p' "$WORK/queue")
	sed '1d' "$WORK/queue" > "$WORK/queue.next"
	mv "$WORK/queue.next" "$WORK/queue"
	stem=${entry%%"	"*}
	pref=${entry#*"	"}
	[ "$pref" != "$entry" ] || pref=""

	filename=""
	if [ -n "$pref" ]; then
		filename=$(resolve_exact "$pref" 2>/dev/null || true)
	fi
	if [ -z "$filename" ]; then
		filename=$(resolve_stem "$stem" 2>/dev/null || true)
	fi
	if [ -z "$filename" ]; then
		if [ "$ALLOW_MISSING" -eq 1 ]; then
			warn "package not found in index: $stem"
			continue
		fi
		die "package not found in index: $stem"
	fi
	valid_filename "$filename" || die "invalid package filename in index for $stem: $filename"

	tgz="$CACHE/$filename"
	if [ -f "$tgz" ] && tar -tzf "$tgz" >/dev/null 2>&1; then
		:
	else
		rm -f "$tgz"
		log "fetching $filename"
		if ! fetch_to_part "$PKG_BASE/$filename" "$tgz.part"; then
			rm -f "$tgz.part"
			if [ "$ALLOW_MISSING" -eq 1 ]; then
				warn "failed to fetch $filename; skipping $stem"
				continue
			fi
			die "failed to fetch $PKG_BASE/$filename"
		fi
		if ! tar -tzf "$tgz.part" >/dev/null 2>&1; then
			rm -f "$tgz.part"
			if [ "$ALLOW_MISSING" -eq 1 ]; then
				warn "downloaded file is not a readable gzip tar archive: $filename; skipping $stem"
				continue
			fi
			die "downloaded file is not a readable gzip tar archive: $filename"
		fi
		mv "$tgz.part" "$tgz" || {
			rm -f "$tgz.part"
			die "cannot store downloaded package in cache: $tgz"
		}
	fi

	if ! tar -xOzf "$tgz" +CONTENTS > "$WORK/contents" 2>/dev/null; then
		if [ "$ALLOW_MISSING" -eq 1 ]; then
			warn "package archive has no readable +CONTENTS: $filename; skipping $stem"
			continue
		fi
		die "package archive has no readable +CONTENTS: $filename"
	fi
	printf '%s\t%s\n' "$stem" "$filename" >> "$WORK/packages.tsv"

	awk '
		/^@depend[[:space:]]/ {
			line = $0
			sub(/^@depend[[:space:]]+/, "", line)
			sub(/[[:space:]]+$/, "", line)
			sub(/[[:space:]].*$/, "", line)
			n = split(line, f, ":")
			pattern = (n >= 2 ? f[2] : f[1])
			pref = (n >= 3 ? f[n] : "")
			si = 0
			for (i = 1; i <= length(pattern); i++)
				if (substr(pattern, i, 1) == "/") si = i
			if (si > 0) pattern = substr(pattern, si + 1)
			pi = index(pattern, "%")
			if (pi > 0) pattern = substr(pattern, 1, pi - 1)
			stem = pattern
			for (i = 2; i <= length(pattern); i++) {
				if (substr(pattern, i, 1) == "-") {
					c = substr(pattern, i + 1, 1)
					if (c ~ /^[0-9]$/ || c == "*" || c == "?" || c == "[" || c == ">" || c == "<" || c == "=") {
						stem = substr(pattern, 1, i - 1)
						break
					}
				}
			}
			# Only use the third field as an exact filename hint when it is
			# a versioned package name (stem-version), not a full pkgpath.
			if (pref ~ /\//) pref = ""
			if (stem != "") print stem "\t" pref
		}
	' "$WORK/contents" > "$WORK/depstems"

	while IFS='	' read -r depstem deppref; do
		[ -n "$depstem" ] || continue
		if ! valid_stem "$depstem"; then
			if [ "$ALLOW_MISSING" -eq 1 ]; then
				warn "ignoring unrecognized dependency name '$depstem' in $filename"
				continue
			fi
			die "unrecognized dependency name '$depstem' in $filename"
		fi
		depfile=""
		if [ -n "${deppref:-}" ]; then
			depfile=$(resolve_exact "$deppref" 2>/dev/null || true)
		fi
		if [ -z "$depfile" ]; then
			depfile=$(resolve_stem "$depstem" 2>/dev/null || true)
		fi
		if [ -n "$depfile" ]; then
			valid_filename "$depfile" || die "invalid dependency filename in index for $depstem: $depfile"
			printf '%s\t%s\n' "$filename" "$depfile" >> "$WORK/edges.tsv"
			enqueue_entry "$depstem" "${deppref:-}"
		else
			if [ "$ALLOW_MISSING" -eq 1 ]; then
				warn "dependency not found in index: $depstem (needed by $filename)"
			else
				die "dependency not found in index: $depstem (needed by $filename)"
			fi
		fi
	done < "$WORK/depstems"
done

TAB=$(printf '\t')
while IFS= read -r line; do
	[ -n "$line" ] || continue
	rest=${line#*"$TAB"}
	filename=${rest%%"$TAB"*}
	valid_filename "$filename" || die "invalid package filename in bundle list: $filename"
	cp "$CACHE/$filename" "$OUT/$filename.part" || die "cannot copy $filename to $OUT"
	chmod 0644 "$OUT/$filename.part"
	mv "$OUT/$filename.part" "$OUT/$filename"
done < "$WORK/packages.tsv"

awk -F '\t' '
	NR == FNR {
		if (NF >= 2 && $1 != "" && $2 != "") {
			n++
			order[n] = $1
			files[n] = $2
			present[$2] = 1
		}
		next
	}
	{
		if (NF >= 2 && $1 != "" && $2 != "" && $1 != $2 && ($1 in present) && ($2 in present)) {
			key = $1 SUBSEP $2
			if (!(key in edge)) {
				edge[key] = 1
				deps[$1] = (deps[$1] == "" ? $2 : deps[$1] "," $2)
			}
		}
	}
	END {
		for (k = 1; k <= n; k++) {
			file = files[k]
			delete seen
			delete queue
			qh = 1
			qt = 1
			queue[qt++] = file
			seen[file] = 1
			out = ""
			while (qh < qt) {
				cur = queue[qh++]
				if (deps[cur] == "") continue
				nd = split(deps[cur], arr, ",")
				for (j = 1; j <= nd; j++) {
					d = arr[j]
					if (d != "" && !(d in seen)) {
						seen[d] = 1
						queue[qt++] = d
						out = (out == "" ? d : out "," d)
					}
				}
			}
			printf "%s\t%s\t%s\n", order[k], file, out
		}
	}
' "$WORK/packages.tsv" "$WORK/edges.tsv" > "$WORK/manifest.body"

{
	echo "# OPNrs offline package bundle for OpenBSD $OPENBSD_VERSION/$OPENBSD_ARCH"
	echo "# name<TAB>file<TAB>dependency-files"
	cat "$WORK/manifest.body"
} > "$OUT/manifest.txt.part"
chmod 0644 "$OUT/manifest.txt.part"
mv "$OUT/manifest.txt.part" "$OUT/manifest.txt"

count=$(wc -l < "$WORK/packages.tsv" | tr -d '[:space:]')
log "bundled $count package file(s) into $OUT"
log "manifest written: $OUT/manifest.txt"
