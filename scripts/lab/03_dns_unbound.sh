#!/bin/sh
# Exercise the OPNrs-rendered Unbound config on real OpenBSD unbound(8).
# Usage: doas sh 03_dns_unbound.sh /path/to/render-check/etc/opnrs/unbound.conf
# Rewrites interface to 127.0.0.1 and port to 15353 in a private copy (never touches system config).
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$here/lib.sh"
need_root
need_cmd unbound
need_cmd dig
SRC="${1:-/tmp/opnrs-render-check/etc/opnrs/unbound.conf}"
[ -f "$SRC" ] || fail "missing $SRC"
D="$LAB_DIR/dns"
mkdir -p "$D"
CONF="$D/unbound.conf"

# Drop all interface lines, listen on loopback high port, disable chroot.
awk '
  /^[[:space:]]*interface:/ { next }
  /^[[:space:]]*port:/ { next }
  /^[[:space:]]*chroot:/ { next }
  /^server:[[:space:]]*$/ {
    print
    print "    interface: 127.0.0.1"
    print "    port: 15353"
    print "    chroot: \"\""
    next
  }
  { print }
' "$SRC" > "$CONF"

anchor=$(unbound-checkconf -o auto-trust-anchor-file "$CONF" 2>/dev/null || true)
if [ -n "${anchor:-}" ] && [ ! -f "$anchor" ]; then
	unbound-anchor -a "$anchor" >/dev/null 2>&1 || true
fi
unbound-checkconf "$CONF" || fail "unbound-checkconf rejected modified config"

unbound -d -c "$CONF" >"$LOG_DIR/unbound.log" 2>&1 &
UPID=$!
trap 'kill "$UPID" 2>/dev/null || true; wait "$UPID" 2>/dev/null || true' EXIT INT TERM
if ! wait_port 127.0.0.1 15353 15; then
	cat "$LOG_DIR/unbound.log" >&2
	fail "unbound did not listen on 127.0.0.1:15353"
fi

ans=$(dig @127.0.0.1 -p 15353 +short +time=3 +tries=1 nas.home.arpa A | tr -d '\r')
[ "$ans" = "192.168.1.20" ] || fail "local-data answer mismatch: '$ans'"
pass "unbound answered local-data nas.home.arpa => $ans"

# Static local zone: a non-existent name must return NXDOMAIN (status 3).
st=$(dig @127.0.0.1 -p 15353 +time=3 +tries=1 missing.home.arpa A | awk -F'[ ,]+' '/status:/{for(i=1;i<=NF;i++) if($i=="status:") print $(i+1); exit}')
[ "$st" = "NXDOMAIN" ] || fail "local-zone static did not return NXDOMAIN (status: $st)"
pass "unbound static local-zone returned NXDOMAIN for missing.home.arpa"

# PTR record generated from local-data-ptr.
ptr=$(dig @127.0.0.1 -p 15353 +short +time=3 +tries=1 -x 192.168.1.20 | tr -d '\r')
[ "$ptr" = "nas.home.arpa." ] || fail "PTR mismatch: '$ptr'"
pass "unbound reverse lookup 192.168.1.20 => $ptr"

# Optional upstream resolution (only if the lab has outbound 853/53 access).
if dig @127.0.0.1 -p 15353 +short +time=3 +tries=1 example.com A | grep -qE '^[0-9]+\.'; then
	pass "upstream forwarding via 9.9.9.9@853 resolved example.com"
else
	log "note: upstream 9.9.9.9@853 unreachable from lab; local-zone tests passed"
fi
kill "$UPID" 2>/dev/null || true
wait "$UPID" 2>/dev/null || true
trap - EXIT INT TERM
pass "unbound lab test complete"
