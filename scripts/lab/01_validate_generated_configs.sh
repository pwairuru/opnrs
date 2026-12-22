#!/bin/sh
# Validate an OPNrs-rendered etc/ tree with real OpenBSD 8.0 tools.
# Usage: doas sh 01_validate_generated_configs.sh /path/to/render-check/etc
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$here/lib.sh"
need_root
R="${1:-/tmp/opnrs-render-check/etc}"
[ -f "$R/pf.conf" ] || fail "missing $R/pf.conf"
rc=0

# pf.conf loads anchors from /etc/opnrs/pf; stage anchors temporarily and restore on exit.
bk="$LAB_DIR/etc-opnrs-pf.bak"
if [ -d /etc/opnrs/pf ]; then rm -rf "$bk"; cp -Rp /etc/opnrs/pf "$bk"; fi
cleanup() {
	rm -rf /etc/opnrs/pf
	if [ -d "$bk" ]; then mv "$bk" /etc/opnrs/pf; fi
	rmdir /etc/opnrs 2>/dev/null || true
}
trap cleanup EXIT INT TERM
mkdir -p /etc/opnrs/pf
if [ -d "$R/opnrs/pf" ]; then cp "$R"/opnrs/pf/*.anchor /etc/opnrs/pf/; fi

if pfctl -nf "$R/pf.conf"; then pass "pfctl -nf pf.conf"; else fail "pfctl -nf pf.conf"; fi
if [ -f "$R/opnrs/dhcpd.conf" ]; then
	if dhcpd -n -c "$R/opnrs/dhcpd.conf"; then pass "dhcpd -n"; else rc=1; fail "dhcpd -n"; fi
fi
if [ -f "$R/opnrs/unbound.conf" ]; then
	anchor=$(unbound-checkconf -o auto-trust-anchor-file "$R/opnrs/unbound.conf" 2>/dev/null || true)
	if [ -n "${anchor:-}" ] && [ ! -f "$anchor" ]; then
		unbound-anchor -a "$anchor" >/dev/null 2>&1 || true
	fi
	if unbound-checkconf "$R/opnrs/unbound.conf"; then pass "unbound-checkconf"; else rc=1; fail "unbound-checkconf"; fi
fi
if [ -f "$R/opnrs/rad.conf" ]; then
	if rad -n -f "$R/opnrs/rad.conf"; then pass "rad -n"; else rc=1; fail "rad -n"; fi
fi
if [ -f "$R/opnrs/ntpd.conf" ]; then
	if ntpd -n -f "$R/opnrs/ntpd.conf"; then pass "ntpd -n"; else rc=1; fail "ntpd -n"; fi
fi
if [ -f "$R/opnrs/bgpd.conf" ]; then
	if bgpd -n -f "$R/opnrs/bgpd.conf"; then pass "bgpd -n"; else rc=1; fail "bgpd -n"; fi
fi
if [ -f "$R/opnrs/ospfd.conf" ]; then
	if ospfd -n -f "$R/opnrs/ospfd.conf"; then pass "ospfd -n"; else rc=1; fail "ospfd -n"; fi
fi

# cleanup trap restores anchors; do it now so the PASS line reflects a clean exit.
cleanup
trap - EXIT INT TERM
[ "$rc" -eq 0 ] && pass "all generated configs accepted by OpenBSD tools"
exit "$rc"
