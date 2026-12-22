#!/bin/sh
# Live virtual IP alias, PPPoE and GIF/VXLAN tunnel configuration.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_IFACES="pppoe0 gif0 vxlan0"
create_vether vether0
apply_fixture wan_types.toml
alias_out=$(ifconfig vether0 2>&1)
assert_contains "$alias_out" '10.250.0.5' "IP alias present on vether0"
assert_contains "$(cat /etc/hostname.vether0)" 'inet alias 10.250.0.5' "hostname.if contains alias line"
pppoe=$(ifconfig pppoe0 2>&1 || true)
assert_contains "$pppoe" 'pppoe0:' "pppoe0 interface exists"
assert_contains "$pppoe" 'dev: em0' "pppoe0 attached to em0"
gif=$(ifconfig gif0 2>&1 || true)
assert_contains "$gif" 'gif0:' "gif0 tunnel interface exists"
vx=$(ifconfig vxlan0 2>&1 || true)
assert_contains "$vx" 'vxlan0:' "vxlan0 tunnel interface exists"
assert_contains "$vx" 'vnetid 42' "vxlan0 has vnetid 42"
[ -f /etc/hostname.pppoe0 ] && [ -f /etc/hostname.gif0 ] && [ -f /etc/hostname.vxlan0 ] && pass "tunnel/PPPoE hostname files written" || fail "hostname files missing"
mode=$(stat -f %Lp /etc/hostname.pppoe0 2>/dev/null || echo "")
assert_eq "$mode" "600" "hostname.pppoe0 mode 0600 (contains auth key)"
pass "WAN/virtual interface live test complete"
