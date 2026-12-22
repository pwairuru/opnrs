#!/bin/sh
# Live full ldpd.conf coverage: MD5 signatures, hello timers, neighbor block
# and VPLS pseudowire.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="ldpd"
CLEANUP_IFACES="$CLEANUP_IFACES mpw0"
create_vether vether0
# ldpd config validation runs before apply reloads; create the pseudowire
# interface up front so `ldpd -n -f` can resolve the configured mpw0.
ifconfig mpw0 create 2>/dev/null || true
apply_fixture ldp_advanced.toml
conf=$(cat /etc/opnrs/ldpd.conf)
assert_contains "$conf" 'ds-cisco-interop yes' "ldpd.conf ds-cisco-interop rendered"
assert_contains "$conf" 'fib-update yes' "ldpd.conf fib-update rendered"
assert_contains "$conf" 'tcp md5sig password' "ldpd.conf global tcp md5sig rendered"
assert_contains "$conf" 'link-hello-holdtime 9' "ldpd.conf interface holdtime rendered"
assert_contains "$conf" 'link-hello-interval 3' "ldpd.conf interface interval rendered"
assert_contains "$conf" 'targeted-hello-holdtime 90' "ldpd.conf targeted neighbor holdtime rendered"
assert_contains "$conf" 'explicit-null yes' "ldpd.conf explicit-null rendered"
assert_contains "$conf" 'transport-address 10.250.0.1' "ldpd.conf transport address rendered"
assert_contains "$conf" 'neighbor 192.0.2.2 {' "ldpd.conf neighbor block rendered"
assert_contains "$conf" 'gtsm-hops 2' "ldpd.conf neighbor gtsm-hops rendered"
assert_contains "$conf" 'l2vpn CUST_A type vpls {' "ldpd.conf l2vpn block rendered"
assert_contains "$conf" 'pseudowire mpw0 {' "ldpd.conf pseudowire rendered"
assert_contains "$conf" 'pw-id 100' "ldpd.conf pw-id rendered"
assert_contains "$conf" 'pw-type ethernet-tagged' "ldpd.conf pw-type rendered"
assert_running ldpd
out=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    out=$(ldpctl show interfaces 2>&1 || true)
    printf '%s' "$out" | grep -qF -- 'vether0' && break
    sleep 0.25
done
assert_contains "$out" 'vether0' "ldpctl shows vether0 interface with full config"
pass "ldpd advanced config live test complete"
