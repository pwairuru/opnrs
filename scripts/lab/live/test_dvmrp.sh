#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="dvmrpd"
apply_fixture dvmrp.toml
assert_running dvmrpd
assert_eq "$(sysctl -n net.inet.ip.mforwarding)" "1" "multicast forwarding enabled for dvmrpd"
out=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    out=$(dvmrpctl show interfaces 2>&1 || true)
    printf '%s' "$out" | grep -qF -- 'em0' && break
    sleep 0.25
done
assert_contains "$out" 'em0' "dvmrpctl shows em0 interface"
pass "dvmrpd live apply/control test complete"
