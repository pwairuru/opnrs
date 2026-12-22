#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="ripd route6d"
create_vether vether0
ifconfig vether0 inet 10.250.0.1/24
ifconfig vether0 inet6 fd10:250::1/64
apply_fixture rip.toml
assert_running ripd
out=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    out=$(ripctl show interfaces 2>&1 || true)
    printf '%s' "$out" | grep -qF -- 'vether0' && break
    sleep 0.25
done
assert_contains "$out" 'vether0' "ripctl shows vether0 interface"
assert_running route6d
sleep 0.5
assert_running route6d
assert_contains "$(cat /etc/rc.conf.local)" 'route6d_flags="-N vether0 -s -u"' "route6d ServiceSpec flags applied"
pass "RIP/RIPng live apply/control test complete"
