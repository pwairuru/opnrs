#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="ospfd ospf6d"
create_vether vether0
ifconfig vether0 inet 10.250.0.1/24
ifconfig vether0 inet6 fd10:250::1/64
apply_fixture ospf.toml
assert_running ospfd
assert_running ospf6d
out4=""
out6=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    out4=$(ospfctl show interfaces 2>&1 || true)
    out6=$(ospf6ctl show interfaces 2>&1 || true)
    if printf '%s' "$out4" | grep -qF -- 'vether0' && printf '%s' "$out6" | grep -qF -- 'vether0'; then
        break
    fi
    sleep 0.25
done
assert_contains "$out4" 'vether0' "ospfctl shows vether0 interface"
assert_contains "$out6" 'vether0' "ospf6ctl shows vether0 interface"
[ -f /etc/opnrs/ospfd.conf ] && [ -f /etc/opnrs/ospf6d.conf ] || fail "OSPF dual-stack config files missing"
pass "OSPFv2/v3 unified live apply/control test complete"
