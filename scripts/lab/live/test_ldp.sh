#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="ldpd"
create_vether vether0
ifconfig vether0 inet 10.250.0.1/24
ifconfig vether0 inet6 fd10:250::1/64
apply_fixture ldp.toml
assert_running ldpd
out=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    out=$(ldpctl show interfaces 2>&1 || true)
    printf '%s' "$out" | grep -qF -- 'vether0' && break
    sleep 0.25
done
assert_contains "$out" 'vether0' "ldpctl shows vether0 interface"
pass "ldpd dual-stack live apply/control test complete"
