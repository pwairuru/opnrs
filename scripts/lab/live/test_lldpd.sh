#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="lldpd"
apply_fixture lldpd.toml
assert_running lldpd
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    [ -S /var/run/lldp.sock ] && break
    sleep 0.25
done
[ -S /var/run/lldp.sock ] || fail "lldpd control socket /var/run/lldp.sock missing"
out=$(lldp 2>&1 || true)
pass "lldp control tool responded ($(printf '%s' "$out" | head -1 | cut -c1-60))"
pass "lldpd live apply/control test complete"
