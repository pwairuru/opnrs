#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="inetd"
apply_fixture inetd.toml
assert_running inetd
out=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    out=$(printf '' | nc -w 3 127.0.0.1 13 2>/dev/null || true)
    [ -n "$out" ] && break
    sleep 0.25
done
[ -n "$out" ] || fail "inetd daytime service returned no data on 127.0.0.1:13"
pass "inetd internal daytime service answered: $(printf '%s' "$out" | head -1 | cut -c1-40)"
pass "inetd live apply/functional test complete"
