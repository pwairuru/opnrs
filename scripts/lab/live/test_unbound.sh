#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="unbound"
apply_fixture unbound.toml
assert_running unbound
for i in 1 2 3 4 5 6 7 8 9 10; do
    ans=$(dig @127.0.0.1 -p 15353 +short +time=2 +tries=1 livehost.home.arpa A 2>/dev/null | tr -d '\r')
    [ "$ans" = "10.250.0.1" ] && break
    sleep 0.5
done
assert_eq "$ans" "10.250.0.1" "unbound answered live local override"
pass "unbound live apply/query test complete"
