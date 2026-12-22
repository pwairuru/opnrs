#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="iked"
apply_fixture iked.toml
assert_running iked
mode=$(stat -f '%Lp' /etc/opnrs/iked.conf)
assert_eq "$mode" "600" "iked.conf is private 0600"
assert_contains "$(cat /etc/opnrs/iked.conf)" 'ikev2 "live-v2" active esp' "iked.conf generated"
pass "iked live apply/start test complete (real SA needs peer VM)"
