#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="isakmpd"
apply_fixture isakmpd.toml
assert_running isakmpd
mode=$(stat -f '%Lp' /etc/isakmpd/isakmpd.conf)
assert_eq "$mode" "600" "isakmpd.conf is private 0600"
assert_contains "$(cat /etc/isakmpd/isakmpd.conf)" 'ISAKMP-peer-live-v1' "isakmpd.conf generated"
pass "isakmpd live apply/start test complete (real SA needs peer VM)"
