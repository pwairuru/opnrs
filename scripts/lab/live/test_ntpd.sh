#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="ntpd"
apply_fixture ntpd.toml
assert_running ntpd
assert_contains "$(cat /etc/opnrs/ntpd.conf)" 'servers 0.pool.ntp.org' "ntpd.conf generated"
pass "ntpd live apply/start test complete"
