#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="ifstated"
create_vether vether0
ifconfig vether0 inet 10.250.0.1/24
apply_fixture ifstated.toml
assert_running ifstated
assert_contains "$(cat /etc/opnrs/ifstated.conf)" 'state "up" {' "ifstated.conf generated state machine"
pass "ifstated live apply/start test complete"
