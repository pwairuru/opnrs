#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="mrouted"
create_vether vether0
create_vether vether1
ifconfig vether0 inet 10.250.0.1/24
ifconfig vether1 inet 10.251.0.1/24
apply_fixture mrouted.toml
assert_running mrouted
assert_eq "$(sysctl -n net.inet.ip.mforwarding)" "1" "multicast forwarding enabled for mrouted"
assert_contains "$(cat /etc/opnrs/mrouted.conf)" 'phyint vether0' "mrouted.conf generated"
assert_contains "$(cat /etc/opnrs/mrouted.conf)" 'phyint vether1' "mrouted.conf second interface"
pass "mrouted live apply/start test complete"
