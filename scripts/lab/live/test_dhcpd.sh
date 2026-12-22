#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="dhcpd"
create_vether vether0
ifconfig vether0 inet 10.250.0.1/24 up
apply_fixture dhcpd.toml
assert_running dhcpd
[ -f /etc/opnrs/dhcpd.conf ] || fail "dhcpd.conf missing"
assert_contains "$(cat /etc/opnrs/dhcpd.conf)" 'subnet 10.250.0.0 netmask 255.255.255.0' "dhcpd.conf generated for vether0 subnet"
pgrep -x dhcpd >/dev/null 2>&1 && pass "dhcpd process running with generated config" || fail "dhcpd process not running"
pass "dhcpd live apply/start test complete (DHCP lease needs peer VM, see docs/MULTI_VM_LAB.md)"
