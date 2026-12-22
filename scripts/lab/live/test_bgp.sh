#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="bgpd"
apply_fixture bgp.toml
assert_running bgpd
sleep 1
out=$(bgpctl show neighbor 2>&1)
assert_contains "$out" '10.250.0.2' "bgpctl shows configured IPv4 neighbor"
assert_contains "$out" 'fd10:250::2' "bgpctl shows configured IPv6 neighbor"
assert_contains "$(cat /etc/opnrs/bgpd.conf)" 'network prefix-set opnrs_networks' "bgpd.conf announces prefix-set"
assert_contains "$(cat /etc/opnrs/bgpd.conf)" '10.250.0.0/24' "bgpd.conf generated v4 network"
assert_contains "$(cat /etc/opnrs/bgpd.conf)" 'fd10:250::/64' "bgpd.conf generated v6 network"
pass "bgpd live apply/control test complete (real BGP session needs peer VM)"
