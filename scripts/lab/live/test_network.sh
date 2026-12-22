#!/bin/sh
# Network hostname.if rendering/apply verification on a disposable vether.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
create_vether vether0
apply_fixture rad.toml
[ -f /etc/hostname.vether0 ] || fail "hostname.vether0 was not written by apply"
assert_contains "$(cat /etc/hostname.vether0)" 'inet 10.250.0.1 255.255.255.0' "hostname.vether0 IPv4 static rendered"
assert_contains "$(cat /etc/hostname.vether0)" 'inet6 fd10:250::1/64' "hostname.vether0 IPv6 static rendered"
pass "network hostname.if apply test complete"
