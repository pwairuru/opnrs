#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_IFACES="wg0"
ifconfig wg0 destroy >/dev/null 2>&1 || true
apply_fixture wireguard.toml
out=$(ifconfig wg0 2>&1)
assert_contains "$out" 'wgpeer' "wireguard live interface has configured peer"
assert_contains "$out" 'wgport 51820' "wireguard live interface listen port applied"
assert_contains "$out" 'inet 10.200.0.1' "wireguard live interface address applied"
pass "wireguard live apply/ifconfig test complete"
