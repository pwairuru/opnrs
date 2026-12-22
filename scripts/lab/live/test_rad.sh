#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="rad"
create_vether vether0
ifconfig vether0 inet 10.250.0.1/24
ifconfig vether0 inet6 fd10:250::1/64
apply_fixture rad.toml
assert_running rad
assert_contains "$(cat /etc/opnrs/rad.conf)" 'autonomous address-configuration yes' "rad.conf generated"
pass "rad live apply/start test complete (SLAAC client needs peer VM, see docs/MULTI_VM_LAB.md)"
