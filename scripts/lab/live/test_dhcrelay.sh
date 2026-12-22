#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="dhcrelay dhcrelay6"
# Interfaces are created here; addresses come from the fixture's network section.
create_vether vether0
create_vether vether1
apply_fixture dhcrelay.toml
assert_running dhcrelay
assert_running dhcrelay6
assert_contains "$(cat /etc/rc.conf.local)" 'dhcrelay_flags="-o -C live-circuit -i vether0 10.251.0.1"' "dhcrelay flags in rc.conf.local"
assert_contains "$(cat /etc/rc.conf.local)" 'dhcrelay6_flags="-R live-remote6 -i vether1 fd10:250::2%vether0"' "dhcrelay6 flags in rc.conf.local"
pass "DHCPv4/DHCPv6 relay daemons live apply/start test complete (relayed exchange needs peer VM)"
