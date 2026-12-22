#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="iked sasyncd"
CLEANUP_IFACES="carp0"
ifconfig carp0 destroy >/dev/null 2>&1 || true
ifconfig carp0 create up 2>/dev/null || true
if ! ifconfig carp0 >/dev/null 2>&1; then
    # Carp needs a parent device; create a disposable vether for it.
    create_vether vether0
    ifconfig carp0 create carpdev vether0 vhid 200 pass livepass up 2>/dev/null || true
fi
apply_fixture sasyncd.toml
assert_running sasyncd
assert_running iked
mode=$(stat -f '%Lp' /etc/opnrs/sasyncd.conf)
assert_eq "$mode" "600" "sasyncd.conf is private 0600"
assert_contains "$(cat /etc/opnrs/sasyncd.conf)" 'control iked' "sasyncd.conf targets iked control"
pass "sasyncd live apply/start test complete"
