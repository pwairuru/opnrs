#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="npppd"
apply_fixture npppd.toml
assert_running npppd
assert_eq "$(sysctl -n net.pipex.enable)" "1" "pipex enabled for npppd"
mode=$(stat -f '%Lp' /etc/npppd/opnrs-users)
assert_eq "$mode" "600" "npppd users file is private 0600"
assert_contains "$(cat /etc/npppd/opnrs.conf)" 'tunnel L2TP protocol l2tp' "npppd.conf generated"
ok=0
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if npppctl session all >/dev/null 2>&1; then ok=1; break; fi
    sleep 0.25
done
[ "$ok" = 1 ] && pass "npppctl control socket responds" || fail "npppctl failed"
pass "npppd live apply/control test complete (tunnel session needs peer VM)"
