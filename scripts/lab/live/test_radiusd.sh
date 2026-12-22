#!/bin/sh
# Live OpenBSD radiusd(8) configuration apply, listener and secret permission test.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="radiusd"
need_cmd radiusd
apply_fixture radiusd.toml
assert_running radiusd
conf=$(cat /etc/opnrs/radiusd.conf)
assert_contains "$conf" 'listen on 127.0.0.1 port 18120' "radiusd.conf authentication listener rendered"
assert_contains "$conf" 'listen on 127.0.0.1 accounting port 18121' "radiusd.conf accounting listener rendered"
assert_contains "$conf" 'client 127.0.0.1/32 {' "radiusd.conf client block rendered"
assert_contains "$conf" 'module bsdauth' "radiusd.conf bsdauth module rendered"
assert_contains "$conf" 'module standard' "radiusd.conf standard module rendered"
assert_contains "$conf" 'authenticate * by bsdauth' "radiusd.conf authenticate rule rendered"
assert_contains "$conf" 'account * to standard' "radiusd.conf accounting rule rendered"
mode=$(stat -f %Lp /etc/opnrs/radiusd.conf 2>/dev/null || echo "")
assert_eq "$mode" "600" "radiusd.conf mode 0600 (shared secrets not world-readable)"
assert_contains "$(cat /etc/rc.conf.local)" 'radiusd_flags="-f /etc/opnrs/radiusd.conf"' "radiusd flags in rc.conf.local"
# radiusd listens on UDP; wait for both configured ports in sockstat/netstat.
listeners=""
found=0
i=1
while [ "$i" -le 40 ]; do
    listeners=$(sockstat -4 -l 2>/dev/null || true)
    if printf '%s\n' "$listeners" | grep -q '18120' \
        && printf '%s\n' "$listeners" | grep -q '18121'; then
        found=1
        break
    fi
    sleep 0.25
    i=$((i + 1))
done
if [ "$found" = 1 ]; then
    assert_contains "$listeners" 'radiusd' "sockstat shows radiusd process"
    assert_contains "$listeners" '18120' "radiusd UDP port 18120 listening"
    assert_contains "$listeners" '18121' "radiusd UDP port 18121 listening"
else
    udp=$(netstat -an -p udp 2>/dev/null || true)
    if printf '%s\n' "$udp" | grep -q '\.18120'; then
        pass "radiusd UDP port 18120 listening (netstat)"
    else
        fail "radiusd is not listening on UDP port 18120"
    fi
    if printf '%s\n' "$udp" | grep -q '\.18121'; then
        pass "radiusd UDP port 18121 listening (netstat)"
    else
        fail "radiusd is not listening on UDP port 18121"
    fi
fi
pass "radiusd live apply/start/secret permission test complete"
