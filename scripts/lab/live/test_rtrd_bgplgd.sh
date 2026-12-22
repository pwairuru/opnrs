#!/bin/sh
# Live OpenBSD rtrd(8) and bgplgd(8) configuration apply and control socket test.
. "$(dirname "$0")/lib.sh"
cleanup() {
    restore_system
    rm -f /tmp/opnrs-rtrd.sock /tmp/opnrs-bgplgd.sock
}
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="rtrd bgplgd"
apply_fixture rtrd.toml
assert_running rtrd
assert_contains "$(cat /etc/rc.conf.local)" 'rtrd_flags="-b 127.0.0.1 -m 2 -p 18323 -s /tmp/opnrs-rtrd.sock"' "rtrd flags in rc.conf.local"
rtrd_socket=0
i=1
while [ "$i" -le 40 ]; do
    if [ -S /tmp/opnrs-rtrd.sock ]; then
        rtrd_socket=1
        break
    fi
    sleep 0.25
    i=$((i + 1))
done
[ "$rtrd_socket" = 1 ] && pass "rtrd control socket /tmp/opnrs-rtrd.sock exists" \
    || fail "rtrd control socket /tmp/opnrs-rtrd.sock missing"
if command -v rtrctl >/dev/null 2>&1; then
    rtrctl -s /tmp/opnrs-rtrd.sock show > "$LOG_DIR/rtrd-rtrctl.log" 2>&1 || true
fi
apply_fixture bgplgd.toml
assert_contains "$(cat /etc/rc.conf.local)" 'bgplgd_flags="-s /tmp/opnrs-bgplgd.sock -S /var/run/bgpd.rsock -p /usr/sbin/bgpctl -U www"' "bgplgd flags in rc.conf.local"
assert_running bgplgd
bgplgd_socket=0
i=1
while [ "$i" -le 40 ]; do
    if [ -S /tmp/opnrs-bgplgd.sock ]; then
        bgplgd_socket=1
        break
    fi
    sleep 0.25
    i=$((i + 1))
done
[ "$bgplgd_socket" = 1 ] && pass "bgplgd FastCGI socket /tmp/opnrs-bgplgd.sock exists" \
    || fail "bgplgd FastCGI socket /tmp/opnrs-bgplgd.sock missing"
pass "rtrd/bgplgd live apply/start test complete"
