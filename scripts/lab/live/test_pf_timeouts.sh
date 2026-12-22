#!/bin/sh
# Live pf global tuning: optimization profile, timeouts and loginterface are
# rendered, accepted by pfctl and visible in the running kernel state.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
need_cmd pfctl
apply_fixture pf_timeouts.toml

pfconf=$(cat /etc/pf.conf)
assert_contains "$pfconf" 'set optimization aggressive' "pf.conf sets optimization aggressive"
assert_contains "$pfconf" 'set timeout tcp.established 7200' "pf.conf sets tcp.established timeout"
assert_contains "$pfconf" 'set timeout tcp.closing 300' "pf.conf sets tcp.closing timeout"
assert_contains "$pfconf" 'set timeout udp.first 30' "pf.conf sets udp.first timeout"
assert_contains "$pfconf" 'set loginterface em0' "pf.conf sets loginterface em0"

pfctl -nf /etc/pf.conf > "$LOG_DIR/timeouts-pfctl-nf.out" 2>&1 \
    || fail "rendered pf.conf rejected by pfctl -nf: $(cat "$LOG_DIR/timeouts-pfctl-nf.out")"
pass "rendered pf.conf accepted by pfctl -nf"

timeouts=$(pfctl -s timeout 2>&1 | awk '{print $1"="$2}')
assert_contains "$timeouts" 'tcp.established=7200s' "kernel tcp.established timeout is 7200s"
assert_contains "$timeouts" 'tcp.closing=300s' "kernel tcp.closing timeout is 300s"
assert_contains "$timeouts" 'udp.first=30s' "kernel udp.first timeout is 30s"

pass "pf timeouts and optimization live test complete"
