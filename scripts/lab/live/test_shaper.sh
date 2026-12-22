#!/bin/sh
# Live OpenBSD 8.0 traffic control test: state/source limiters, delay, prio.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
create_vether vether0
ifconfig vether0 inet 10.250.0.1/24 up
apply_fixture shaper.toml
rules=$(pfctl -a opnrs-filter -sr 2>&1)
assert_contains "$rules" 'label "live-shaped"' "PF filter anchor has shaped rule"
assert_contains "$rules" 'delay 50' "PF rule renders set delay"
assert_contains "$rules" 'prio 2' "PF rule renders set prio"
assert_contains "$rules" 'state limiter "dns-limit"' "PF rule references state limiter"
assert_contains "$rules" 'source limiter "src-limit"' "PF rule references source limiter"
st=$(doas pfctl -s Stlimiter 2>&1 || pfctl -s Stlimiter 2>&1)
printf '%s\n' "$st" | grep -Eq '^ +1 ' && pass "state limiter id 1 loaded in kernel" || fail "state limiter not loaded: $st"
src=$(doas pfctl -s Srclimiter 2>&1 || pfctl -s Srclimiter 2>&1)
printf '%s\n' "$src" | grep -Eq '^ +2 ' && pass "source limiter id 2 loaded in kernel" || fail "source limiter not loaded: $src"
shaping=$(grep -E '^(state limiter|source limiter)' /etc/pf.conf 2>&1)
assert_contains "$shaping" 'state limiter "dns-limit" id 1 limit 1000 rate 100/10' "pf.conf defines state limiter"
assert_contains "$shaping" 'source limiter "src-limit" id 2 entries 10000 limit 1000 rate 100/10 inet mask 32 inet6 mask 64' "pf.conf defines source limiter"
pass "traffic shaping live test complete"
