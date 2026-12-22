#!/bin/sh
# Live CARP/pfsync failover building blocks on OpenBSD 8.0.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_IFACES="carp0 pfsync0 vether0"
create_vether vether0
apply_fixture ha.toml
[ -f /etc/hostname.carp0 ] || fail "hostname.carp0 missing"
assert_contains "$(cat /etc/hostname.carp0)" 'vhid 42' "carp hostname has vhid"
assert_contains "$(cat /etc/hostname.pfsync0)" 'syncdev vether0' "pfsync hostname has syncdev"
carp=$(ifconfig carp0 2>&1 || true)
assert_contains "$carp" 'vhid 42' "carp0 live interface has vhid 42"
assert_contains "$carp" 'carpdev vether0' "carp0 live interface attached to vether0"
printf '%s' "$carp" | grep -Eq 'carp: (MASTER|BACKUP|INIT)' && pass "carp0 entered a CARP state" || fail "carp0 state not reported: $carp"
pfsync=$(ifconfig pfsync0 2>&1 || true)
assert_contains "$pfsync" 'syncdev: vether0' "pfsync0 live interface syncdev"
preempt=$(sysctl -n net.inet.carp.preempt 2>/dev/null || true)
assert_eq "$preempt" "1" "net.inet.carp.preempt enabled"
anchor=$(pfctl -a opnrs-plugin-ha -sr 2>&1)
assert_contains "$anchor" 'proto carp' "HA pf anchor allows CARP"
assert_contains "$anchor" 'proto pfsync' "HA pf anchor allows pfsync"
pass "HA CARP/pfsync live test complete"
