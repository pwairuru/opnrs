#!/bin/sh
# Live OpenBSD 8.0 native PF bandwidth queues, shaping policies and filter rule
# queue assignment.
. "$(dirname "$0")/lib.sh"
cleanup() {
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES=""
CLEANUP_IFACES="vether0"
create_vether vether0
apply_fixture shaper_queues.toml
pfconf=$(cat /etc/pf.conf)
assert_contains "$pfconf" 'queue rootq on em0 bandwidth 100000K max 100000K' "root queue rendered in pf.conf"
assert_contains "$pfconf" 'queue std parent rootq bandwidth 50000K default' "default leaf queue rendered"
assert_contains "$pfconf" 'queue bulk parent rootq bandwidth 20000K max 30000K burst 40000K for 100ms flows 256 qlimit 100' "bulk queue options rendered"
assert_contains "$pfconf" 'queue pol_alice parent rootq bandwidth 10000K min 1000K max 20000K burst 20000K for 100ms' "policy generated queue rendered"
anchor=$(cat /etc/opnrs/pf/opnrs-filter.anchor)
assert_contains "$anchor" 'match out on em0 inet from 192.168.100.0/24 to any set queue pol_alice' "policy match rule rendered in filter anchor"
assert_contains "$anchor" 'set queue bulk' "filter rule queue assignment rendered"
pfctl -nf /etc/pf.conf || fail "pfctl rejected rendered queue configuration"
queues=$(pfctl -s queue 2>&1)
assert_contains "$queues" 'rootq' "pfctl shows rootq queue loaded"
assert_contains "$queues" 'std' "pfctl shows std queue loaded"
assert_contains "$queues" 'bulk' "pfctl shows bulk queue loaded"
assert_contains "$queues" 'pol_alice' "pfctl shows policy queue loaded"
rules=$(pfctl -a opnrs-filter -sr 2>&1)
assert_contains "$rules" '(queue pol_alice)' "kernel filter anchor has policy match rule"
assert_contains "$rules" '(queue bulk)' "kernel filter anchor has rule queue assignment"
pass "PF queue shaping live test complete"
