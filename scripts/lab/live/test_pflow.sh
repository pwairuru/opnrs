#!/bin/sh
# Live pflow(4) NetFlow/IPFIX export interface and pf pflow state option.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_IFACES="vether0 pflow0"
create_vether vether0
apply_fixture pflow.toml
rules=$(pfctl -a opnrs-filter -sr 2>&1)
assert_contains "$rules" 'pflow' "pf filter rule contains pflow state option"
pflow=$(ifconfig pflow0 2>&1 || true)
assert_contains "$pflow" 'pflow0:' "pflow0 interface exists"
assert_contains "$pflow" 'receiver: 127.0.0.1:9995' "pflow0 flow destination configured"
assert_contains "$pflow" 'version: 10' "pflow0 uses IPFIX (10)"
assert_contains "$pflow" 'sender: 127.0.0.1' "pflow0 flow source configured"
pass "pflow live test complete"
