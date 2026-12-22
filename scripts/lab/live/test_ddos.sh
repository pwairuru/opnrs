#!/bin/sh
# Live OpenBSD 8.0 DDoS protection test: pf.conf settings, per-rule state
# limits, overload table and block rule, kernel table existence, SSH guard.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES=""
apply_fixture ddos.toml

pfconf=$(cat /etc/pf.conf)
assert_contains "$pfconf" 'set syncookies adaptive' "pf.conf sets syncookies adaptive"
assert_contains "$pfconf" 'set state-defaults no-sync' "pf.conf sets state-defaults no-sync"
assert_contains "$pfconf" 'set reassemble yes no-df' "pf.conf sets reassemble yes no-df"
assert_contains "$pfconf" 'set limit states 50000' "pf.conf sets limit states"
assert_contains "$pfconf" 'set limit src-nodes 10000' "pf.conf sets limit src-nodes"
assert_contains "$pfconf" 'set limit frags 16384' "pf.conf sets limit frags"
assert_contains "$pfconf" 'set limit tables 1000' "pf.conf sets limit tables"
assert_contains "$pfconf" 'set limit table-entries 100000' "pf.conf sets limit table-entries"
assert_contains "$pfconf" 'set limit anchors 512' "pf.conf sets limit anchors"
assert_contains "$pfconf" 'set limit pktdelay-pkts 10000' "pf.conf sets limit pktdelay-pkts"
assert_contains "$pfconf" 'table <ddos_overloaded> persist' "pf.conf declares persistent overload table"

rules=$(pfctl -a opnrs-filter -sr 2>&1)
assert_contains "$rules" 'label "ddos-max-conn"' "PF anchor has max-src-conn rule"
assert_contains "$rules" 'label "ddos-max-states"' "PF anchor has max-src-states rule"
assert_contains "$rules" 'label "ddos-conn-rate"' "PF anchor has rate limit rule"
assert_contains "$rules" 'label "ddos-source-global"' "PF anchor has source-track global rule"
assert_contains "$rules" 'label "ddos-synproxy"' "PF anchor has synproxy rule"

rule_matches() {
    pattern="$1"
    label="$2"
    if printf '%s\n' "$rules" | grep -Eq -- "$pattern"; then
        pass "$label"
    else
        printf '%s\n' "$rules" >&2
        fail "$label (pattern '$pattern' not found in filter anchor)"
    fi
}

rule_matches 'max-src-conn[[:space:]]+2' "PF rule renders max-src-conn 2"
rule_matches 'max-src-states[[:space:]]+2' "PF rule renders max-src-states 2"
rule_matches 'max-src-conn-rate[[:space:]]+3/30' "PF rule renders max-src-conn-rate 3/30"
rule_matches 'overload[[:space:]]+<ddos_overloaded>[[:space:]]+flush[[:space:]]+global' "PF rule overloads table with flush global"
rule_matches 'block[[:space:]]+drop[[:space:]]+log[[:space:]]+quick.*from[[:space:]]+<ddos_overloaded>' "PF anchor blocks overloaded table sources"
rule_matches 'source-track[[:space:]]+global' "PF rule renders source-track global"
rule_matches 'synproxy[[:space:]]+state' "PF rule renders synproxy state"
rule_matches 'no-sync' "PF rule renders no-sync"

assert_contains "$rules" 'label "live-ssh"' "SSH guard rule still loaded"
assert_contains "$rules" 'port = 22' "SSH guard rule still matches port 22"

if pfctl -t ddos_overloaded -T show > "$LOG_DIR/ddos-table.txt" 2>&1; then
    pass "overload table ddos_overloaded exists in kernel"
else
    cat "$LOG_DIR/ddos-table.txt" >&2 || true
    fail "overload table ddos_overloaded missing from kernel"
fi

if pfctl -nf /etc/pf.conf > "$LOG_DIR/ddos-pfctl-nf.out" 2>&1; then
    pass "rendered pf.conf accepted by pfctl -nf"
else
    cat "$LOG_DIR/ddos-pfctl-nf.out" >&2 || true
    fail "rendered pf.conf rejected by pfctl -nf"
fi

pass "DDoS protection live test complete"
