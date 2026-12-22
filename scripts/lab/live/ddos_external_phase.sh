#!/bin/sh
# VM-side helper for the external-workstation DDoS data-plane test.
# Usage (root on OpenBSD VM):
#   doas sh ddos_external_phase.sh up
#   doas sh ddos_external_phase.sh check-overload <workstation-ip>
#   doas sh ddos_external_phase.sh flush
#   doas sh ddos_external_phase.sh check-synproxy
#   doas sh ddos_external_phase.sh down
# Invoked automatically by scripts/lab/live/ddos_external.sh from the
# workstation. STATE_DIR is shared across phases so down can restore the
# snapshot taken by up.
set -eu
STATE_DIR="${STATE_DIR:-/tmp/opnrs-live-ddos}"
mkdir -p "$STATE_DIR"
export STATE_DIR
. "$(dirname "$0")/lib.sh"

stop_listener() {
    if [ -f "$STATE_DIR/ddos-listener.pid" ]; then
        pid=$(cat "$STATE_DIR/ddos-listener.pid" 2>/dev/null || true)
        if [ -n "$pid" ]; then
            kill_tree "$pid"
            tries=20
            while kill -0 "$pid" 2>/dev/null && [ "$tries" -gt 0 ]; do
                sleep 0.1
                tries=$((tries - 1))
            done
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$STATE_DIR/ddos-listener.pid"
    fi
}

case "${1:-}" in
up)
    stop_listener
    # Always snapshot the current live state; never reuse a stale backup left
    # behind by an earlier live test (which would restore obsolete files).
    rm -rf "$STATE_DIR/backup"
    backup_system
    apply_fixture ddos.toml
    rules=$(pfctl -a opnrs-filter -sr 2>&1)
    printf '%s\n' "$rules" | grep -qF 'label "live-ssh"' || fail "SSH guard rule not loaded"
    for label in ddos-max-conn ddos-max-states ddos-conn-rate ddos-source-global ddos-synproxy; do
        printf '%s\n' "$rules" | grep -qF "label \"$label\"" || fail "rule $label not loaded"
    done
    pfctl -t ddos_overloaded -T show >/dev/null 2>&1 || fail "overload table ddos_overloaded missing from kernel"
    nohup perl "$LIVE_DIR/ddos_listener.pl" 18082 18083 18084 18085 18086 </dev/null >/dev/null 2>&1 &
    lpid=$!
    echo "$lpid" > "$STATE_DIR/ddos-listener.pid"
    start_background "$lpid"
    for port in 18082 18083 18084 18085 18086; do
        wait_tcp_loopback "$port" 40 || fail "DDoS listener on port $port did not start"
    done
    pass "VM applied ddos.toml, loaded guard and DDoS rules, started listeners on 18082-18086"
    ;;
check-overload)
    [ -d "$BACKUP_DIR" ] || fail "no backup state; run up first"
    ip="${2:-}"
    [ -n "$ip" ] || fail "missing workstation IP argument"
    table=$(pfctl -t ddos_overloaded -T show 2>&1) || fail "cannot read overload table: $table"
    printf '%s\n' "$table" | grep -qF -- "$ip" || fail "overload table does not contain $ip: $table"
    rules=$(pfctl -a opnrs-filter -sr 2>&1)
    printf '%s\n' "$rules" | grep -qF 'label "live-ssh"' || fail "SSH guard rule missing after overload"
    pass "VM overload table <ddos_overloaded> contains $ip; SSH guard rule remains loaded"
    ;;
flush)
    [ -d "$BACKUP_DIR" ] || fail "no backup state; run up first"
    out=$(pfctl -t ddos_overloaded -T flush 2>&1) || fail "pfctl table flush failed: $out"
    entries=$(pfctl -t ddos_overloaded -T show 2>&1) || fail "pfctl table show failed after flush: $entries"
    if printf '%s\n' "$entries" | grep -q '[^[:space:]]'; then
        fail "overload table still has entries after flush: $entries"
    fi
    pass "VM flushed <ddos_overloaded>; table is empty"
    ;;
check-synproxy)
    rules=$(pfctl -a opnrs-filter -sr 2>&1)
    printf '%s\n' "$rules" | grep -qF 'label "ddos-synproxy"' || fail "ddos-synproxy rule missing"
    printf '%s\n' "$rules" | grep -Eq 'synproxy[[:space:]]+state' || fail "synproxy state option missing"
    printf '%s\n' "$rules" | grep -Eq 'no-sync' || fail "no-sync option missing"
    syn=$(pfctl -si 2>/dev/null | awk '/synproxy/ {print $2; exit}')
    pass "VM loaded synproxy state rule with no-sync (pfctl synproxy counter: ${syn:-unknown})"
    ;;
down)
    stop_listener
    pfctl -t ddos_overloaded -T flush >/dev/null 2>&1 || true
    restore_system
    rm -rf "$STATE_DIR"
    pass "VM restored original system state and stopped DDoS listeners"
    ;;
*)
    echo "usage: $0 up|check-overload <ip>|flush|check-synproxy|down" >&2
    exit 2
    ;;
esac
