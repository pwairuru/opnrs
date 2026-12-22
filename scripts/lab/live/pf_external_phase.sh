#!/bin/sh
# VM-side helper for the external-workstation pf data-plane test.
# Usage (root on OpenBSD VM): doas sh pf_external_phase.sh up-allow|up-deny|down
# Invoked automatically by scripts/lab/live/pf_external.sh from the workstation.
set -eu
. "$(dirname "$0")/lib.sh"

STATE_DIR="${STATE_DIR:-/tmp/opnrs-live}"
case "${1:-}" in
up-allow)
    # Always snapshot the current live state; never reuse a stale backup left
    # behind by an earlier live test (which would restore obsolete files).
    rm -rf "$STATE_DIR/backup"
    backup_system
    apply_fixture pf_allow.toml
    if [ -f "$STATE_DIR/nc.pid" ] && kill -0 "$(cat "$STATE_DIR/nc.pid")" 2>/dev/null; then
        :
    else
        nohup nc -lk 18081 >/dev/null 2>&1 &
        echo $! > "$STATE_DIR/nc.pid"
    fi
    sleep 0.3
    pfctl -a opnrs-filter -sr | grep -qF 'label "live-allow"' || fail "live-allow rule not loaded"
    pass "VM applied pf_allow.toml and loaded live-allow rule; listener on 18081"
    ;;
up-deny)
    [ -d "$STATE_DIR/backup" ] || fail "no backup state; run up-allow first"
    apply_fixture pf_deny.toml
    if pfctl -a opnrs-filter -sr | grep -qF 'label "live-allow"'; then
        fail "live-allow rule still loaded after pf_deny.toml apply"
    fi
    pass "VM applied pf_deny.toml; live-allow rule removed, default-deny active"
    ;;
down)
    if [ -f "$STATE_DIR/nc.pid" ]; then
        kill "$(cat "$STATE_DIR/nc.pid")" 2>/dev/null || true
        rm -f "$STATE_DIR/nc.pid"
    fi
    restore_system
    pass "VM restored original system state and stopped listener"
    ;;
*)
    echo "usage: $0 up-allow|up-deny|down" >&2
    exit 2
    ;;
esac
