#!/bin/sh
# Live schedule enforcement: the daemon rewrites/reloads the filter anchor
# when a scheduled rule becomes inactive, preserving unscheduled rules and
# default-deny. The schedule window is generated around the current time so
# the test is not tied to a fixed minute of the day.
. "$(dirname "$0")/lib.sh"
cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
create_vether vether0

now_min=$(( $(date +%H) * 60 + $(date +%M) ))
fmt_min() { printf '%02d:%02d' $(( $1 / 60 )) $(( $1 % 60 )); }
start_min=$(( (now_min - 2 + 1440) % 1440 ))
end_min=$(( (now_min + 2) % 1440 ))
start_time=$(fmt_min "$start_min")
end_time=$(fmt_min "$end_min")
if [ "$end_min" -gt "$start_min" ]; then
    can_test_expiry=1
else
    log "schedule window would cross midnight; using an all-day window"
    start_time=00:00
    end_time=23:59
    can_test_expiry=0
fi
log "dynamic schedule window $start_time-$end_time"
sed "s/^start_time = .*/start_time = \"$start_time\"/; s/^end_time = .*/end_time = \"$end_time\"/" \
    "$CONFIG_DIR/schedule.toml" > "$STATE_DIR/schedule-dynamic.toml"
install_fixture_config "$STATE_DIR/schedule-dynamic.toml" /etc/opnrs/config.toml
"$OPNRSD" apply > "$LOG_DIR/schedule.apply.json" 2> "$LOG_DIR/schedule.apply.err" \
    || { cat "$LOG_DIR/schedule.apply.err" >&2; fail "opnrsd apply failed for dynamic schedule"; }
grep -q '"applied": true' "$LOG_DIR/schedule.apply.json" \
    || fail "apply report did not say applied=true"

rules=$(pfctl -a opnrs-filter -sr 2>&1)
assert_contains "$rules" 'label "live-scheduled"' "active scheduled rule in anchor after apply"
PASS='Schedule-Passw0rd#2026'
"$OPNRSD" serve --root / --no-sandbox --listen 127.0.0.1:18093 --admin-password "$PASS" \
    > "$LOG_DIR/schedule-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback 18093 40 || fail "opnrsd serve did not start"

if [ "$can_test_expiry" = 1 ]; then
    # Scheduler ticks every 30 s; wait for the window to end plus a tick.
    i=0
    while [ $i -lt 240 ]; do
        if ! pfctl -a opnrs-filter -sr 2>&1 | grep -qF 'label "live-scheduled"'; then
            break
        fi
        sleep 1
        i=$((i + 1))
    done
    if pfctl -a opnrs-filter -sr 2>&1 | grep -qF 'label "live-scheduled"'; then
        fail "scheduled rule was not removed from kernel anchor after the window expired"
    fi
    pass "scheduler removed the expired scheduled rule from the kernel anchor"
    anchor_file=$(cat /etc/opnrs/pf/opnrs-filter.anchor)
    if printf '%s' "$anchor_file" | grep -qF 'label "live-scheduled"'; then
        fail "anchor file still contains the expired scheduled rule"
    fi
    pass "anchor file rewritten without the expired scheduled rule"
else
    log "expiry check skipped for the all-day fallback window"
fi

rules=$(pfctl -a opnrs-filter -sr 2>&1)
assert_contains "$rules" 'label "live-ssh"' "unscheduled SSH guard rule preserved"
assert_contains "$rules" 'opnrs-default-deny' "default-deny rule preserved"
audit=$(grep -c 'firewall.schedule.reload' /var/log/opnrs/audit.jsonl 2>/dev/null || echo 0)
[ "$audit" -ge 1 ] && pass "schedule reload audited" || fail "schedule reload not audited"
pass "schedule enforcement live test complete"
