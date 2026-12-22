#!/bin/sh
# Live configurable runtime threads: CLI/env precedence, config keys, log event
# and a serving process with a one-worker runtime.
. "$(dirname "$0")/lib.sh"
TMPROOT=""
cleanup() {
    [ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null || true
    [ -n "$TMPROOT" ] && rm -rf "$TMPROOT"
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
TMPROOT=$(mktemp -d /tmp/opnrs-threads.XXXXXX)
PASS='Threads-Live-Passw0rd#2026'
chmod 700 "$TMPROOT"
need_cmd curl
need_cmd nc
need_cmd perl

out=$(env OPNRS_LOG=info "$OPNRSD" --threads 1 --blocking-threads 4 version 2>&1)
assert_contains "$out" 'configured Tokio runtime' "runtime thread log event emitted"
assert_contains "$out" 'worker_threads=1' "CLI worker thread count reflected in log"
assert_contains "$out" 'blocking_threads=4' "CLI blocking thread count reflected in log"

env_out=$(env OPNRS_THREADS=2 OPNRS_BLOCKING_THREADS=8 "$OPNRSD" version 2>&1)
assert_contains "$env_out" 'worker_threads=2' "environment worker thread count reflected"
assert_contains "$env_out" 'blocking_threads=8' "environment blocking thread count reflected"

if "$OPNRSD" --threads 0 version >/dev/null 2>&1; then
    fail "--threads 0 was accepted"
fi
if env OPNRS_THREADS=999 "$OPNRSD" version >/dev/null 2>&1; then
    fail "OPNRS_THREADS=999 was accepted"
fi
pass "CLI and environment thread validation works"

"$OPNRSD" init --root "$TMPROOT" --hostname threads --domain live.test \
    --listen 127.0.0.1:18166 --admin-password "$PASS" >/dev/null 2>&1 \
    || fail "cannot initialize temp root"
# Add worker_threads/blocking_threads under the generated [web] section.
perl -0pi -e 's/^\[web\]\n/[web]\nworker_threads = 1\nblocking_threads = 4\n/m' \
    "$TMPROOT/etc/opnrs/config.toml"
grep -q '^worker_threads = 1$' "$TMPROOT/etc/opnrs/config.toml" \
    || fail "could not add worker_threads to temp config"
"$OPNRSD" serve --root "$TMPROOT" --simulate --no-sandbox --listen 127.0.0.1:18166 \
    --admin-password "$PASS" > "$LOG_DIR/threads-serve.log" 2>&1 &
SPID=$!
wait_tcp_loopback 18166 80 || fail "opnrsd serve with thread limits did not start"
health=$(curl -sS -m 10 http://127.0.0.1:18166/api/v1/health)
assert_contains "$health" '"status":"ok"' "serve with 1 worker answers health check"
assert_contains "$(cat "$LOG_DIR/threads-serve.log")" 'worker_threads=1' "config worker_threads logged"
assert_contains "$(cat "$LOG_DIR/threads-serve.log")" 'blocking_threads=4' "config blocking_threads logged"
kill "$SPID" 2>/dev/null || true
wait "$SPID" 2>/dev/null || true
SPID=""
pass "configurable runtime threads live test complete"
