#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="relayd"
# Kill backend listeners left by an earlier relayd run (and the loops that
# respawn them): a stray nc on 18083 would answer with its own body.
for _round in 1 2 3; do
    _pids=$(fstat 2>/dev/null | grep 18083 | awk '{print $3}' | sort -u)
    [ -z "$_pids" ] && break
    for _p in $_pids; do
        _pp=$(ps -o ppid= -p "$_p" | tr -d ' ')
        kill "$_pp" "$_p" 2>/dev/null || true
    done
    sleep 1
done
# A relayd left by an earlier run would keep the test ports and serve its
# old configuration; stop it before applying this fixture.
rcctl stop relayd >/dev/null 2>&1 || true
# Local HTTP backend on 127.0.0.1:18083 for relayd health checks and traffic.
# Start it before apply so the relay's first health check sees a live backend.
(
    exec </dev/null >/dev/null 2>&1
    while true; do
        printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok' | nc -l 18083 || true
    done
) &
BACKEND_PID=$!
start_background "$BACKEND_PID"
apply_fixture relayd.toml
assert_running relayd
body=""
for i in $(seq 1 40); do
    body=$(curl -sS -m 2 http://127.0.0.1:18082/ 2>/dev/null || true)
    [ "$body" = "ok" ] && break
    sleep 0.25
done
assert_eq "$body" "ok" "HTTP request relayed through relayd"
assert_contains "$(relayctl show summary 2>&1)" 'liveweb' "relayctl shows liveweb relay"
pass "relayd live apply/relay test complete"
