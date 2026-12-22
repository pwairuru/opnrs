#!/bin/sh
# Smoke-test an opnrsd binary on OpenBSD with a throwaway root and simulated executor.
# Usage: doas sh 05_opnrsd_smoke.sh /path/to/opnrsd
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$here/lib.sh"
BIN="${1:-/usr/local/sbin/opnrsd}"
[ -x "$BIN" ] || fail "opnrsd binary not found/executable: $BIN (pass path as arg 1)"
D="$LAB_DIR/opnrs-smoke"
rm -rf "$D"; mkdir -p "$D/root"
"$BIN" version
"$BIN" sandbox-check --root "$D/root" | head -20
"$BIN" init --root "$D/root" --hostname labfw --domain lab.example --listen 127.0.0.1:18090 \
	--admin-password 'Lab-Smoke-Passw0rd#2026' --force
"$BIN" validate --root "$D/root"
"$BIN" render --root "$D/root" --output-dir "$D/render" | head -5
[ -f "$D/render/etc/pf.conf" ] || fail "render did not emit etc/pf.conf"
"$BIN" serve --root "$D/root" --listen 127.0.0.1:18090 --simulate >"$LOG_DIR/opnrsd-smoke.log" 2>&1 &
SPID=$!
trap 'kill "$SPID" 2>/dev/null || true; wait "$SPID" 2>/dev/null || true' EXIT INT TERM
if ! wait_port 127.0.0.1 18090 20; then cat "$LOG_DIR/opnrsd-smoke.log" >&2; fail "opnrsd serve did not listen"; fi
body=$(printf 'GET /api/v1/health HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n' | nc -w 3 127.0.0.1 18090)
printf '%s' "$body" | grep -q '"status":"ok"' || fail "health endpoint unexpected: $body"
pass "opnrsd serve --simulate health endpoint ok on OpenBSD"
# Real (non-simulated) CLI apply --dry-run builds the plan with system executor.
"$BIN" apply --root "$D/root" --dry-run | head -5
kill "$SPID" 2>/dev/null || true
wait "$SPID" 2>/dev/null || true
trap - EXIT INT TERM

# Real executor + OpenBSD unveil(2)/pledge(2) sandbox (must run as root, no --simulate/--no-sandbox).
"$BIN" serve --root "$D/root" --listen 127.0.0.1:18091 >"$LOG_DIR/opnrsd-sandbox.log" 2>&1 &
SPID=$!
trap 'kill "$SPID" 2>/dev/null || true; wait "$SPID" 2>/dev/null || true' EXIT INT TERM
if ! wait_port 127.0.0.1 18091 20; then cat "$LOG_DIR/opnrsd-sandbox.log" >&2; fail "opnrsd with sandbox did not listen"; fi
body2=$(printf 'GET /api/v1/health HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n' | nc -w 3 127.0.0.1 18091)
printf '%s' "$body2" | grep -q '"status":"ok"' || fail "sandboxed health endpoint unexpected: $body2"
pass "opnrsd serve started with unveil/pledge sandbox and answered health"
# Wait past the 5 s sampler interval so a full sample runs under the sandbox.
sleep 7
if ! kill -0 "$SPID" 2>/dev/null; then cat "$LOG_DIR/opnrsd-sandbox.log" >&2; fail "sandboxed opnrsd exited during sampling"; fi
pass "sandboxed opnrsd survived status sampling (exec under pledge)"
if command -v curl >/dev/null 2>&1; then
	login=$(curl -sS -c "$D/cookies" -H 'Content-Type: application/json' \
		-d '{"username":"admin","password":"Lab-Smoke-Passw0rd#2026"}' \
		http://127.0.0.1:18091/api/v1/auth/login)
	printf '%s' "$login" | grep -q '"csrf_token"' || fail "sandboxed login failed: $login"
	curl -sS -b "$D/cookies" http://127.0.0.1:18091/api/v1/status > "$D/status.json"
	if ! grep -q '"command_errors":\[\]' "$D/status.json"; then
		grep -o '"command_errors":\[[^]]*\]' "$D/status.json" || true
		fail "sampler commands failed under sandbox"
	fi
	pass "real OpenBSD status commands all succeeded under sandbox (command_errors empty)"
else
	log "curl not installed; skipped authenticated status check"
fi
kill "$SPID" 2>/dev/null || true
wait "$SPID" 2>/dev/null || true
trap - EXIT INT TERM
pass "opnrsd OpenBSD smoke complete"
