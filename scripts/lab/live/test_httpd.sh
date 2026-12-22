#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="httpd"
apply_fixture httpd.toml
assert_running httpd
assert_contains "$(cat /etc/opnrs/httpd.conf)" 'listen on 127.0.0.1 port 18084' "httpd.conf generated listener"
assert_contains "$(cat /var/www/opnrs/index.html)" 'OPNRS_HTTPD_LIVE' "httpd generated index document"
wait_tcp_loopback 18084 20 || fail "httpd did not listen on 127.0.0.1:18084"
body=$(curl -sS -m 5 http://127.0.0.1:18084/ || true)
assert_contains "$body" 'OPNRS_HTTPD_LIVE' "httpd served generated index over HTTP"
code=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18084/old/any 2>/dev/null || true)
assert_eq "$code" "302" "httpd location redirect returned 302"
pass "httpd live apply/serve test complete"
