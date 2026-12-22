#!/bin/sh
# Live ACME configuration renderer and acme-client -n validation.
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
need_cmd acme-client
mkdir -p /etc/acme /var/www/acme
apply_fixture acme.toml
[ -f /etc/opnrs/acme-client.conf ] || fail "acme-client.conf missing"
assert_contains "$(cat /etc/opnrs/acme-client.conf)" 'domain live.example' "acme config renders domain"
acme-client -n -f /etc/opnrs/acme-client.conf live.example >/tmp/opnrs-acme-check.log 2>&1 \
    && pass "acme-client -n accepts rendered config" \
    || fail "acme-client -n rejected config: $(cat /tmp/opnrs-acme-check.log)"
pass "ACME live config test complete"
