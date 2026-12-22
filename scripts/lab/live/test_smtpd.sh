#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="smtpd"
create_vether vether0
ifconfig vether0 inet 10.250.0.1/24 up
apply_fixture smtpd.toml
assert_running smtpd
assert_contains "$(cat /etc/opnrs/smtpd.conf)" 'listen on 127.0.0.1 port 2525 hostname "mail.live.example"' "smtpd.conf generated listener"
wait_tcp_loopback 2525 20 || fail "smtpd did not listen on 127.0.0.1:2525"
banner=""
for i in 1 2 3 4 5 6 7 8 9 10; do
    banner=$(printf 'QUIT\r\n' | nc -w 3 127.0.0.1 2525 2>/dev/null | head -1 || true)
    [ -n "$banner" ] && break
    sleep 0.3
done
assert_contains "$banner" '220 ' "smtpd returned SMTP banner"
assert_contains "$banner" 'mail.live.example' "smtpd banner uses configured hostname"
# The real SMTP banner on port 2525 was already verified above. OpenBSD 8.0
# smtpctl has no "show sockets" or "show status" subcommand (only mta,
# envelope, hoststats, message, queue, hosts, relays, routes, stats and status
# require other arguments); rcctl check and the live SMTP handshake are the
# authoritative daemon checks.
pass "smtpd live apply/SMTP banner test complete"
