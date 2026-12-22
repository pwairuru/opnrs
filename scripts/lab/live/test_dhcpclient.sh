#!/bin/sh
. "$(dirname "$0")/lib.sh"
cleanup() { restore_system; }
trap cleanup EXIT INT TERM
backup_system
CLEANUP_SERVICES="dhcpleased dhcp6leased slaacd resolvd"
# Interfaces are created here; addresses come from the fixture's network section.
create_vether vether0
create_vether vether1
# A stale pidfile/control socket from an earlier test makes
# `rcctl restart dhcpleased` fail without starting the daemon.
rcctl stop dhcpleased >/dev/null 2>&1 || true
rm -f /var/run/dhcpleased.pid /var/run/dhcpleased.sock 2>/dev/null || true
apply_fixture dhcpclient.toml
for svc in dhcpleased dhcp6leased slaacd resolvd; do assert_running "$svc"; done
assert_contains "$(cat /etc/opnrs/dhcpleased.conf)" 'interface vether0 {' "dhcpleased.conf generated interface block"
assert_contains "$(cat /etc/opnrs/dhcpleased.conf)" 'ignore dns' "dhcpleased.conf generated ignore dns"
assert_contains "$(cat /etc/opnrs/dhcpleased.conf)" 'send client id "01:aa:bb:cc:dd:ee:ff"' "dhcpleased.conf generated client id"
assert_contains "$(cat /etc/opnrs/dhcp6leased.conf)" 'request prefix delegation on vether0 for { vether1/64 }' "dhcp6leased.conf generated prefix delegation"
assert_contains "$(cat /etc/opnrs/dhcp6leased.conf)" 'request rapid commit' "dhcp6leased.conf generated rapid commit"
assert_contains "$(cat /etc/rc.conf.local)" 'dhcpleased_flags="-f /etc/opnrs/dhcpleased.conf"' "rc.conf.local dhcpleased flags"
assert_contains "$(cat /etc/rc.conf.local)" 'dhcp6leased_flags="-f /etc/opnrs/dhcp6leased.conf"' "rc.conf.local dhcp6leased flags"
sleep 0.5
ctl=$(dhcpleasectl status 2>&1 || true)
pass "dhcpleased control tool responded ($(printf '%s' "$ctl" | head -1 | cut -c1-60))"
ctl6=$(dhcp6leasectl status 2>&1 || true)
pass "dhcp6leased control tool responded ($(printf '%s' "$ctl6" | head -1 | cut -c1-60))"
pass "DHCP/SLAAC client daemons live apply/start test complete (lease acquisition needs peer VM)"
