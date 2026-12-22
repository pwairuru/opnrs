#!/bin/sh
# Live remote syslogd configuration and service reload.
. "$(dirname "$0")/lib.sh"
cleanup() {
    restore_system
    rcctl restart syslogd >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
backup_system
apply_fixture syslog.toml
[ -f /etc/opnrs/syslog.conf ] || fail "syslog.conf missing"
assert_contains "$(cat /etc/opnrs/syslog.conf)" '*.*' "syslog.conf has filter"
assert_contains "$(cat /etc/opnrs/syslog.conf)" '@127.0.0.1:514' "syslog.conf remote UDP destination"
assert_running syslogd
assert_contains "$(cat /etc/rc.conf.local)" 'syslogd_flags="-f /etc/opnrs/syslog.conf"' "rc.conf.local sets syslogd flags"
pass "syslog live test complete"
