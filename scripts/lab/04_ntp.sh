#!/bin/sh
# Verify OPNrs-rendered ntpd config against OpenBSD ntpd(8).
# Usage: doas sh 04_ntp.sh /path/to/render-check/etc/opnrs/ntpd.conf
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$here/lib.sh"
need_cmd ntpd
CONF="${1:-/tmp/opnrs-render-check/etc/opnrs/ntpd.conf}"
[ -f "$CONF" ] || fail "missing $CONF"
if ntpd -n -f "$CONF"; then pass "ntpd -n -f accepted generated config"; else fail "ntpd -n rejected generated config"; fi
# Live check of the system daemon (ntpd -s is normally rc.d-managed on the lab VM).
if [ -x /usr/sbin/ntpctl ] && ntpctl -s peers >/dev/null 2>&1; then
	log "current ntpctl peers:"
	ntpctl -s peers | sed 's/^/  /'
	if ntpctl -s peers | grep -qE '^\s*[0-9]+\s+[0-9]+\s+'; then pass "system ntpd has peer state"; fi
else
	log "system ntpd not running (or ntpctl unavailable); config test is the gate"
fi
exit 0
