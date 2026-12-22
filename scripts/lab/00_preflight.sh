#!/bin/sh
# Non-destructive OpenBSD lab inventory.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$here/lib.sh"

log "OS: $(uname -sr) / $(uname -m)"
log "CPUs: $(sysctl -n hw.ncpu 2>/dev/null || echo '?')  model: $(sysctl -n hw.model 2>/dev/null || echo '?')"
log "Disks:"; df -h / /home 2>/dev/null | sed 's/^/  /' || true
log "Interfaces:"; ifconfig -a | grep -E '^[a-z0-9]+: flags' | sed 's/^/  /' || true
log "Default route: $(route -n show -inet 2>/dev/null | awk '$1=="default"{print $2" via "$NF; exit}')"
for cmd in pfctl ifconfig route sysctl dhcpd dhcpleased dhcp6leased unbound unbound-checkconf unbound-anchor rad ntpd bgpd ospfd ripd nsd nsd-checkconf rcctl dig nc openssl; do
	if command -v "$cmd" >/dev/null 2>&1; then printf '  ok   %s\n' "$cmd"; else printf '  MISS %s\n' "$cmd"; fi
done
log "rc.d services on: $(rcctl ls on 2>/dev/null | tr '\n' ' ')"
if command -v authd >/dev/null 2>&1; then log "authd present"; else log "note: no authd binary in OpenBSD base (use sshd/BSD auth/radiusd/ldapd)"; fi
log "pf status: $(pfctl -s info 2>&1 | head -1)"
pass "preflight inventory complete"
