#!/bin/sh
# Multi-VM rdomain/rtable test: gateway transit em3 is moved into rdomain 1,
# verified against the peer with route -T 1 exec ping and isolation from the
# default routing domain (rdomain 0), plus <service>_rtable rc.conf rendering.
. "$(dirname "$0")/lib.sh"

GATEWAY_BACKED_UP=0
cleanup() {
    # restore_system restores files/services; moving em3 back to rdomain 0 is
    # an explicit runtime step because hostname.if restoration does not move
    # an already-attached interface between routing domains.
    ifconfig em3 rdomain 0 >/dev/null 2>&1 || true
    ifconfig em3 inet 10.30.0.1/24 up >/dev/null 2>&1 || true
    if [ "$GATEWAY_BACKED_UP" = 1 ]; then
        restore_system >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

need_root
backup_system
GATEWAY_BACKED_UP=1
CLEANUP_IFACES=""
# Seed rdomain 1 on the transit interface so pfctl -nf can resolve the
# rtable/rdomain PF rules before apply reloads the interface.
ifconfig em3 rdomain 1 2>/dev/null || true
apply_fixture rdomain_live.toml

em3=$(ifconfig em3 2>&1 || true)
assert_contains "$em3" 'rdomain 1' "gateway em3 attached to rdomain 1"
assert_contains "$(cat /etc/hostname.em3)" 'rdomain 1' "hostname.em3 renders rdomain 1"
assert_contains "$(cat /etc/rc.conf.local)" 'ntpd_rtable=1' "service_rtables rendered ntpd_rtable=1"
assert_contains "$(route -T 1 -n show 2>&1 || true)" '10.30.0/24' "connected transit route in rtable 1"
anchor=$(pfctl -a opnrs-filter -sr 2>&1 || true)
assert_contains "$anchor" 'on rdomain 1' "pf rules match on rdomain 1"

ok=0
i=0
while [ "$i" -lt 20 ]; do
    if route -T 1 exec ping -c 2 -w 2 10.30.0.2 >/dev/null 2>&1; then
        ok=1
        break
    fi
    sleep 0.5
    i=$((i + 1))
done
[ "$ok" = 1 ] && pass "gateway rdomain 1 reached peer 10.30.0.2" || fail "gateway rdomain 1 could not reach peer 10.30.0.2"

if route -T 0 exec ping -c 1 -w 1 10.30.0.2 >/dev/null 2>&1; then
    fail "default rdomain 0 unexpectedly reached peer 10.30.0.2"
else
    pass "default rdomain 0 is isolated from the rdomain 1 transit network"
fi

peer_out=$(remote_sh "$MULTI_PEER" <<'EOF' 2>&1 || true
ping -c 2 -w 2 10.30.0.1
EOF
)
assert_contains "$peer_out" '0.0% packet loss' "peer reached gateway 10.30.0.1 in rdomain 1"
pass "multi-VM rdomain/rtable live test complete"
