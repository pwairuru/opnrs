#!/bin/sh
# Multi-VM live CARP failover test (separable from multi-WAN HA): gateway
# carp0 MASTER on LAN em1, client VM native carp0 BACKUP, gateway down/up
# transitions with pfsync configured on both nodes and CARP preempt restored.
. "$(dirname "$0")/lib.sh"

GATEWAY_BACKED_UP=0
CLIENT_BACKED_UP=0
ORIG_PREEMPT=$(sysctl -n net.inet.carp.preempt 2>/dev/null || echo 0)
ORIG_CARP_LOG=$(sysctl -n net.inet.carp.log 2>/dev/null || echo 0)

cleanup() {
    if [ "$GATEWAY_BACKED_UP" = 1 ]; then
        restore_system >/dev/null 2>&1 || true
        sysctl "net.inet.carp.preempt=$ORIG_PREEMPT" >/dev/null 2>&1 || true
        sysctl "net.inet.carp.log=$ORIG_CARP_LOG" >/dev/null 2>&1 || true
    fi
    if [ "$CLIENT_BACKED_UP" = 1 ]; then
        remote_sh "$MULTI_CLIENT" <<'EOF' >/dev/null 2>&1 || true
ifconfig carp0 destroy 2>/dev/null || true
ifconfig pfsync0 destroy 2>/dev/null || true
EOF
        remote_restore "$MULTI_CLIENT" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

need_root
backup_system
GATEWAY_BACKED_UP=1
CLEANUP_SERVICES=""
CLEANUP_IFACES="carp0 pfsync0"
remote_backup "$MULTI_CLIENT"
CLIENT_BACKED_UP=1

apply_fixture carp_failover_live.toml
[ -f /etc/hostname.carp0 ] || fail "hostname.carp0 missing"
assert_contains "$(cat /etc/hostname.carp0)" 'vhid 43' "hostname.carp0 has vhid 43"
assert_contains "$(cat /etc/hostname.carp0)" 'carpdev em1' "hostname.carp0 has carpdev em1"
assert_contains "$(cat /etc/hostname.carp0)" 'pass "multi-carp-failover"' "hostname.carp0 has CARP passphrase"
assert_eq "$(ls -l /etc/hostname.carp0 | awk '{print $1}')" "-rw-------" "hostname.carp0 is mode 0600 (contains passphrase)"
[ -f /etc/hostname.pfsync0 ] || fail "hostname.pfsync0 missing"
assert_contains "$(cat /etc/hostname.pfsync0)" 'syncdev em1' "hostname.pfsync0 has syncdev em1"
assert_contains "$(ifconfig pfsync0 2>&1 || true)" 'syncdev: em1' "gateway pfsync0 live syncdev em1"
ha_anchor=$(pfctl -a opnrs-plugin-ha -sr 2>&1)
assert_contains "$ha_anchor" 'proto carp' "HA anchor passes CARP"
assert_contains "$ha_anchor" 'proto pfsync' "HA anchor passes pfsync"

gw_state=""
i=0
while [ "$i" -lt 80 ]; do
    gw_state=$(ifconfig carp0 2>&1 || true)
    if printf '%s' "$gw_state" | grep -q 'carp: MASTER'; then break; fi
    sleep 0.25
    i=$((i + 1))
done
assert_contains "$gw_state" 'carp: MASTER' "gateway carp0 is MASTER before failover"
assert_contains "$gw_state" 'inet 10.10.0.60' "gateway carp0 has VIP 10.10.0.60"

client_state=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
set -eu
ifconfig carp0 destroy >/dev/null 2>&1 || true
ifconfig pfsync0 destroy >/dev/null 2>&1 || true
ifconfig em1 up 2>/dev/null || true
ifconfig carp0 create
ifconfig carp0 inet 10.10.0.60/24 vhid 43 carpdev em1 advbase 1 advskew 120 pass multi-carp-failover up
ifconfig pfsync0 create
ifconfig pfsync0 syncdev em1 up
i=0
while [ "$i" -lt 100 ]; do
    if ifconfig carp0 2>/dev/null | grep -q 'carp: BACKUP'; then break; fi
    sleep 0.25
    i=$((i + 1))
done
ifconfig carp0
echo "---PFSYNC---"
ifconfig pfsync0
EOF
)
assert_contains "$client_state" 'carp: BACKUP' "client carp0 is BACKUP before failover"
assert_contains "$client_state" 'syncdev: em1' "client pfsync0 syncdev configured on em1"

# Failover: gateway carp0 down, client becomes MASTER.
ifconfig carp0 down
client_master=""
i=0
while [ "$i" -lt 120 ]; do
    client_master=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
ifconfig carp0 2>&1 || true
EOF
)
    if printf '%s' "$client_master" | grep -q 'carp: MASTER'; then break; fi
    sleep 0.25
    i=$((i + 1))
done
assert_contains "$client_master" 'carp: MASTER' "client carp0 became MASTER after gateway failure"

# Failback: gateway carp0 up with lower advskew/preempt, client returns BACKUP.
ifconfig carp0 up
gw_back=""
client_back=""
i=0
while [ "$i" -lt 120 ]; do
    gw_back=$(ifconfig carp0 2>&1 || true)
    client_back=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
ifconfig carp0 2>&1 || true
EOF
)
    if printf '%s' "$gw_back" | grep -q 'carp: MASTER' && printf '%s' "$client_back" | grep -q 'carp: BACKUP'; then break; fi
    sleep 0.25
    i=$((i + 1))
done
assert_contains "$gw_back" 'carp: MASTER' "gateway carp0 returned to MASTER after failback"
assert_contains "$client_back" 'carp: BACKUP' "client carp0 returned to BACKUP after failback"

# Second transition to confirm repeatability of the CARP state machine.
ifconfig carp0 down
client_master2=""
i=0
while [ "$i" -lt 120 ]; do
    client_master2=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
ifconfig carp0 2>&1 || true
EOF
)
    if printf '%s' "$client_master2" | grep -q 'carp: MASTER'; then break; fi
    sleep 0.25
    i=$((i + 1))
done
assert_contains "$client_master2" 'carp: MASTER' "client carp0 became MASTER again on second gateway down transition"
ifconfig carp0 up

pass "CARP failover multi-VM live test complete"
