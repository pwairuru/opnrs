#!/bin/sh
# Multi-VM live test: multi-WAN gateway groups rendered into pf route-to and
# reply-to rules, plus CARP on the shared LAN between gateway and client VM
# (client acts as a native ifconfig second CARP node) with MASTER/BACKUP
# failover/failback and pfsync interface verification.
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

apply_fixture multwan_ha_live.toml

filter_rules=$(pfctl -a opnrs-filter -sr 2>&1)
failover_line=$(printf '%s\n' "$filter_rules" | grep -F 'label "multi-route-failover"' || true)
lb_line=$(printf '%s\n' "$filter_rules" | grep -F 'label "multi-route-lb"' || true)
reply_line=$(printf '%s\n' "$filter_rules" | grep -F 'label "multi-reply-edge"' || true)
assert_contains "$failover_line" 'route-to 192.168.100.1' "failover gateway group rendered route-to WAN1 address"
assert_contains "$(cat /etc/opnrs/pf/opnrs-filter.anchor)" 'route-to { 192.168.100.1 weight 2, 10.30.0.2 weight 1 }' "load-balance gateway group rendered weighted route-to target"
assert_contains "$lb_line" 'label "multi-route-lb"' "load-balance rule loaded in kernel filter anchor"
assert_contains "$lb_line" 'round-robin' "load-balance rule uses round-robin pool in kernel filter anchor"
assert_contains "$reply_line" 'reply-to 192.168.100.1' "reply-to rule rendered resolved failover group target"

ha_anchor=$(pfctl -a opnrs-plugin-ha -sr 2>&1)
assert_contains "$ha_anchor" 'proto carp' "HA pf anchor allows CARP"
assert_contains "$ha_anchor" 'on em1 proto pfsync' "HA pf anchor allows pfsync on LAN em1"

preempt=$(sysctl -n net.inet.carp.preempt 2>/dev/null || true)
assert_eq "$preempt" "1" "net.inet.carp.preempt enabled by HA apply"
carp_log=$(sysctl -n net.inet.carp.log 2>/dev/null || true)
assert_eq "$carp_log" "2" "net.inet.carp.log enabled by HA apply"

gw_carp=""
i=0
while [ "$i" -lt 80 ]; do
    gw_carp=$(ifconfig carp0 2>&1 || true)
    if printf '%s' "$gw_carp" | grep -q 'carp: MASTER'; then break; fi
    sleep 0.25
    i=$((i + 1))
done
assert_contains "$gw_carp" 'carp: MASTER' "gateway carp0 entered MASTER state"
assert_contains "$gw_carp" 'vhid 42' "gateway carp0 has vhid 42"
assert_contains "$gw_carp" 'carpdev em1' "gateway carp0 attached to em1"
assert_contains "$gw_carp" 'inet 10.10.0.50' "gateway carp0 carries VIP 10.10.0.50"
gw_pfsync=$(ifconfig pfsync0 2>&1 || true)
assert_contains "$gw_pfsync" 'syncdev: em1' "gateway pfsync0 syncdev is em1"

client_carp_out=$(remote_sh "$MULTI_CLIENT" 42 10.10.0.50 multi-carp-secret 120 <<'EOF' || true
set -eu
vhid="$1"
vip="$2"
carp_pass="$3"
advskew="$4"
ifconfig carp0 destroy >/dev/null 2>&1 || true
ifconfig pfsync0 destroy >/dev/null 2>&1 || true
ifconfig em1 up 2>/dev/null || true
ifconfig carp0 create
ifconfig carp0 inet "$vip/24" vhid "$vhid" carpdev em1 advbase 1 advskew "$advskew" pass "$carp_pass" up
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
assert_contains "$client_carp_out" 'carp: BACKUP' "client second CARP node entered BACKUP state with higher advskew"
assert_contains "$client_carp_out" 'vhid 42' "client carp0 uses vhid 42"
assert_contains "$client_carp_out" 'carpdev em1' "client carp0 attached to shared LAN em1"
assert_contains "$client_carp_out" 'syncdev: em1' "client pfsync0 configured on shared LAN em1"

# Force gateway CARP down and observe client promotion to MASTER.
ifconfig carp0 down
client_master=""
i=0
while [ "$i" -lt 100 ]; do
    client_master=$(remote_sh "$MULTI_CLIENT" <<'EOF' || true
ifconfig carp0 2>&1 || true
EOF
)
    if printf '%s' "$client_master" | grep -q 'carp: MASTER'; then break; fi
    sleep 0.25
    i=$((i + 1))
done
assert_contains "$client_master" 'carp: MASTER' "client carp0 promoted to MASTER after gateway carp0 down"

# Bring gateway CARP back and verify preemption returns it to MASTER.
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
    if printf '%s' "$gw_back" | grep -q 'carp: MASTER' && printf '%s' "$client_back" | grep -q 'carp: BACKUP'; then
        break
    fi
    sleep 0.25
    i=$((i + 1))
done
assert_contains "$gw_back" 'carp: MASTER' "gateway carp0 returned to MASTER after failback"
assert_contains "$client_back" 'carp: BACKUP' "client carp0 returned to BACKUP after gateway failback"

log "HA config sync between gateway and client/peer left disabled: client and peer have no isolated OPNrs daemon; live test_ha_sync.sh covers config sync"
pass "multi-WAN and HA CARP/pfsync multi-VM live test complete"
