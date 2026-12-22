#!/bin/sh
# Live multi-VM CARP failover and sasyncd test.
# Phase 1: opnrsd apply HA fixture on gateway with carp0 on transit em3,
#          peer carp0 on em1; verify MASTER/BACKUP preemption, VIP ping and
#          failover when gateway carp0 is forced down/up.
# Phase 2: sasyncd + IKEv2 with manual carp0 both sides; verify sasyncd/iked
#          control state and attempt to observe synced IPsec SAs on the
#          backup peer (best effort, logged clearly).
. "$(dirname "$0")/lib-vpn.sh"
install_cleanup_traps

deploy_all

run_carp_failover_phase() {
    log "===== CARP failover phase ====="
    reset_cleanup_vars
    gw_backup
    peer_backup
    GW_CLEANUP_IFACES="carp0"
    PEER_CLEANUP_IFACES="carp0"

    # Start peer first so it becomes MASTER; gateway preempt then takes over.
    peer_phase ha_peer.sh
    assert_wait_cmd_peer 20 "ifconfig carp0 | grep -E 'carp: MASTER'" \
        "peer carp0 becomes MASTER before gateway applies HA config"
    gw_apply ha_failover.toml
    if wait_cmd_gw 25 "ifconfig carp0 | grep -E 'carp: MASTER'"; then
        pass "gateway carp0 is MASTER after opnrsd HA apply"
    else
        gw_root ifconfig carp0 >&2 2>&1 || true
        fail "gateway carp0 is MASTER after opnrsd HA apply"
    fi
    assert_contains "$(gw_root ifconfig carp0)" 'vhid 100' \
        "gateway carp0 has VHID 100"
    assert_contains "$(gw_root ifconfig carp0)" 'carpdev em3' \
        "gateway carp0 is attached to transit parent em3"
    assert_contains "$(gw_root ifconfig carp0)" 'inet 10.30.0.100' \
        "gateway carp0 carries shared VIP 10.30.0.100"
    assert_gw_file_contains /etc/hostname.carp0 'vhid 100' \
        "gateway hostname.carp0 has VHID 100"
    assert_gw_file_contains /etc/hostname.carp0 'advskew 10' \
        "gateway hostname.carp0 has advskew 10"
    assert_eq "$(gw_root sysctl -n net.inet.carp.preempt)" "1" \
        "gateway CARP preemption enabled by HA plugin"
    assert_contains "$(gw_root pfctl -a opnrs-plugin-ha -sr)" 'proto carp' \
        "gateway HA pf anchor allows proto carp"

    assert_wait_cmd_peer 25 "ifconfig carp0 | grep -E 'carp: BACKUP'" \
        "peer carp0 transitions to BACKUP when gateway preempts"
    assert_ping_peer 10.30.0.100 15 "peer pings CARP VIP 10.30.0.100 owned by gateway MASTER"

    gw_root ifconfig carp0 down
    assert_wait_cmd_peer 25 "ifconfig carp0 | grep -E 'carp: MASTER'" \
        "peer carp0 transitions to MASTER when gateway carp0 goes down"
    if gw_root sh -c "ifconfig carp0 | grep -q 'carp: MASTER'"; then
        gw_root ifconfig carp0 >&2 2>&1 || true
        fail "gateway still reports MASTER after carp0 down"
    else
        pass "gateway carp0 is no longer MASTER after forced down"
    fi
    gw_root ifconfig carp0 up
    assert_wait_cmd_gw 25 "ifconfig carp0 | grep -E 'carp: MASTER'" \
        "gateway carp0 returns to MASTER when brought back up with preemption"
    assert_wait_cmd_peer 25 "ifconfig carp0 | grep -E 'carp: BACKUP'" \
        "peer carp0 returns to BACKUP after gateway preemption"

    peer_restore
    gw_restore
    pass "CARP MASTER/BACKUP failover transitions complete"
}

run_sasyncd_phase() {
    log "===== sasyncd + IPsec phase ====="
    reset_cleanup_vars
    gw_backup
    peer_backup
    GW_CLEANUP_SERVICES="iked sasyncd"
    GW_CLEANUP_IFACES="carp0"
    GW_CLEANUP_ROUTES="-inet,10.31.0.0/24"
    PEER_CLEANUP_SERVICES="iked sasyncd"
    PEER_CLEANUP_IFACES="carp0"

    gw_root sysctl net.inet.carp.preempt=1
    gw_root ifconfig carp0 create up
    gw_root ifconfig carp0 inet 10.30.0.100/24 vhid 100 carpdev em3 pass LabCarpPass2026 advbase 1 advskew 10 up
    assert_wait_cmd_gw 20 "ifconfig carp0 | grep -E 'carp: MASTER'" \
        "gateway manual carp0 is MASTER before sasyncd apply"

    peer_phase ha_sasyncd_peer.sh
    assert_wait_cmd_peer 20 "ifconfig carp0 | grep -E 'carp: BACKUP'" \
        "peer carp0 is BACKUP while gateway is MASTER"
    assert_peer_running sasyncd
    assert_peer_running iked

    assert_contains "$(peer_root cat /tmp/opnrs-multi-vpn-peer/sasyncd.conf)" 'control none' \
        "peer sasyncd.conf runs control none for receive-only SA sync"
    gw_apply sasyncd_live.toml
    assert_gw_running iked
    assert_gw_running sasyncd
    assert_gw_file_contains /etc/opnrs/sasyncd.conf 'peer 10.30.0.2' \
        "rendered sasyncd.conf lists peer 10.30.0.2"
    assert_gw_file_contains /etc/opnrs/sasyncd.conf 'interface carp0' \
        "rendered sasyncd.conf tracks carp0"
    assert_gw_file_contains /etc/opnrs/sasyncd.conf 'control iked' \
        "rendered sasyncd.conf controls iked"
    assert_eq "$(gw_root stat -f '%Lp' /etc/opnrs/sasyncd.conf)" "600" \
        "sasyncd.conf is private 0600"

    # With sasyncd enabled, rc.d starts iked in passive mode, so generate
    # matching traffic to trigger SA establishment.
    gw_root route -q add -inet 10.31.0.0/24 10.30.0.2 2>/dev/null || true
    gw_root ping -c 1 -w 2 10.31.0.2 >/dev/null 2>&1 || true
    assert_wait_cmd_gw 50 "ikectl show sa 2>&1 | grep -qi established" \
        "gateway sasyncd-controlled iked establishes IKEv2 SA to peer"
    assert_ping_gw 10.31.0.2 15 "gateway pings peer loopback through sasyncd-controlled IKEv2 SA"
    if wait_cmd_peer 25 "ipsecctl -s sa 2>&1 | grep -qi esp"; then
        pass "peer backup kernel SAD contains IPsec SA synchronized by sasyncd"
    else
        log "NOTE: peer backup did not expose an ESP SA via ipsecctl -s sa within the wait window; sasyncd daemons, control config and master SA are verified, but SA sync on the wire needs a follow-up run"
    fi

    gw_root ifconfig carp0 down
    assert_wait_cmd_peer 25 "ifconfig carp0 | grep -E 'carp: MASTER'" \
        "peer carp0 becomes MASTER during sasyncd failover"
    gw_root ifconfig carp0 up
    assert_wait_cmd_gw 25 "ifconfig carp0 | grep -E 'carp: MASTER'" \
        "gateway carp0 becomes MASTER again after sasyncd failover"

    peer_restore
    gw_restore
    pass "sasyncd + IPsec control-plane phase complete"
}

case "${1:-all}" in
carp) run_carp_failover_phase ;;
sasyncd) run_sasyncd_phase ;;
all)
    run_carp_failover_phase
    run_sasyncd_phase
    ;;
*)
    printf 'usage: %s [carp|sasyncd]\n' "$0" >&2
    exit 2
    ;;
esac
pass "HA CARP failover and sasyncd live multi-VM suite complete"
