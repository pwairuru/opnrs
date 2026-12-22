#!/bin/sh
# Live multi-VM multicast routing tests: DVMRP (dvmrpd + dvmrpctl neighbor)
# and mrouted startup/forwarding on gateway and peer over transit em3/em1.
. "$(dirname "$0")/lib-vpn.sh"
install_cleanup_traps

deploy_all

run_dvmrp_phase() {
    log "===== DVMRP phase ====="
    reset_cleanup_vars
    gw_backup
    peer_backup
    GW_CLEANUP_SERVICES="dvmrpd"
    PEER_CLEANUP_SERVICES="dvmrpd"

    gw_apply dvmrp.toml
    peer_phase dvmrp_peer.sh

    assert_gw_running dvmrpd
    assert_peer_running dvmrpd
    assert_eq "$(gw_root sysctl -n net.inet.ip.mforwarding)" "1" \
        "gateway multicast forwarding enabled by opnrsd apply"
    assert_eq "$(peer_root sysctl -n net.inet.ip.mforwarding)" "1" \
        "peer multicast forwarding enabled for dvmrpd"
    assert_wait_cmd_gw 20 "dvmrpctl show interfaces | grep -F 'em3'" "gateway dvmrpctl reports em3"
    assert_wait_cmd_peer 20 "dvmrpctl show interfaces | grep -F 'em1'" "peer dvmrpctl reports em1"
    assert_wait_cmd_gw 45 "dvmrpctl show neighbor | grep -F '10.30.0.2'" \
        "gateway DVMRP neighbor table contains peer 10.30.0.2"
    assert_wait_cmd_peer 45 "dvmrpctl show neighbor | grep -F '10.30.0.1'" \
        "peer DVMRP neighbor table contains gateway 10.30.0.1"
    pass "DVMRP live adjacency complete"

    peer_restore
    gw_restore
}

run_mrouted_phase() {
    log "===== mrouted phase ====="
    reset_cleanup_vars
    gw_backup
    peer_backup
    GW_CLEANUP_SERVICES="mrouted"
    GW_CLEANUP_IFACES="vether0"
    PEER_CLEANUP_SERVICES="mrouted"
    PEER_CLEANUP_IFACES="vether0"

    gw_root ifconfig vether0 create up
    gw_apply mrouted.toml
    peer_phase mrouted_peer.sh

    assert_gw_running mrouted
    assert_peer_running mrouted
    assert_eq "$(gw_root sysctl -n net.inet.ip.mforwarding)" "1" \
        "gateway multicast forwarding enabled for mrouted"
    assert_eq "$(peer_root sysctl -n net.inet.ip.mforwarding)" "1" \
        "peer multicast forwarding enabled for mrouted"
    assert_gw_file_contains /etc/opnrs/mrouted.conf 'phyint em3' \
        "gateway rendered mrouted.conf includes phyint em3"
    assert_gw_file_contains /etc/opnrs/mrouted.conf 'phyint vether0' \
        "gateway rendered mrouted.conf includes phyint vether0"
    assert_wait_cmd_gw 20 "ps -ax -o command | grep -F 'mrouted -c /etc/opnrs/mrouted.conf'" \
        "gateway mrouted process runs with generated configuration"
    assert_wait_cmd_peer 20 "ps -ax -o command | grep -F 'mrouted -c /tmp/opnrs-multi-vpn-peer/mrouted.conf'" \
        "peer mrouted process runs with peer configuration"
    pass "mrouted live gateway/peer startup complete (no native mrouted control tool)"

    peer_restore
    gw_restore
}

run_dvmrp_phase
run_mrouted_phase
pass "DVMRP and mrouted live multicast phases complete"
