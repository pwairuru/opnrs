#!/bin/sh
# Live multi-VM OpenVPN test:
# - installs the openvpn package on opnrs-gw through the real OPNrs plugin
#   enable API (temporary throwaway opnrsd serve root using the ISO bundle),
# - copies the gateway offline bundle to opnrs-peer and installs openvpn there
#   with pkg_add -I from only the openvpn dependency closure,
# - generates CA/server/client certificates with base openssl(1),
# - applies openvpn.toml through opnrsd on the gateway (server on tun3),
# - starts an OpenVPN client on the peer and verifies the real tunnel, logs and
#   ping in both directions on 10.40.9.0/24,
# - restores both VMs and removes packages that were not installed before.
. "$(dirname "$0")/lib-vpn.sh"
install_cleanup_traps

PACKAGES_SNAPSHOTTED=0
GW_OPENVPN_USER_ADDED=0
PEER_OPENVPN_USER_ADDED=0

test_after_restore() {
    if [ "$PACKAGES_SNAPSHOTTED" = 1 ]; then
        gw_pkg_remove_new || true
        peer_pkg_remove_new || true
        if [ "$GW_OPENVPN_USER_ADDED" = 1 ]; then
            gw_root sh -c 'userdel _openvpn >/dev/null 2>&1 || true; groupdel _openvpn >/dev/null 2>&1 || true' || true
        fi
        if [ "$PEER_OPENVPN_USER_ADDED" = 1 ]; then
            peer_root sh -c 'userdel _openvpn >/dev/null 2>&1 || true; groupdel _openvpn >/dev/null 2>&1 || true' || true
        fi
        PACKAGES_SNAPSHOTTED=0
        gw_root rm -rf $BUNDLE_DIR >/dev/null 2>&1 || true
        peer_root rm -rf $BUNDLE_DIR >/dev/null 2>&1 || true
    fi
}

deploy_all
gw_backup
peer_backup
gw_pkg_snapshot
peer_pkg_snapshot
PACKAGES_SNAPSHOTTED=1
if ! gw_root sh -c 'id _openvpn >/dev/null 2>&1'; then
    GW_OPENVPN_USER_ADDED=1
fi
if ! peer_root sh -c 'id _openvpn >/dev/null 2>&1'; then
    PEER_OPENVPN_USER_ADDED=1
fi

GW_CLEANUP_SERVICES="opnrs_openvpn_labserver"
GW_CLEANUP_IFACES="tun3"
PEER_CLEANUP_IFACES="tun3"

gw_enable_openvpn_via_api
if gw_root sh -c "pkg_info -q | grep -q '^openvpn-'"; then
    pass "openvpn package installed on gateway through OPNrs plugin enable API"
else
    fail "pkg_info does not list an installed openvpn package on gateway"
fi
gw_root test -x /usr/local/sbin/openvpn \
    || fail "gateway /usr/local/sbin/openvpn missing after plugin enable"
pass "gateway openvpn binary is present at /usr/local/sbin/openvpn"

copy_gw_bundle_to_peer
peer_root sh "$REMOTE_DIR/vm_peer.sh" install-from-bundle $BUNDLE_DIR openvpn
peer_root test -x /usr/local/sbin/openvpn \
    || fail "peer /usr/local/sbin/openvpn missing after bundle install"
pass "openvpn installed on peer from copied offline bundle"

gw_generate_openvpn_pki
gw_root mkdir -p /etc/opnrs/openvpn
gw_root chmod 755 /etc/opnrs /etc/opnrs/openvpn /etc/opnrs/openvpn-lab /etc/opnrs/openvpn-lab/pki
copy_gw_openvpn_client_pki

# The current OpenVPN rc.d renderer emits `#!/bin/sh` (rc.subr requires
# /bin/ksh), daemon flags without `--daemon`, and daemon_user="_openvpn"
# (cannot open /dev/tun3 or configure routes). Applying openvpn.toml on the
# gateway will therefore fail at the reload step until that renderer is fixed;
# this test deliberately exercises the real opnrsd apply path rather than
# bypassing it.
gw_apply openvpn.toml 755
assert_gw_running opnrs_openvpn_labserver
assert_gw_file_contains /etc/opnrs/openvpn/labserver.conf 'mode server' \
    "rendered OpenVPN server config uses server mode"
assert_gw_file_contains /etc/opnrs/openvpn/labserver.conf 'server 10.40.9.0 255.255.255.0' \
    "rendered OpenVPN server config declares tunnel network 10.40.9.0/24"
assert_gw_file_contains /etc/opnrs/openvpn/labserver.conf 'tls-server' \
    "rendered OpenVPN server config enables TLS server"
if gw_root test -x /etc/rc.d/opnrs_openvpn_labserver; then
    pass "generated rc.d service /etc/rc.d/opnrs_openvpn_labserver exists and is executable"
else
    fail "generated OpenVPN rc.d service missing or not executable"
fi
assert_wait_cmd_gw 20 "netstat -an -f inet -p udp 2>/dev/null | grep -F '*.1194'" \
    "gateway OpenVPN server is listening on UDP/1194"
assert_wait_cmd_gw 20 "ps -ax -o command | grep -F 'openvpn --config /etc/opnrs/openvpn/labserver.conf'" \
    "gateway OpenVPN server process is running with generated config"

peer_phase openvpn_peer.sh
assert_wait_cmd_peer 30 "grep -F 'Initialization Sequence Completed' /tmp/opnrs-multi-vpn-peer/openvpn/client.log" \
    "peer OpenVPN client log reports Initialization Sequence Completed"
assert_wait_cmd_peer 20 "ifconfig tun3 2>/dev/null | grep -E 'inet 10\\.40\\.9\\.'" \
    "peer tun3 received an address from 10.40.9.0/24"
peer_ip=$(peer_root sh -c "ifconfig tun3 | awk '/inet 10\\.40\\.9\\./ {print \$2; exit}'" 2>/dev/null || true)
[ -n "$peer_ip" ] || fail "could not read peer OpenVPN tunnel IP from tun3"
log "peer OpenVPN tunnel address: $peer_ip"

assert_ping_gw "$peer_ip" 25 "gateway pings peer OpenVPN tunnel address $peer_ip"
assert_ping_peer 10.40.9.1 25 "peer pings gateway OpenVPN tunnel address 10.40.9.1"

srvlog=$(gw_root sh -c 'grep -i openvpn /var/log/messages /var/log/daemon 2>/dev/null | tail -5' 2>/dev/null || true)
if [ -n "$srvlog" ]; then
    log "gateway OpenVPN syslog lines: $srvlog"
    pass "gateway syslog contains OpenVPN server log lines"
else
    log "no OpenVPN lines in gateway /var/log/messages or /var/log/daemon (rc.subr does not create a per-service log file); server status, process, UDP listener and tunnel are verified"
fi
pass "OpenVPN live server/client tunnel complete"
