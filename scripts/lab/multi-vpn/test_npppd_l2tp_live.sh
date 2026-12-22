#!/bin/sh
# Live multi-VM npppd L2TP test: gateway npppd via opnrsd apply, verify
# control socket, UDP/1701 listen socket, pipex, local users file, and a real
# L2TPv2 SCCRQ/SCCRP/SCCCN control connection from opnrs-peer using Perl.
# OpenBSD 8.0 base has no L2TP/PPTP PPP client tool; this is recorded as a
# documented gap while the server control plane is verified end to end.
. "$(dirname "$0")/lib-vpn.sh"
install_cleanup_traps

deploy_all
gw_backup
peer_backup

GW_CLEANUP_SERVICES="npppd"

gw_apply npppd.toml
assert_gw_running npppd
assert_eq "$(gw_root sysctl -n net.pipex.enable)" "1" \
    "pipex enabled by npppd plugin apply"
assert_eq "$(gw_root stat -f '%Lp' /etc/npppd/opnrs-users)" "600" \
    "npppd users file is private 0600"
assert_gw_file_contains /etc/npppd/opnrs.conf 'tunnel L2TP protocol l2tp' \
    "rendered npppd.conf declares L2TP tunnel"
assert_gw_file_contains /etc/npppd/opnrs.conf 'listen on 10.30.0.1' \
    "rendered npppd.conf listens on transit 10.30.0.1"
assert_gw_file_contains /etc/npppd/opnrs-users 'labuser:' \
    "rendered npppd users file contains labuser"

if wait_cmd_gw 20 "npppctl session all >/dev/null 2>&1"; then
    pass "gateway npppctl session all responds on the npppd control socket"
else
    gw_root npppctl session all >&2 2>&1 || true
    fail "npppctl did not respond on the gateway"
fi
assert_wait_cmd_gw 15 "netstat -an -f inet -p udp 2>/dev/null | grep -F '10.30.0.1.1701'" \
    "gateway npppd UDP/1701 socket is bound to 10.30.0.1"

tools=$(peer_root sh -c 'for c in l2tp l2tpd xl2tpd pptp pppd pppoe; do if command -v "$c" >/dev/null 2>&1; then printf "%s=%s " "$c" "$(command -v "$c")"; else printf "%s=absent " "$c"; fi; done' 2>&1 || true)
log "peer client tool probe: $tools"
if peer_root sh -c 'for c in l2tp l2tpd xl2tpd pptp; do command -v "$c" >/dev/null 2>&1 && exit 0; done; exit 1'; then
    log "an L2TP/PPTP client binary is present; the Perl L2TPv2 control probe below still verifies npppd interoperability"
else
    log "no OpenBSD base L2TP/PPTP client tool found (base pppd is PPPoE/serial only); full PPP session handshake is a documented gap"
fi

probe=$(peer_root perl "$REMOTE_DIR/l2tp_probe.pl" 10.30.0.1 1701 10.30.0.2 5 2>&1 || true)
log "L2TP probe output: $probe"
assert_contains "$probe" 'L2TP SCCRP received' \
    "npppd replied with L2TP SCCRP to peer SCCRQ"
assert_contains "$probe" 'assigned-tunnel-id=' \
    "L2TP SCCRP contains a non-zero Assigned Tunnel ID AVP"
assert_contains "$probe" 'L2TP SCCCN sent' \
    "peer sent SCCCN to complete the L2TP control connection"
assert_contains "$probe" 'closed cleanly with npppd' \
    "peer sent StopCCN and closed the L2TP control connection"
pass "npppd live L2TP control-plane connection verified (full PPP session blocked by missing base L2TP client tool)"
