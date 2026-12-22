#!/bin/sh
# Multi-VM tunnel test: OPNrs-configured GIF, GRE and VXLAN point-to-point
# tunnels from gateway (10.30.0.1) to peer (10.30.0.2), verified with ICMP
# across the real VirtualBox intnet transit link.
. "$(dirname "$0")/lib.sh"

GATEWAY_BACKED_UP=0
PEER_BACKED_UP=0
PEER_GRE_ORIG="0"
PEER_IPIP_ORIG="0"

cleanup() {
    if [ "$PEER_BACKED_UP" = 1 ]; then
        remote_sh "$MULTI_PEER" <<EOF >/dev/null 2>&1 || true
for i in gif0 gre0 vxlan0; do ifconfig \$i destroy 2>/dev/null || true; done
route -qn delete -net 10.40.0.0/24 2>/dev/null || true
route -qn delete -net 10.41.0.0/24 2>/dev/null || true
route -qn delete -net 10.42.0.0/24 2>/dev/null || true
sysctl net.inet.gre.allow=$PEER_GRE_ORIG >/dev/null 2>&1 || true
sysctl net.inet.ipip.allow=$PEER_IPIP_ORIG >/dev/null 2>&1 || true
EOF
        remote_restore "$MULTI_PEER" >/dev/null 2>&1 || true
    fi
    if [ "$GATEWAY_BACKED_UP" = 1 ]; then
        restore_system >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

need_root
backup_system
GATEWAY_BACKED_UP=1
# The transit interface must stay in the default routing domain for the
# underlay addresses used by the tunnel endpoints.
ifconfig em3 rdomain 0 >/dev/null 2>&1 || true
CLEANUP_IFACES="gif0 gre0 vxlan0"
remote_backup "$MULTI_PEER"
PEER_BACKED_UP=1
PEER_GRE_ORIG=$(remote_sh "$MULTI_PEER" <<'EOF' | tr -d '\r\n'
sysctl -n net.inet.gre.allow 2>/dev/null || echo 0
EOF
)
PEER_IPIP_ORIG=$(remote_sh "$MULTI_PEER" <<'EOF' | tr -d '\r\n'
sysctl -n net.inet.ipip.allow 2>/dev/null || echo 0
EOF
)

remote_sh "$MULTI_PEER" <<'EOF'
set -eu
sysctl net.inet.gre.allow=1 >/dev/null 2>&1 || true
sysctl net.inet.ipip.allow=1 >/dev/null 2>&1 || true
for i in gif0 gre0 vxlan0; do ifconfig "$i" destroy 2>/dev/null || true; done
ifconfig gif0 create
ifconfig gif0 tunnel 10.30.0.2 10.30.0.1
ifconfig gif0 inet 10.40.0.2/24
ifconfig gif0 up
route -qn add -net 10.40.0.0/24 -iface 10.40.0.2
ifconfig gre0 create
ifconfig gre0 tunnel 10.30.0.2 10.30.0.1
ifconfig gre0 inet 10.41.0.2/24
ifconfig gre0 up
route -qn add -net 10.41.0.0/24 -iface 10.41.0.2
ifconfig vxlan0 create
ifconfig vxlan0 tunnel 10.30.0.2 10.30.0.1
ifconfig vxlan0 vnetid 100
ifconfig vxlan0 mtu 1400
ifconfig vxlan0 inet 10.42.0.2/24
ifconfig vxlan0 up
EOF
pass "peer GIF/GRE/VXLAN tunnel endpoints created"

apply_fixture tunnels_live.toml
for spec in "gif0:10.40.0.2" "gre0:10.41.0.2" "vxlan0:10.42.0.2"; do
    dev=${spec%%:*}
    target=${spec##*:}
    case "$dev" in
        vxlan0) assert_contains "$(cat /etc/hostname.vxlan0)" 'vnetid 100' "gateway vxlan hostname rendered" ;;
        gre0) assert_contains "$(cat /etc/hostname.gre0)" 'tunnelttl 64' "gateway gre hostname rendered" ;;
        gif0) assert_contains "$(cat /etc/hostname.gif0)" 'tunnel 10.30.0.1 10.30.0.2' "gateway gif hostname rendered" ;;
    esac
    ok=0
    i=0
    while [ "$i" -lt 30 ]; do
        if ping -c 2 -w 2 "$target" >/dev/null 2>&1; then
            ok=1
            break
        fi
        sleep 0.5
        i=$((i + 1))
    done
    [ "$ok" = 1 ] && pass "gateway ping via $dev tunnel reached $target" || fail "ping via $dev tunnel to $target failed"
done
assert_eq "$(sysctl -n net.inet.gre.allow 2>/dev/null || echo 0)" "1" "gateway net.inet.gre.allow enabled"
assert_eq "$(sysctl -n net.inet.ipip.allow 2>/dev/null || echo 0)" "1" "gateway net.inet.ipip.allow enabled"
pass "multi-VM GIF/GRE/VXLAN tunnel live test complete"
