#!/bin/sh
# opnrs-peer RIP/RIPng daemon start for the gateway RIP test.
. "$(dirname "$0")/peer_common.sh"
vm_peer iface-create vether0
ifconfig vether0 inet 10.32.0.1/24
ifconfig vether0 inet6 fd10:32::1/64
vm_peer alias-add em1 inet6 fd10:30::2/64
sysctl net.inet.ip.forwarding=1 >/dev/null 2>&1 || true
sysctl net.inet6.ip6.forwarding=1 >/dev/null 2>&1 || true
sleep 2
mkdir -p "$RUN"
install -m 600 "$R/peer/ripd_peer.conf" "$RUN/ripd.conf"
vm_peer rc-start ripd "-f $RUN/ripd.conf"
vm_peer rc-start route6d "-u"
