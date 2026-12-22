#!/bin/sh
# opnrs-peer BGP daemon start for the gateway BGP test.
. "$(dirname "$0")/peer_common.sh"
vm_peer iface-create vether0
ifconfig vether0 inet 10.32.0.1/24
ifconfig vether0 inet6 fd10:32::1/48
vm_peer alias-add em1 inet6 fd10:30::2/64
sysctl net.inet.ip.forwarding=1 >/dev/null 2>&1 || true
sleep 2
mkdir -p "$RUN"
install -m 600 "$R/peer/bgpd_peer.conf" "$RUN/bgpd.conf"
vm_peer rc-start bgpd "-f $RUN/bgpd.conf"
