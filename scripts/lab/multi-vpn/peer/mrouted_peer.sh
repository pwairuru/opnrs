#!/bin/sh
# opnrs-peer mrouted start for the gateway mrouted test.
. "$(dirname "$0")/peer_common.sh"
vm_peer iface-create vether0
ifconfig vether0 inet 10.32.0.1/24
sysctl net.inet.ip.mforwarding=1 >/dev/null 2>&1 || true
mkdir -p "$RUN"
install -m 600 "$R/peer/mrouted_peer.conf" "$RUN/mrouted.conf"
vm_peer rc-start mrouted "-c $RUN/mrouted.conf"
