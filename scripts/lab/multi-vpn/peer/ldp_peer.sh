#!/bin/sh
# opnrs-peer LDP daemon start for the gateway LDP test.
. "$(dirname "$0")/peer_common.sh"
sysctl net.inet.ip.forwarding=1 >/dev/null 2>&1 || true
vm_peer alias-add em1 inet6 fd10:30::2/64
sleep 2
mkdir -p "$RUN"
install -m 600 "$R/peer/ldpd_peer.conf" "$RUN/ldpd.conf"
vm_peer rc-start ldpd "-f $RUN/ldpd.conf"
