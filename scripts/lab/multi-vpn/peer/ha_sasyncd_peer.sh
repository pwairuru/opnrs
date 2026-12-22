#!/bin/sh
# opnrs-peer sasyncd + IKEv2 test setup for the gateway sasyncd phase.
# Start iked before sasyncd so peer iked is not launched with -S (passive
# global mode). Peer sasyncd uses control none and only receives synced
# SAs; the gateway sasyncd controls its own iked as master.
. "$(dirname "$0")/peer_common.sh"
vm_peer iface-create carp0
ifconfig carp0 inet 10.30.0.100/24 vhid 100 carpdev em1 pass LabCarpPass2026 advbase 1 advskew 100 up
mkdir -p "$RUN"
install -m 600 "$R/peer/iked_sasyncd_peer.conf" "$RUN/iked.conf"
install -m 600 "$R/peer/sasyncd_peer.conf" "$RUN/sasyncd.conf"
vm_peer alias-add lo0 inet 10.31.0.2/32
# Enable IPv4 forwarding so the peer can forward tunnel traffic after failover.
sysctl net.inet.ip.forwarding=1 >/dev/null 2>&1 || true
vm_peer rc-start iked "-f $RUN/iked.conf"
vm_peer rc-start sasyncd "-c $RUN/sasyncd.conf"
