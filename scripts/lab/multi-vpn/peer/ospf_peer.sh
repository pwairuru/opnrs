#!/bin/sh
# opnrs-peer OSPFv2/OSPFv3 daemon start for the gateway OSPF test.
. "$(dirname "$0")/peer_common.sh"
vm_peer iface-create vether0
ifconfig vether0 inet 10.32.0.1/24
ifconfig vether0 inet6 fd10:32::1/64
vm_peer alias-add em1 inet6 fd10:30::2/64
sysctl net.inet.ip.forwarding=1 >/dev/null 2>&1 || true
sysctl net.inet6.ip6.forwarding=1 >/dev/null 2>&1 || true
sleep 2
mkdir -p "$RUN"
install -m 600 "$R/peer/ospfd_peer.conf" "$RUN/ospfd.conf"
install -m 600 "$R/peer/ospf6d_peer.conf" "$RUN/ospf6d.conf"
vm_peer rc-start ospfd "-f $RUN/ospfd.conf"
vm_peer rc-start ospf6d "-f $RUN/ospf6d.conf"
