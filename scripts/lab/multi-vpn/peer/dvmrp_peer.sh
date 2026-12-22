#!/bin/sh
# opnrs-peer DVMRP daemon start for the gateway DVMRP test.
. "$(dirname "$0")/peer_common.sh"
sysctl net.inet.ip.mforwarding=1 >/dev/null 2>&1 || true
mkdir -p "$RUN"
install -m 600 "$R/peer/dvmrpd_peer.conf" "$RUN/dvmrpd.conf"
vm_peer rc-start dvmrpd "-f $RUN/dvmrpd.conf"
