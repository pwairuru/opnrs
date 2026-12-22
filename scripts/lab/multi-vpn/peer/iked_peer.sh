#!/bin/sh
# opnrs-peer IKEv2 responder start for the gateway IKEv2 test.
. "$(dirname "$0")/peer_common.sh"
mkdir -p "$RUN"
install -m 600 "$R/peer/iked_peer.conf" "$RUN/iked.conf"
vm_peer alias-add lo0 inet 10.31.0.2/32
vm_peer rc-start iked "-f $RUN/iked.conf"
