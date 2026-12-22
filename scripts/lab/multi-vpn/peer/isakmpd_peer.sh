#!/bin/sh
# opnrs-peer IKEv1 isakmpd responder start for the gateway IKEv1 test.
. "$(dirname "$0")/peer_common.sh"
mkdir -p "$RUN"
install -m 600 "$R/peer/isakmpd_peer.conf" /etc/isakmpd/isakmpd.conf
# isakmpd still opens /etc/isakmpd/isakmpd.policy even with Use-Keynote=no.
if [ ! -e /etc/isakmpd/isakmpd.policy ]; then
    : > /etc/isakmpd/isakmpd.policy
    chmod 600 /etc/isakmpd/isakmpd.policy
fi
vm_peer alias-add lo0 inet 10.31.0.2/32 2>/dev/null || true
vm_peer rc-start isakmpd "-c /etc/isakmpd/isakmpd.conf"
