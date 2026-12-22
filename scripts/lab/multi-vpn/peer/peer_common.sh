#!/bin/sh
# Sourced by peer-side phase scripts run as root on opnrs-peer.
set -eu
R="${REMOTE_DIR:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}"
S="${PEER_STATE_DIR:-/tmp/opnrs-multi-vpn-peer-state}"
RUN="${PEER_RUN_DIR:-/tmp/opnrs-multi-vpn-peer}"
vm_peer() {
    sh "$R/vm_peer.sh" "$@"
}
peer_log() {
    printf '[multi-vpn:peer] %s\n' "$*"
}
