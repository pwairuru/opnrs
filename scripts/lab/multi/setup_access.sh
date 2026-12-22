#!/bin/sh
# One-time workstation setup for the multi-VM OPNrs lab tests.
#
# Copies the workstation lab SSH private key to /root/.ssh/id_rsa on
# opnrs-gw so gateway-root test scripts can SSH as wairuru + doas to the
# client and peer VMs.  The same key is already authorized on all lab VMs.
# Lab-only helper; do not reuse these machines or keys outside the lab.
#
# Usage from the workstation: sh scripts/lab/multi/setup_access.sh
set -eu

GW_HOST="${MULTI_GW:-192.168.100.144}"
CLIENT_HOST="${MULTI_CLIENT:-192.168.100.141}"
PEER_HOST="${MULTI_PEER:-192.168.100.142}"
GW_USER="${MULTI_SSH_USER:-wairuru}"
WS_KEY="${MULTI_WORKSTATION_KEY:-$HOME/.ssh/id_rsa}"
KNOWN_HOSTS="${MULTI_KNOWN_HOSTS:-/tmp/opnrs-multi-known_hosts}"

if [ ! -r "$WS_KEY" ]; then
    echo "workstation SSH key not readable: $WS_KEY" >&2
    exit 1
fi

ws_ssh() {
    host="$1"
    shift
    ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$KNOWN_HOSTS" -o ConnectTimeout=10 \
        -i "$WS_KEY" "$GW_USER@$host" "$@"
}

echo "checking SSH to gateway, client and peer"
for host in "$GW_HOST" "$CLIENT_HOST" "$PEER_HOST"; do
    ws_ssh "$host" 'doas true' >/dev/null
done

echo "installing workstation lab key as /root/.ssh/id_rsa on gateway $GW_HOST"
ws_ssh "$GW_HOST" "doas sh -c 'mkdir -p /root/.ssh && chmod 700 /root/.ssh'"
ws_ssh "$GW_HOST" 'doas tee /root/.ssh/id_rsa >/dev/null' < "$WS_KEY"
ws_ssh "$GW_HOST" 'doas chmod 600 /root/.ssh/id_rsa'

echo "verifying gateway root can reach client $CLIENT_HOST and peer $PEER_HOST with doas"
ws_ssh "$GW_HOST" "doas sh -c 'ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/opnrs-multi-known_hosts -o ConnectTimeout=10 -i /root/.ssh/id_rsa $GW_USER@$CLIENT_HOST \"doas true\" && ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/opnrs-multi-known_hosts -o ConnectTimeout=10 -i /root/.ssh/id_rsa $GW_USER@$PEER_HOST \"doas true\"'"

echo "multi-VM lab access ready"
