#!/bin/sh
# opnrs-peer OpenVPN client start for the gateway OpenVPN test.
# Requires the openvpn package installed from the copied offline bundle and
# the gateway-generated client PKI copied to $RUN/openvpn by the test script.
. "$(dirname "$0")/peer_common.sh"
[ -x /usr/local/sbin/openvpn ] || { printf 'openvpn binary missing\n' >&2; exit 1; }
mkdir -p "$RUN/openvpn"
install -m 600 "$R/peer/openvpn_client.conf" "$RUN/openvpn/client.conf"
rm -f "$RUN/openvpn/client.pid" "$RUN/openvpn/client.log"
/usr/local/sbin/openvpn --config "$RUN/openvpn/client.conf" \
    --daemon opnrs-lab-client --writepid "$RUN/openvpn/client.pid" \
    --log "$RUN/openvpn/client.log"
i=0
while [ ! -s "$RUN/openvpn/client.pid" ] && [ "$i" -lt 20 ]; do
    sleep 0.25
    i=$((i + 1))
done
[ -s "$RUN/openvpn/client.pid" ] || {
    cat "$RUN/openvpn/client.log" 2>/dev/null >&2 || true
    exit 1
}
vm_peer record-pidfile "$RUN/openvpn/client.pid"
peer_log "OpenVPN client started with pid $(cat "$RUN/openvpn/client.pid")"
