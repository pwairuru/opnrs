#!/bin/sh
# Real pf(4) data-plane test using OPNrs anchor layout (nat -> filter, default deny).
# Usage on VM: doas sh 02_pf_dataplane.sh start|block|allow|stop
# Probes must come from an EXTERNAL host (e.g. workstation):
#   nc -z -w 2 <VM_IP> 18081   # exit 0 = allowed, timeout = blocked
# Never locks out SSH: port 22 pass rule is always first in the filter anchor.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$here/lib.sh"
need_root
need_cmd pfctl
PF_DIR="$LAB_DIR/pf"
BACKUP="$LAB_DIR/pf.conf.orig"
CLIENT_IP="${CLIENT_IP:-192.168.100.139}"
WAN_IF="${WAN_IF:-em0}"
PORT="${TEST_PORT:-18081}"

write_rules() {
	cat > "$PF_DIR/pf.conf" <<RULES
# Managed by opnrs lab test - do not edit
set skip on lo0
set block-policy drop
set state-policy floating
set optimization normal
table <LAB_CLIENTS> persist { $CLIENT_IP }
anchor "opnrs-nat"
load anchor "opnrs-nat" from "$PF_DIR/opnrs-nat.anchor"
anchor "opnrs-filter"
load anchor "opnrs-filter" from "$PF_DIR/opnrs-filter.anchor"
RULES
	printf '# Managed by opnrs lab test - do not edit\n' > "$PF_DIR/opnrs-nat.anchor"
	cat > "$PF_DIR/opnrs-filter.anchor" <<RULES
# Managed by opnrs lab test - do not edit
pass in quick on $WAN_IF inet proto tcp from any to any port 22 keep state label "lab-ssh"
pass in quick on $WAN_IF inet proto tcp from <LAB_CLIENTS> to any port $PORT keep state label "lab-allow"
pass out quick on $WAN_IF inet from any to any keep state label "lab-out"
block drop log quick all label "opnrs-default-deny"
RULES
	pfctl -nf "$PF_DIR/pf.conf"
}

case "${1:-}" in
start)
	mkdir -p "$PF_DIR"
	[ -f "$BACKUP" ] || cp /etc/pf.conf "$BACKUP"
	if [ ! -f "$BACKUP" ]; then fail "no pf.conf backup"; fi
	write_rules
	# Start a test listener on the test port (if not already running).
	if ! nc -z -w 1 127.0.0.1 "$PORT" 2>/dev/null; then
		nohup nc -lk "$PORT" >/dev/null 2>&1 &
		echo $! > "$LAB_DIR/nc.pid"
		sleep 0.3
	fi
	pfctl -f "$PF_DIR/pf.conf"
	pass "lab pf ruleset loaded; probe from external host: nc -z -w 2 $(ifconfig $WAN_IF | awk '/inet /{print $2; exit}') $PORT"
	;;
block)
	pfctl -t LAB_CLIENTS -T delete "$CLIENT_IP"
	pfctl -t LAB_CLIENTS -Ts
	pass "client $CLIENT_IP removed from <LAB_CLIENTS>; port $PORT should now be blocked"
	;;
allow)
	pfctl -t LAB_CLIENTS -T add "$CLIENT_IP"
	pfctl -t LAB_CLIENTS -Ts
	pass "client $CLIENT_IP added to <LAB_CLIENTS>; port $PORT should now be allowed"
	;;
stop)
	if [ -f "$LAB_DIR/nc.pid" ]; then kill "$(cat "$LAB_DIR/nc.pid")" 2>/dev/null || true; rm -f "$LAB_DIR/nc.pid"; fi
	if [ -f "$BACKUP" ]; then pfctl -f "$BACKUP"; pass "original /etc/pf.conf restored"; fi
	# Loading a pf.conf without our anchor directives leaves old anchor contents loaded;
	# flush them and drop the lab table so the VM is left pristine.
	pfctl -a opnrs-filter -F rules 2>/dev/null || true
	pfctl -a opnrs-nat -F rules 2>/dev/null || true
	pfctl -t LAB_CLIENTS -T flush 2>/dev/null || true
	pfctl -t LAB_CLIENTS -T kill 2>/dev/null || true
	rm -rf "$PF_DIR"
	;;
*)
	echo "usage: doas sh $0 start|block|allow|stop" >&2; exit 2 ;;
esac
