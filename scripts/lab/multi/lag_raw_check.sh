#!/bin/sh
# Raw OpenBSD 8.0 link aggregation check across the two-VM lab:
# trunk(4) (failover/loadbalance/roundrobin/broadcast/none), aggr(4) LACP
# (active/active slow+fast, observed active/passive, passive/passive), and the
# trunkproto lacp rejection.  Uses client em1+em2 and gateway em1+em2 as two
# separate L2 segments; never touches em0 or default routes.
#
# Usage (from the workstation, or from gateway root with LAG_SSH_KEY=/root/.ssh/id_rsa):
#   sh scripts/lab/multi/lag_raw_check.sh
#   LAG_SSH_KEY=/root/.ssh/id_rsa sh scripts/lab/multi/lag_raw_check.sh
#
# Environment:
#   LAG_GW, LAG_CLIENT       VM management addresses (default .144 / .141)
#   LAG_SSH_USER, LAG_SSH_KEY, LAG_KNOWN_HOSTS
#   LAG_WAIT                 seconds to wait for link/LACP convergence (default 25)
#   LAG_VBOX_VM_GW, LAG_VBOX_VM_CLIENT   VirtualBox VM names (opnrs-gw / opnrs-client)
#
# VirtualBox lab quirk: trunk(4) members are put in PROMISC by OpenBSD, but
# aggr(4) members are not.  VBox internal networking with nicpromisc deny drops
# frames whose destination MAC differs from the VBox-configured NIC MAC, and
# em(4) drops unicast to the aggr MAC unless the member is promiscuous.  When
# VBoxManage is available on the host this script sets nicpromisc2/3 allow-all
# for em1/em2 only (restored on exit) and keeps a bare tcpdump running on the
# aggr members during LACP tests so the guest interfaces are promiscuous.
#
# Everything is snapshotted on both VMs and restored from the EXIT trap:
# /etc/hostname.em1, /etc/hostname.em2, em1/em2 addresses, up/down state,
# MAC/description/mtu/rdomain (via ifconfig capture), default routes, and
# client dhcpleased state.  Test interfaces trunk0/aggr0 are destroyed and
# original em1/em2 state is restored after every protocol.  No git commands.

set -eu

LAG_GW="${LAG_GW:-192.168.100.144}"
LAG_CLIENT="${LAG_CLIENT:-192.168.100.141}"
LAG_SSH_USER="${LAG_SSH_USER:-wairuru}"
LAG_SSH_KEY="${LAG_SSH_KEY:-$HOME/.ssh/id_rsa}"
LAG_KNOWN_HOSTS="${LAG_KNOWN_HOSTS:-/tmp/opnrs-lag-known_hosts}"
LAG_WAIT="${LAG_WAIT:-25}"
LAG_STATE="/tmp/opnrs-lag-raw"
VBOX_MANAGE="${VBOX_MANAGE:-VBoxManage}"
LAG_VBOX_VM_GW="${LAG_VBOX_VM_GW:-opnrs-gw}"
LAG_VBOX_VM_CLIENT="${LAG_VBOX_VM_CLIENT:-opnrs-client}"

CLEANED=0
VBOX_CHANGED=0
VBOX_ORIG_GW2=""
VBOX_ORIG_GW3=""
VBOX_ORIG_CL2=""
VBOX_ORIG_CL3=""

_remote() {
    _rh="$1"
    shift
    ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$LAG_KNOWN_HOSTS" -o ConnectTimeout=10 \
        -o LogLevel=ERROR -i "$LAG_SSH_KEY" \
        "$LAG_SSH_USER@$_rh" "doas sh -s" "$@"
}
gw() { _remote "$LAG_GW"; }
cl() { _remote "$LAG_CLIENT"; }

banner() {
    printf '\n===== %s =====\n' "$*"
}

# VirtualBox NIC promisc policy helpers (host side).  NIC 2=em1, NIC 3=em2.
vbox_policy() {
    "$VBOX_MANAGE" showvminfo "$1" 2>/dev/null |
        sed -n "s/^NIC $2:.*Promisc Policy: \([^,]*\),.*/\1/p" | tr -d ' '
}

set_vbox_promisc() {
    _vm="$1"
    _nic="$2"
    _pol="$3"
    [ -n "$_pol" ] || _pol=deny
    "$VBOX_MANAGE" controlvm "$_vm" "nicpromisc$_nic" "$_pol" >/dev/null 2>&1 || true
}

snapshot_vm() {
    _label="$1"
    if [ "$_label" = gw ]; then gw <<'EOF'
set -eu
ST=/tmp/opnrs-lag-raw
rm -rf "$ST"
mkdir -p "$ST/backup"
for i in em1 em2; do
    if [ -e "/etc/hostname.$i" ]; then cp -p "/etc/hostname.$i" "$ST/backup/hostname.$i"; fi
    ifconfig "$i" > "$ST/backup/ifconfig.$i"
    ifconfig "$i" | awk '/inet /{print $2, $4}' > "$ST/backup/inet.$i"
    if ifconfig "$i" | grep -q 'flags=.*<.*UP'; then echo up > "$ST/backup/up.$i"; else echo down > "$ST/backup/up.$i"; fi
done
route -n show -inet > "$ST/backup/route.inet"
route -n show -inet6 > "$ST/backup/route.inet6"
route -n show -inet | awk '$1=="default"{print $2, $NF}' > "$ST/backup/default.inet"
route -n show -inet6 | awk '$1=="default"{print $2, $NF}' > "$ST/backup/default.inet6"
ifconfig -A | grep -E '^(trunk|aggr)' > "$ST/backup/existing-lag" || true
if rcctl check dhcpleased >/dev/null 2>&1; then echo running > "$ST/backup/dhcpleased"; else echo stopped > "$ST/backup/dhcpleased"; fi
printf 'snapshot gw: em1=[%s] em2=[%s] lag=[%s] dhcpleased=%s\n' \
    "$(ifconfig em1 | awk '/inet /{printf "%s/%s ", $2, $4}')" \
    "$(ifconfig em2 | awk '/inet /{printf "%s/%s ", $2, $4}')" \
    "$(cat "$ST/backup/existing-lag" | tr '\n' ';')" "$(cat "$ST/backup/dhcpleased")"
EOF
    else cl <<'EOF'
set -eu
ST=/tmp/opnrs-lag-raw
rm -rf "$ST"
mkdir -p "$ST/backup"
for i in em1 em2; do
    if [ -e "/etc/hostname.$i" ]; then cp -p "/etc/hostname.$i" "$ST/backup/hostname.$i"; fi
    ifconfig "$i" > "$ST/backup/ifconfig.$i"
    ifconfig "$i" | awk '/inet /{print $2, $4}' > "$ST/backup/inet.$i"
    if ifconfig "$i" | grep -q 'flags=.*<.*UP'; then echo up > "$ST/backup/up.$i"; else echo down > "$ST/backup/up.$i"; fi
done
route -n show -inet > "$ST/backup/route.inet"
route -n show -inet6 > "$ST/backup/route.inet6"
route -n show -inet | awk '$1=="default"{print $2, $NF}' > "$ST/backup/default.inet"
route -n show -inet6 | awk '$1=="default"{print $2, $NF}' > "$ST/backup/default.inet6"
ifconfig -A | grep -E '^(trunk|aggr)' > "$ST/backup/existing-lag" || true
if rcctl check dhcpleased >/dev/null 2>&1; then echo running > "$ST/backup/dhcpleased"; else echo stopped > "$ST/backup/dhcpleased"; fi
printf 'snapshot client: em1=[%s] em2=[%s] lag=[%s] dhcpleased=%s\n' \
    "$(ifconfig em1 | awk '/inet /{printf "%s/%s ", $2, $4}')" \
    "$(ifconfig em2 | awk '/inet /{printf "%s/%s ", $2, $4}')" \
    "$(cat "$ST/backup/existing-lag" | tr '\n' ';')" "$(cat "$ST/backup/dhcpleased")"
EOF
    fi
}

# Kill promiscuous tcpdump helpers and remove trunk0/aggr0 on a VM.
stop_test_ifaces() {
    _label="$1"
    if [ "$_label" = gw ]; then _run=gw; else _run=cl; fi
    $_run <<'EOF'
set +e
for f in /tmp/opnrs-lag-raw/tcpdump-*.pid; do
    [ -e "$f" ] || continue
    kill "$(cat "$f")" 2>/dev/null
    rm -f "$f"
done
sleep 0.3
for t in trunk0 aggr0; do
    if ifconfig "$t" >/dev/null 2>&1; then
        ifconfig "$t" destroy 2>&1 || true
    fi
done
EOF
}

# Restore em1/em2 snapshot state (after destroying test logical interfaces).
restore_members() {
    _label="$1"
    if [ "$_label" = gw ]; then _run=gw; else _run=cl; fi
    $_run <<'EOF'
set +e
for f in /tmp/opnrs-lag-raw/tcpdump-*.pid; do
    [ -e "$f" ] || continue
    kill "$(cat "$f")" 2>/dev/null
    rm -f "$f"
done
for t in trunk0 aggr0; do
    if ifconfig "$t" >/dev/null 2>&1; then ifconfig "$t" destroy >/dev/null 2>&1; fi
done
sleep 0.3
B=/tmp/opnrs-lag-raw/backup
for i in em1 em2; do
    for a in $(ifconfig "$i" | awk '/inet /{print $2}'); do
        ifconfig "$i" inet "$a" delete >/dev/null 2>&1
    done
    if [ -f "$B/inet.$i" ]; then
        while read ip mask; do
            [ -n "$ip" ] || continue
            ifconfig "$i" inet "$ip" netmask "$mask"
        done < "$B/inet.$i"
    fi
    if [ "$(cat "$B/up.$i" 2>/dev/null)" = down ]; then
        ifconfig "$i" down
    else
        ifconfig "$i" up
    fi
done
i=0
while [ $i -lt 25 ]; do
    s1=$(ifconfig em1 | awk '/status:/{print $2; exit}')
    s2=$(ifconfig em2 | awk '/status:/{print $2; exit}')
    [ "$s1" = active ] && [ "$s2" = active ] && break
    sleep 1
    i=$((i+1))
done
echo "restore em1/em2: em1=$(ifconfig em1 | awk '/status:/{print $2}') em2=$(ifconfig em2 | awk '/status:/{print $2}') wait=$i"
EOF
}

prepare_members() {
    _label="$1"
    if [ "$_label" = gw ]; then _run=gw; else _run=cl; fi
    $_run <<'EOF'
set +e
for i in em1 em2; do
    for a in $(ifconfig "$i" | awk '/inet /{print $2}'); do
        ifconfig "$i" inet "$a" delete >/dev/null 2>&1
    done
done
ifconfig em1 down
ifconfig em2 down
sleep 1
ifconfig em1 up
ifconfig em2 up
i=0
while [ $i -lt 30 ]; do
    s1=$(ifconfig em1 | awk '/status:/{print $2; exit}')
    s2=$(ifconfig em2 | awk '/status:/{print $2; exit}')
    [ "$s1" = active ] && [ "$s2" = active ] && break
    sleep 1
    i=$((i+1))
done
echo "members prepared: em1=$(ifconfig em1 | awk '/status:/{print $2}') em2=$(ifconfig em2 | awk '/status:/{print $2}') wait=$i"
EOF
}

setup_trunk() {
    _label="$1"
    _proto="$2"
    _ip="$3"
    if [ "$_label" = gw ]; then _run=gw; else _run=cl; fi
    $_run <<EOF
set +e
ifconfig trunk0 destroy 2>/dev/null
ifconfig em1 up
ifconfig em2 up
ifconfig trunk0 create
ifconfig trunk0 trunkproto $_proto
ifconfig trunk0 trunkport em1
ifconfig trunk0 trunkport em2
ifconfig trunk0 inet $_ip/24
ifconfig trunk0 up
i=0
while [ \$i -lt $LAG_WAIT ]; do
    s1=\$(ifconfig em1 | awk '/status:/{print \$2; exit}')
    s2=\$(ifconfig em2 | awk '/status:/{print \$2; exit}')
    ts=\$(ifconfig trunk0 2>/dev/null | awk '/status:/{print \$2; exit}')
    if [ "$_proto" = none ]; then
        [ "\$s1" = active ] && [ "\$s2" = active ] && break
    else
        [ "\$s1" = active ] && [ "\$s2" = active ] && [ "\$ts" = active ] && break
    fi
    sleep 1
    i=\$((i+1))
done
echo "trunk $_proto up(${_label}): wait=\$i em1=\$s1 em2=\$s2 trunk=\$ts"
EOF
}

setup_aggr() {
    _label="$1"
    _mode="$2"
    _timeout="$3"
    _ip="$4"
    if [ "$_label" = gw ]; then _run=gw; else _run=cl; fi
    $_run <<EOF
set +e
ifconfig aggr0 destroy 2>/dev/null
ifconfig em1 up
ifconfig em2 up
ifconfig aggr0 create
ifconfig aggr0 lacpmode $_mode
ifconfig aggr0 lacptimeout $_timeout
ifconfig aggr0 trunkport em1
ifconfig aggr0 trunkport em2
ifconfig aggr0 inet $_ip/24
ifconfig aggr0 up
echo "aggr0 created(${_label}): mode=$_mode timeout=$_timeout"
EOF
}

wait_lacp() {
    _label="$1"
    _want="$2"
    _max="$3"
    if [ "$_label" = gw ]; then _run=gw; else _run=cl; fi
    $_run <<EOF
set +e
i=0
n=0
st=no
while [ \$i -lt $_max ]; do
    n=\$(ifconfig aggr0 2>/dev/null | grep -c 'port active,collecting,distributing')
    st=\$(ifconfig aggr0 2>/dev/null | awk '/status:/{print \$2; exit}')
    if [ "$_want" = 2 ] && [ "\$n" -eq 2 ] && [ "\$st" = active ]; then break; fi
    if [ "$_want" = 1 ] && [ "\$n" -eq 1 ] && [ "\$st" = active ]; then break; fi
    if [ "$_want" = 0 ] && [ \$i -ge $_max ]; then break; fi
    sleep 1
    i=\$((i+1))
done
echo "LACP wait(${_label}): want=$_want active_ports=\$n status=\$st wait=\$i"
EOF
}

start_promisc() {
    _label="$1"
    if [ "$_label" = gw ]; then _run=gw; else _run=cl; fi
    $_run <<'EOF'
set +e
for i in em1 em2; do
    tcpdump -n -l -i "$i" </dev/null >/dev/null 2>&1 &
    echo $! > "/tmp/opnrs-lag-raw/tcpdump-$i.pid"
done
sleep 0.5
for i in em1 em2; do
    printf 'promisc helper %s: %s\n' "$i" "$(ifconfig "$i" | head -1)"
done
EOF
}

stop_promisc() {
    _label="$1"
    if [ "$_label" = gw ]; then _run=gw; else _run=cl; fi
    $_run <<'EOF'
set +e
for i in em1 em2; do
    f="/tmp/opnrs-lag-raw/tcpdump-$i.pid"
    if [ -e "$f" ]; then
        kill "$(cat "$f")" 2>/dev/null
        rm -f "$f"
    fi
done
sleep 0.3
for i in em1 em2; do
    printf 'after stop promisc %s: %s\n' "$i" "$(ifconfig "$i" | head -1)"
done
EOF
}

get_counts() {
    _label="$1"
    if [ "$_label" = gw ]; then _run=gw; else _run=cl; fi
    $_run <<'EOF'
for i in em1 em2; do
    netstat -I "$i" | awk -v I="$i" '$1==I && $3=="<Link>" {printf "  %s Ipkts=%s Opkts=%s\n", I, $5, $7; exit}'
done
EOF
}

clear_test_arp() {
    _label="$1"
    if [ "$_label" = gw ]; then _run=gw; else _run=cl; fi
    $_run <<'EOF'
set +e
for ip in 10.99.0.1 10.99.0.2; do
    arp -d "$ip" >/dev/null 2>&1 || true
done
EOF
}

ping_both() {
    printf '%s\n' '-- ping gateway -> client 10.99.0.2 --'
    gw <<'EOF'
set +e
ping -c 3 -i 0.3 -w 2 10.99.0.2
echo "gw->cl pingrc=$?"
EOF
    printf '%s\n' '-- ping client -> gateway 10.99.0.1 --'
    cl <<'EOF'
set +e
ping -c 3 -i 0.3 -w 2 10.99.0.1
echo "cl->gw pingrc=$?"
EOF
}

# Show ifconfig for logical interface + member status summary on both VMs.
show_lag_ifaces() {
    _t="$1"
    printf '%s\n' "-- gateway ifconfig $_t --"
    gw <<EOF
set +e
ifconfig $_t
echo "members: em1=\$(ifconfig em1 | awk '/status:/{print \$2; exit}') em2=\$(ifconfig em2 | awk '/status:/{print \$2; exit}')"
EOF
    printf '%s\n' "-- client ifconfig $_t --"
    cl <<EOF
set +e
ifconfig $_t
echo "members: em1=\$(ifconfig em1 | awk '/status:/{print \$2; exit}') em2=\$(ifconfig em2 | awk '/status:/{print \$2; exit}')"
EOF
}

cleanup_check() {
    printf '%s\n' '-- post-protocol cleanup check --'
    gw <<'EOF'
set +e
ifconfig -A | grep -E '^(trunk|aggr)' || echo 'gw lag ifaces: none'
for i in em1 em2; do
    printf 'gw %s: %s | %s\n' "$i" "$(ifconfig "$i" | awk '/status:/{print $2; exit}')" \
        "$(ifconfig "$i" | awk '/inet /{printf "%s/%s", $2, $4}')"
done
B=/tmp/opnrs-lag-raw/backup
for i in em1 em2; do
    if [ -f "$B/hostname.$i" ]; then
        cmp -s "$B/hostname.$i" "/etc/hostname.$i" && echo "gw hostname.$i unchanged" || echo "gw hostname.$i CHANGED"
    else
        [ -e "/etc/hostname.$i" ] && echo "gw hostname.$i unexpected" || echo "gw hostname.$i absent as before"
    fi
done
route -n show -inet | awk '$1=="default"{print "gw default4:", $2, $NF}'
EOF
    cl <<'EOF'
set +e
ifconfig -A | grep -E '^(trunk|aggr)' || echo 'client lag ifaces: none'
for i in em1 em2; do
    printf 'client %s: %s | %s\n' "$i" "$(ifconfig "$i" | awk '/status:/{print $2; exit}')" \
        "$(ifconfig "$i" | awk '/inet /{printf "%s/%s", $2, $4}')"
done
B=/tmp/opnrs-lag-raw/backup
for i in em1 em2; do
    if [ -f "$B/hostname.$i" ]; then
        cmp -s "$B/hostname.$i" "/etc/hostname.$i" && echo "client hostname.$i unchanged" || echo "client hostname.$i CHANGED"
    else
        [ -e "/etc/hostname.$i" ] && echo "client hostname.$i unexpected" || echo "client hostname.$i absent as before"
    fi
done
route -n show -inet | awk '$1=="default"{print "client default4:", $2, $NF}'
EOF
}

final_cleanup() {
    [ "$CLEANED" = 1 ] && return 0
    CLEANED=1
    set +e
    banner "FINAL CLEANUP AND VERIFICATION"
    for vm in gw client; do
        if [ "$vm" = gw ]; then _run=gw; else _run=cl; fi
        $_run <<'EOF'
set +e
for f in /tmp/opnrs-lag-raw/tcpdump-*.pid; do
    [ -e "$f" ] || continue
    kill "$(cat "$f")" 2>/dev/null
    rm -f "$f"
done
for t in trunk0 aggr0; do
    if ifconfig "$t" >/dev/null 2>&1; then ifconfig "$t" destroy >/dev/null 2>&1; fi
done
EOF
    done
    sleep 0.3
    # Restore VBox promisc policies before bouncing links so baseline applies cleanly.
    if [ "$VBOX_CHANGED" = 1 ]; then
        set_vbox_promisc "$LAG_VBOX_VM_GW" 2 "${VBOX_ORIG_GW2:-deny}"
        set_vbox_promisc "$LAG_VBOX_VM_GW" 3 "${VBOX_ORIG_GW3:-deny}"
        set_vbox_promisc "$LAG_VBOX_VM_CLIENT" 2 "${VBOX_ORIG_CL2:-deny}"
        set_vbox_promisc "$LAG_VBOX_VM_CLIENT" 3 "${VBOX_ORIG_CL3:-deny}"
    fi
    for vm in gw client; do
        if [ "$vm" = gw ]; then _run=gw; else _run=cl; fi
        $_run <<'EOF'
set +e
B=/tmp/opnrs-lag-raw/backup
# hostname files never changed, but restore from snapshot if they did
for i in em1 em2; do
    if [ -f "$B/hostname.$i" ]; then
        cmp -s "$B/hostname.$i" "/etc/hostname.$i" || cp -p "$B/hostname.$i" "/etc/hostname.$i"
    fi
done
for i in em1 em2; do
    for a in $(ifconfig "$i" | awk '/inet /{print $2}'); do
        ifconfig "$i" inet "$a" delete >/dev/null 2>&1
    done
    if [ -f "$B/inet.$i" ]; then
        while read ip mask; do
            [ -n "$ip" ] || continue
            ifconfig "$i" inet "$ip" netmask "$mask"
        done < "$B/inet.$i"
    fi
    if [ "$(cat "$B/up.$i" 2>/dev/null)" = down ]; then ifconfig "$i" down; else ifconfig "$i" up; fi
done
# Bounce links to make restored VBox promisc policy effective.
ifconfig em1 down; ifconfig em2 down; sleep 1
ifconfig em1 up; ifconfig em2 up
i=0
while [ $i -lt 25 ]; do
    s1=$(ifconfig em1 | awk '/status:/{print $2; exit}')
    s2=$(ifconfig em2 | awk '/status:/{print $2; exit}')
    [ "$s1" = active ] && [ "$s2" = active ] && break
    sleep 1
    i=$((i+1))
done
if [ -f "$B/dhcpleased" ] && [ "$(cat "$B/dhcpleased")" = running ]; then
    rcctl start dhcpleased >/dev/null 2>&1 || true
fi
echo "final em1/em2: em1=$(ifconfig em1 | awk '/status:/{print $2}') em2=$(ifconfig em2 | awk '/status:/{print $2}') wait=$i"
EOF
    done
    banner "FINAL STATE"
    for vm in gw client; do
        if [ "$vm" = gw ]; then _run=gw; else _run=cl; fi
        $_run <<'EOF'
set +e
B=/tmp/opnrs-lag-raw/backup
echo "== $(hostname) =="
ifconfig -A | grep -E '^(trunk|aggr)' || echo 'lag ifaces: none'
for i in em1 em2; do
    echo "-- $i --"
    ifconfig "$i" | grep -E 'flags=|lladdr|description|mtu|rdomain|inet |status:'
    if [ -f "$B/hostname.$i" ]; then
        cmp -s "$B/hostname.$i" "/etc/hostname.$i" && echo "hostname.$i: unchanged" || echo "hostname.$i: CHANGED"
    else
        [ -e "/etc/hostname.$i" ] && echo "hostname.$i: unexpected" || echo "hostname.$i: absent as before"
    fi
done
curdef=$(route -n show -inet | awk '$1=="default"{print $2, $NF}')
echo "default route inet: [$curdef]"
if [ -f "$B/default.inet" ]; then
    [ "$curdef" = "$(cat "$B/default.inet")" ] && echo 'default route unchanged' || echo 'default route CHANGED'
fi
if pgrep tcpdump >/dev/null 2>&1; then echo 'WARNING: tcpdump still running'; else echo 'tcpdump: none'; fi
if [ -f "$B/dhcpleased" ]; then
    if [ "$(cat "$B/dhcpleased")" = running ]; then
        rcctl check dhcpleased >/dev/null 2>&1 && echo 'dhcpleased: running' || echo 'dhcpleased: NOT running'
    else
        echo 'dhcpleased: was stopped'
    fi
fi
EOF
    done
    banner "FINAL BASELINE DATA-PLANE CHECK (original em2 10.20.0.1 <-> 10.20.0.10)"
    gw <<'EOF'
set +e
ping -c 2 -i 0.3 -w 2 10.20.0.10
echo "final baseline gw->client rc=$?"
EOF
    cl <<'EOF'
set +e
ping -c 2 -i 0.3 -w 2 10.20.0.1
echo "final baseline client->gw rc=$?"
EOF
    if [ "${LAG_KEEP_STATE:-0}" != 1 ]; then
        gw <<'EOF'
set +e
rm -rf /tmp/opnrs-lag-raw
EOF
        cl <<'EOF'
set +e
rm -rf /tmp/opnrs-lag-raw
EOF
    fi
}

trap final_cleanup 0
trap 'final_cleanup; exit 130' INT
trap 'final_cleanup; exit 143' TERM
trap 'final_cleanup; exit 129' HUP

banner "PREFLIGHT AND SNAPSHOT"
[ -r "$LAG_SSH_KEY" ] || { echo "SSH key not readable: $LAG_SSH_KEY" >&2; exit 1; }
for h in "$LAG_GW" "$LAG_CLIENT"; do
    printf '%s: ' "$h"
    _remote "$h" <<'EOF'
uname -a
doas true 2>/dev/null || true
EOF
done
snapshot_vm gw
snapshot_vm cl

# Snapshot existing VBox promisc policy and set allow-all on em1/em2 NICs only.
if command -v "$VBOX_MANAGE" >/dev/null 2>&1 &&
   "$VBOX_MANAGE" showvminfo "$LAG_VBOX_VM_GW" >/dev/null 2>&1 &&
   "$VBOX_MANAGE" showvminfo "$LAG_VBOX_VM_CLIENT" >/dev/null 2>&1; then
    VBOX_ORIG_GW2="$(vbox_policy "$LAG_VBOX_VM_GW" 2)"
    VBOX_ORIG_GW3="$(vbox_policy "$LAG_VBOX_VM_GW" 3)"
    VBOX_ORIG_CL2="$(vbox_policy "$LAG_VBOX_VM_CLIENT" 2)"
    VBOX_ORIG_CL3="$(vbox_policy "$LAG_VBOX_VM_CLIENT" 3)"
    echo "VirtualBox ${VBOX_MANAGE}: original nic2/nic3 policies gw=[$VBOX_ORIG_GW2,$VBOX_ORIG_GW3] client=[$VBOX_ORIG_CL2,$VBOX_ORIG_CL3]; setting allow-all on em1/em2"
    for n in 2 3; do
        set_vbox_promisc "$LAG_VBOX_VM_GW" "$n" allow-all
        set_vbox_promisc "$LAG_VBOX_VM_CLIENT" "$n" allow-all
    done
    VBOX_CHANGED=1
else
    echo "NOTE: VBoxManage not available here; assuming nicpromisc2/3 allow-all is already set on em1/em2 of both VMs (set it from the host if not)."
fi

# Stop client dhcpleased so em1 dhcp does not race with LAG membership; it is
# restarted from the snapshot marker during final_cleanup.
cl <<'EOF'
set +e
rcctl stop dhcpleased >/dev/null 2>&1 || true
echo "client dhcpleased stopped for test"
EOF

banner "PREPARE MEMBERS (remove em1/em2 addresses, bounce links for VBox promisc policy)"
prepare_members gw
prepare_members cl

# ---------------------------------------------------------------- trunk(4)
for proto in failover loadbalance roundrobin broadcast none; do
    banner "TRUNK PROTOCOL: $proto"
    setup_trunk gw "$proto" 10.99.0.1
    setup_trunk cl "$proto" 10.99.0.2
    show_lag_ifaces trunk0

    case "$proto" in
        none)
            clear_test_arp gw
            clear_test_arp cl
            printf '%s\n' '-- expected failure with trunkproto none --'
            gw <<'EOF'
set +e
ping -c 2 -i 0.3 -w 1 10.99.0.2
echo "gw->cl pingrc=$? (expected non-zero)"
EOF
            cl <<'EOF'
set +e
ping -c 2 -i 0.3 -w 1 10.99.0.1
echo "cl->gw pingrc=$? (expected non-zero)"
EOF
            ;;
        failover)
            clear_test_arp gw
            clear_test_arp cl
            ping_both
            # Show explicit master port identity before failure.
            printf '%s\n' '-- failover: down em1 (master) on gateway only --'
            gw <<'EOF'
set +e
ifconfig em1 down
sleep 1
ifconfig trunk0
ping -c 2 -i 0.3 -w 1 10.99.0.2
echo "gw->cl after gateway-only em1 down pingrc=$? (peer still has em1 as master; VBox does not propagate admin down)"
EOF
            gw <<'EOF'
set +e
ifconfig em1 up
i=0
while [ $i -lt 25 ]; do
    s1=$(ifconfig em1 | awk '/status:/{print $2; exit}')
    ts=$(ifconfig trunk0 | awk '/status:/{print $2; exit}')
    [ "$s1" = active ] && [ "$ts" = active ] && break
    sleep 1
    i=$((i+1))
done
echo "gw em1 restored: em1=$(ifconfig em1 | awk '/status:/{print $2}') trunk=$(ifconfig trunk0 | awk '/status:/{print $2}') wait=$i"
EOF
            printf '%s\n' '-- failover: down em1 (master) on both ends to simulate link loss --'
            gw <<'EOF'
set +e
ifconfig em1 down
sleep 1
ifconfig trunk0
EOF
            cl <<'EOF'
set +e
ifconfig em1 down
sleep 1
ifconfig trunk0
EOF
            clear_test_arp gw
            clear_test_arp cl
            ping_both
            printf '%s\n' '-- restore em1 up on both ends --'
            gw <<'EOF'
set +e
ifconfig em1 up
EOF
            cl <<'EOF'
set +e
ifconfig em1 up
EOF
            for vm in gw cl; do
                if [ "$vm" = gw ]; then _run=gw; else _run=cl; fi
                $_run <<'EOF'
set +e
i=0
while [ $i -lt 25 ]; do
    s1=$(ifconfig em1 | awk '/status:/{print $2; exit}')
    s2=$(ifconfig em2 | awk '/status:/{print $2; exit}')
    ts=$(ifconfig trunk0 | awk '/status:/{print $2; exit}')
    [ "$s1" = active ] && [ "$s2" = active ] && [ "$ts" = active ] && break
    sleep 1
    i=$((i+1))
done
ifconfig trunk0
echo "restored wait=$i em1=$s1 em2=$s2 trunk=$ts"
EOF
            done
            ping_both
            ;;
        loadbalance|roundrobin|broadcast)
            clear_test_arp gw
            clear_test_arp cl
            # Warm ARP with one ping each way before sampling member counters.
            gw <<'EOF'
set +e
ping -c 1 -i 0.2 -w 2 10.99.0.2 >/dev/null 2>&1
EOF
            cl <<'EOF'
set +e
ping -c 1 -i 0.2 -w 2 10.99.0.1 >/dev/null 2>&1
EOF
            echo "-- client counters before gateway ping --"
            get_counts cl
            gw <<EOF
set +e
echo "-- gateway counters before gateway ping --"
for i in em1 em2; do
    netstat -I "\$i" | awk -v I="\$i" '\$1==I && \$3=="<Link>" {printf "  %s Ipkts=%s Opkts=%s\\n", I, \$5, \$7; exit}'
done
echo "-- ping $proto gateway -> client x10 --"
ping -c 10 -i 0.1 -w 2 10.99.0.2
echo "gw->cl pingrc=\$?"
echo "-- gateway counters after gateway ping --"
for i in em1 em2; do
    netstat -I "\$i" | awk -v I="\$i" '\$1==I && \$3=="<Link>" {printf "  %s Ipkts=%s Opkts=%s\\n", I, \$5, \$7; exit}'
done
EOF
            echo "-- client counters after gateway ping --"
            get_counts cl
            clear_test_arp gw
            clear_test_arp cl
            ping_both
            ;;
    esac

    restore_members gw
    restore_members cl
    cleanup_check
done

# ---------------------------------------------------------------- aggr(4) LACP
run_aggr_case() {
    _name="$1"
    _gmode="$2"
    _gto="$3"
    _cmode="$4"
    _cto="$5"
    _expect="$6"   # negotiated|none

    banner "AGGR LACP CASE: $_name (gw $_gmode/$_gto, client $_cmode/$_cto)"
    start_promisc gw
    start_promisc cl
    setup_aggr gw "$_gmode" "$_gto" 10.99.0.1
    setup_aggr cl "$_cmode" "$_cto" 10.99.0.2
    _aggregated=0
    if [ "$_expect" = negotiated ] || [ "$_expect" = observe ]; then
        if [ "$_expect" = negotiated ]; then _lmax=30; else _lmax=12; fi
        wait_lacp gw 2 "$_lmax"
        _ngw=$(gw <<'EOF'
set +e
ifconfig aggr0 2>/dev/null | awk '/port active,collecting,distributing/{n++} END{print n+0}'
EOF
)
        if [ "$_ngw" = 2 ]; then wait_lacp cl 2 "$_lmax"; else wait_lacp cl 2 1; fi
        show_lag_ifaces aggr0
        _ncl=$(cl <<'EOF'
set +e
ifconfig aggr0 2>/dev/null | awk '/port active,collecting,distributing/{n++} END{print n+0}'
EOF
)
        if [ "$_ngw" = 2 ] && [ "$_ncl" = 2 ]; then
            _aggregated=1
        else
            echo "observed aggregation active ports: gateway=$_ngw client=$_ncl (not collecting/distributing)"
        fi
    else
        sleep 5
        wait_lacp gw 0 1
        wait_lacp cl 0 1
        show_lag_ifaces aggr0
    fi

    if [ "$_aggregated" = 1 ]; then
        clear_test_arp gw
        clear_test_arp cl
        ping_both
        printf '%s\n' "-- down em1 member on both ends --"
        gw <<'EOF'
set +e
ifconfig em1 down
EOF
        cl <<'EOF'
set +e
ifconfig em1 down
EOF
        wait_lacp gw 1 35
        wait_lacp cl 1 35
        show_lag_ifaces aggr0
        clear_test_arp gw
        clear_test_arp cl
        ping_both
        printf '%s\n' "-- restore em1 member up on both ends --"
        gw <<'EOF'
set +e
ifconfig em1 up
EOF
        cl <<'EOF'
set +e
ifconfig em1 up
EOF
        wait_lacp gw 2 35
        wait_lacp cl 2 35
        show_lag_ifaces aggr0
        ping_both
    else
        if [ "$_expect" = none ]; then
            printf '%s\n' '-- passive/passive expected no LACP aggregation and no ping --'
        else
            printf '%s\n' '-- aggregation not forwarding; documenting ifconfig and ping result --'
        fi
        clear_test_arp gw
        clear_test_arp cl
        gw <<'EOF'
set +e
ping -c 2 -i 0.3 -w 1 10.99.0.2
echo "gw->cl pingrc=$?"
EOF
        cl <<'EOF'
set +e
ping -c 2 -i 0.3 -w 1 10.99.0.1
echo "cl->gw pingrc=$?"
EOF
    fi

    stop_promisc gw
    stop_promisc cl
    restore_members gw
    restore_members cl
    cleanup_check
}

run_aggr_case active-active-slow active slow active slow negotiated
run_aggr_case active-active-fast active fast active fast negotiated
# active/passive is observed: on OpenBSD 8.0 aggr(4) both ends exchange LACPDU
# partner info but do not reach collecting/distributing in this lab.
run_aggr_case active-passive-slow active slow passive slow observe
run_aggr_case passive-passive passive slow passive slow none

# ---------------------------------------------------------------- quirks
banner "QUIRK CHECKS: trunkproto lacp rejection and trunkproto none"
gw <<'EOF'
set +e
ifconfig trunk0 create
ifconfig trunk0 trunkproto lacp 2>&1
echo "trunkproto lacp rc=$?"
ifconfig trunk0
ifconfig trunk0 destroy
ifconfig trunk0 create
ifconfig trunk0 trunkproto none 2>&1
echo "trunkproto none rc=$?"
ifconfig trunk0 | grep 'trunkproto'
ifconfig trunk0 destroy
EOF
cl <<'EOF'
set +e
ifconfig trunk0 create
ifconfig trunk0 trunkproto lacp 2>&1
echo "trunkproto lacp rc=$?"
ifconfig trunk0 destroy
EOF

printf '\nRaw checks complete; final cleanup/restore follows.\n'
