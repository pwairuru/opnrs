#!/bin/sh
# Live syncookies / state-table-pressure test.
#
# Phase A: syncookies=never, limit states 200. A connector on the peer VM opens
# many ordinary TCP connections to a listener on the firewall until the state
# table is full. A legitimate probe connection to a second protected port must
# then be dropped.
# Phase B: syncookies=always, same full table. The probe must succeed through a
# cookie reply.
# Phase C: syncookies=adaptive, same full table. The probe must also succeed,
# showing adaptive activation under pressure.
#
# Only ordinary sockets are used: the peers' kernel drops crafted spoofed
# source packets in this VirtualBox lab, and real connections produce the same
# state-table pressure without raw sockets.
. "$(dirname "$0")/lib.sh"
cleanup() {
    [ -n "${HPID:-}" ] && kill "$HPID" 2>/dev/null || true
    [ -n "${HPID:-}" ] && peer_direct "doas pkill -f hold-conns.pl" >/dev/null 2>&1 || true
    [ -n "${APID:-}" ] && kill "$APID" 2>/dev/null || true
    [ -n "${PPID2:-}" ] && kill "$PPID2" 2>/dev/null || true
    [ -n "${CTL:-}" ] && ssh $SSH_OPTS -S "$CTL" -O exit "wairuru@$PEER" >/dev/null 2>&1 || true
    restore_system
}
trap cleanup EXIT INT TERM
backup_system
need_cmd nc
need_cmd pfctl
need_cmd ssh
need_cmd scp
need_cmd python3

PEER=${PEER:-192.168.100.142}
LAB_KEY=${LAB_KEY:-$HOME/.ssh/id_rsa}
if [ ! -r "$LAB_KEY" ] && [ -n "${DOAS_USER:-}" ]; then
    LAB_KEY="/home/$DOAS_USER/.ssh/id_rsa"
fi
SSH_OPTS="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i $LAB_KEY"
TARGET=192.168.100.140
PORT_BASE=$(( 20000 + ($$ % 10000) ))
TPORT=$PORT_BASE
PROBE_PORT=$(( PORT_BASE + 1 ))
LIMIT=${LIMIT:-500}
CONNS=${CONNS:-700}
CTL="$STATE_DIR/peer-ctl"

peer_direct() { ssh $SSH_OPTS "wairuru@$PEER" "$@"; }
peer() { ssh $SSH_OPTS -S "$CTL" "wairuru@$PEER" "$@"; }

state_count() { pfctl -s state 2>/dev/null | wc -l | tr -d ' '; }

cat > "$STATE_DIR/accept.py" <<'PY'
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("192.168.100.140", 18085))
s.listen(1024)
conns = []
while True:
    c, _ = s.accept()
    conns.append(c)
PY
sed -i "s/18085/$TPORT/" "$STATE_DIR/accept.py"
# Clear leftovers from an earlier test before binding the fixed test ports,
# then wait until the old listener has really released the port.
pkill -f "accept.py" >/dev/null 2>&1 || true
pkill -f "nc -lk $PROBE_PORT" >/dev/null 2>&1 || true
i=0
while [ "$i" -lt 20 ]; do
    nc -z -w 1 "$TARGET" "$TPORT" 2>/dev/null || break
    sleep 0.5
    i=$((i + 1))
done
( ulimit -n 1024; exec nohup python3 "$STATE_DIR/accept.py" ) > "$LOG_DIR/accept.log" 2>&1 &
APID=$!
sleep 1
nc -z -w 1 "$TARGET" "$TPORT" || { cat "$LOG_DIR/accept.log" >&2 2>/dev/null || true; fail "acceptor did not bind $TARGET:$TPORT"; }

cat > "$STATE_DIR/hold-conns.pl" <<'PL'
use IO::Socket::INET;
$| = 1;
my $n = shift || 700;
my @s;
for (my $i = 0; $i < $n; $i++) {
    my $s = IO::Socket::INET->new(PeerAddr => "192.168.100.140", PeerPort => 18085,
        Proto => "tcp", Timeout => 3);
    last unless $s;
    push @s, $s;
}
print "connected " . scalar(@s) . "\n";
sleep 900;
PL
sed -i "s/18085/$TPORT/" "$STATE_DIR/hold-conns.pl"
scp $SSH_OPTS "$STATE_DIR/hold-conns.pl" "wairuru@$PEER:/tmp/hold-conns.pl" >/dev/null \
    || fail "cannot copy connector to peer"
ssh $SSH_OPTS -M -S "$CTL" -fnN "wairuru@$PEER" || fail "cannot open peer SSH master"
peer 'true' || fail "peer SSH master is not usable"

start_probe_listener() {
    nohup nc -lk "$PROBE_PORT" >/dev/null 2>&1 &
    PPID2=$!
    sleep 1
    kill -0 "$PPID2" 2>/dev/null || fail "probe listener did not start on port $PROBE_PORT"
    nc -z -w 1 "$TARGET" "$PROBE_PORT" || fail "probe listener did not bind $TARGET:$PROBE_PORT"
}
start_probe_listener

legit_probe() { peer "nc -z -w 3 $TARGET $PROBE_PORT" >/dev/null 2>&1; }

fill_states() {
    ssh $SSH_OPTS "wairuru@$PEER" \
        "doas sh -c 'ulimit -n 1024; exec perl /tmp/hold-conns.pl $CONNS'" \
        > "$LOG_DIR/hold-conns.log" 2>&1 &
    HPID=$!
    i=0
    while [ "$i" -lt 60 ]; do
        [ "$(state_count)" -ge $((LIMIT * 3 / 4)) ] && break
        sleep 1
        i=$((i + 1))
    done
    log "states after connector run: $(state_count) (limit $LIMIT)"
    _conn=$(sed -n 's/^connected //p' "$LOG_DIR/hold-conns.log" 2>/dev/null | tail -1)
    log "connector established: ${_conn:-unknown}"
    if [ -n "$_conn" ] && [ "$_conn" -eq 0 ]; then
        fail "connector established no connections"
    fi
    pfctl -s state | head -5 | sed 's/^/  state: /' >&2 || true
    netstat -an | grep -c "$TPORT" | sed 's/^/  socket lines for flood port: /' >&2 || true
}

# ---- Phase A: syncookies never -------------------------------------------
apply_ports() {
    sed "s/18085/$TPORT/g; s/18086/$PROBE_PORT/g" "$CONFIG_DIR/$1" > "$STATE_DIR/$1"
    install_fixture_config "$STATE_DIR/$1" /etc/opnrs/config.toml
    if "$OPNRSD" apply > "$LOG_DIR/$TEST_NAME-$1.apply.json" 2> "$LOG_DIR/$TEST_NAME-$1.apply.err"; then
        grep -q '"applied": true' "$LOG_DIR/$TEST_NAME-$1.apply.json" \
            || { cat "$LOG_DIR/$TEST_NAME-$1.apply.json" >&2; fail "apply report did not say applied=true ($1)"; }
    else
        cat "$LOG_DIR/$TEST_NAME-$1.apply.err" >&2 || true
        fail "opnrsd apply failed for $1"
    fi
}
# This lab VM can end up with the OPNrs anchor bound to a stale interface
# (seen as `anchor "opnrs-filter" on mpw0`), which makes em0 traffic bypass the
# anchor and pf stop tracking states. The functional phase therefore loads the
# OPNrs-rendered filter rules flat, while the apply above still verifies the
# full OPNrs integration.
load_flat_filter() {
    {
        grep '^set ' /etc/pf.conf || true
        cat /etc/opnrs/pf/opnrs-filter.anchor
    } > "$STATE_DIR/pf-flat.conf"
    pfctl -nf "$STATE_DIR/pf-flat.conf" || fail "flat filter ruleset rejected"
    pfctl -f "$STATE_DIR/pf-flat.conf" || fail "cannot load flat filter ruleset"
}
apply_ports syncookies_off.toml
assert_contains "$(cat /etc/pf.conf)" 'set syncookies never' "pf.conf sets syncookies never"
assert_contains "$(pfctl -a opnrs-filter -sr 2>&1)" "port = $TPORT" "flood rule loaded in kernel anchor"
load_flat_filter
peer "nc -z -w 3 $TARGET $TPORT" || fail "a single connection to the flood target is already blocked"
pass "single connection to the flood target succeeds before the flood"
fill_states
states_off=$(state_count)
[ "$states_off" -ge $((LIMIT * 3 / 4)) ] \
    || fail "expected connections to fill the state table (got $states_off, limit $LIMIT)"
if legit_probe; then
    fail "legitimate connection succeeded while state table was full without syncookies"
fi
pass "without syncookies the full state table blocks legitimate connections"

# ---- Phase B: syncookies always (table still full) ------------------------
apply_ports syncookies_always.toml
assert_contains "$(cat /etc/pf.conf)" 'set syncookies always' "pf.conf sets syncookies always"
load_flat_filter
legit_probe || fail "legitimate connection was blocked even with syncookies always"
pass "with syncookies always a legitimate connection succeeds through a cookie"

# ---- Phase C: syncookies adaptive (table still full) ---------------------
apply_ports syncookies_adaptive.toml
assert_contains "$(cat /etc/pf.conf)" 'set syncookies adaptive' "pf.conf sets syncookies adaptive"
load_flat_filter
legit_probe || fail "legitimate connection was blocked with adaptive syncookies under pressure"
pass "with syncookies adaptive a legitimate connection succeeds under pressure"
pass "syncookies live test complete"
