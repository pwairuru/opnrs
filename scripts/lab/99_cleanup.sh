#!/bin/sh
# Restore lab VM state touched by tests (pf.conf backup, staged anchors, test daemons).
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$here/lib.sh"
need_root
PF_DIR="$LAB_DIR/pf"
BACKUP="$LAB_DIR/pf.conf.orig"
if [ -f "$LAB_DIR/nc.pid" ]; then kill "$(cat "$LAB_DIR/nc.pid")" 2>/dev/null || true; rm -f "$LAB_DIR/nc.pid"; fi
if [ -f "$BACKUP" ]; then
	pfctl -f "$BACKUP" || true
	mv "$BACKUP" "$LAB_DIR/pf.conf.orig.restored" 2>/dev/null || true
	log "restored original /etc/pf.conf from backup"
fi
pfctl -a opnrs-filter -F rules 2>/dev/null || true
pfctl -a opnrs-nat -F rules 2>/dev/null || true
pfctl -t LAB_CLIENTS -T kill 2>/dev/null || true
rm -rf "$PF_DIR"
rm -rf /etc/opnrs/pf 2>/dev/null || true
rmdir /etc/opnrs 2>/dev/null || true
pass "cleanup complete"
