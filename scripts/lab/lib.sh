#!/bin/sh
# Shared helpers for OPNrs OpenBSD lab tests. POSIX sh, run as root (or via doas sh).
set -eu

# Private per-run directories (0700, unpredictable names) instead of shared
# predictable /tmp paths that another local user could pre-create or symlink.
if [ -z "${LAB_DIR:-}" ]; then LAB_DIR="$(mktemp -d /tmp/opnrs-lab.XXXXXX)"; fi
if [ -z "${LOG_DIR:-}" ]; then LOG_DIR="$(mktemp -d /tmp/opnrs-lab-logs.XXXXXX)"; fi
umask 077
mkdir -p "$LAB_DIR" "$LOG_DIR"
chmod 700 "$LAB_DIR" "$LOG_DIR"

# Refuse to write as root through a directory owned by another user or a
# symlink. Prints the numeric owner of the directory on success.
ensure_owned_dir() {
	_d=$1
	[ -d "$_d" ] && [ ! -L "$_d" ] || fail "not a real directory: $_d"
	_owner=$(ls -nd "$_d" | awk '{print $3}')
	[ "$_owner" = "$(id -u)" ] || fail "directory $_d is owned by uid $_owner, expected $(id -u)"
}

log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }
need_root() { [ "$(id -u)" -eq 0 ] || fail "run as root (doas sh $0 ...)"; }
need_cmd() { command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"; }
wait_port() {
	# wait_port host port seconds
	_h=$1; _p=$2; _n=${3:-20}
	while [ "$_n" -gt 0 ]; do
		if nc -z -w 1 "$_h" "$_p" 2>/dev/null; then return 0; fi
		sleep 1; _n=$((_n - 1))
	done
	return 1
}
