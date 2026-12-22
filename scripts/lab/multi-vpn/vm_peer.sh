#!/bin/sh
# Peer-side helper for the OPNrs multi-VM lab. Copy this directory to
# /tmp/opnrs-multi-vpn on opnrs-peer and invoke as root via:
#   doas sh /tmp/opnrs-multi-vpn/vm_peer.sh <command> [args]
#
# Management networking (em0, /etc/mygate) and hostname files are never
# modified. Only /etc/rc.conf.local, tracked interfaces/aliases/routes/pid
# files, sysctls, and daemons started by this helper are changed and restored.
set -eu

PEER_STATE_DIR="${PEER_STATE_DIR:-/tmp/opnrs-multi-vpn-peer-state}"
PEER_BACKUP_DIR="$PEER_STATE_DIR/backup"
PEER_RUN_DIR="${PEER_RUN_DIR:-/tmp/opnrs-multi-vpn-peer}"
PEER_LOG_DIR="$PEER_STATE_DIR/logs"

log() {
    printf '[multi-vpn:peer] %s\n' "$*"
}

fail() {
    printf 'FAIL: multi-vpn:peer: %s\n' "$*" >&2
    exit 1
}

need_root() {
    [ "$(id -u)" -eq 0 ] || fail "must run as root on the peer (use doas)"
}

save_sysctl() {
    _key=$1
    _file=$2
    sysctl -n "$_key" > "$PEER_BACKUP_DIR/$_file" 2>/dev/null || true
}

backup_peer() {
    need_root
    rm -rf "$PEER_STATE_DIR" "$PEER_RUN_DIR"
    mkdir -p "$PEER_BACKUP_DIR" "$PEER_LOG_DIR" "$PEER_BACKUP_DIR/extra-paths"
    : > "$PEER_BACKUP_DIR/extra-paths/existed"
    : > "$PEER_STATE_DIR/started-services"
    : > "$PEER_STATE_DIR/ifaces"
    : > "$PEER_STATE_DIR/aliases"
    : > "$PEER_STATE_DIR/inet6-enabled"
    : > "$PEER_STATE_DIR/routes"
    : > "$PEER_STATE_DIR/pidfiles"
    : > "$PEER_BACKUP_DIR/running-services"

    rcctl ls on 2>/dev/null | sort > "$PEER_BACKUP_DIR/enabled-services" || true
    while IFS= read -r svc; do
        [ -n "$svc" ] || continue
        if rcctl check "$svc" >/dev/null 2>&1; then
            printf '%s\n' "$svc" >> "$PEER_BACKUP_DIR/running-services"
        fi
    done < "$PEER_BACKUP_DIR/enabled-services"

    if [ -f /etc/rc.conf.local ]; then
        cp -p /etc/rc.conf.local "$PEER_BACKUP_DIR/etc_rc.conf.local"
        echo 1 > "$PEER_BACKUP_DIR/had-rc-conf-local"
    else
        echo 0 > "$PEER_BACKUP_DIR/had-rc-conf-local"
    fi
    save_sysctl net.inet.ip.mforwarding mforwarding
    save_sysctl net.pipex.enable pipex
    save_sysctl net.inet.ip.forwarding ipforwarding
    save_sysctl net.inet6.ip6.forwarding ip6forwarding
    save_sysctl net.inet.gre.allow greallow
    save_sysctl net.inet.carp.preempt carppreempt
    save_sysctl net.inet.carp.log carplog
    for extra in /etc/isakmpd/isakmpd.conf /etc/isakmpd/isakmpd.policy; do
        [ -e "$extra" ] || continue
        tag=$(printf '%s' "$extra" | sed 's#^/##; s#/#_#g')
        printf '%s\n' "$extra" >> "$PEER_BACKUP_DIR/extra-paths/existed"
        cp -Rp "$extra" "$PEER_BACKUP_DIR/extra-paths/$tag"
    done
    log "backup snapshot saved in $PEER_BACKUP_DIR"
}

restore_peer() {
    need_root
    if [ ! -d "$PEER_BACKUP_DIR" ]; then
        log "no backup snapshot; nothing to restore"
        return 0
    fi

    # Kill daemons started directly with recorded pidfiles.
    if [ -f "$PEER_STATE_DIR/pidfiles" ]; then
        while IFS= read -r pidfile; do
            [ -n "$pidfile" ] || continue
            if [ -f "$pidfile" ]; then
                pid=$(cat "$pidfile" 2>/dev/null || true)
                if [ -n "$pid" ]; then
                    kill "$pid" 2>/dev/null || true
                    tries=0
                    while kill -0 "$pid" 2>/dev/null && [ "$tries" -lt 20 ]; do
                        sleep 0.1
                        tries=$((tries + 1))
                    done
                    if kill -0 "$pid" 2>/dev/null; then
                        kill -9 "$pid" 2>/dev/null || true
                    fi
                fi
            fi
        done < "$PEER_STATE_DIR/pidfiles"
    fi
    sleep 0.2
    for svc in ${CLEANUP_SERVICES:-}; do
        rcctl stop "$svc" >/dev/null 2>&1 || true
    done
    if [ -f "$PEER_STATE_DIR/started-services" ]; then
        while IFS= read -r svc; do
            [ -n "$svc" ] || continue
            rcctl stop "$svc" >/dev/null 2>&1 || true
        done < "$PEER_STATE_DIR/started-services"
    fi
    if grep -Eq '^(iked|isakmpd)$' "$PEER_STATE_DIR/started-services" 2>/dev/null; then
        ipsecctl -F >/dev/null 2>&1 || true
    fi

    if [ -f "$PEER_STATE_DIR/aliases" ]; then
        while IFS= read -r spec; do
            [ -n "$spec" ] || continue
            oldIFS=$IFS
            IFS=,
            set -- $spec
            IFS=$oldIFS
            if [ "$#" -ge 3 ]; then
                ifconfig "$1" "$2" "$3" -alias >/dev/null 2>&1 || true
            fi
        done < "$PEER_STATE_DIR/aliases"
    fi
    if [ -f "$PEER_STATE_DIR/inet6-enabled" ]; then
        while IFS= read -r iface; do
            [ -n "$iface" ] || continue
            ifconfig "$iface" -inet6 >/dev/null 2>&1 || true
        done < "$PEER_STATE_DIR/inet6-enabled"
    fi
    for spec in ${CLEANUP_ROUTES:-}; do
        oldIFS=$IFS
        IFS=,
        set -- $spec
        IFS=$oldIFS
        if [ "$#" -ge 2 ]; then
            route -q delete "$1" "$2" >/dev/null 2>&1 || true
        fi
    done
    if [ -f "$PEER_STATE_DIR/routes" ]; then
        while IFS= read -r spec; do
            [ -n "$spec" ] || continue
            oldIFS=$IFS
            IFS=,
            set -- $spec
            IFS=$oldIFS
            if [ "$#" -ge 2 ]; then
                route -q delete "$1" "$2" >/dev/null 2>&1 || true
            fi
        done < "$PEER_STATE_DIR/routes"
    fi
    for iface in ${CLEANUP_IFACES:-}; do
        ifconfig "$iface" destroy >/dev/null 2>&1 || true
    done
    if [ -f "$PEER_STATE_DIR/ifaces" ]; then
        while IFS= read -r iface; do
            [ -n "$iface" ] || continue
            ifconfig "$iface" destroy >/dev/null 2>&1 || true
        done < "$PEER_STATE_DIR/ifaces"
    fi

    for sock in bgpd.sock bgpd.sock.0 ospfd.sock ospf6d.sock ripd.sock \
        dvmrpd.sock ldpd.sock eigrpd.sock iked.sock isakmpd.sock npppd.sock \
        relayd.sock nsd.sock ifstated.sock isakmpd.fifo npppd.pid; do
        rm -f "/var/run/$sock"
    done

    if [ "$(cat "$PEER_BACKUP_DIR/had-rc-conf-local" 2>/dev/null || echo 0)" = 1 ]; then
        cp -p "$PEER_BACKUP_DIR/etc_rc.conf.local" /etc/rc.conf.local
    else
        rm -f /etc/rc.conf.local
    fi
    for pair in \
        "net.inet.ip.mforwarding:mforwarding" \
        "net.pipex.enable:pipex" \
        "net.inet.ip.forwarding:ipforwarding" \
        "net.inet6.ip6.forwarding:ip6forwarding" \
        "net.inet.gre.allow:greallow" \
        "net.inet.carp.preempt:carppreempt" \
        "net.inet.carp.log:carplog"; do
        key=${pair%%:*}
        file=${pair##*:}
        val=$(cat "$PEER_BACKUP_DIR/$file" 2>/dev/null || true)
        [ -n "$val" ] && sysctl "$key=$val" >/dev/null 2>&1 || true
    done
    for extra in /etc/isakmpd/isakmpd.conf /etc/isakmpd/isakmpd.policy; do
        tag=$(printf '%s' "$extra" | sed 's#^/##; s#/#_#g')
        rm -f "$extra"
        if [ -f "$PEER_BACKUP_DIR/extra-paths/existed" ] \
            && grep -qx "$extra" "$PEER_BACKUP_DIR/extra-paths/existed" 2>/dev/null \
            && [ -e "$PEER_BACKUP_DIR/extra-paths/$tag" ]; then
            mkdir -p "$(dirname "$extra")"
            cp -Rp "$PEER_BACKUP_DIR/extra-paths/$tag" "$extra"
        fi
    done
    while IFS= read -r svc; do
        [ -n "$svc" ] || continue
        if ! rcctl check "$svc" >/dev/null 2>&1; then
            rcctl start "$svc" >/dev/null 2>&1 || true
        fi
    done < "$PEER_BACKUP_DIR/running-services"
    rm -rf "$PEER_RUN_DIR"
    log "original system state restored"
}

iface_create() {
    need_root
    name=$1
    [ -n "$name" ] || fail "iface-create requires an interface name"
    if ifconfig "$name" >/dev/null 2>&1; then
        fail "interface $name already exists; refusing to clobber it"
    fi
    ifconfig "$name" create up
    printf '%s\n' "$name" >> "$PEER_STATE_DIR/ifaces"
    log "created interface $name"
}

alias_add() {
    need_root
    iface=$1
    family=$2
    addr=$3
    [ -n "$iface" ] && [ -n "$family" ] && [ -n "$addr" ] || fail "alias-add requires iface family addr"
    case "$family" in
        inet6)
            if ! ifconfig "$iface" 2>/dev/null | grep -q 'inet6 '; then
                if ! grep -Fqx "$iface" "$PEER_STATE_DIR/inet6-enabled" 2>/dev/null; then
                    printf '%s\n' "$iface" >> "$PEER_STATE_DIR/inet6-enabled"
                fi
            fi
            ;;
    esac
    ifconfig "$iface" "$family" "$addr" alias
    printf '%s,%s,%s\n' "$iface" "$family" "$addr" >> "$PEER_STATE_DIR/aliases"
}

route_add() {
    need_root
    family=$1
    dest=$2
    gateway=$3
    [ -n "$family" ] && [ -n "$dest" ] && [ -n "$gateway" ] || fail "route-add requires family dest gateway"
    route -q add "$family" "$dest" "$gateway"
    printf '%s,%s\n' "$family" "$dest" >> "$PEER_STATE_DIR/routes"
}

rc_start() {
    need_root
    svc=$1
    flags=${2:-}
    rcctl stop "$svc" >/dev/null 2>&1 || true
    # Base daemons default to flags=NO in /etc/rc.conf; enabling the daemon
    # first lets rcctl set accept the flags line in /etc/rc.conf.local.
    rcctl set "$svc" status on
    rcctl set "$svc" flags "$flags"
    if ! rcctl start "$svc"; then
        fail "rcctl start $svc failed with flags '$flags'"
    fi
    printf '%s\n' "$svc" >> "$PEER_STATE_DIR/started-services"
    log "started service $svc with flags '$flags'"
}

record_pidfile() {
    need_root
    pidfile=$1
    [ -n "$pidfile" ] || fail "record-pidfile requires path"
    printf '%s\n' "$pidfile" >> "$PEER_STATE_DIR/pidfiles"
}

pkg_snapshot() {
    mkdir -p "$PEER_STATE_DIR"
    pkg_info -q | sort > "$PEER_STATE_DIR/pkgs.before"
    log "recorded $(wc -l < "$PEER_STATE_DIR/pkgs.before" | tr -d ' ') installed packages"
}

pkg_remove_new() {
    [ -f "$PEER_STATE_DIR/pkgs.before" ] || fail "no package snapshot found"
    current=$(pkg_info -q | sort)
    new=$(printf '%s\n' "$current" | while IFS= read -r pkg; do
        [ -n "$pkg" ] || continue
        if ! grep -Fqx "$pkg" "$PEER_STATE_DIR/pkgs.before"; then
            printf '%s\n' "$pkg"
        fi
    done)
    if [ -z "$new" ]; then
        log "no new packages to remove"
        return 0
    fi
    log "removing packages installed during test: $(printf '%s' "$new" | tr '\n' ' ')"
    remaining=$new
    pass=0
    while [ -n "$remaining" ] && [ "$pass" -lt 12 ]; do
        pass=$((pass + 1))
        next=""
        removed_any=0
        for pkg in $remaining; do
            if pkg_delete "$pkg" >/dev/null 2>&1; then
                log "removed package $pkg"
                removed_any=1
            else
                next="$next $pkg"
            fi
        done
        remaining=$next
        [ "$removed_any" = 1 ] || break
    done
    if [ -n "$remaining" ]; then
        log "could not remove: $remaining"
        return 1
    fi
}

install_from_bundle() {
    need_root
    bundle=$1
    stem=$2
    [ -n "$bundle" ] && [ -n "$stem" ] || fail "install-from-bundle requires bundle-dir stem"
    manifest="$bundle/manifest.txt"
    [ -f "$manifest" ] || fail "bundle manifest missing: $manifest"
    files=$(awk -F '\t' -v stem="$stem" '
        BEGIN { n = 0; outn = 0; missing = "" }
        {
            gsub(/\r$/, "", $0)
            if ($1 == "" || $1 ~ /^#/) next
            n++
            nm[n] = $1
            fl[n] = $2
            dp[n] = $3
        }
        function find(name, i, base) {
            for (i = 1; i <= n; i++) {
                if (nm[i] == name) return i
            }
            for (i = 1; i <= n; i++) {
                if (fl[i] == name) return i
                base = fl[i]
                sub(/\.tgz$/, "", base)
                if (base == name) return i
            }
            return 0
        }
        function visit(name, idx, cnt, arr, k, dep) {
            idx = find(name)
            if (idx == 0) {
                missing = name
                return
            }
            if (seen[idx]) return
            seen[idx] = 1
            cnt = split(dp[idx], arr, ",")
            for (k = 1; k <= cnt; k++) {
                dep = arr[k]
                gsub(/^[ \t]+|[ \t]+$/, "", dep)
                if (dep != "") visit(dep)
            }
            out[++outn] = fl[idx]
        }
        END {
            visit(stem)
            if (missing != "") {
                print "MISSING:" missing > "/dev/stderr"
                exit 1
            }
            for (i = 1; i <= outn; i++) print out[i]
        }
    ' "$manifest") || fail "cannot resolve package $stem from bundle manifest"
    [ -n "$files" ] || fail "no bundle files resolved for $stem"
    set --
    for f in $files; do
        [ -f "$bundle/$f" ] || fail "bundle file missing: $bundle/$f"
        set -- "$@" "$bundle/$f"
    done
    log "installing $stem from offline bundle files: $(printf '%s' "$files" | tr '\n' ' ')"
    # Unsigned local bundle archives: use the bundle as a trusted local path so
    # pkg_add resolves dependencies offline and accepts the local packages.
    if ! TRUSTED_PKG_PATH="$bundle" PKG_PATH="$bundle" pkg_add -I "$@"; then
        fail "pkg_add -I failed for $stem"
    fi
    log "installed bundle package $stem"
}

case "${1:-}" in
    backup) backup_peer ;;
    restore) restore_peer ;;
    iface-create)
        [ "$#" -ge 2 ] || fail "usage: vm_peer.sh iface-create <iface>"
        iface_create "$2"
        ;;
    alias-add)
        [ "$#" -ge 4 ] || fail "usage: vm_peer.sh alias-add <iface> <inet|inet6> <addr>"
        alias_add "$2" "$3" "$4"
        ;;
    route-add)
        [ "$#" -ge 4 ] || fail "usage: vm_peer.sh route-add <family> <dest> <gateway>"
        route_add "$2" "$3" "$4"
        ;;
    rc-start)
        [ "$#" -ge 2 ] || fail "usage: vm_peer.sh rc-start <service> [flags]"
        rc_start "$2" "${3:-}"
        ;;
    record-pidfile)
        [ "$#" -ge 2 ] || fail "usage: vm_peer.sh record-pidfile <path>"
        record_pidfile "$2"
        ;;
    pkg-snapshot) pkg_snapshot ;;
    pkg-remove-new) pkg_remove_new ;;
    install-from-bundle)
        [ "$#" -ge 3 ] || fail "usage: vm_peer.sh install-from-bundle <bundle-dir> <stem>"
        install_from_bundle "$2" "$3"
        ;;
    *)
        fail "unknown command: ${1:-}"
        ;;
esac
