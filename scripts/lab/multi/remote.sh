#!/bin/sh
# Remote-side backup/restore and background helper installed on client and
# peer VMs at /tmp/opnrs-multi-remote.sh by scripts/lab/multi/lib.sh.
#
# Usage (as root): doas sh /tmp/opnrs-multi-remote.sh backup|restore
set -eu

STATE="${MULTI_REMOTE_STATE:-/tmp/opnrs-multi-remote}"
BACKUP="$STATE/backup"

kill_tree() {
    _p="$1"
    [ -n "$_p" ] || return 0
    # Signal the parent first so a respawning shell loop cannot create fresh
    # children while the existing children are being collected and killed.
    _kids=$(pgrep -P "$_p" 2>/dev/null || true)
    kill "$_p" 2>/dev/null || true
    for _c in $_kids; do
        kill "$_c" 2>/dev/null || true
    done
    sleep 0.1
    _kids=$(pgrep -P "$_p" 2>/dev/null || true)
    for _c in $_kids; do
        kill -9 "$_c" 2>/dev/null || true
    done
    kill -9 "$_p" 2>/dev/null || true
}

backup() {
    rm -rf "$STATE"
    mkdir -p "$BACKUP/hostname" "$BACKUP/paths" "$STATE/pids" "$STATE/logs"
    rcctl ls on 2>/dev/null | sort > "$STATE/enabled-services" || true
    : > "$STATE/running-services"
    while IFS= read -r svc; do
        [ -n "$svc" ] || continue
        if rcctl check "$svc" >/dev/null 2>&1; then
            printf '%s\n' "$svc" >> "$STATE/running-services"
        fi
    done < "$STATE/enabled-services"

    : > "$BACKUP/files-existed"
    for f in /etc/rc.conf.local /etc/resolv.conf /etc/myname /etc/sysctl.conf /etc/dhcp6leased.conf; do
        if [ -e "$f" ]; then
            tag=$(printf '%s' "$f" | sed 's#^/##; s#/#_#g')
            cp -p "$f" "$BACKUP/$tag"
            printf '%s\n' "$f" >> "$BACKUP/files-existed"
        fi
    done
    cp -p /etc/hostname.* "$BACKUP/hostname/" 2>/dev/null || true

    : > "$BACKUP/paths-existed"
    for p in /etc/opnrs /var/db/dhcpleased /var/db/slaacd /var/db/dhcp6leased /var/db/dhcpd.leases; do
        if [ -e "$p" ]; then
            tag=$(printf '%s' "$p" | sed 's#^/##; s#/#_#g')
            cp -Rp "$p" "$BACKUP/paths/$tag"
            printf '%s\n' "$p" >> "$BACKUP/paths-existed"
        fi
    done

    route -n show -inet 2>/dev/null | awk '$1 == "default" {print $2}' | sort -u > "$STATE/orig-defaults" || true
    route -n show -inet6 2>/dev/null | awk '$1 == "default" {print $2}' | sort -u > "$STATE/orig-defaults6" || true
    for iface in em1 em2; do
        ifconfig "$iface" 2>/dev/null | awk '/inet / {print $2}' | sort -u > "$STATE/orig-$iface-inet" || true
    done
    : > "$STATE/started-services"
    echo "remote backup complete"
}

restore() {
    if [ ! -d "$STATE" ]; then
        echo "no remote backup state"
        return 0
    fi

    for pf in "$STATE"/pids/*; do
        [ -e "$pf" ] || continue
        pid=$(cat "$pf" 2>/dev/null || true)
        kill_tree "$pid"
        rm -f "$pf"
    done

    if [ -f "$STATE/started-services" ]; then
        while IFS= read -r svc; do
            [ -n "$svc" ] || continue
            rcctl stop "$svc" >/dev/null 2>&1 || true
        done < "$STATE/started-services"
    fi

    for iface in em1 em2; do
        cur=$(ifconfig "$iface" 2>/dev/null | awk '/inet / {print $2}' || true)
        for addr in $cur; do
            if [ -f "$STATE/orig-$iface-inet" ] && grep -qx "$addr" "$STATE/orig-$iface-inet" 2>/dev/null; then
                :
            else
                ifconfig "$iface" inet "$addr" delete >/dev/null 2>&1 || true
            fi
        done
    done

    curdef=$(route -n show -inet 2>/dev/null | awk '$1 == "default" {print $2}' || true)
    for gw in $curdef; do
        if grep -qx "$gw" "$STATE/orig-defaults" 2>/dev/null; then
            :
        else
            route -qn delete default "$gw" >/dev/null 2>&1 || true
        fi
    done
    curdef6=$(route -n show -inet6 2>/dev/null | awk '$1 == "default" {print $2}' || true)
    for gw in $curdef6; do
        if grep -qx "$gw" "$STATE/orig-defaults6" 2>/dev/null; then
            :
        else
            route -qn delete -inet6 default "$gw" >/dev/null 2>&1 || true
        fi
    done

    for p in /etc/opnrs /var/db/dhcpleased /var/db/slaacd /var/db/dhcp6leased /var/db/dhcpd.leases; do
        tag=$(printf '%s' "$p" | sed 's#^/##; s#/#_#g')
        rm -rf "$p"
        if [ -f "$BACKUP/paths-existed" ] && grep -qx "$p" "$BACKUP/paths-existed" 2>/dev/null \
            && [ -e "$BACKUP/paths/$tag" ]; then
            mkdir -p "$(dirname "$p")"
            cp -Rp "$BACKUP/paths/$tag" "$p"
        fi
    done

    for f in /etc/rc.conf.local /etc/resolv.conf /etc/myname /etc/sysctl.conf /etc/dhcp6leased.conf; do
        tag=$(printf '%s' "$f" | sed 's#^/##; s#/#_#g')
        if [ -f "$BACKUP/files-existed" ] && grep -qx "$f" "$BACKUP/files-existed" 2>/dev/null \
            && [ -e "$BACKUP/$tag" ]; then
            cp -p "$BACKUP/$tag" "$f"
        else
            rm -f "$f"
        fi
    done

    rm -f /etc/hostname.* 2>/dev/null || true
    for hf in "$BACKUP/hostname/"*; do
        [ -e "$hf" ] || continue
        cp -p "$hf" /etc/
    done

    if [ -f "$STATE/running-services" ]; then
        while IFS= read -r svc; do
            [ -n "$svc" ] || continue
            if ! rcctl check "$svc" >/dev/null 2>&1; then
                rcctl start "$svc" >/dev/null 2>&1 || true
            fi
        done < "$STATE/running-services"
    fi
    for svc in dhcpleased slaacd resolvd; do
        if [ -f "$STATE/running-services" ] && grep -qx "$svc" "$STATE/running-services" 2>/dev/null; then
            rcctl restart "$svc" >/dev/null 2>&1 || true
        fi
    done

    # Restore the resolver file again after resolvd restarts.
    if [ -f "$BACKUP/files-existed" ] && grep -qx "/etc/resolv.conf" "$BACKUP/files-existed" 2>/dev/null \
        && [ -e "$BACKUP/etc_resolv.conf" ]; then
        cp -p "$BACKUP/etc_resolv.conf" /etc/resolv.conf
    fi
    echo "remote restore complete"
}

start_bg() {
    name="$1"
    shift
    mkdir -p "$STATE/pids" "$STATE/logs"
    nohup sh -c "$*" </dev/null >"$STATE/logs/$name.log" 2>&1 &
    echo $! > "$STATE/pids/$name"
}

start_service() {
    svc="$1"
    mkdir -p "$STATE"
    echo "$svc" >> "$STATE/started-services"
    rcctl -f start "$svc"
}

case "${0##*/}" in
opnrs-multi-remote.sh)
    case "${1:-}" in
    backup)
        backup
        ;;
    restore)
        restore
        ;;
    start-bg)
        shift
        start_bg "$@"
        ;;
    start-service)
        shift
        start_service "$@"
        ;;
    *)
        echo "usage: $0 backup|restore|start-bg NAME COMMAND|start-service NAME" >&2
        exit 2
        ;;
    esac
    ;;
esac
