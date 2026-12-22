#!/bin/sh
# Gateway-side helper for the OPNrs multi-VM lab. Copy this directory to
# /tmp/opnrs-multi-vpn on opnrs-gw and invoke as root via:
#   doas sh /tmp/opnrs-multi-vpn/vm_gw.sh <command> [args]
# Commands: backup, apply <fixture>, restore, pkg-snapshot, pkg-remove-new,
#           enable-openvpn-plugin-api, gen-openvpn-pki <dir>
set -eu

STATE_DIR="${STATE_DIR:-/tmp/opnrs-multi-vpn-state}"
BACKUP_DIR="$STATE_DIR/backup"
LOG_DIR="$STATE_DIR/logs"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REMOTE_DIR="${REMOTE_DIR:-$SCRIPT_DIR}"
FIXTURE_DIR="$REMOTE_DIR/configs"
OPNRSD="${OPNRSD:-/usr/local/sbin/opnrsd}"
BUNDLE_DIR="${OPNRS_BUNDLE_DIR:-/usr/local/share/opnrs/packages}"

log() {
    printf '[multi-vpn:gw] %s\n' "$*"
}

fail() {
    printf 'FAIL: multi-vpn:gw: %s\n' "$*" >&2
    exit 1
}

save_sysctl() {
    _key=$1
    _file=$2
    sysctl -n "$_key" > "$BACKUP_DIR/$_file" 2>/dev/null || true
}

backup_system() {
    need_root
    rm -rf "$STATE_DIR"
    mkdir -p "$BACKUP_DIR/hostname" "$BACKUP_DIR/rc.d" "$BACKUP_DIR/extra-paths" "$LOG_DIR"
    : > "$BACKUP_DIR/files-existed"
    : > "$BACKUP_DIR/running-services"
    : > "$BACKUP_DIR/opnrs-rc-files"
    : > "$BACKUP_DIR/extra-paths/existed"
    rcctl ls on 2>/dev/null | sort > "$BACKUP_DIR/enabled-services" || true
    while IFS= read -r svc; do
        [ -n "$svc" ] || continue
        if rcctl check "$svc" >/dev/null 2>&1; then
            printf '%s\n' "$svc" >> "$BACKUP_DIR/running-services"
        fi
    done < "$BACKUP_DIR/enabled-services"

    if [ -d /etc/opnrs ]; then
        cp -Rp /etc/opnrs "$BACKUP_DIR/etc-opnrs"
        echo 1 > "$BACKUP_DIR/had-etc-opnrs"
    else
        echo 0 > "$BACKUP_DIR/had-etc-opnrs"
    fi
    if [ -d /etc/npppd ]; then
        cp -Rp /etc/npppd "$BACKUP_DIR/etc-npppd"
        echo 1 > "$BACKUP_DIR/had-etc-npppd"
    else
        echo 0 > "$BACKUP_DIR/had-etc-npppd"
    fi
    if [ -d /var/nsd/opnrs ]; then
        cp -Rp /var/nsd/opnrs "$BACKUP_DIR/var-nsd-opnrs"
        echo 1 > "$BACKUP_DIR/had-nsd-opnrs"
    else
        echo 0 > "$BACKUP_DIR/had-nsd-opnrs"
    fi
    for extra in /var/db/opnrs /var/www/acme /etc/ssl/opnrs /etc/acme /var/db/dhcpd.leases /var/log/pflog /etc/isakmpd/isakmpd.conf /etc/isakmpd/isakmpd.policy; do
        [ -e "$extra" ] || continue
        tag=$(printf '%s' "$extra" | sed 's#^/##; s#/#_#g')
        printf '%s\n' "$extra" >> "$BACKUP_DIR/extra-paths/existed"
        cp -Rp "$extra" "$BACKUP_DIR/extra-paths/$tag"
    done
    for f in /etc/pf.conf /etc/rc.conf.local /etc/sysctl.conf; do
        if [ -e "$f" ]; then
            name=$(printf '%s' "$f" | sed 's#/#_#g')
            cp -p "$f" "$BACKUP_DIR/$name"
            printf '%s\n' "$f" >> "$BACKUP_DIR/files-existed"
        fi
    done
    cp -p /etc/hostname.* "$BACKUP_DIR/hostname/" 2>/dev/null || true
    for f in /etc/rc.d/opnrs_*; do
        [ -e "$f" ] || continue
        cp -p "$f" "$BACKUP_DIR/rc.d/"
        basename "$f" >> "$BACKUP_DIR/opnrs-rc-files"
    done
    save_sysctl net.inet.ip.mforwarding mforwarding
    save_sysctl net.pipex.enable pipex
    save_sysctl net.inet.ip.forwarding ipforwarding
    save_sysctl net.inet6.ip6.forwarding ip6forwarding
    save_sysctl net.inet.gre.allow greallow
    save_sysctl net.inet.carp.preempt carppreempt
    save_sysctl net.inet.carp.log carplog
    ifconfig em3 > "$BACKUP_DIR/ifconfig-em3.before" 2>/dev/null || true
    log "backup snapshot saved in $BACKUP_DIR"
}

restore_system() {
    need_root
    if [ ! -d "$BACKUP_DIR" ]; then
        log "no backup snapshot in $STATE_DIR; nothing to restore"
        return 0
    fi

    for svc in ${CLEANUP_SERVICES:-}; do
        rcctl stop "$svc" >/dev/null 2>&1 || true
    done
    case " ${CLEANUP_SERVICES:-} " in
        *" iked "*|*" isakmpd "*)
            ipsecctl -F >/dev/null 2>&1 || true
            ;;
    esac
    for iface in ${CLEANUP_IFACES:-}; do
        ifconfig "$iface" destroy >/dev/null 2>&1 || true
    done
    for spec in ${CLEANUP_ALIASES:-}; do
        oldIFS=$IFS
        IFS=,
        set -- $spec
        IFS=$oldIFS
        if [ "$#" -ge 3 ]; then
            ifconfig "$1" "$2" "$3" -alias >/dev/null 2>&1 || true
        fi
    done
    for iface in ${CLEANUP_INET6_CLEAR:-}; do
        if grep -q 'inet6 ' "$BACKUP_DIR/ifconfig-$iface.before" 2>/dev/null; then
            log "leaving baseline IPv6 configuration on $iface"
        else
            ifconfig "$iface" -inet6 >/dev/null 2>&1 || true
        fi
    done
    for spec in ${CLEANUP_ROUTES:-}; do
        oldIFS=$IFS
        IFS=,
        set -- $spec
        IFS=$oldIFS
        if [ "$#" -ge 2 ]; then
            route -q delete "$1" "$2" >/dev/null 2>&1 || true
        fi
    done

    for sock in bgpd.sock bgpd.sock.0 ospfd.sock ospf6d.sock ripd.sock \
        dvmrpd.sock ldpd.sock eigrpd.sock iked.sock isakmpd.sock npppd.sock \
        relayd.sock nsd.sock ifstated.sock isakmpd.fifo; do
        rm -f "/var/run/$sock"
    done

    if [ "$(cat "$BACKUP_DIR/had-etc-opnrs" 2>/dev/null || echo 0)" = 1 ]; then
        rm -rf /etc/opnrs
        cp -Rp "$BACKUP_DIR/etc-opnrs" /etc/opnrs
    else
        rm -rf /etc/opnrs
    fi
    if [ "$(cat "$BACKUP_DIR/had-etc-npppd" 2>/dev/null || echo 0)" = 1 ]; then
        rm -rf /etc/npppd
        cp -Rp "$BACKUP_DIR/etc-npppd" /etc/npppd
    else
        rm -rf /etc/npppd
    fi
    rm -rf /var/nsd/opnrs
    if [ -d "$BACKUP_DIR/var-nsd-opnrs" ]; then
        cp -Rp "$BACKUP_DIR/var-nsd-opnrs" /var/nsd/opnrs
    fi
    if [ -f "$BACKUP_DIR/extra-paths/existed" ]; then
        for extra in /var/db/opnrs /var/www/acme /etc/ssl/opnrs /etc/acme /var/db/dhcpd.leases /var/log/pflog /etc/isakmpd/isakmpd.conf /etc/isakmpd/isakmpd.policy; do
            tag=$(printf '%s' "$extra" | sed 's#^/##; s#/#_#g')
            rm -rf "$extra"
            if grep -qx "$extra" "$BACKUP_DIR/extra-paths/existed" 2>/dev/null \
                && [ -e "$BACKUP_DIR/extra-paths/$tag" ]; then
                mkdir -p "$(dirname "$extra")"
                cp -Rp "$BACKUP_DIR/extra-paths/$tag" "$extra"
            fi
        done
    fi
    for f in /etc/pf.conf /etc/rc.conf.local /etc/sysctl.conf; do
        name=$(printf '%s' "$f" | sed 's#/#_#g')
        if grep -qx "$f" "$BACKUP_DIR/files-existed" 2>/dev/null; then
            cp -p "$BACKUP_DIR/$name" "$f"
        else
            rm -f "$f"
        fi
    done
    rm -f /etc/hostname.*
    for hf in "$BACKUP_DIR/hostname/"*; do
        [ -e "$hf" ] || continue
        cp -p "$hf" /etc/
    done
    rm -f /etc/rc.d/opnrs_*
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        if [ -e "$BACKUP_DIR/rc.d/$name" ]; then
            cp -p "$BACKUP_DIR/rc.d/$name" /etc/rc.d/
        fi
    done < "$BACKUP_DIR/opnrs-rc-files"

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
        val=$(cat "$BACKUP_DIR/$file" 2>/dev/null || true)
        [ -n "$val" ] && sysctl "$key=$val" >/dev/null 2>&1 || true
    done
    if [ -f /etc/pf.conf ]; then
        pfctl -f /etc/pf.conf >/dev/null 2>&1 || true
    fi
    while IFS= read -r svc; do
        [ -n "$svc" ] || continue
        if ! rcctl check "$svc" >/dev/null 2>&1; then
            rcctl start "$svc" >/dev/null 2>&1 || true
        fi
    done < "$BACKUP_DIR/running-services"
    log "original system state restored"
}

apply_fixture() {
    need_root
    fixture=$1
    [ -x "$OPNRSD" ] || fail "opnrsd binary not found/executable: $OPNRSD"
    [ -f "$FIXTURE_DIR/$fixture" ] || fail "missing fixture $FIXTURE_DIR/$fixture"
    mkdir -p /etc/opnrs
    chmod "${ETC_MODE:-700}" /etc/opnrs
    cp "$FIXTURE_DIR/$fixture" /etc/opnrs/config.toml
    chmod 600 /etc/opnrs/config.toml
    if "$OPNRSD" apply > "$LOG_DIR/apply-$fixture.json" 2> "$LOG_DIR/apply-$fixture.err"; then
        if ! grep -q '"applied": true' "$LOG_DIR/apply-$fixture.json"; then
            cat "$LOG_DIR/apply-$fixture.json" >&2 || true
            fail "apply report did not say applied=true for $fixture"
        fi
        log "opnrsd apply ($fixture) succeeded"
    else
        cat "$LOG_DIR/apply-$fixture.err" >&2 || true
        cat "$LOG_DIR/apply-$fixture.json" >&2 || true
        fail "opnrsd apply failed for $fixture"
    fi
}

pkg_snapshot() {
    mkdir -p "$STATE_DIR"
    pkg_info -q | sort > "$STATE_DIR/pkgs.before"
    log "recorded $(wc -l < "$STATE_DIR/pkgs.before" | tr -d ' ') installed packages"
}

pkg_remove_new() {
    [ -f "$STATE_DIR/pkgs.before" ] || fail "no package snapshot found"
    current=$(pkg_info -q | sort)
    new=$(printf '%s\n' "$current" | while IFS= read -r pkg; do
        [ -n "$pkg" ] || continue
        if ! grep -Fqx "$pkg" "$STATE_DIR/pkgs.before"; then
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

api_stop() {
    if [ -n "${api_pid:-}" ]; then
        kill "$api_pid" 2>/dev/null || true
        wait "$api_pid" 2>/dev/null || true
        api_pid=""
    fi
    if [ -n "${api_root:-}" ]; then
        rm -rf "$api_root"
    fi
    if [ "${api_wrapper_created:-0}" = 1 ]; then
        rm -f "$PKG_WRAPPER_PATH"
        api_wrapper_created=0
    fi
}

enable_openvpn_plugin_api() {
    need_root
    [ -x "$OPNRSD" ] || fail "opnrsd binary not found/executable: $OPNRSD"
    [ -f "$BUNDLE_DIR/manifest.txt" ] || fail "offline package bundle missing: $BUNDLE_DIR"
    api_root="$STATE_DIR/api-openvpn-root"
    api_pid=""
    api_wrapper_created=0
    PKG_WRAPPER_PATH="/usr/local/sbin/pkg_add"
    if [ -e "$PKG_WRAPPER_PATH" ]; then
        fail "refusing to replace existing $PKG_WRAPPER_PATH"
    fi
    trap 'api_stop' EXIT INT TERM
    rm -rf "$api_root"
    mkdir -p "$api_root/usr/local/share/opnrs" "$api_root/var/log/opnrs"
    ln -s "$BUNDLE_DIR" "$api_root/usr/local/share/opnrs/packages"
    port="${OPNRS_API_PORT:-18097}"
    password="VpnApiPassw0rd2026"

    # OPNrs' SystemExecutor clears the environment and calls bare pkg_add -I
    # with absolute bundle paths. On OpenBSD 8.0 pkg_add still consults
    # installurl for signature/dependency resolution unless TRUSTED_PKG_PATH
    # (or PKG_PATH) points at the local unsigned bundle; because the executor
    # clears env, install a temporary /usr/local/sbin/pkg_add wrapper (first
    # in the executor's fixed PATH) that supplies the bundle path and execs
    # /usr/sbin/pkg_add. Removed by api_stop on success or failure.
    cat > "$PKG_WRAPPER_PATH" <<EOF
#!/bin/sh
TRUSTED_PKG_PATH='$BUNDLE_DIR' PKG_PATH='$BUNDLE_DIR' exec /usr/sbin/pkg_add "\$@"
EOF
    chmod 755 "$PKG_WRAPPER_PATH"
    api_wrapper_created=1

    "$OPNRSD" serve --root "$api_root" --no-sandbox --listen "127.0.0.1:$port" \
        --admin-password "$password" > "$LOG_DIR/openvpn-api.log" 2>&1 &
    api_pid=$!
    tries=60
    ready=0
    while [ "$tries" -gt 0 ]; do
        if nc -z -w 1 127.0.0.1 "$port" >/dev/null 2>&1; then
            ready=1
            break
        fi
        if ! kill -0 "$api_pid" 2>/dev/null; then
            api_stop
            cat "$LOG_DIR/openvpn-api.log" >&2 || true
            fail "temporary opnrsd API server exited"
        fi
        sleep 0.25
        tries=$((tries - 1))
    done
    if [ "$ready" != 1 ]; then
        api_stop
        cat "$LOG_DIR/openvpn-api.log" >&2 || true
        fail "temporary opnrsd API server did not listen on 127.0.0.1:$port"
    fi
    if ! login=$(curl -sS -m 15 -c "$api_root/cookies" -H 'Content-Type: application/json' \
        -d "{\"username\":\"admin\",\"password\":\"$password\"}" \
        "http://127.0.0.1:$port/api/v1/auth/login"); then
        api_stop
        fail "API login request failed"
    fi
    csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
    if [ -z "$csrf" ]; then
        api_stop
        printf '%s\n' "$login" >&2
        fail "API login did not return csrf_token"
    fi
    if ! resp=$(curl -sS -m 240 -b "$api_root/cookies" -H "X-CSRF-Token: $csrf" \
        -H 'Content-Type: application/json' -X POST \
        "http://127.0.0.1:$port/api/v1/plugins/openvpn/enable"); then
        api_stop
        cat "$LOG_DIR/openvpn-api.log" >&2 || true
        fail "plugin enable API request failed"
    fi
    printf '%s\n' "$resp" > "$LOG_DIR/openvpn-api-enable.json"
    api_stop
    trap - EXIT INT TERM
    case "$resp" in
        *'"enabled":true'*)
            ;;
        *)
            printf '%s\n' "$resp" >&2
            fail "plugin enable API did not report enabled=true"
            ;;
    esac
    log "OpenVPN installed through /api/v1/plugins/openvpn/enable"
}

generate_openvpn_pki() {
    need_root
    dir=$1
    [ -n "$dir" ] || fail "gen-openvpn-pki requires a target directory"
    rm -rf "$dir"
    mkdir -p "$dir"
    cat > "$dir/ext.cnf" <<'EOF'
[server]
basicConstraints = CA:FALSE
keyUsage = digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth

[client]
basicConstraints = CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = clientAuth
EOF
    (
        umask 077
        openssl req -x509 -newkey rsa:2048 -nodes -keyout "$dir/ca.key" \
            -out "$dir/ca.crt" -days 30 -subj "/CN=OPNrs Multi-VM Lab CA" \
            -addext "basicConstraints=critical,CA:TRUE" \
            -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
        openssl req -new -newkey rsa:2048 -nodes -keyout "$dir/server.key" \
            -out "$dir/server.csr" -subj "/CN=opnrs-gw.lab.test" >/dev/null 2>&1
        openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.crt" \
            -CAkey "$dir/ca.key" -CAcreateserial -out "$dir/server.crt" \
            -days 30 -extfile "$dir/ext.cnf" -extensions server >/dev/null 2>&1
        openssl req -new -newkey rsa:2048 -nodes -keyout "$dir/client.key" \
            -out "$dir/client.csr" -subj "/CN=opnrs-peer.lab.test" >/dev/null 2>&1
        openssl x509 -req -in "$dir/client.csr" -CA "$dir/ca.crt" \
            -CAkey "$dir/ca.key" -CAcreateserial -out "$dir/client.crt" \
            -days 30 -extfile "$dir/ext.cnf" -extensions client >/dev/null 2>&1
    )
    rm -f "$dir/ca.key" "$dir/server.csr" "$dir/client.csr" "$dir/ca.srl" "$dir/ext.cnf"
    chmod 755 "$dir"
    chmod 644 "$dir/ca.crt" "$dir/server.crt" "$dir/client.crt"
    chmod 640 "$dir/server.key" "$dir/client.key"
    if id _openvpn >/dev/null 2>&1; then
        chown root:_openvpn "$dir/server.key" "$dir/client.key" 2>/dev/null || true
    fi
    log "generated OpenVPN test PKI in $dir"
}

need_root() {
    [ "$(id -u)" -eq 0 ] || fail "must run as root on the gateway (use doas)"
}

case "${1:-}" in
    backup) backup_system ;;
    apply)
        [ "$#" -ge 2 ] || fail "usage: vm_gw.sh apply <fixture>"
        apply_fixture "$2"
        ;;
    restore) restore_system ;;
    pkg-snapshot) pkg_snapshot ;;
    pkg-remove-new) pkg_remove_new ;;
    enable-openvpn-plugin-api) enable_openvpn_plugin_api ;;
    gen-openvpn-pki)
        [ "$#" -ge 2 ] || fail "usage: vm_gw.sh gen-openvpn-pki <dir>"
        generate_openvpn_pki "$2"
        ;;
    *)
        fail "unknown command: ${1:-}"
        ;;
esac
