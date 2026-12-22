# Test plan for the six parameters with no test reference

Repo: `/run/media/wairuru/filos/projects/opnrs`
Scope: read-only design. No source files were modified.

Note on the working tree: while this plan was being written, another uncommitted
change regenerated `scripts/lab/live/configs/{snmpd,unwind}.toml` and extended
`test_snmpd.sh` / `test_unwind.sh` with the SNMP and unwind variants below.
`configs-192.168.100.144/` is still stale, and the OpenVPN and plugin-settings
items are untouched. The plan is written to stand on its own; if the concurrent
changes land, apply only the missing parts.

## Summary

| # | Parameter | Test tier | Where | Exact evidence | Single VM? |
|---|---|---|---|---|---|
| 1 | `OpenVpnInstance.tls_key_path` | live OpenBSD | `configs/parity_openvpn.toml` + `test_parity_openvpn.sh` | `tls-crypt /etc/ssl/opnrs/ta.key` in `livevpn.conf`, `openvpn --test-crypto` exit 0, service running | Yes (needs `openvpn` package from the local bundle) |
| 2 | `PluginsConfig.settings` | Rust integration | `crates/opnrs-config/tests/config_tests.rs` (optional: `opnrs-web` API test) | parsed map values `block`/`42`/`true`, TOML reparse equal, optional import/export JSON equal | Not applicable (no daemon); runs anywhere |
| 3 | `SnmpAuthProtocol::{Md5,Sha1,Sha224,Sha384,Sha512}` | live OpenBSD | `configs/snmpd.toml` + `test_snmpd.sh` | `auth hmac-*` lines in `snmpd.conf`, five live SNMPv3 queries succeed | Yes |
| 4 | `SnmpEncCipher::Des` | live OpenBSD | same | `enc des enckey "..."` line, `snmp ... -x DES -X ... -l authPriv` succeeds | Yes |
| 5 | `SnmpOidType::Integer` | live OpenBSD | same | `oid ... integer 42` line, query returns `INTEGER: 42` | Yes |
| 6 | `UnwindResolverType::{Dot,OdotForwarder,Recursor,OdotAutoconf,Autoconf,Stub}` | live OpenBSD | `configs/unwind.toml` + `test_unwind.sh` | six `force <type> { <domain> }` lines, `unwind -n -v` prints six parsed force blocks, `unwindctl status` lists the types | Yes |

No item needs a second machine. The OpenVPN and SNMP tests need their
package/daemon on the one lab VM, and the unwind test only needs the VM's
normal DHCP-provided nameservers for the `stub` resolver.

---

## 1. `OpenVpnInstance.tls_key_path`

### Code path

- Model: `crates/opnrs-services/src/openvpn.rs:86` (`Option<String>`, default `None`).
- Validator: `openvpn.rs:288-296`. When set it must pass `valid_abs_path`
  (`crates/opnrs-services/src/util.rs:120`), otherwise
  `instances[n].tls_key_path` gets code `invalid_path`.
- Renderer: `openvpn.rs:421-423` writes `tls-crypt <path>` (it never emits
  `tls-auth`, even though the field comment mentions both).
- Plugin/daemon: `crates/opnrs-plugins/src/parity.rs:163-205` installs
  `/etc/opnrs/openvpn/livevpn.conf`, validates with
  `openvpn --config @ROOT@/etc/opnrs/openvpn/livevpn.conf --test-crypto`,
  and restarts `opnrs_openvpn_livevpn`.

### Fixture

`scripts/lab/live/gen_parity_fixtures.py`, in the `parity_openvpn` instance
block (the generated file is `scripts/lab/live/configs/parity_openvpn.toml`):

```toml
[[openvpn.instances]]
id = "vpn-live"
name = "livevpn"
enabled = true
role = "server"
proto = "udp"
port = 18194
dev = "tun"
server_network = "10.8.0.0/24"
ca_path = "/etc/ssl/opnrs/ca.crt"
cert_path = "/etc/ssl/opnrs/server.crt"
key_path = "/etc/ssl/opnrs/server.key"
tls_key_path = "/etc/ssl/opnrs/ta.key"
cipher = "AES-256-GCM"
auth = "SHA256"
client_to_client = true
redirect_gateway = false
push_routes = ["10.250.0.0/24"]
push_dns = ["10.250.0.1"]
keepalive_interval = 10
keepalive_timeout = 120
description = "Live OpenVPN server"
```

Regenerate both host copies:

```sh
python3 scripts/lab/live/gen_parity_fixtures.py
LAB_HOST_IP=192.168.100.144 LAB_FIXTURE_DIR=configs-192.168.100.144 \
  python3 scripts/lab/live/gen_parity_fixtures.py
```

### Script step

In `scripts/lab/live/test_parity_openvpn.sh`, after the `openvpn` package is
enabled (around line 168) and before `/api/v1/config/apply` (line 170):

```sh
TA=/etc/ssl/opnrs/ta.key
/usr/local/sbin/openvpn --genkey secret "$TA" > "$LOG_DIR/openvpn-ta.log" 2>&1 \
  || /usr/local/sbin/openvpn --genkey --secret "$TA" >> "$LOG_DIR/openvpn-ta.log" 2>&1 \
  || fail "openvpn --genkey failed: $(cat "$LOG_DIR/openvpn-ta.log")"
chmod 600 "$TA"
```

After the existing `conf=$(cat /etc/opnrs/openvpn/livevpn.conf)` block:

```sh
assert_contains "$conf" 'tls-crypt /etc/ssl/opnrs/ta.key' \
  "openvpn.conf has tls-crypt key path"
```

The existing `openvpn --config ... --test-crypto` line then proves the daemon
accepts the key file, and the existing `assert_running "$SERVICE"` proves the
instance starts with it. `/etc/ssl/opnrs` is already in the live backup set, so
cleanup needs no change.

### Negative validator check (cheap, optional)

Extend `crates/opnrs-services/tests/parity_features.rs::openvpn_validation_render_and_redaction`:

```rust
let mut bad_tls = cfg.clone();
bad_tls.instances[0].tls_key_path = Some("relative/ta.key".into());
let issues: Vec<(String, String)> = bad_tls
    .validate()
    .errors()
    .map(|i| (i.path, i.code))
    .collect();
assert!(issues.contains(&("instances[0].tls_key_path".to_string(), "invalid_path".to_string())));
```

### Command

```sh
doas env OPNRSD=/home/wairuru/opnrs/target/debug/opnrsd REPO_DIR=/home/wairuru/opnrs \
  sh scripts/lab/live/run-live.sh parity_openvpn
```

### Single VM

Yes. The existing parity test already installs the package from
`/usr/local/share/opnrs/packages` and starts the wrapper on 192.168.100.140.
No peer is needed because `--test-crypto` does not connect.

---

## 2. `PluginsConfig.settings`

### Code path

- Model: `crates/opnrs-config/src/lib.rs:100-105`,
  `settings: BTreeMap<String, toml::Value>`, default empty
  (`PluginsConfig::default`, line 107).
- Validator: none for `settings`. `Config::validate` only checks
  `plugins.enabled` ids (`lib.rs:673-690`).
- Renderer: none. No in-tree plugin reads it.
- Consumer: third-party plugins via `config.plugins.settings.get("<id>")`,
  documented in `docs/PLUGIN_GUIDE.md:123-130`. Persistence path is
  `Config::to_toml/from_toml` (`lib.rs:262-294`), `ConfigStore::save/load`,
  and `GET/POST /api/v1/config/export|import` (`crates/opnrs-web/src/api.rs:422-475`).
- Daemon: none. There is nothing for `opnrsd apply` to render.

The existing `plugin_settings_toml_roundtrip` test
(`crates/opnrs-config/tests/config_tests.rs:299-315`) inserts values
programmatically and only checks whole-config equality after a roundtrip. It
does not start from a TOML fixture and does not assert the parsed values.

### Smallest test (Rust integration)

Replace/extend that test in `crates/opnrs-config/tests/config_tests.rs`:

```rust
#[test]
fn plugin_settings_parse_from_toml_fixture() {
    let text = r#"
[plugins]
enabled = ["network", "firewall"]

[plugins.settings.example-blocklist]
mode = "block"
limit = 42
enabled = true

[plugins.settings.other]
name = "value"
"#;
    let cfg = Config::from_toml(text).expect("parse plugin settings");
    let example = cfg.plugins.settings["example-blocklist"]
        .as_table()
        .expect("example-blocklist table");
    assert_eq!(example["mode"].as_str(), Some("block"));
    assert_eq!(example["limit"].as_integer(), Some(42));
    assert_eq!(example["enabled"].as_bool(), Some(true));
    assert_eq!(
        cfg.plugins.settings["other"]["name"].as_str(),
        Some("value")
    );

    let rendered = cfg.to_toml().unwrap();
    assert!(rendered.contains("mode = \"block\""), "{rendered}");
    assert!(rendered.contains("limit = 42"), "{rendered}");
    let back = Config::from_toml(&rendered).unwrap();
    assert_eq!(back.plugins.settings, cfg.plugins.settings);
}
```

### Optional API persistence check

Add to `crates/opnrs-web/tests/api_resources.rs` (same helpers as
`config_import_rejects_invalid_configuration`, line 1272):

```rust
#[tokio::test]
async fn config_import_export_preserves_plugin_settings() {
    let t = TestClient::new();
    let (cookie, csrf) = t.admin_session().await;
    let hdr = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let mut cfg = t.state.config();
    cfg.plugins.settings.insert(
        "example-blocklist".into(),
        toml::Value::Table(
            [("limit".into(), toml::Value::Integer(42))].into_iter().collect(),
        ),
    );
    let resp = t
        .json_req(
            Method::POST,
            "/api/v1/config/import",
            Some(serde_json::to_value(&cfg).unwrap()),
            &hdr,
        )
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let export = t.get("/api/v1/config/export", &[("cookie", &cookie)]).await;
    let json: Value = serde_json::from_str(&export.body).unwrap();
    assert_eq!(json["plugins"]["settings"]["example-blocklist"]["limit"], 42);
}
```

### Command

```sh
CARGO_BUILD_JOBS=4 cargo test -p opnrs-config plugin_settings
CARGO_BUILD_JOBS=4 cargo test -p opnrs-web --test api_resources config_import_export_preserves_plugin_settings
```

### Single VM

Not applicable. There is no daemon output to observe, so this belongs in the
Rust test suite; it runs on the workstation or the VM. No second machine.

---

## 3. `SnmpAuthProtocol::{Md5,Sha1,Sha224,Sha384,Sha512}`

### Code path

- Model: `crates/opnrs-services/src/snmpd.rs:38-48` (serde lowercase:
  `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`).
- Mapper: `snmpd.rs:50-61` to `hmac-md5`, `hmac-sha1`, `hmac-sha224`,
  `hmac-sha256`, `hmac-sha384`, `hmac-sha512`.
- Validator: `snmpd.rs:299-353` checks keys but not the protocol value; the
  daemon check is the real validator (`snmpd -n -f`).
- Renderer: `snmpd.rs:454-473` writes
  `user "<name>" auth <hmac> authkey "<key>"` (and `enc ...` when set).
- Plugin/daemon: `crates/opnrs-plugins/src/net_extra.rs:320-348` installs
  `/etc/opnrs/snmpd.conf` (0600), validates with
  `snmpd -n -f @ROOT@/etc/opnrs/snmpd.conf`, restarts `snmpd`.
  `snmpd.conf(5)` on OpenBSD 8.0 accepts all six HMAC names.

### Fixture

`scripts/lab/live/gen_fixtures.py`, `FIXTURES["snmpd"]` (already present in the
working tree; the generated TOMLs are stale in `configs-192.168.100.144/`):

```toml
[snmpd]
enabled = true
listen_address = "127.0.0.1"
listen_port = 10161
read_only_community = "LiveSnmpCommunity"
seclevel = "auth"
system_contact = "ops@example.test"
system_location = "OPNrs Live Lab"
system_name = "fw01.live.example"

[[snmpd.users]]
name = "legacy-md5"
auth_key = "LiveMd5AuthKey01"
auth_protocol = "md5"

[[snmpd.users]]
name = "legacy-sha1"
auth_key = "LiveSha1AuthKey1"
auth_protocol = "sha1"

[[snmpd.users]]
name = "sha224-user"
auth_key = "LiveSha224AuthKey"
auth_protocol = "sha224"

[[snmpd.users]]
name = "sha384-user"
auth_key = "LiveSha384AuthKey"
auth_protocol = "sha384"

[[snmpd.users]]
name = "sha512-user"
auth_key = "LiveSha512AuthKey"
auth_protocol = "sha512"
```

Regenerate:

```sh
python3 scripts/lab/live/gen_fixtures.py
LAB_HOST_IP=192.168.100.144 LAB_FIXTURE_DIR=configs-192.168.100.144 \
  python3 scripts/lab/live/gen_fixtures.py
```

### Script step

In `scripts/lab/live/test_snmpd.sh`, after `apply_fixture snmpd.toml` and
`assert_running snmpd`:

```sh
conf=$(cat /etc/opnrs/snmpd.conf)
for line in \
  'user "legacy-md5" auth hmac-md5 authkey "LiveMd5AuthKey01"' \
  'user "legacy-sha1" auth hmac-sha1 authkey "LiveSha1AuthKey1"' \
  'user "sha224-user" auth hmac-sha224 authkey "LiveSha224AuthKey"' \
  'user "sha384-user" auth hmac-sha384 authkey "LiveSha384AuthKey"' \
  'user "sha512-user" auth hmac-sha512 authkey "LiveSha512AuthKey"'
do
  assert_contains "$conf" "$line" "snmpd.conf has $line"
done

snmp_v3() {
  _u=$1; _a=$2; _A=$3
  snmp get -v 3 -u "$_u" -a "$_a" -A "$_A" -l authNoPriv \
    -O n 127.0.0.1:10161 1.3.6.1.2.1.1.1.0 2>&1 || true
}
check_v3() {
  _label=$1; shift
  _out=$(snmp_v3 "$@")
  case "$_out" in
    *OpenBSD*|*opnrs*|*fw01*) pass "snmpd answered $_label query" ;;
    *) fail "$_label query failed: $_out" ;;
  esac
}
check_v3 "SNMPv3 MD5 auth"    legacy-md5   MD5      LiveMd5AuthKey01
check_v3 "SNMPv3 SHA1 auth"   legacy-sha1  SHA      LiveSha1AuthKey1
check_v3 "SNMPv3 SHA224 auth" sha224-user  SHA-224  LiveSha224AuthKey
check_v3 "SNMPv3 SHA384 auth" sha384-user  SHA-384  LiveSha384AuthKey
check_v3 "SNMPv3 SHA512 auth" sha512-user  SHA-512  LiveSha512AuthKey
```

### Exact expected daemon output

`snmpd.conf` contains exactly:

```text
user "legacy-md5" auth hmac-md5 authkey "LiveMd5AuthKey01"
user "legacy-sha1" auth hmac-sha1 authkey "LiveSha1AuthKey1"
user "sha224-user" auth hmac-sha224 authkey "LiveSha224AuthKey"
user "sha384-user" auth hmac-sha384 authkey "LiveSha384AuthKey"
user "sha512-user" auth hmac-sha512 authkey "LiveSha512AuthKey"
```

Each `snmp get` returns
`1.3.6.1.2.1.1.1.0 = STRING: OpenBSD ...` (the exact OS string varies, hence
the substring check). `snmpd -n -f /etc/opnrs/snmpd.conf` exits 0 with no
error output; `opnrsd apply` already runs it as the validator.

### Command

```sh
doas env OPNRSD=/home/wairuru/opnrs/target/debug/opnrsd REPO_DIR=/home/wairuru/opnrs \
  sh scripts/lab/live/run-live.sh snmpd
```

### Single VM

Yes. `snmpd` and the `snmp` client are in the OpenBSD base system; the test
queries loopback `127.0.0.1:10161`.

---

## 4. `SnmpEncCipher::Des`

### Code path

- Model: `snmpd.rs:63-69` (serde lowercase `des` / `aes`, default `aes`).
- Mapper: `snmpd.rs:71-78` (`des` / `aes`).
- Validator: `snmpd.rs:308-323` requires an auth key when an enc key is set;
  the cipher value itself is checked by the daemon.
- Renderer: `snmpd.rs:463-470` appends `enc <cipher> enckey "<key>"`.
- Daemon: `snmpd.conf(5)` documents `enc` as `des` or `aes`; `snmp(1)`
  accepts `-x DES`.

### Fixture

Same `snmpd.toml` as section 3:

```toml
[[snmpd.users]]
name = "des-user"
auth_key = "LiveDesAuthKey01"
auth_protocol = "sha256"
enc_key = "LiveDesEncKey012"
enc_cipher = "des"
```

### Script step

```sh
assert_contains "$(cat /etc/opnrs/snmpd.conf)" \
  'user "des-user" auth hmac-sha256 authkey "LiveDesAuthKey01" enc des enckey "LiveDesEncKey012"' \
  "snmpd.conf has DES privacy user"
desout=$(snmp get -v 3 -u des-user -a SHA-256 -A LiveDesAuthKey01 \
  -x DES -X LiveDesEncKey012 -l authPriv -O n 127.0.0.1:10161 \
  1.3.6.1.2.1.1.1.0 2>&1 || true)
case "$desout" in
  *OpenBSD*|*opnrs*|*fw01*) pass "snmpd answered SNMPv3 DES privacy query" ;;
  *) fail "SNMPv3 DES query failed: $desout" ;;
esac
```

### Exact expected daemon output

`snmpd.conf`:

```text
user "des-user" auth hmac-sha256 authkey "LiveDesAuthKey01" enc des enckey "LiveDesEncKey012"
```

Query output: `1.3.6.1.2.1.1.1.0 = STRING: OpenBSD ...`.

### Command

Same as section 3: `... run-live.sh snmpd`.

### Single VM

Yes, same reasons.

---

## 5. `SnmpOidType::Integer`

### Code path

- Model: `snmpd.rs:105-111` (serde lowercase `string` / `integer`, default
  `string`), used by `SnmpOid.value_type` (`snmpd.rs:120`).
- Validator: `snmpd.rs:388-394` rejects a non-`i64` value with
  `oids[n].value` / `invalid_integer`; string validation is `395-407`.
- Renderer: `snmpd.rs:486-493` writes `integer <value>` without quotes.
- Daemon: `snmpd.conf(5)` OID type `integer`; `snmp get` displays
  `INTEGER: 42`.

### Fixture

Same `snmpd.toml`:

```toml
[[snmpd.oids]]
oid = "1.3.6.1.4.1.30155.42.2"
name = "opnrsCounter"
read_write = false
value_type = "integer"
value = "42"
```

### Script step

```sh
assert_contains "$(cat /etc/opnrs/snmpd.conf)" \
  'oid 1.3.6.1.4.1.30155.42.2 name opnrsCounter read-only integer 42' \
  "snmpd.conf has integer OID"
intout=$(snmp get -v 2c -c LiveSnmpCommunity -O n 127.0.0.1:10161 \
  1.3.6.1.4.1.30155.42.2.0 2>&1 || true)
assert_contains "$intout" 'INTEGER: 42' "snmpd answered integer OID with INTEGER: 42"
```

### Exact expected daemon output

`snmpd.conf`:

```text
oid 1.3.6.1.4.1.30155.42.2 name opnrsCounter read-only integer 42
```

Query output:

```text
1.3.6.1.4.1.30155.42.2.0 = INTEGER: 42
```

The current test only greps `42`, which also matches the OID text
`30155.42.2.0` on a failed query; use `INTEGER: 42` instead.

Negative validator (optional unit): set `value_type = Integer` with
`value = "not-a-number"` and assert `oids[0].value` / `invalid_integer`.

### Command

Same as section 3: `... run-live.sh snmpd`.

### Single VM

Yes.

---

## 6. `UnwindResolverType::{Dot,OdotForwarder,Recursor,OdotAutoconf,Autoconf,Stub}`

### Code path

- Model: `crates/opnrs-services/src/unwind.rs:21-37` (serde names `DoT`,
  `oDoT-forwarder`, `forwarder`, `recursor`, `oDoT-autoconf`, `autoconf`,
  `stub`).
- Mapper/parser: `unwind.rs:39-64` (`as_str`, `parse`).
- Validator: `unwind.rs:183-217` checks force domains and limits, not the
  resolver value; the daemon check is `unwind -n -f`.
- Renderer: `unwind.rs:266-277` writes
  `force [accept bogus] <type> { <domains> }`.
- Plugin/daemon: `crates/opnrs-plugins/src/net_extra.rs:259-298` installs
  `/etc/opnrs/unwind.conf`, validates with
  `unwind -n -f @ROOT@/etc/opnrs/unwind.conf`, restarts `unwind`.
  `unwind.conf(5)` accepts all seven types in `force` as long as the type is
  in the preference list (the default list contains all seven).

### Fixture

`scripts/lab/live/gen_fixtures.py`, `FIXTURES["unwind"]` (generated default
copy already has it; regenerate `configs-192.168.100.144` too):

```toml
[unwind]
enabled = true
log_blocked = true
blocklist = ["blocked.live"]

[[unwind.forwarders]]
address = "127.0.0.1"
port = 15353
tls = false

[[unwind.force]]
resolver = "forwarder"
domains = ["home.arpa"]
accept_bogus = true

[[unwind.force]]
resolver = "DoT"
domains = ["dot.live"]

[[unwind.force]]
resolver = "oDoT-forwarder"
domains = ["odotf.live"]

[[unwind.force]]
resolver = "recursor"
domains = ["recursor.live"]

[[unwind.force]]
resolver = "oDoT-autoconf"
domains = ["odota.live"]

[[unwind.force]]
resolver = "autoconf"
domains = ["autoconf.live"]

[[unwind.force]]
resolver = "stub"
domains = ["stub.live"]
```

### Script step

In `scripts/lab/live/test_unwind.sh`, after the existing forwarder assertions:

```sh
conf=$(cat /etc/opnrs/unwind.conf)
for pair in \
  "DoT dot.live" \
  "oDoT-forwarder odotf.live" \
  "recursor recursor.live" \
  "oDoT-autoconf odota.live" \
  "autoconf autoconf.live" \
  "stub stub.live"
do
  rtype=${pair%% *}
  rdom=${pair#* }
  assert_contains "$conf" "force $rtype { $rdom }" "unwind.conf generated $rtype rule"
done

# The daemon parser is the real validator. -n -v prints the parsed config.
if unwind -n -v -f /etc/opnrs/unwind.conf > "$LOG_DIR/unwind-printconf.log" 2>&1; then
  pass "unwind -n accepted every resolver type"
else
  fail "unwind rejected the generated config: $(cat "$LOG_DIR/unwind-printconf.log")"
fi
for rtype in DoT oDoT-forwarder recursor oDoT-autoconf autoconf stub; do
  assert_contains "$(cat "$LOG_DIR/unwind-printconf.log")" "force $rtype {" \
    "unwind -n -v printed parsed $rtype force block"
done

# Daemon resolver table. unwind creates a resolver for every enabled type.
status=""
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  status=$(unwindctl status 2>&1 || true)
  printf '%s' "$status" | grep -Eq '(^|[[:space:]])DoT[[:space:]]' && \
    printf '%s' "$status" | grep -Eq '(^|[[:space:]])recursor[[:space:]]' && break
  sleep 0.5
done
for rtype in DoT oDoT-forwarder recursor oDoT-autoconf autoconf forwarder; do
  printf '%s' "$status" \
    | grep -Eq "(^|[[:space:]])$rtype[[:space:]]+(validating|resolving|unknown|dead)" \
    || fail "unwindctl status does not list $rtype: $(printf '%s' "$status" | head -8)"
done
if unwindctl status autoconf 2>/dev/null | grep -q 'nameserver\|127\.\|192\.'; then
  printf '%s' "$status" \
    | grep -Eq '(^|[[:space:]])stub[[:space:]]+(validating|resolving|unknown|dead)' \
    || fail "unwindctl status does not list stub"
fi
```

### Exact expected daemon output

`/etc/opnrs/unwind.conf` (in config order, after the blocklist line):

```text
force accept bogus forwarder { home.arpa }
force DoT { dot.live }
force oDoT-forwarder { odotf.live }
force recursor { recursor.live }
force oDoT-autoconf { odota.live }
force autoconf { autoconf.live }
force stub { stub.live }
```

`unwind -n -v` prints (grouped by enum order, domains get a trailing dot;
`home.arpa` is separate because it has `accept bogus`):

```text
force recursor {
	recursor.live.
}
force autoconf {
	autoconf.live.
}
force oDoT-autoconf {
	odota.live.
}
force stub {
	stub.live.
}
force accept bogus forwarder {
	home.arpa.
}
force oDoT-forwarder {
	odotf.live.
}
force DoT {
	dot.live.
}
```

`unwindctl status` starts with:

```text
selected             type status
```

and includes one line per existing resolver, for example:

```text
*              forwarder validating
recursor validating
DoT unknown
oDoT-forwarder unknown
oDoT-autoconf unknown
autoconf unknown
stub validating
```

States vary with network reachability, so assert the type name and one of
`validating|resolving|unknown|dead`, not a fixed state. `stub` is only
created when autoconf nameservers exist (`resolver.c create_resolver` returns
NULL for `UW_RES_ASR` without them), hence the conditional.

The existing deterministic checks stay: forced `forwarder` resolves the local
unbound override `livehost.home.arpa -> 10.250.0.1`, and the blocklist returns
`REFUSED`.

### Command

```sh
doas env OPNRSD=/home/wairuru/opnrs/target/debug/opnrsd REPO_DIR=/home/wairuru/opnrs \
  sh scripts/lab/live/run-live.sh unwind
```

### Single VM

Yes. No second machine: forwarder and oDoT-forwarder use the local unbound on
`127.0.0.1:15353`, and the other resolver types use the VM's own network
stack and DHCP-provided nameservers. Only real upstream resolution (not the
assertions above) would depend on outbound DNS/DoT.

---

## Suggested order and effort

1. Section 2 (plugin settings), Rust only, about 15 minutes.
2. Section 1 (OpenVPN), one fixture line, one key-generation step, one assertion, about 20 minutes.
3. Sections 3-5 (SNMP), one fixture block and a query helper, about 30 minutes.
4. Section 6 (unwind), one fixture block plus parser/status assertions, about 30 minutes.

Every live script needs `/etc/opnrs/config.toml`, a running and enabled
`opnrsd`, root/doas, and the native debug build on the lab VM. The harness
snapshots and restores all touched state, including `/etc/ssl/opnrs` for the
OpenVPN key.
