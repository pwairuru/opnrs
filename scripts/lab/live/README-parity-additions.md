# Parity live acceptance test additions

These scripts extend the single-host OpenBSD live suite with coverage for the
parity features that previously had Rust, Playwright or mock-executor tests
only. Each script sources `lib.sh`, calls `backup_system`, restores state from an
`EXIT` trap and prints `PASS:` or `FAIL:` lines for the runner. This directory leaves the existing
`test_*.sh` scripts, `lib.sh`, `run-live.sh` and `gen_fixtures.py` unchanged.

## Fixture generator

`scripts/lab/live/gen_parity_fixtures.py` emits the `parity_*.toml` files under
`scripts/lab/live/configs/`. The generator accepts two environment variables.
`LAB_HOST_IP` sets the management IPv4 address on `em0` and defaults to
`192.168.100.140`. `LAB_FIXTURE_DIR` selects the output directory. On the
192.168.100.144 gateway, or when keeping fixtures in a separate directory,
regenerate with:

```sh
LAB_HOST_IP=192.168.100.144 LAB_FIXTURE_DIR=configs-144 \
    python3 scripts/lab/live/gen_parity_fixtures.py
```

All generated fixtures include an explicit `[plugins] enabled` list matching
the built-in default plugin set plus the package-backed plugin required by that
test. The package service fixtures enable `squid`, `suricata` or `openvpn` so
the real apply plan renders and validates the corresponding configuration.

## New tests

| Script | Fixture | Ports | Live verification |
|---|---|---|---|
| `test_parity_packages.sh` | `parity_packages.toml` (temp root) | 18160 | Symlinks the offline bundle into a temp root, verifies `/api/v1/packages` reports catalog, uninstalled and bundled state, checks `/api/v1/firmware` and the firmware check API/UI (dry run `fw_update -n` only), enables a package-backed plugin to install from the offline manifest, checks `pkg_info -e <pkg>-*`, checks package removal conflicts while the plugin is enabled, disables the plugin to remove the package, and checks audit records. Cleanup removes only packages that appeared during the test. |
| `test_parity_squid.sh` | `parity_squid.toml` | proxy 18128, backend 18180, serve 18161 | Installs and enables Squid from the offline bundle when absent, applies rendered `squid.conf`, checks `squid -k parse`, starts the daemon, sends a real HTTP request through the proxy to a local Perl backend and verifies blocked-domain ACL requests return 403. Cleanup stops Squid, removes packages added by the test and restores extra `/var/squid` paths when they did not exist. |
| `test_parity_suricata.sh` | `parity_suricata.toml` | serve 18162 | Creates `vether0`, installs and enables Suricata from the bundle when absent, creates a local rule and EVE directory under `/var/db/opnrs/suricata` (snapshotted by `/var/db/opnrs` restore), applies the rendered `suricata.yaml`, runs `suricata -T -c`, verifies the daemon starts and waits briefly for the EVE log. Cleanup stops Suricata and removes only test-installed packages. |
| `test_parity_openvpn.sh` | `parity_openvpn.toml` | VPN 18194, serve 18163 | Generates a throwaway CA and server certificate under `/etc/ssl/opnrs` (backed up by `lib.sh`), installs and enables OpenVPN from the bundle when absent, applies the rendered server config, runs `openvpn --config /etc/opnrs/openvpn/livevpn.conf --test-crypto`, verifies the generated per-instance rc.d wrapper and waits for the wrapper service to run. Cleanup stops the wrapper, removes only test-installed packages and restores or removes `/etc/rc.d/opnrs_openvpn_livevpn`. |
| `test_parity_dns_feeds.sh` | `parity_dns_feeds.toml` | feed 18190, serve 18164, Unbound 15353 | Runs a local Perl HTTP server serving adblock, hosts and domain-list feeds. Rejects bad URL and short refresh interval through the subscription API, creates and syncs three subscriptions, checks cached domains and status, applies the configuration, checks `unbound-blocklist.conf`, resolves an allowed override and verifies NXDOMAIN for every synced blocklisted domain. |
| `test_parity_geoip.sh` | `parity_geoip.toml` | serve 18165 | Writes local GeoLite2 blocks/locations CSV files and a simple CSV under `/var/db/opnrs/geoip-src`, applies the fixture and verifies `/var/db/opnrs/geoip/GEO_FR.txt` plus kernel table contents through `pfctl -t GEO_FR -T show`. Creates a GeoIP alias through the UI form, rejects an invalid ISO country code, accepts an unknown country with an apply warning and an empty rendered table, switches to the simple CSV through the API and re-applies, and confirms a missing blocks CSV fails `opnrsd render` with a clear error. |
| `test_parity_wireless.sh` | `parity_wireless.toml` (temp root) | 18166 | No real radio is touched. Verifies wireless API/UI redaction of the PSK, `/api/v1/config/plan` includes `etc/hostname.wlan0` mode 600 sensitive artifact plus the `ifconfig` create command and a redacted sensitive command, and `opnrsd render` writes the complete hostap `hostname.wlan0` with mode 600. Rejects invalid channel, SSID and short WPA PSK through the API, round trips a redacted PSK through the API and preserves the stored secret, then exercises the UI settings and add-radio forms and renders `hostname.wlan1`. |
| `test_parity_captiveportal_advanced.sh` | `parity_captiveportal_advanced.toml` | portal 18188, serve 18167, RADIUS auth 18116, accounting 18117 | Runs base `radiusd(8)` and a UDP RFC 2866 accounting responder. Configures multiple auth methods, password, custom template and RADIUS accounting through the UI settings form, adds a voucher through the UI and a local portal user through the API, verifies API/UI secret redaction, rejects script injection in header HTML and unsafe custom CSS, checks the custom template renders publicly, and authenticates clients with click-through, password, voucher, local user and RADIUS methods. Verifies pf table updates, session listing and API kick, portal logout clearing, and RADIUS Accounting-Request Start and Stop packets. |
| `test_parity_aaa_security.sh` | none (temp roots + base `radiusd`) | serve 18168, TLS 18169, RADIUS auth 18118, accounting 18119 | Covers live gaps not already covered by `test_auth_backup.sh` (TOTP and encrypted export/import) and `test_aaa_radius.sh` (RADIUS authentication, role mapping, AAA test endpoint and local fallback). Verifies per-section RBAC permissions on UI and API paths, API token creation, bearer use, secret hiding, permission denial and revocation, RADIUS accounting Start/Stop for an external admin login and logout, automatic encrypted backup configuration and immediate run, and an HTTPS listener with required mTLS client certificate using a generated CA, server and client certificate. |

## Prerequisites

The existing live suite prerequisites apply: root on OpenBSD 8.0, `OPNRSD`
pointing at the release or debug daemon binary, `curl`, `nc`, `perl` and `dig`.
The package service and package lifecycle scripts require the offline bundle
at `/usr/local/share/opnrs/packages/manifest.txt` with entries for `squid`,
`suricata` and `openvpn`. They install packages onto the real host only when
the package is not already installed, and cleanup removes the package and any
dependencies that appeared during the run. The package lifecycle test requires
at least one catalog package to be absent before it starts; if all three are
already installed it fails rather than deleting pre-existing packages.

The portal and AAA security scripts require base `radiusd(8)` and the
`radiusd_file` module path used by the existing `test_aaa_radius.sh`. The
OpenVPN and mTLS tests require base `openssl`. The package daemon tests use the
catalog binary locations `/usr/local/sbin/squid`, `/usr/local/bin/suricata` and
`/usr/local/sbin/openvpn` and temporarily allow daemon traversal of
`/etc/opnrs` with mode 711 while keeping `config.toml` at mode 600; the
web-filter live test does the same via `apply_fixture ... 711` so Squid's
`_squid` helper, category ACLs and block pages are readable. `backup_system`
cleanup restores the directory.

The scripts use distinct loopback ports from the existing live tests and fail
with a clear message if a required port, package bundle entry or local tool is
missing. Service checks wait in retry loops because one-vCPU VMs start daemons
more slowly than a fixed sleep allows.
