# Playwright E2E results

Mode: headless Chromium (`headless: true`), `workers: 1`, server `opnrsd serve --simulate --no-sandbox`
on `127.0.0.1:18080` with a fresh `/tmp/opnrs-e2e-root` per spec file
(`webServer.reuseExistingServer: false`; Playwright starts and stops the server for each run).
Run all specs with `./scripts/run-all.sh` so every spec file gets a fresh server and root.

Latest recorded run (2026-12-17, `bash scripts/run-all.sh`): 60 passed, 0 failed across 13 spec files.
Raw log: [`last-run.txt`](last-run.txt).

| Spec | Tests | Result | Time |
|---|---:|---|---:|
| `tests/01-auth.spec.ts` | 8 | 8 passed | 14.0s |
| `tests/02-dashboard-visual.spec.ts` | 8 | 8 passed | 29.0s |
| `tests/03-system.spec.ts` | 7 | 7 passed | 15.1s |
| `tests/04-network-firewall.spec.ts` | 5 | 5 passed | 11.5s |
| `tests/05-services-vpn.spec.ts` | 5 | 5 passed | 8.4s |
| `tests/06-ops-security.spec.ts` | 7 | 7 passed | 10.6s |
| `tests/07-daemons-ui.spec.ts` | 3 | 3 passed | 5.8s |
| `tests/08-network-daemons.spec.ts` | 6 | 6 passed | 17.7s |
| `tests/09-visibility.spec.ts` | 2 | 2 passed | 5.0s |
| `tests/10-auth-aaa-backup.spec.ts` | 3 | 3 passed | 10.5s |
| `tests/11-native-network-firewall.spec.ts` | 3 | 3 passed | 9.9s |
| `tests/12-native-services.spec.ts` | 2 | 2 passed | 13.1s |
| `tests/14-parity-expansion.spec.ts` | 1 | 1 passed | 6.4s |
| **Total** | **60** | **60 passed** | |

## Coverage summary

Auth (`01`) covers login/logout, invalid credentials, lockout UI, protected redirects, cookie flags, CSRF and password policy.

Dashboard & visual (`02`) covers widgets, SVG charts after sampler ticks, dark theme, mobile drawer and screenshots.

System (`03`) covers settings/theme, user CRUD + last-admin, API tokens, 39-plugin list with dependency validation, backup export/revisions/import/rollback, audit and password change.

Network & firewall (`04`) covers interfaces, VLANs, trunks, gateways, routes, aliases, schedules, rules CRUD/toggle/reorder, pf settings and NAT port-forward/outbound.

Services/VPN/routing (`05`) covers DHCP, Unbound DNS, RAD, NTP, WireGuard secret redaction and BGP/OSPF (with IPv4/IPv6 OSPF family support in UI).

Ops & security (`06`) covers diagnostics, status, apply artifacts, stored XSS/template escaping, CSRF, viewer RBAC, API smoke and unauthenticated rejections.

New network daemons, secrets & plugin visibility (`08`) covers all 8 new pages (`/services/{dhcpclient,dhcrelay,httpd,unwind,snmpd,lldpd,smtpd,proxies}`) with chrome/forms; DHCP client/relay, HTTP/unwind/lldpd, SNMPv3/OID/secret non-disclosure and redaction, SMTP/proxy forms with validation errors; disabling HTTP plugin hides sidebar/page/form/API (404) until re-enabled; disabling firewall after all dependent native plugins hides dashboard widget/action, menu section, UI and API routes; core status pages still work; re-enable restores everything. The `acceptDialogs` helper is idempotent.

Additional daemons & service control (`07`) covers all new daemon pages (`/vpn/ipsec`, `/vpn/npppd`, `/services/{relayd,nsd,inetd,ifstated}`, `/routing/{rip,eigrp,ldp,dvmrp,mrouted}`) with chrome/forms, the OSPF IPv6 family selector, IPsec PSK and NPPPD password never rendered back in HTML, and `/status/services` Start/Stop/Restart forms and `/api/v1/services/{name}/{action}` with CSRF.

Firewall visibility (`09`) covers `/firewall/log`, `/firewall/states`, `/firewall/tables`, `/firewall/neighbors`, activity API and packet capture validation (injection rejected), live simulated data and SVG charts.

AAA, TOTP, encrypted backups and power actions (`10`) covers TOTP enrollment and login through UI/API (password-only rejected once enabled), LDAP/RADIUS AAA settings with redacted secrets preserved across saves, encrypted backup export/decrypt-import and restore, and power actions UI/API.

Native network and firewall parity (`11`) covers virtual IPs, PPPoE and GIF/GRE/VXLAN tunnels round trip; multi-WAN gateway groups with failover/weighted pools; HA CARP/pfsync settings; traffic shaping limiters/delay/priority; NAT settings (reflection, 1:1/NPTv6, outbound modes); and firewall rule pflow/reply-to/gateway/delay/prio/limiter fields.

Native services parity (`12`) covers ACME authorities/domains/settings; DDNS services with secret redaction and settings; captive portal settings, vouchers, public `/portal` click-through session and admin kick; pflow; remote syslog; monitoring settings, JSONL sampler/Prometheus `/metrics`, webhooks and alert rules; DNS TLS/DNS64/DHCP-lease registration/blocklists and DNS security subscription form; DHCP advanced domain-search/next-server/boot-file/TFTP fields; and IPsec certificate/mobile/EAP-RADIUS fields with secret redaction.

Parity expansion (`14`) covers Squid proxy settings, Suricata IDS/IPS settings, OpenVPN instance creation, GeoIP settings and country alias creation, wireless hostap AP with PSK redaction, traffic shaping classes, DNS security subscription add, package manager and firmware updater pages, and plugin toggle package install/remove through the UI.

## Screenshots

The suite writes PNGs to `e2e/screenshots/` (desktop, dark, mobile and major pages,
including `native-*.png` for the new native parity pages).

## Notes

- The suite exercises UI/API/apply behavior against the `--simulate` executor; the live suite in
  `scripts/lab/live/` covers real OpenBSD daemon data-plane behavior (see `docs/PHYSICAL_TESTS.md`).
- Security checks in `crates/opnrs-web/tests/security_adversarial.rs` run as part of
  `cargo test --workspace`.
