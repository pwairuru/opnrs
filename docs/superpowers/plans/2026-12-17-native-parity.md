# Native OpenBSD feature parity plan

Goal: close every OPNsense/pfSense gap that OpenBSD base tools and daemons (or daemon-free code) can cover. The work includes enable/disable, consistent UI/API/apply/logging style, Rust and Playwright test coverage, live OpenBSD acceptance tests and a leaner kernel/ISO. Packages (Squid/FRR/Suricata/etc.) remain deferred.

## Feature tracks
- PF core: NAT modes, 1:1/NPTv6, reflection, capture/state/pflow rule options, priorities/delay/state+source limiters (OpenBSD 8.0 replaced ALTQ), schedule anchor helper.
- Network: PPPoE, IP aliases, GIF/GRE/VXLAN tunnels, gateway groups + health model.
- Services: HA (`ha.rs` CARP/pfsync/config sync), ACME (`acme.rs`), DDNS (`ddns.rs`), captive portal (`captiveportal.rs`), pflow, syslog, monitoring model, IPsec certs/mobile, DNS/DHCP depth.
- Auth: LDAP/RADIUS/TOTP/AAA with external sessions and tests.
- Runtime crate: HTTP/TLS client, persistent metrics store, RFC2136/HTTP DDNS, encrypted backup, webhook/SMTP notifications.
- Web/daemon integration: new plugins, API/UI pages, background sampler/alerts/scheduler/gateway health/config sync/portal sessions/lease DNS.
- Docs/tests: Rust, Playwright, live OpenBSD scripts including real two-instance HA sync/portal/visibility/monitoring, ISO/kernel pruning.

## Checklist
- [x] PF: NAT modes, binat/NPTv6, reflection, route-to/reply-to, pflow, delay/prio/state+source limiters, schedules anchor helper
- [x] Net: IP aliases, PPPoE, GIF/GRE/VXLAN, gateway groups/health
- [x] Services: HA CARP/pfsync/config sync, ACME, DDNS, captive portal, pflow, syslog, monitoring model, DNS/DHCP/IPsec depth
- [x] Auth: LDAP, RADIUS, TOTP, external sessions, AAA redaction
- [x] Runtime crate: HTTP/TLS, metrics, encrypted backup, RFC2136/HTTP DDNS, webhooks/SMTP, probe
- [x] Web/daemon: new plugins, API/UI pages, login OTP/external auth, portal listener/sessions, background scheduler/metrics/alerts/gateway health/config sync/DDNS/lease DNS/backups
- [x] Firewall visibility API/UI (done in web: api_visibility.rs, ui/visibility.rs, templates, tests, Playwright spec)
- [x] Kernel/ISO pruning update + rebuild verification
- [x] Rust + Playwright + live OpenBSD tests, docs, final parity table
