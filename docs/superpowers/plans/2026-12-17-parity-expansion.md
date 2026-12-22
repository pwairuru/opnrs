# Parity expansion plan

Goal: add package-backed features (Squid, Suricata, OpenVPN), DNS security
feeds, wireless access point support, package/firmware management UI, GeoIP
aliases, traffic shaping classes, granular privileges, mTLS, RADIUS accounting,
and a customizable multi-method captive portal. Keep pfsync unchanged and
covered by existing and new tests.

Steps:

1. Add service models and renderers in `opnrs-services`: squid, suricata,
   openvpn, geoip, captive portal extensions, DNS blocklist feeds.
2. Add wireless model and hostname/ifconfig renderer in `opnrs-net`, restore
   wireless drivers in `packaging/iso/kernel/OPNRS`, include wireless devices
   in device names and DHCP validation.
3. Extend `Config` with new sections and validation, plus TlsConfig mTLS fields,
   RadiusConfig accounting fields, User permissions, and shaper classes.
4. Add plugins: squid, suricata, openvpn, wireless, geoip with package metadata
   and package-aware enable/disable helpers.
5. Add package manager and firmware updater service/UI/API, package metadata in
   plugin descriptors, and package install/remove when a plugin is enabled or disabled.
6. Add UI pages and API routes for all features, portal auth methods and
   templates, DNS feed sync runtime, GeoIP rendering, firmware/package actions.
7. Add Rust unit/integration tests and Playwright coverage; update existing
   plugin count and disable-all lists.
8. Update docs (PARITY, README, ISO kernel notes) and run full test suite,
   clippy and Playwright.
