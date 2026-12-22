# OPNrs plugin configuration test coverage matrix

Generated from the Rust model sources under `crates/`, the Rust test suites, the Playwright specs in `e2e/tests/`, and the live OpenBSD fixtures/scripts under `scripts/lab/`. No source files were modified.

## Method and level definitions

- **Parameters** are every field and enum variant reachable from the root `Config` through `crates/opnrs-config/src/lib.rs`, including nested structs, `Vec` element structs and enums. Types are the extracted set (245 types, 1428 named parameters).
- **live** means the parameter appears in a TOML fixture under `scripts/lab/live/configs*`, `scripts/lab/multi/configs` or `scripts/lab/multi-vpn/configs` that a live test applies with `opnrsd apply`. Fixtures that no live script references are excluded (currently `parity_packages.toml` and the unreferenced `captiveportal_ldap.toml` / `captiveportal_ad.toml`). The TOML path is checked against the parameter's actual section path, not just the field name.
- **live (script)** means no TOML fixture sets it, but a live shell test sets it through the JSON API. These come from parsing the JSON payloads embedded in the scripts and mapping keys to the owning struct, so `"ldap":null` does not count as LDAP coverage.
- **e2e** means the field name or enum value appears in a Playwright spec in `e2e/tests/`.
- **unit** means the field name appears in a Rust integration test under `crates/*/tests/` or in a `#[cfg(test)]` module (line numbers are exact for src modules).
- **none** means no reference in any of the three corpora. A `none` is not proof that a code path is unreachable; it means no test references it.
- Enum variants are matched by `Enum::Variant` in Rust or by their serde spelling in TOML/JSON. Generic field names in Rust tests are only counted when the owning struct is mentioned in the same file.
- Rows shared by several plugins (for example `LdapConfig` under AAA and captive portal) appear in every section that can reach them.
- Plugin ids map to sections by name, except: `routing` spans the seven Routing sections; `multiwan` is under Network (`GatewayGroup*`); `shaper` is under Firewall (`TrafficShapingConfig`, `ShaperClass`); `aaa` folds in the `users` and `api_tokens` sections; `system`, `web` and `plugins` are under Core platform.

## Summary

- Built-in plugins: **44** (9 builtin, 6 extra, 8 net extra, 11 native, 5 parity, 5 gateway extra)
- Config-facing types: **245**
- Parameters (fields + enum variants): **1428**
- live from TOML fixtures: **952**
- live from API scripts only: **35**
- e2e: **119**
- unit only: **309**
- none: **13**

## Requested-area checklist

Rows are matched by owning type, so shared types (for example `LdapConfig`) can appear in more than one area. Counts are parameters, not test assertions. `live src` lists fixture/script basenames that set at least one parameter in the area; `e2e` and `unit` list test file basenames.

| Area | Params | live | e2e | unit | none | live src | e2e src | unit src |
|---|---|---|---|---|---|---|---|---|
| pf syncookies under flooding | 4 | 4 | 0 | 0 | 0 | ddos.toml, syncookies_always.toml, syncookies_off.toml | 21-ddos-protection.spec.ts | api_resources.rs, ddos_protection.rs, model_serde.rs... |
| pf limit / timeout / optimization | 13 | 7 | 2 | 4 | 0 | ddos.toml, syncookies_always.toml, syncookies_off.toml | 04-network-firewall.spec.ts, 21-ddos-protection.spec.ts | alias_schedule_validation.rs, api_resources.rs, config_tests.rs... |
| captive portal LDAP auth | 13 | 11 | 0 | 2 | 0 | captiveportal_ad.toml, captiveportal_ldap.toml | 10-auth-aaa-backup.spec.ts, 22-interface-conditionals.spec.ts | aaa.rs, auth_aaa.rs, captiveportal.rs... |
| captive portal AD auth | 13 | 11 | 0 | 2 | 0 | captiveportal_ad.toml, captiveportal_ldap.toml | 22-interface-conditionals.spec.ts | aaa.rs, auth_aaa.rs, captiveportal.rs... |
| RADIUS / AAA | 42 | 33 | 1 | 8 | 0 | radiusd.toml, test_aaa_radius.sh, test_parity_aaa_security.sh | 04-network-firewall.spec.ts, 06-ops-security.spec.ts, 10-auth-aaa-backup.spec.ts... | aaa.rs, alias_schedule_validation.rs, analyze.rs... |
| DHCP | 56 | 50 | 4 | 2 | 0 | captiveportal_client_live.toml, dhcpclient.toml, dhcpd.toml... | 03-system.spec.ts, 04-network-firewall.spec.ts, 05-services-vpn.spec.ts... | advanced.rs, alias_schedule_validation.rs, api_auth.rs... |
| DNS / unbound | 57 | 34 | 4 | 19 | 0 | dns_advanced.toml, dns_live.toml, parity_dns_feeds.toml... | 05-services-vpn.spec.ts, 06-ops-security.spec.ts, 12-native-services.spec.ts... | aaa.rs, acme.rs, advanced.rs... |
| NSD | 17 | 12 | 0 | 5 | 0 | dns_live.toml, nsd.toml | 05-services-vpn.spec.ts, 06-ops-security.spec.ts | advanced.rs, api_ops.rs, api_users_tokens_plugins.rs... |
| NTP | 4 | 3 | 1 | 0 | 0 | ntpd.toml | 05-services-vpn.spec.ts | api_resources.rs, config_tests.rs, ddos_protection.rs... |
| RAD | 51 | 44 | 0 | 7 | 0 | rad.toml, rad_slaac_live.toml, radiusd.toml... | 04-network-firewall.spec.ts, 05-services-vpn.spec.ts, 06-ops-security.spec.ts... | aaa.rs, acme.rs, alert_state.rs... |
| WireGuard | 19 | 17 | 2 | 0 | 0 | wireguard.toml | 05-services-vpn.spec.ts, 06-ops-security.spec.ts, 15-relayd-full.spec.ts... | advanced.rs, alias_schedule_validation.rs, analyze.rs... |
| IPsec (iked/isakmpd) | 46 | 36 | 0 | 10 | 0 | iked.toml, ipsec_ikev1.toml, ipsec_ikev2.toml... | 03-system.spec.ts, 05-services-vpn.spec.ts, 07-daemons-ui.spec.ts... | aaa.rs, advanced.rs, api_auth.rs... |
| OpenVPN | 31 | 24 | 0 | 6 | 1 | openvpn.toml, parity_openvpn.toml, test_ha_sync.sh... | 12-native-services.spec.ts, 14-parity-expansion.spec.ts, 20-network-extended.spec.ts | advanced.rs, alias_schedule_validation.rs, api_extra.rs... |
| npppd | 15 | 14 | 0 | 1 | 0 | npppd.toml | 03-system.spec.ts, 05-services-vpn.spec.ts, 07-daemons-ui.spec.ts... | api_auth.rs, api_extra.rs, api_net_extra.rs... |
| BGP | 21 | 16 | 5 | 0 | 0 | bgp.toml, bgplgd.toml | 05-services-vpn.spec.ts, 09-visibility.spec.ts, 15-relayd-full.spec.ts... | advanced.rs, alias_schedule_validation.rs, analyze.rs... |
| OSPF | 13 | 12 | 1 | 0 | 0 | ospf.toml | 04-network-firewall.spec.ts, 05-services-vpn.spec.ts, 06-ops-security.spec.ts... | advanced.rs, analyze.rs, api_extra.rs... |
| RIP | 14 | 13 | 1 | 0 | 0 | rip.toml | 04-network-firewall.spec.ts, 05-services-vpn.spec.ts, 06-ops-security.spec.ts... | advanced.rs, analyze.rs, api_extra.rs... |
| EIGRP | 9 | 8 | 1 | 0 | 0 | eigrp.toml | 05-services-vpn.spec.ts, 18-routing-rdomain.spec.ts, 19-network-core.spec.ts... | advanced.rs, analyze.rs, api_extra.rs... |
| LDP | 57 | 43 | 7 | 7 | 0 | ldp.toml, ldp_advanced.toml | 02-dashboard-visual.spec.ts, 04-network-firewall.spec.ts, 05-services-vpn.spec.ts... | advanced.rs, alias.rs, alias_schedule_validation.rs... |
| DVMRP | 8 | 8 | 0 | 0 | 0 | dvmrp.toml | 05-services-vpn.spec.ts | api_resources.rs, dvmrp.rs, extra_plugins.rs... |
| mrouted | 12 | 7 | 2 | 3 | 0 | mrouted.toml | 05-services-vpn.spec.ts, 07-daemons-ui.spec.ts, 11-native-network-firewall.spec.ts... | advanced.rs, api_extra.rs, dvmrp.rs... |
| relayd | 93 | 11 | 36 | 46 | 0 | relayd.toml, relayd_live.toml | 01-auth.spec.ts, 02-dashboard-visual.spec.ts, 03-system.spec.ts... | aaa.rs, acme.rs, advanced.rs... |
| inetd | 18 | 11 | 0 | 7 | 0 | inetd.toml | 02-dashboard-visual.spec.ts, 05-services-vpn.spec.ts, 06-ops-security.spec.ts... | advanced.rs, api_extra.rs, api_ops.rs... |
| ifstated | 9 | 8 | 1 | 0 | 0 | ifstated.toml | 06-ops-security.spec.ts | advanced.rs, api_resources.rs, apply_tests.rs... |
| httpd | 12 | 11 | 0 | 1 | 0 | httpd.toml | 08-network-daemons.spec.ts, 15-relayd-full.spec.ts | api_net_extra.rs, api_resources.rs, apply_tests.rs... |
| unwind | 19 | 12 | 0 | 2 | 5 | unwind.toml | 08-network-daemons.spec.ts, 12-native-services.spec.ts, 14-parity-expansion.spec.ts... | aaa.rs, acme.rs, advanced.rs... |
| snmpd | 33 | 24 | 0 | 2 | 7 | snmpd.toml | 08-network-daemons.spec.ts, 11-native-network-firewall.spec.ts, 20-network-extended.spec.ts | advanced.rs, api_extra.rs, api_net_extra.rs... |
| lldpd | 1 | 1 | 0 | 0 | 0 | lldpd.toml | - | - |
| smtpd | 9 | 5 | 2 | 2 | 0 | smtpd.toml | 08-network-daemons.spec.ts, 15-relayd-full.spec.ts, 22-interface-conditionals.spec.ts | aaa.rs, api_net_extra.rs, banner.rs... |
| squid | 12 | 10 | 0 | 2 | 0 | parity_squid.toml, squid_suricata_live.toml | 14-parity-expansion.spec.ts | gateway_extra.rs, parity_expansion.rs, parity_features.rs... |
| suricata | 13 | 12 | 0 | 1 | 0 | parity_suricata.toml, squid_suricata_live.toml | - | parity_expansion.rs, parity_features.rs, suricata_paths.rs |
| ddns | 11 | 9 | 0 | 2 | 0 | ddns_http.toml | 02-dashboard-visual.spec.ts, 05-services-vpn.spec.ts, 06-ops-security.spec.ts... | api_extra.rs, api_ops.rs, apply_tests.rs... |
| acme | 21 | 18 | 0 | 3 | 0 | acme.toml | 12-native-services.spec.ts, 18-routing-rdomain.spec.ts, 19-network-core.spec.ts | acme.rs, api_net_extra.rs, api_users_tokens_plugins.rs... |
| geoip | 5 | 5 | 0 | 0 | 0 | parity_geoip.toml, shaper_geoip_live.toml, test_parity_geoip.sh | - | geoip_security.rs, parity_features.rs |
| wireless hostap | 26 | 18 | 0 | 8 | 0 | parity_wireless.toml | 01-auth.spec.ts, 02-dashboard-visual.spec.ts, 04-network-firewall.spec.ts... | acme.rs, advanced.rs, api_auth.rs... |
| pflow | 8 | 7 | 0 | 1 | 0 | pflow.toml | - | native_api.rs, native_services.rs, pflow.rs |
| syslog | 10 | 8 | 0 | 2 | 0 | syslog.toml, test_visibility.sh | 02-dashboard-visual.spec.ts, 06-ops-security.spec.ts, 09-visibility.spec.ts... | acme.rs, advanced.rs, api_auth.rs... |
| monitoring | 38 | 7 | 7 | 24 | 0 | monitoring.toml, test_aaa_radius.sh, test_auth_backup.sh... | 01-auth.spec.ts, 02-dashboard-visual.spec.ts, 03-system.spec.ts... | aaa.rs, acme.rs, advanced.rs... |
| HA / CARP / pfsync / sasyncd | 33 | 27 | 2 | 4 | 0 | carp_failover_live.toml, ha.toml, ha_failover.toml... | 04-network-firewall.spec.ts, 06-ops-security.spec.ts, 08-network-daemons.spec.ts... | aaa.rs, advanced.rs, alias.rs... |
| traffic shaping | 8 | 3 | 2 | 3 | 0 | shaper.toml, shaper_geoip_live.toml | 11-native-network-firewall.spec.ts, 14-parity-expansion.spec.ts | ddos_protection.rs, native_api.rs, native_parity.rs... |
| NAT | 47 | 39 | 0 | 8 | 0 | nat_full.toml, pf_nat_lan_dmz.toml | 02-dashboard-visual.spec.ts, 04-network-firewall.spec.ts, 06-ops-security.spec.ts... | aaa.rs, advanced.rs, analyze.rs... |

## Plugin sections

### Core platform (system, web, plugins)

Not a plugin; the process-wide configuration around every plugin.

20 parameters: 6 live, 4 e2e, 10 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **SystemConfig** | | | |
| `hostname` | `String` | unit | unit `crates/opnrs-config/tests/config_tests.rs:321` |
| `domain` | `String` | unit | unit `crates/opnrs-config/tests/config_tests.rs:322` |
| `timezone` | `String` | e2e | e2e `e2e/tests/03-system.spec.ts:12`<br>unit `crates/opnrs-config/tests/config_tests.rs:323` |
| `dns_servers` | `Vec<IpAddr>` | e2e | e2e `e2e/tests/03-system.spec.ts:13`<br>unit `crates/opnrs-config/tests/config_tests.rs:324` |
| **WebConfig** | | | |
| `listen` | `String` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:294<br>unit `crates/opnrs-config/src/system.rs:380` |
| `tls` | `TlsConfig` | e2e | e2e `e2e/tests/08-network-daemons.spec.ts:202`<br>unit `crates/opnrs-config/tests/config_tests.rs:351` |
| `session_idle_timeout_secs` | `u64` | unit | unit `crates/opnrs-config/tests/config_tests.rs:356` |
| `session_absolute_timeout_secs` | `u64` | unit | unit `crates/opnrs-config/tests/config_tests.rs:357` |
| `login_max_attempts` | `u32` | unit | unit `crates/opnrs-config/tests/config_tests.rs:358` |
| `login_lockout_secs` | `u64` | unit | unit `crates/opnrs-config/tests/config_tests.rs:359` |
| `theme` | `Theme` | e2e | e2e `e2e/tests/02-dashboard-visual.spec.ts:205`<br>unit `crates/opnrs-config/tests/config_tests.rs:360` |
| `secure_cookies` | `bool` | unit | unit `crates/opnrs-config/tests/config_tests.rs:361` |
| **TlsConfig** | | | |
| `cert_path` | `Option<String>` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:294<br>unit `crates/opnrs-config/src/system.rs:448` |
| `key_path` | `Option<String>` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:294<br>unit `crates/opnrs-config/src/system.rs:449` |
| `client_ca_path` | `Option<String>` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:294<br>unit `crates/opnrs-config/src/system.rs:450` |
| `require_client_cert` | `bool` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:294<br>unit `crates/opnrs-config/src/system.rs:451` |
| **Theme (enum)** | | | |
| `Opnsense` | `variant` | unit | unit `crates/opnrs-config/tests/config_tests.rs:360` |
| `OpnsenseDark` | `variant` | unit | unit `crates/opnrs-config/tests/config_tests.rs:1004` |
| **PluginsConfig** | | | |
| `enabled` | `Vec<String>` | live | live scripts/lab/live/configs/parity_captiveportal_advanced.toml:plugins.enabled<br>live scripts/lab/live/configs/parity_dns_feeds.toml:plugins.enabled |
| `settings` | `BTreeMap<String, toml::Value>` | unit | unit `crates/opnrs-config/tests/config_tests.rs:299` |

### Network

`Network` plugin: interfaces, VLAN, bridge, trunk, aggr, PPPoE, tunnels, MPLS, gateways, static routes.

213 parameters: 177 live, 11 e2e, 25 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **NetworkConfig** | | | |
| `rdomains` | `Vec<Rdomain>` | live | live scripts/lab/live/configs/network_advanced.toml:network.rdomains.id<br>live scripts/lab/live/configs/network_advanced.toml:network.rdomains.name<br>e2e `e2e/tests/15-relayd-full.spec.ts:21`<br>unit `crates/opnrs-net/tests/openbsd80.rs:255` |
| `interfaces` | `Vec<Interface>` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.name<br>live scripts/lab/live/configs/captiveportal.toml:network.interfaces.description<br>unit `crates/opnrs-net/src/advanced.rs:828` |
| `vlans` | `Vec<Vlan>` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.id<br>live scripts/lab/live/configs/network_advanced.toml:network.vlans.device<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:170`<br>unit `crates/opnrs-net/tests/models_validation.rs:276` |
| `bridges` | `Vec<Bridge>` | e2e | e2e `e2e/tests/02-dashboard-visual.spec.ts:171`<br>unit `crates/opnrs-net/tests/models_validation.rs:277` |
| `trunks` | `Vec<Trunk>` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.id<br>live scripts/lab/live/configs/network_advanced.toml:network.trunks.device<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:172`<br>unit `crates/opnrs-net/tests/models_validation.rs:278` |
| `aggr` | `Vec<Aggr>` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.id<br>live scripts/lab/live/configs/network_advanced.toml:network.aggr.device<br>e2e `e2e/tests/19-network-core.spec.ts:37`<br>unit `crates/opnrs-net/tests/openbsd80.rs:312` |
| `ip_aliases` | `Vec<IpAlias>` | live | live scripts/lab/live/configs/wan_types.toml:network.ip_aliases.id<br>live scripts/lab/live/configs/wan_types.toml:network.ip_aliases.interface<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:29`<br>unit `crates/opnrs-net/tests/advanced.rs:313` |
| `pppoe_interfaces` | `Vec<PppoeInterface>` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.id<br>live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.device<br>unit `crates/opnrs-net/src/advanced.rs:838` |
| `tunnels` | `Vec<TunnelInterface>` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.id<br>live scripts/lab/live/configs/network_advanced.toml:network.tunnels.device<br>e2e `e2e/tests/07-daemons-ui.spec.ts:44`<br>unit `crates/opnrs-net/src/advanced.rs:860` |
| `mpls_interfaces` | `Vec<MplsInterface>` | live | live scripts/lab/live/configs/ldp_advanced.toml:network.mpls_interfaces.id<br>live scripts/lab/live/configs/ldp_advanced.toml:network.mpls_interfaces.device<br>unit `crates/opnrs-net/tests/openbsd80.rs:315` |
| `gateways` | `Vec<Gateway>` | live | live scripts/lab/live/configs/network_advanced.toml:network.gateways.id<br>live scripts/lab/live/configs/network_advanced.toml:network.gateways.name<br>unit `crates/opnrs-net/src/advanced.rs:741` |
| `gateway_groups` | `Vec<GatewayGroup>` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.id<br>live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.name<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:94`<br>unit `crates/opnrs-net/src/advanced.rs:746` |
| `static_routes` | `Vec<StaticRoute>` | live | live scripts/lab/live/configs/network_advanced.toml:network.static_routes.id<br>live scripts/lab/live/configs/network_advanced.toml:network.static_routes.network<br>unit `crates/opnrs-net/tests/models_validation.rs:280` |
| **Rdomain** | | | |
| `id` | `u8` | live | live scripts/lab/live/configs/network_advanced.toml:network.rdomains.id<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.rdomains.id<br>unit `crates/opnrs-net/tests/openbsd80.rs:204` |
| `name` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.rdomains.name<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.rdomains.name<br>unit `crates/opnrs-net/tests/openbsd80.rs:205` |
| `description` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.rdomains.description<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.rdomains.description<br>unit `crates/opnrs-net/tests/openbsd80.rs:206` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.rdomains.enabled<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.rdomains.enabled<br>unit `crates/opnrs-net/tests/openbsd80.rs:207` |
| **Interface** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.name<br>live scripts/lab/live/configs/captiveportal_ad.toml:network.interfaces.name<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:226`<br>unit `crates/opnrs-net/src/advanced.rs:829` |
| `description` | `String` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.description<br>live scripts/lab/live/configs/captiveportal_ad.toml:network.interfaces.description<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:248`<br>unit `crates/opnrs-net/src/advanced.rs:830` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.enabled<br>live scripts/lab/live/configs/captiveportal_ad.toml:network.interfaces.enabled<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:45`<br>unit `crates/opnrs-net/src/advanced.rs:831` |
| `ipv4` | `Ipv4Config` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv4.mode<br>live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv4.address<br>e2e `e2e/tests/08-network-daemons.spec.ts:113`<br>unit `crates/opnrs-net/src/advanced.rs:832` |
| `ipv6` | `Ipv6Config` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv6.mode<br>live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv6.address<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:148`<br>unit `crates/opnrs-net/src/advanced.rs:833` |
| `mtu` | `Option<u16>` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:4`<br>unit `crates/opnrs-net/src/advanced.rs:834` |
| `rdomain` | `Option<u8>` | live | live scripts/lab/live/configs/network_advanced.toml:network.interfaces.rdomain<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.interfaces.rdomain<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-net/src/advanced.rs:835` |
| `mpls` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.interfaces.mpls<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.interfaces.mpls<br>e2e `e2e/tests/19-network-core.spec.ts:17`<br>unit `crates/opnrs-net/src/advanced.rs:836` |
| **Ipv4Config** | | | |
| `mode` | `Ipv4Mode` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.ipv4.mode<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.ipv4.mode<br>unit `crates/opnrs-net/src/advanced.rs:874` |
| `address` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.ipv4.address<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.ipv4.address<br>unit `crates/opnrs-net/tests/models_validation.rs:808` |
| `subnet_bits` | `Option<u8>` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.ipv4.subnet_bits<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.ipv4.subnet_bits<br>e2e `e2e/tests/05-services-vpn.spec.ts:27`<br>unit `crates/opnrs-net/tests/models_validation.rs:809` |
| **Ipv4Mode (enum)** | | | |
| `None` | `variant` | live | live scripts/lab/live/configs/ldp_advanced.toml:network.mpls_interfaces.ipv4.mode=none<br>live scripts/lab/live/configs/network_advanced.toml:network.interfaces.ipv4.mode=none<br>unit `crates/opnrs-net/src/model.rs:662` |
| `Dhcp` | `variant` | unit | unit `crates/opnrs-net/tests/models_validation.rs:192` |
| `Static` | `variant` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv4.mode=static<br>live scripts/lab/live/configs/captiveportal_ad.toml:network.interfaces.ipv4.mode=static<br>unit `crates/opnrs-net/tests/models_validation.rs:294` |
| **Ipv6Config** | | | |
| `mode` | `Ipv6Mode` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.ipv6.mode<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.ipv6.mode<br>unit `crates/opnrs-net/tests/models_validation.rs:936` |
| `address` | `Option<Ipv6Addr>` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv6.address<br>live scripts/lab/live/configs/ddns_http.toml:network.interfaces.ipv6.address<br>unit `crates/opnrs-net/tests/models_validation.rs:937` |
| `prefix_len` | `Option<u8>` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv6.prefix_len<br>live scripts/lab/live/configs/ddns_http.toml:network.interfaces.ipv6.prefix_len<br>e2e `e2e/tests/08-network-daemons.spec.ts:79`<br>unit `crates/opnrs-net/tests/models_validation.rs:938` |
| **Ipv6Mode (enum)** | | | |
| `None` | `variant` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv6.mode=none<br>live scripts/lab/live/configs/captiveportal_ad.toml:network.interfaces.ipv6.mode=none<br>unit `crates/opnrs-net/tests/models_validation.rs:194` |
| `Autoconf` | `variant` | unit | unit `crates/opnrs-net/tests/models_validation.rs:298` |
| `Dhcp6` | `variant` | unit | unit `crates/opnrs-net/tests/models_validation.rs:302` |
| `Static` | `variant` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv6.mode=static<br>live scripts/lab/live/configs/ddns_http.toml:network.interfaces.ipv6.mode=static<br>unit `crates/opnrs-net/tests/models_validation.rs:333` |
| **Vlan** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.id<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.id<br>unit `crates/opnrs-net/tests/models_validation.rs:37` |
| `device` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.device<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.device<br>unit `crates/opnrs-net/tests/models_validation.rs:38` |
| `parent` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.parent<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.parent<br>e2e `e2e/tests/04-network-firewall.spec.ts:85`<br>unit `crates/opnrs-net/tests/models_validation.rs:39` |
| `tag` | `u16` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.tag<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.tag |
| `description` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.description<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.description<br>unit `crates/opnrs-net/tests/models_validation.rs:41` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.enabled<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.enabled<br>unit `crates/opnrs-net/tests/models_validation.rs:42` |
| `ipv4` | `Ipv4Config` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.ipv4.mode<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.ipv4.mode<br>e2e `e2e/tests/08-network-daemons.spec.ts:113`<br>unit `crates/opnrs-net/tests/models_validation.rs:43` |
| `ipv6` | `Ipv6Config` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.ipv6.mode<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.ipv6.mode<br>e2e `e2e/tests/08-network-daemons.spec.ts:61`<br>unit `crates/opnrs-net/tests/models_validation.rs:44` |
| `mtu` | `Option<u16>` | unit | unit `crates/opnrs-net/tests/models_validation.rs:45` |
| `rxprio` | `Option<VlanRxPrio>` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.rxprio<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.rxprio<br>e2e `e2e/tests/19-network-core.spec.ts:91`<br>unit `crates/opnrs-net/tests/models_validation.rs:46` |
| `txprio` | `Option<VlanTxPrio>` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.txprio<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.txprio<br>e2e `e2e/tests/19-network-core.spec.ts:91`<br>unit `crates/opnrs-net/tests/models_validation.rs:47` |
| `rdomain` | `Option<u8>` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.rdomain<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.rdomain<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-net/tests/models_validation.rs:48` |
| **VlanRxPrio (enum)** | | | |
| `Prio` | `u8` | unit | unit `crates/opnrs-net/tests/openbsd80.rs:912` |
| `Packet` | `variant` | unit | unit `crates/opnrs-net/tests/openbsd80.rs:910` |
| `Outer` | `variant` | unit | unit `crates/opnrs-net/tests/openbsd80.rs:914` |
| **VlanTxPrio (enum)** | | | |
| `Prio` | `u8` | unit | unit `crates/opnrs-net/tests/openbsd80.rs:920` |
| `Packet` | `variant` | unit | unit `crates/opnrs-net/tests/openbsd80.rs:918` |
| **Bridge** | | | |
| `id` | `Id` | unit | unit `crates/opnrs-net/tests/models_validation.rs:54` |
| `device` | `String` | unit | unit `crates/opnrs-net/tests/models_validation.rs:55` |
| `members` | `Vec<String>` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:109`<br>unit `crates/opnrs-net/tests/models_validation.rs:56` |
| `description` | `String` | unit | unit `crates/opnrs-net/tests/models_validation.rs:57` |
| `enabled` | `bool` | unit | unit `crates/opnrs-net/tests/models_validation.rs:58` |
| `ipv4` | `Ipv4Config` | e2e | e2e `e2e/tests/08-network-daemons.spec.ts:113`<br>unit `crates/opnrs-net/tests/models_validation.rs:59` |
| `ipv6` | `Ipv6Config` | e2e | e2e `e2e/tests/08-network-daemons.spec.ts:61`<br>unit `crates/opnrs-net/tests/models_validation.rs:60` |
| `mtu` | `Option<u16>` | unit | unit `crates/opnrs-net/tests/models_validation.rs:61` |
| `rdomain` | `Option<u8>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-net/tests/models_validation.rs:62` |
| **Trunk** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.id<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.id<br>e2e `e2e/tests/22-interface-conditionals.spec.ts:110`<br>unit `crates/opnrs-net/tests/models_validation.rs:68` |
| `device` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.device<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.device<br>e2e `e2e/tests/04-network-firewall.spec.ts:85`<br>unit `crates/opnrs-net/tests/models_validation.rs:69` |
| `members` | `Vec<String>` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.members<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.members<br>e2e `e2e/tests/04-network-firewall.spec.ts:109`<br>unit `crates/opnrs-net/tests/models_validation.rs:70` |
| `protocol` | `TrunkProto` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.protocol<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.protocol<br>e2e `e2e/tests/04-network-firewall.spec.ts:21`<br>unit `crates/opnrs-net/tests/models_validation.rs:71` |
| `description` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.description<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.description<br>e2e `e2e/tests/04-network-firewall.spec.ts:4`<br>unit `crates/opnrs-net/tests/models_validation.rs:72` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.enabled<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.enabled<br>e2e `e2e/tests/04-network-firewall.spec.ts:6`<br>unit `crates/opnrs-net/tests/models_validation.rs:73` |
| `ipv4` | `Ipv4Config` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.ipv4.mode<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.ipv4.mode<br>e2e `e2e/tests/08-network-daemons.spec.ts:113`<br>unit `crates/opnrs-net/tests/models_validation.rs:74` |
| `ipv6` | `Ipv6Config` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.ipv6.mode<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.ipv6.mode<br>e2e `e2e/tests/08-network-daemons.spec.ts:61`<br>unit `crates/opnrs-net/tests/models_validation.rs:75` |
| `mtu` | `Option<u16>` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:4`<br>unit `crates/opnrs-net/tests/models_validation.rs:76` |
| `rdomain` | `Option<u8>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-net/tests/models_validation.rs:77` |
| **TrunkProto (enum)** | | | |
| `Failover` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.protocol=failover<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.protocol=failover<br>unit `crates/opnrs-net/src/model.rs:674` |
| `Loadbalance` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.protocol=loadbalance<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.protocol=loadbalance<br>unit `crates/opnrs-net/src/model.rs:675` |
| `Roundrobin` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.protocol=roundrobin<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.protocol=roundrobin<br>unit `crates/opnrs-net/src/model.rs:676` |
| `Lacp` | `variant` | unit | unit `crates/opnrs-net/src/model.rs:677` |
| `Broadcast` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.protocol=broadcast<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.protocol=broadcast<br>unit `crates/opnrs-net/src/model.rs:678` |
| `None` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.trunks.protocol=none<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.trunks.protocol=none<br>unit `crates/opnrs-net/tests/models_validation.rs:1230` |
| **Aggr** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.id<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.id<br>unit `crates/opnrs-net/tests/openbsd80.rs:80` |
| `device` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.device<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.device<br>unit `crates/opnrs-net/tests/openbsd80.rs:81` |
| `members` | `Vec<String>` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.members<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.members<br>e2e `e2e/tests/04-network-firewall.spec.ts:109`<br>unit `crates/opnrs-net/tests/openbsd80.rs:82` |
| `lacpmode` | `AggrLacpMode` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.lacpmode<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.lacpmode<br>e2e `e2e/tests/19-network-core.spec.ts:139`<br>unit `crates/opnrs-net/tests/openbsd80.rs:83` |
| `lacptimeout` | `AggrLacpTimeout` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.lacptimeout<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.lacptimeout<br>e2e `e2e/tests/19-network-core.spec.ts:140`<br>unit `crates/opnrs-net/tests/openbsd80.rs:84` |
| `description` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.description<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.description<br>unit `crates/opnrs-net/tests/openbsd80.rs:85` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.enabled<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.enabled<br>unit `crates/opnrs-net/tests/openbsd80.rs:86` |
| `rdomain` | `Option<u8>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-net/tests/openbsd80.rs:87` |
| `mtu` | `Option<u16>` | unit | unit `crates/opnrs-net/tests/openbsd80.rs:88` |
| `ipv4` | `Ipv4Config` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.ipv4.mode<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.ipv4.mode<br>e2e `e2e/tests/08-network-daemons.spec.ts:113`<br>unit `crates/opnrs-net/tests/openbsd80.rs:89` |
| `ipv6` | `Ipv6Config` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.ipv6.mode<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.ipv6.mode<br>e2e `e2e/tests/08-network-daemons.spec.ts:61`<br>unit `crates/opnrs-net/tests/openbsd80.rs:90` |
| **AggrLacpMode (enum)** | | | |
| `Active` | `variant` | unit | unit `crates/opnrs-net/tests/openbsd80.rs:83` |
| `Passive` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.lacpmode=passive<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.lacpmode=passive<br>unit `crates/opnrs-net/tests/openbsd80.rs:707` |
| **AggrLacpTimeout (enum)** | | | |
| `Slow` | `variant` | unit | unit `crates/opnrs-net/tests/openbsd80.rs:84` |
| `Fast` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.lacptimeout=fast<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.lacptimeout=fast<br>unit `crates/opnrs-net/tests/openbsd80.rs:708` |
| **IpAlias** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/wan_types.toml:network.ip_aliases.id<br>live scripts/lab/live/configs-192.168.100.144/wan_types.toml:network.ip_aliases.id<br>unit `crates/opnrs-net/tests/advanced.rs:100` |
| `interface` | `String` | live | live scripts/lab/live/configs/wan_types.toml:network.ip_aliases.interface<br>live scripts/lab/live/configs-192.168.100.144/wan_types.toml:network.ip_aliases.interface<br>unit `crates/opnrs-net/tests/advanced.rs:101` |
| `address` | `IpAddr` | live | live scripts/lab/live/configs/wan_types.toml:network.ip_aliases.address<br>live scripts/lab/live/configs-192.168.100.144/wan_types.toml:network.ip_aliases.address<br>unit `crates/opnrs-net/tests/advanced.rs:102` |
| `description` | `String` | live | live scripts/lab/live/configs/wan_types.toml:network.ip_aliases.description<br>live scripts/lab/live/configs-192.168.100.144/wan_types.toml:network.ip_aliases.description<br>unit `crates/opnrs-net/tests/advanced.rs:103` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/wan_types.toml:network.ip_aliases.enabled<br>live scripts/lab/live/configs-192.168.100.144/wan_types.toml:network.ip_aliases.enabled<br>unit `crates/opnrs-net/tests/advanced.rs:104` |
| **PppoeInterface** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.id<br>live scripts/lab/live/configs/wan_types.toml:network.pppoe_interfaces.id<br>unit `crates/opnrs-net/src/advanced.rs:707` |
| `device` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.device<br>live scripts/lab/live/configs/wan_types.toml:network.pppoe_interfaces.device<br>unit `crates/opnrs-net/src/advanced.rs:708` |
| `parent` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.parent<br>live scripts/lab/live/configs/wan_types.toml:network.pppoe_interfaces.parent<br>e2e `e2e/tests/04-network-firewall.spec.ts:85`<br>unit `crates/opnrs-net/src/advanced.rs:709` |
| `description` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.description<br>live scripts/lab/live/configs/wan_types.toml:network.pppoe_interfaces.description<br>unit `crates/opnrs-net/src/advanced.rs:710` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.enabled<br>live scripts/lab/live/configs/wan_types.toml:network.pppoe_interfaces.enabled<br>unit `crates/opnrs-net/src/advanced.rs:711` |
| `auth_proto` | `PppoeAuthProto` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.auth_proto<br>live scripts/lab/live/configs/wan_types.toml:network.pppoe_interfaces.auth_proto<br>unit `crates/opnrs-net/src/advanced.rs:712` |
| `auth_name` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.auth_name<br>live scripts/lab/live/configs/wan_types.toml:network.pppoe_interfaces.auth_name<br>unit `crates/opnrs-net/src/advanced.rs:713` |
| `auth_key` | `Option<String>` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.auth_key<br>live scripts/lab/live/configs/wan_types.toml:network.pppoe_interfaces.auth_key<br>e2e `e2e/tests/08-network-daemons.spec.ts:270`<br>unit `crates/opnrs-net/src/advanced.rs:714` |
| `peer_proto` | `Option<PppoeAuthProto>` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.peer_proto<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.pppoe_interfaces.peer_proto<br>e2e `e2e/tests/20-network-extended.spec.ts:83`<br>unit `crates/opnrs-net/src/advanced.rs:715` |
| `peer_name` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.peer_name<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.pppoe_interfaces.peer_name<br>e2e `e2e/tests/20-network-extended.spec.ts:84`<br>unit `crates/opnrs-net/src/advanced.rs:716` |
| `peer_key` | `Option<String>` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.peer_key<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.pppoe_interfaces.peer_key<br>e2e `e2e/tests/20-network-extended.spec.ts:82`<br>unit `crates/opnrs-net/src/advanced.rs:717` |
| `peer_flags` | `Vec<PppoePeerFlag>` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.peer_flags<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.pppoe_interfaces.peer_flags<br>e2e `e2e/tests/20-network-extended.spec.ts:85`<br>unit `crates/opnrs-net/src/advanced.rs:718` |
| `service` | `Option<String>` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.service<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.pppoe_interfaces.service<br>e2e `e2e/tests/07-daemons-ui.spec.ts:18`<br>unit `crates/opnrs-net/src/advanced.rs:719` |
| `ac` | `Option<String>` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.ac<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.pppoe_interfaces.ac<br>unit `crates/opnrs-net/src/advanced.rs:720` |
| `mtu` | `Option<u16>` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.mtu<br>live scripts/lab/live/configs/wan_types.toml:network.pppoe_interfaces.mtu<br>unit `crates/opnrs-net/src/advanced.rs:721` |
| `ipv6_eui64` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.ipv6_eui64<br>live scripts/lab/live/configs/wan_types.toml:network.pppoe_interfaces.ipv6_eui64<br>unit `crates/opnrs-net/src/advanced.rs:722` |
| `add_default_route` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.add_default_route<br>live scripts/lab/live/configs/wan_types.toml:network.pppoe_interfaces.add_default_route<br>unit `crates/opnrs-net/src/advanced.rs:723` |
| `dial_on_demand` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.dial_on_demand<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.pppoe_interfaces.dial_on_demand<br>e2e `e2e/tests/20-network-extended.spec.ts:56`<br>unit `crates/opnrs-net/src/advanced.rs:724` |
| `add_ipv6_default_route` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.add_ipv6_default_route<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.pppoe_interfaces.add_ipv6_default_route<br>e2e `e2e/tests/20-network-extended.spec.ts:57`<br>unit `crates/opnrs-net/src/advanced.rs:725` |
| `rdomain` | `Option<u8>` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.rdomain<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.pppoe_interfaces.rdomain<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-net/src/advanced.rs:726` |
| **PppoeAuthProto (enum)** | | | |
| `Pap` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.auth_proto=pap<br>live scripts/lab/live/configs/wan_types.toml:network.pppoe_interfaces.auth_proto=pap<br>unit `crates/opnrs-net/src/advanced.rs:692` |
| `Chap` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.peer_proto=chap<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.pppoe_interfaces.peer_proto=chap<br>unit `crates/opnrs-net/src/advanced.rs:694` |
| `None` | `variant` | unit | unit `crates/opnrs-net/src/advanced.rs:695` |
| **PppoePeerFlag (enum)** | | | |
| `Callin` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.peer_flags=callin<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.pppoe_interfaces.peer_flags=callin<br>unit `crates/opnrs-net/tests/openbsd80.rs:1330` |
| `Norechallenge` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.pppoe_interfaces.peer_flags=norechallenge<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.pppoe_interfaces.peer_flags=norechallenge<br>unit `crates/opnrs-net/tests/openbsd80.rs:1330` |
| **TunnelInterface** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.id<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.id<br>unit `crates/opnrs-net/src/advanced.rs:861` |
| `device` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.device<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.device<br>unit `crates/opnrs-net/src/advanced.rs:862` |
| `kind` | `TunnelKind` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.kind<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.kind<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:244`<br>unit `crates/opnrs-net/src/advanced.rs:863` |
| `description` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.description<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.description<br>unit `crates/opnrs-net/src/advanced.rs:864` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.enabled<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.enabled<br>unit `crates/opnrs-net/src/advanced.rs:865` |
| `parent` | `Option<String>` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.parent<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.parent<br>e2e `e2e/tests/04-network-firewall.spec.ts:85`<br>unit `crates/opnrs-net/src/advanced.rs:866` |
| `local` | `IpAddr` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.local<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.local<br>unit `crates/opnrs-net/src/advanced.rs:867` |
| `remote` | `Option<IpAddr>` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.remote<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.remote<br>unit `crates/opnrs-net/src/advanced.rs:868` |
| `remote_port` | `Option<u16>` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.remote_port<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.remote_port<br>unit `crates/opnrs-net/src/advanced.rs:869` |
| `vnetid` | `Option<u32>` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.vnetid<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.vnetid<br>e2e `e2e/tests/20-network-extended.spec.ts:177`<br>unit `crates/opnrs-net/src/advanced.rs:870` |
| `ttl` | `Option<u8>` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.ttl<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.ttl<br>unit `crates/opnrs-net/src/advanced.rs:871` |
| `mtu` | `Option<u16>` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.mtu<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.mtu<br>unit `crates/opnrs-net/src/advanced.rs:872` |
| `ipv4` | `Ipv4Config` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.ipv4.mode<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.ipv4.mode<br>e2e `e2e/tests/08-network-daemons.spec.ts:113`<br>unit `crates/opnrs-net/src/advanced.rs:873` |
| `ipv6` | `Ipv6Config` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.ipv6.mode<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.ipv6.mode<br>e2e `e2e/tests/08-network-daemons.spec.ts:61`<br>unit `crates/opnrs-net/src/advanced.rs:877` |
| `rdomain` | `Option<u8>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-net/src/advanced.rs:878` |
| `tunneldomain` | `Option<u8>` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.tunneldomain<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.tunneldomain<br>e2e `e2e/tests/20-network-extended.spec.ts:192`<br>unit `crates/opnrs-net/src/advanced.rs:879` |
| `df` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.df<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.df<br>e2e `e2e/tests/20-network-extended.spec.ts:91`<br>unit `crates/opnrs-net/src/advanced.rs:880` |
| `keepalive` | `Option<TunnelKeepalive>` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.keepalive.period<br>live scripts/lab/live/configs/network_advanced.toml:network.tunnels.keepalive.count<br>e2e `e2e/tests/20-network-extended.spec.ts:91`<br>unit `crates/opnrs-net/src/advanced.rs:881` |
| `rxprio` | `Option<TunnelPrio>` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.rxprio<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.rxprio<br>e2e `e2e/tests/19-network-core.spec.ts:91`<br>unit `crates/opnrs-net/src/advanced.rs:882` |
| `txprio` | `Option<TunnelPrio>` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.txprio<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.txprio<br>e2e `e2e/tests/19-network-core.spec.ts:91`<br>unit `crates/opnrs-net/src/advanced.rs:883` |
| `vnetflowid` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.vnetflowid<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.vnetflowid<br>e2e `e2e/tests/20-network-extended.spec.ts:135`<br>unit `crates/opnrs-net/src/advanced.rs:884` |
| `endpoints` | `Vec<VxlanEndpoint>` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.endpoints.dest_address<br>live scripts/lab/live/configs/network_advanced.toml:network.tunnels.endpoints.dest_mac<br>unit `crates/opnrs-net/src/advanced.rs:885` |
| **TunnelKind (enum)** | | | |
| `Gif` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.kind=gif<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.kind=gif<br>unit `crates/opnrs-net/src/advanced.rs:698` |
| `Gre` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.kind=gre<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.kind=gre<br>unit `crates/opnrs-net/src/advanced.rs:699` |
| `Mgre` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.kind=mgre<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.kind=mgre<br>unit `crates/opnrs-net/tests/openbsd80.rs:978` |
| `Egre` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.kind=egre<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.kind=egre<br>unit `crates/opnrs-net/tests/openbsd80.rs:979` |
| `Nvgre` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.kind=nvgre<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.kind=nvgre<br>unit `crates/opnrs-net/tests/openbsd80.rs:980` |
| `Vxlan` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.kind=vxlan<br>live scripts/lab/live/configs/wan_types.toml:network.tunnels.kind=vxlan<br>unit `crates/opnrs-net/src/advanced.rs:700` |
| **TunnelKeepalive** | | | |
| `period` | `u16` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.keepalive.period<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.keepalive.period<br>e2e `e2e/tests/20-network-extended.spec.ts:186`<br>unit `crates/opnrs-net/tests/openbsd80.rs:1047` |
| `count` | `u16` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.keepalive.count<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.keepalive.count<br>unit `crates/opnrs-net/tests/openbsd80.rs:1048` |
| **TunnelPrio (enum)** | | | |
| `Prio` | `u8` | unit | unit `crates/opnrs-net/tests/openbsd80.rs:1052` |
| `Packet` | `variant` | unit | unit `crates/opnrs-web/src/ui/native_network.rs:1972` |
| `Outer` | `variant` | unit | unit `crates/opnrs-net/tests/openbsd80.rs:1121` |
| `Payload` | `variant` | unit | unit `crates/opnrs-net/tests/openbsd80.rs:1051` |
| **VxlanEndpoint** | | | |
| `dest_address` | `IpAddr` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.endpoints.dest_address<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.endpoints.dest_address<br>e2e `e2e/tests/20-network-extended.spec.ts:181`<br>unit `crates/opnrs-net/tests/openbsd80.rs:1184` |
| `dest_mac` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.tunnels.endpoints.dest_mac<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.tunnels.endpoints.dest_mac<br>e2e `e2e/tests/20-network-extended.spec.ts:182`<br>unit `crates/opnrs-net/tests/openbsd80.rs:1185` |
| **MplsInterface** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/ldp_advanced.toml:network.mpls_interfaces.id<br>live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.id<br>unit `crates/opnrs-net/tests/openbsd80.rs:185` |
| `device` | `String` | live | live scripts/lab/live/configs/ldp_advanced.toml:network.mpls_interfaces.device<br>live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.device<br>unit `crates/opnrs-net/tests/openbsd80.rs:186` |
| `kind` | `MplsKind` | live | live scripts/lab/live/configs/ldp_advanced.toml:network.mpls_interfaces.kind<br>live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.kind<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:244`<br>unit `crates/opnrs-net/tests/openbsd80.rs:156` |
| `description` | `String` | live | live scripts/lab/live/configs/ldp_advanced.toml:network.mpls_interfaces.description<br>live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.description<br>unit `crates/opnrs-net/tests/openbsd80.rs:188` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/ldp_advanced.toml:network.mpls_interfaces.enabled<br>live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.enabled<br>unit `crates/opnrs-net/tests/openbsd80.rs:189` |
| `rdomain` | `Option<u8>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-net/tests/openbsd80.rs:190` |
| `tunneldomain` | `Option<u8>` | live | live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.tunneldomain<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.mpls_interfaces.tunneldomain<br>e2e `e2e/tests/20-network-extended.spec.ts:192`<br>unit `crates/opnrs-net/tests/openbsd80.rs:191` |
| `mplslabel` | `Option<u32>` | live | live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.mplslabel<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.mpls_interfaces.mplslabel<br>e2e `e2e/tests/19-network-core.spec.ts:168`<br>unit `crates/opnrs-net/tests/openbsd80.rs:192` |
| `pwecw` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.pwecw<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.mpls_interfaces.pwecw<br>e2e `e2e/tests/19-network-core.spec.ts:150`<br>unit `crates/opnrs-net/tests/openbsd80.rs:193` |
| `pwefat` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.pwefat<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.mpls_interfaces.pwefat<br>unit `crates/opnrs-net/tests/openbsd80.rs:194` |
| `pweneighbor` | `Option<MplsNeighbor>` | live | live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.pweneighbor.label<br>live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.pweneighbor.neighbor<br>e2e `e2e/tests/19-network-core.spec.ts:171`<br>unit `crates/opnrs-net/tests/openbsd80.rs:195` |
| `mtu` | `Option<u16>` | unit | unit `crates/opnrs-net/tests/openbsd80.rs:196` |
| `ipv4` | `Ipv4Config` | live | live scripts/lab/live/configs/ldp_advanced.toml:network.mpls_interfaces.ipv4.mode<br>live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.ipv4.mode<br>e2e `e2e/tests/08-network-daemons.spec.ts:113`<br>unit `crates/opnrs-net/tests/openbsd80.rs:197` |
| `ipv6` | `Ipv6Config` | live | live scripts/lab/live/configs/ldp_advanced.toml:network.mpls_interfaces.ipv6.mode<br>live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.ipv6.mode<br>e2e `e2e/tests/08-network-daemons.spec.ts:61`<br>unit `crates/opnrs-net/tests/openbsd80.rs:198` |
| **MplsKind (enum)** | | | |
| `Mpe` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.kind=mpe<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.mpls_interfaces.kind=mpe<br>unit `crates/opnrs-net/tests/openbsd80.rs:475` |
| `Mpw` | `variant` | live | live scripts/lab/live/configs/ldp_advanced.toml:network.mpls_interfaces.kind=mpw<br>live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.kind=mpw<br>unit `crates/opnrs-net/tests/openbsd80.rs:476` |
| `Mpip` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.kind=mpip<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.mpls_interfaces.kind=mpip<br>unit `crates/opnrs-net/tests/openbsd80.rs:298` |
| **MplsNeighbor** | | | |
| `label` | `u32` | live | live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.pweneighbor.label<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.mpls_interfaces.pweneighbor.label<br>e2e `e2e/tests/04-network-firewall.spec.ts:24`<br>unit `crates/opnrs-net/tests/openbsd80.rs:510` |
| `neighbor` | `IpAddr` | live | live scripts/lab/live/configs/network_advanced.toml:network.mpls_interfaces.pweneighbor.neighbor<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.mpls_interfaces.pweneighbor.neighbor<br>e2e `e2e/tests/05-services-vpn.spec.ts:182`<br>unit `crates/opnrs-net/tests/openbsd80.rs:511` |
| **Gateway** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/network_advanced.toml:network.gateways.id<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.gateways.id<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:72`<br>unit `crates/opnrs-net/src/advanced.rs:655` |
| `name` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.gateways.name<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.gateways.name<br>e2e `e2e/tests/04-network-firewall.spec.ts:4`<br>unit `crates/opnrs-net/src/advanced.rs:656` |
| `interface` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.gateways.interface<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.gateways.interface<br>e2e `e2e/tests/04-network-firewall.spec.ts:21`<br>unit `crates/opnrs-net/src/advanced.rs:657` |
| `family` | `NetFamily` | live | live scripts/lab/live/configs/network_advanced.toml:network.gateways.family<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.gateways.family<br>e2e `e2e/tests/04-network-firewall.spec.ts:21`<br>unit `crates/opnrs-net/src/advanced.rs:658` |
| `address` | `IpAddr` | live | live scripts/lab/live/configs/network_advanced.toml:network.gateways.address<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.gateways.address<br>e2e `e2e/tests/04-network-firewall.spec.ts:4`<br>unit `crates/opnrs-net/src/advanced.rs:653` |
| `default_gateway` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.gateways.default_gateway<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.gateways.default_gateway<br>e2e `e2e/tests/04-network-firewall.spec.ts:121`<br>unit `crates/opnrs-net/src/advanced.rs:660` |
| `far` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.gateways.far<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.gateways.far<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:78`<br>unit `crates/opnrs-net/src/advanced.rs:661` |
| `description` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.gateways.description<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.gateways.description<br>e2e `e2e/tests/04-network-firewall.spec.ts:4`<br>unit `crates/opnrs-net/src/advanced.rs:662` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.gateways.enabled<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.gateways.enabled<br>e2e `e2e/tests/04-network-firewall.spec.ts:6`<br>unit `crates/opnrs-net/src/advanced.rs:663` |
| `rtable` | `Option<u8>` | live | live scripts/lab/live/configs/network_advanced.toml:network.gateways.rtable<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.gateways.rtable<br>e2e `e2e/tests/19-network-core.spec.ts:38`<br>unit `crates/opnrs-net/src/advanced.rs:664` |
| **NetFamily (enum)** | | | |
| `Inet` | `variant` | live | live scripts/lab/live/configs/network_advanced.toml:network.gateways.family=inet<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.gateways.family=inet<br>unit `crates/opnrs-net/src/model.rs:699` |
| `Inet6` | `variant` | unit | unit `crates/opnrs-net/src/model.rs:700` |
| **GatewayGroup** | | | |
| `id` | `Id` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.id<br>unit `crates/opnrs-net/src/advanced.rs:670` |
| `name` | `String` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.name<br>unit `crates/opnrs-net/src/advanced.rs:671` |
| `mode` | `GatewayGroupMode` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.mode<br>unit `crates/opnrs-net/src/advanced.rs:754` |
| `members` | `Vec<GatewayGroupMember>` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.members.gateway<br>live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.members.weight<br>e2e `e2e/tests/04-network-firewall.spec.ts:109`<br>unit `crates/opnrs-net/src/advanced.rs:673` |
| `check_targets` | `Vec<IpAddr>` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.check_targets<br>unit `crates/opnrs-net/src/advanced.rs:680` |
| `check_interval_secs` | `u32` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.check_interval_secs<br>unit `crates/opnrs-net/src/advanced.rs:681` |
| `check_timeout_ms` | `u32` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.check_timeout_ms<br>unit `crates/opnrs-net/src/advanced.rs:682` |
| `failures_threshold` | `u32` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.failures_threshold<br>unit `crates/opnrs-net/src/advanced.rs:683` |
| `successes_threshold` | `u32` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.successes_threshold<br>unit `crates/opnrs-net/src/advanced.rs:684` |
| `enabled` | `bool` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.enabled<br>unit `crates/opnrs-net/src/advanced.rs:685` |
| `description` | `String` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.description<br>unit `crates/opnrs-net/src/advanced.rs:686` |
| **GatewayGroupMode (enum)** | | | |
| `Failover` | `variant` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.mode=failover<br>unit `crates/opnrs-net/src/advanced.rs:701` |
| `LoadBalance` | `variant` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.mode=load_balance<br>unit `crates/opnrs-net/src/advanced.rs:754` |
| **GatewayGroupMember** | | | |
| `gateway` | `String` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.members.gateway<br>unit `crates/opnrs-net/src/advanced.rs:676` |
| `weight` | `Option<u16>` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:network.gateway_groups.members.weight<br>unit `crates/opnrs-net/src/advanced.rs:677` |
| **StaticRoute** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/network_advanced.toml:network.static_routes.id<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.static_routes.id<br>unit `crates/opnrs-net/tests/models_validation.rs:99` |
| `network` | `IpNet` | live | live scripts/lab/live/configs/network_advanced.toml:network.static_routes.network<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.static_routes.network<br>unit `crates/opnrs-net/tests/models_validation.rs:100` |
| `gateway` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.static_routes.gateway<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.static_routes.gateway<br>unit `crates/opnrs-net/tests/models_validation.rs:101` |
| `description` | `String` | live | live scripts/lab/live/configs/network_advanced.toml:network.static_routes.description<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.static_routes.description<br>unit `crates/opnrs-net/tests/models_validation.rs:102` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/network_advanced.toml:network.static_routes.enabled<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.static_routes.enabled<br>unit `crates/opnrs-net/tests/models_validation.rs:103` |
| `rtable` | `Option<u8>` | live | live scripts/lab/live/configs/network_advanced.toml:network.static_routes.rtable<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.static_routes.rtable<br>e2e `e2e/tests/15-relayd-full.spec.ts:20`<br>unit `crates/opnrs-net/tests/models_validation.rs:104` |

### Wireless (hostap)

`Wireless Access Point` plugin: hostap radios on wlan(4).

39 parameters: 28 live, 0 e2e, 11 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **Ipv4Config** | | | |
| `mode` | `Ipv4Mode` | live | live scripts/lab/live/configs/network_advanced.toml:network.vlans.ipv4.mode<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.vlans.ipv4.mode<br>unit `crates/opnrs-net/src/advanced.rs:874` |
| `address` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.ipv4.address<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.ipv4.address<br>unit `crates/opnrs-net/tests/models_validation.rs:808` |
| `subnet_bits` | `Option<u8>` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.ipv4.subnet_bits<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.ipv4.subnet_bits<br>e2e `e2e/tests/05-services-vpn.spec.ts:27`<br>unit `crates/opnrs-net/tests/models_validation.rs:809` |
| **Ipv4Mode (enum)** | | | |
| `None` | `variant` | live | live scripts/lab/live/configs/ldp_advanced.toml:network.mpls_interfaces.ipv4.mode=none<br>live scripts/lab/live/configs/network_advanced.toml:network.interfaces.ipv4.mode=none<br>unit `crates/opnrs-net/src/model.rs:662` |
| `Dhcp` | `variant` | unit | unit `crates/opnrs-net/tests/models_validation.rs:192` |
| `Static` | `variant` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv4.mode=static<br>live scripts/lab/live/configs/captiveportal_ad.toml:network.interfaces.ipv4.mode=static<br>unit `crates/opnrs-net/tests/models_validation.rs:294` |
| **Ipv6Config** | | | |
| `mode` | `Ipv6Mode` | live | live scripts/lab/live/configs/network_advanced.toml:network.aggr.ipv6.mode<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:network.aggr.ipv6.mode<br>unit `crates/opnrs-net/tests/models_validation.rs:936` |
| `address` | `Option<Ipv6Addr>` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv6.address<br>live scripts/lab/live/configs/ddns_http.toml:network.interfaces.ipv6.address<br>unit `crates/opnrs-net/tests/models_validation.rs:937` |
| `prefix_len` | `Option<u8>` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv6.prefix_len<br>live scripts/lab/live/configs/ddns_http.toml:network.interfaces.ipv6.prefix_len<br>e2e `e2e/tests/08-network-daemons.spec.ts:79`<br>unit `crates/opnrs-net/tests/models_validation.rs:938` |
| **Ipv6Mode (enum)** | | | |
| `None` | `variant` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv6.mode=none<br>live scripts/lab/live/configs/captiveportal_ad.toml:network.interfaces.ipv6.mode=none<br>unit `crates/opnrs-net/tests/models_validation.rs:194` |
| `Autoconf` | `variant` | unit | unit `crates/opnrs-net/tests/models_validation.rs:298` |
| `Dhcp6` | `variant` | unit | unit `crates/opnrs-net/tests/models_validation.rs:302` |
| `Static` | `variant` | live | live scripts/lab/live/configs/captiveportal.toml:network.interfaces.ipv6.mode=static<br>live scripts/lab/live/configs/ddns_http.toml:network.interfaces.ipv6.mode=static<br>unit `crates/opnrs-net/tests/models_validation.rs:333` |
| **WirelessConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.enabled<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.enabled<br>unit `crates/opnrs-net/tests/wireless.rs:41` |
| `radios` | `Vec<WirelessRadio>` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.id<br>live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.interface<br>e2e `e2e/tests/14-parity-expansion.spec.ts:98`<br>unit `crates/opnrs-net/tests/wireless.rs:42` |
| **WirelessRadio** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.id<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.id<br>unit `crates/opnrs-net/tests/wireless.rs:21` |
| `interface` | `String` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.interface<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.interface<br>unit `crates/opnrs-net/tests/wireless.rs:22` |
| `parent` | `String` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.parent<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.parent<br>e2e `e2e/tests/04-network-firewall.spec.ts:85`<br>unit `crates/opnrs-net/tests/wireless.rs:23` |
| `description` | `String` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.description<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.description<br>unit `crates/opnrs-net/tests/wireless.rs:24` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.enabled<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.enabled<br>unit `crates/opnrs-net/tests/wireless.rs:25` |
| `ssid` | `String` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.ssid<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.ssid<br>unit `crates/opnrs-net/tests/wireless.rs:26` |
| `hidden` | `bool` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.hidden<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.hidden<br>e2e `e2e/tests/01-auth.spec.ts:38`<br>unit `crates/opnrs-net/tests/wireless.rs:27` |
| `security` | `WirelessSecurity` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.security<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.security<br>e2e `e2e/tests/01-auth.spec.ts:4`<br>unit `crates/opnrs-net/tests/wireless.rs:28` |
| `psk` | `Option<String>` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.psk<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.psk<br>e2e `e2e/tests/07-daemons-ui.spec.ts:52`<br>unit `crates/opnrs-net/tests/wireless.rs:29` |
| `channel` | `u16` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.channel<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.channel<br>unit `crates/opnrs-net/tests/wireless.rs:30` |
| `band` | `WirelessBand` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.band<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.band<br>unit `crates/opnrs-net/tests/wireless.rs:31` |
| `country` | `Option<String>` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.country<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.country<br>unit `crates/opnrs-net/tests/wireless.rs:32` |
| `txpower` | `Option<u8>` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.txpower<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.txpower<br>unit `crates/opnrs-net/tests/wireless.rs:33` |
| `ipv4` | `Ipv4Config` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.ipv4.mode<br>live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.ipv4.address<br>e2e `e2e/tests/08-network-daemons.spec.ts:113`<br>unit `crates/opnrs-net/tests/wireless.rs:34` |
| `ipv6` | `Ipv6Config` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.ipv6.mode<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.ipv6.mode<br>e2e `e2e/tests/08-network-daemons.spec.ts:61`<br>unit `crates/opnrs-net/tests/wireless.rs:35` |
| **WirelessSecurity (enum)** | | | |
| `Open` | `variant` | unit | unit `crates/opnrs-net/tests/wireless.rs:28` |
| `Wpa1Wpa2` | `variant` | unit | unit `crates/opnrs-net/tests/wireless.rs:85` |
| `Wpa2Psk` | `variant` | unit | unit `crates/opnrs-net/tests/wireless.rs:86` |
| **WirelessBand (enum)** | | | |
| `Auto` | `variant` | unit | unit `crates/opnrs-net/tests/wireless.rs:72` |
| `B` | `variant` | unit | unit `crates/opnrs-net/tests/wireless.rs:92` |
| `G` | `variant` | live | live scripts/lab/live/configs/parity_wireless.toml:wireless.radios.band=g<br>live scripts/lab/live/configs-192.168.100.144/parity_wireless.toml:wireless.radios.band=g<br>unit `crates/opnrs-net/tests/wireless.rs:31` |
| `A` | `variant` | unit | unit `crates/opnrs-net/tests/wireless.rs:94` |
| `N` | `variant` | unit | unit `crates/opnrs-net/tests/wireless.rs:95` |
| `Ac` | `variant` | unit | unit `crates/opnrs-net/tests/wireless.rs:96` |

### Firewall (pf)

`Firewall` plugin: pf settings, rules, aliases, schedules, traffic shaping.

167 parameters: 115 live, 13 e2e, 39 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **FirewallConfig** | | | |
| `settings` | `PfSettings` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.syncookies<br>live scripts/lab/live/configs/ddos.toml:firewall.settings.limit_states<br>unit `crates/opnrs-pf/tests/render.rs:1204` |
| `rules` | `Vec<FilterRule>` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.id<br>live scripts/lab/live/configs/acme.toml:firewall.rules.enabled<br>unit `crates/opnrs-pf/tests/alias_schedule_validation.rs:776` |
| `aliases` | `Vec<Alias>` | live | live scripts/lab/live/configs/parity_geoip.toml:firewall.aliases.id<br>live scripts/lab/live/configs/parity_geoip.toml:firewall.aliases.name<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:178`<br>unit `crates/opnrs-pf/tests/alias_schedule_validation.rs:774` |
| `schedules` | `Vec<Schedule>` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.id<br>live scripts/lab/live/configs/schedule.toml:firewall.schedules.name<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:179`<br>unit `crates/opnrs-pf/tests/alias_schedule_validation.rs:775` |
| `traffic_shaping` | `TrafficShapingConfig` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.enabled<br>live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.state_limiters.name<br>unit `crates/opnrs-pf/tests/rule_validation.rs:618` |
| **PfSettings** | | | |
| `enabled` | `bool` | unit | unit `crates/opnrs-pf/tests/render.rs:95` |
| `skip_interfaces` | `Vec<String>` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:231`<br>unit `crates/opnrs-pf/tests/render.rs:96` |
| `block_policy` | `BlockPolicy` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:233`<br>unit `crates/opnrs-pf/tests/render.rs:97` |
| `state_policy` | `StatePolicy` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:234`<br>unit `crates/opnrs-pf/tests/render.rs:98` |
| `optimization` | `PfOptimization` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:235`<br>unit `crates/opnrs-pf/tests/render.rs:99` |
| `syncookies` | `Syncookies` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.syncookies<br>live scripts/lab/live/configs/syncookies_always.toml:firewall.settings.syncookies<br>e2e `e2e/tests/21-ddos-protection.spec.ts:30`<br>unit `crates/opnrs-pf/tests/render.rs:100` |
| `state_defaults` | `StateDefaults` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.state_defaults.pflow<br>live scripts/lab/live/configs/ddos.toml:firewall.settings.state_defaults.no_sync<br>e2e `e2e/tests/21-ddos-protection.spec.ts:93`<br>unit `crates/opnrs-pf/tests/render.rs:101` |
| `reassemble` | `Option<Reassembly>` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.reassemble.enabled<br>live scripts/lab/live/configs/ddos.toml:firewall.settings.reassemble.no_df<br>e2e `e2e/tests/21-ddos-protection.spec.ts:31`<br>unit `crates/opnrs-pf/tests/render.rs:105` |
| `limit_states` | `Option<u32>` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.limit_states<br>live scripts/lab/live/configs/syncookies_always.toml:firewall.settings.limit_states<br>e2e `e2e/tests/04-network-firewall.spec.ts:236`<br>unit `crates/opnrs-pf/tests/render.rs:109` |
| `limit_src_nodes` | `Option<u32>` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.limit_src_nodes<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.settings.limit_src_nodes<br>e2e `e2e/tests/21-ddos-protection.spec.ts:24`<br>unit `crates/opnrs-pf/tests/render.rs:110` |
| `limit_frags` | `Option<u32>` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.limit_frags<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.settings.limit_frags<br>e2e `e2e/tests/21-ddos-protection.spec.ts:25`<br>unit `crates/opnrs-pf/tests/render.rs:111` |
| `limit_tables` | `Option<u32>` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.limit_tables<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.settings.limit_tables<br>e2e `e2e/tests/21-ddos-protection.spec.ts:26`<br>unit `crates/opnrs-pf/tests/render.rs:112` |
| `limit_table_entries` | `Option<u32>` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.limit_table_entries<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.settings.limit_table_entries<br>e2e `e2e/tests/21-ddos-protection.spec.ts:27`<br>unit `crates/opnrs-pf/tests/render.rs:113` |
| `limit_anchors` | `Option<u32>` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.limit_anchors<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.settings.limit_anchors<br>e2e `e2e/tests/21-ddos-protection.spec.ts:28`<br>unit `crates/opnrs-pf/tests/render.rs:114` |
| `limit_pktdelay_pkts` | `Option<u32>` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.limit_pktdelay_pkts<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.settings.limit_pktdelay_pkts<br>e2e `e2e/tests/21-ddos-protection.spec.ts:29`<br>unit `crates/opnrs-pf/tests/render.rs:115` |
| `log_interface` | `Option<String>` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:232`<br>unit `crates/opnrs-pf/tests/render.rs:116` |
| `timeouts` | `BTreeMap<String, u32>` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:237`<br>unit `crates/opnrs-pf/tests/alias_schedule_validation.rs:196` |
| **BlockPolicy (enum)** | | | |
| `Drop` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:17` |
| `Return` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:162` |
| **StatePolicy (enum)** | | | |
| `Floating` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:18` |
| `IfBound` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:163` |
| **PfOptimization (enum)** | | | |
| `Normal` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:19` |
| `Conservative` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:343` |
| `Aggressive` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:347` |
| `HighLatency` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:164` |
| **Syncookies (enum)** | | | |
| `Never` | `variant` | live | live scripts/lab/live/configs/syncookies_off.toml:firewall.settings.syncookies=never<br>unit `crates/opnrs-pf/tests/model_serde.rs:589` |
| `Adaptive` | `variant` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.syncookies=adaptive<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.settings.syncookies=adaptive<br>unit `crates/opnrs-pf/tests/model_serde.rs:20` |
| `Always` | `variant` | live | live scripts/lab/live/configs/syncookies_always.toml:firewall.settings.syncookies=always<br>unit `crates/opnrs-pf/tests/model_serde.rs:591` |
| **StateDefaults** | | | |
| `pflow` | `bool` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.state_defaults.pflow<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.settings.state_defaults.pflow<br>e2e `e2e/tests/08-network-daemons.spec.ts:398`<br>unit `crates/opnrs-pf/tests/model_serde.rs:671` |
| `no_sync` | `bool` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.state_defaults.no_sync<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.settings.state_defaults.no_sync<br>e2e `e2e/tests/21-ddos-protection.spec.ts:93`<br>unit `crates/opnrs-pf/tests/model_serde.rs:672` |
| **Reassembly** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.reassemble.enabled<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.settings.reassemble.enabled<br>unit `crates/opnrs-pf/tests/model_serde.rs:745` |
| `no_df` | `bool` | live | live scripts/lab/live/configs/ddos.toml:firewall.settings.reassemble.no_df<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.settings.reassemble.no_df<br>e2e `e2e/tests/21-ddos-protection.spec.ts:94`<br>unit `crates/opnrs-pf/tests/model_serde.rs:746` |
| **FilterRule** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.id<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.id<br>unit `crates/opnrs-pf/tests/model_serde.rs:178` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.enabled<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.enabled<br>unit `crates/opnrs-pf/tests/rule_validation.rs:810` |
| `action` | `Action` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.action<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.action<br>unit `crates/opnrs-pf/tests/model_serde.rs:179` |
| `direction` | `Direction` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.direction<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.direction<br>e2e `e2e/tests/04-network-firewall.spec.ts:21`<br>unit `crates/opnrs-pf/tests/model_serde.rs:223` |
| `interface` | `String` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.interface<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.interface<br>unit `crates/opnrs-pf/tests/model_serde.rs:180` |
| `rdomain` | `Option<u8>` | live | live scripts/lab/live/configs/network_advanced.toml:firewall.rules.rdomain<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:firewall.rules.rdomain<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:814` |
| `rtable` | `Option<u8>` | live | live scripts/lab/live/configs/network_advanced.toml:firewall.rules.rtable<br>live scripts/lab/live/configs-192.168.100.144/network_advanced.toml:firewall.rules.rtable<br>e2e `e2e/tests/15-relayd-full.spec.ts:20`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:815` |
| `family` | `AddressFamily` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.family<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.family<br>e2e `e2e/tests/04-network-firewall.spec.ts:21`<br>unit `crates/opnrs-pf/tests/model_serde.rs:225` |
| `protocol` | `Protocol` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.protocol<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.protocol<br>unit `crates/opnrs-pf/tests/model_serde.rs:181` |
| `source` | `Endpoint` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.source.address.type<br>live scripts/lab/live/configs/acme.toml:firewall.rules.source.port.type<br>unit `crates/opnrs-pf/tests/model_serde.rs:227` |
| `destination` | `Endpoint` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.destination.address.type<br>live scripts/lab/live/configs/acme.toml:firewall.rules.destination.port.type<br>unit `crates/opnrs-pf/tests/model_serde.rs:182` |
| `icmp_type` | `Option<String>` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:24`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:823` |
| `tcp_flags` | `Option<TcpFlags>` | e2e | e2e `e2e/tests/22-interface-conditionals.spec.ts:108`<br>unit `crates/opnrs-pf/tests/model_serde.rs:183` |
| `state` | `StateMode` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.state<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.state<br>unit `crates/opnrs-pf/tests/model_serde.rs:230` |
| `log` | `bool` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.log<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.log<br>e2e `e2e/tests/03-system.spec.ts:214`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:829` |
| `quick` | `bool` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.quick<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.quick<br>e2e `e2e/tests/04-network-firewall.spec.ts:25`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:830` |
| `label` | `String` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.label<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.label<br>e2e `e2e/tests/04-network-firewall.spec.ts:24`<br>unit `crates/opnrs-pf/tests/model_serde.rs:184` |
| `schedule` | `Option<String>` | live | live scripts/lab/live/configs/schedule.toml:firewall.rules.schedule<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.rules.schedule<br>e2e `e2e/tests/04-network-firewall.spec.ts:24`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:832` |
| `gateway` | `Option<String>` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:firewall.rules.gateway<br>unit `crates/opnrs-pf/tests/rule_validation.rs:833` |
| `reply_to` | `Option<String>` | live | live scripts/lab/multi/configs/multwan_ha_live.toml:firewall.rules.reply_to<br>unit `crates/opnrs-pf/tests/rule_validation.rs:834` |
| `pflow` | `bool` | live | live scripts/lab/live/configs/pflow.toml:firewall.rules.pflow<br>live scripts/lab/live/configs-192.168.100.144/pflow.toml:firewall.rules.pflow<br>e2e `e2e/tests/08-network-daemons.spec.ts:398`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:835` |
| `max_src_states` | `Option<u32>` | live | live scripts/lab/live/configs/ddos.toml:firewall.rules.max_src_states<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.rules.max_src_states<br>e2e `e2e/tests/21-ddos-protection.spec.ts:123`<br>unit `crates/opnrs-pf/tests/model_serde.rs:785` |
| `max_src_nodes` | `Option<u32>` | e2e | e2e `e2e/tests/21-ddos-protection.spec.ts:124`<br>unit `crates/opnrs-pf/tests/model_serde.rs:786` |
| `max_src_conn` | `Option<u32>` | live | live scripts/lab/live/configs/ddos.toml:firewall.rules.max_src_conn<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.rules.max_src_conn<br>e2e `e2e/tests/21-ddos-protection.spec.ts:125`<br>unit `crates/opnrs-pf/tests/model_serde.rs:787` |
| `max_src_conn_rate` | `Option<RateSpec>` | live | live scripts/lab/live/configs/ddos.toml:firewall.rules.max_src_conn_rate.count<br>live scripts/lab/live/configs/ddos.toml:firewall.rules.max_src_conn_rate.seconds<br>e2e `e2e/tests/21-ddos-protection.spec.ts:143`<br>unit `crates/opnrs-pf/tests/model_serde.rs:788` |
| `source_track` | `Option<SourceTrack>` | live | live scripts/lab/live/configs/ddos.toml:firewall.rules.source_track<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.rules.source_track<br>e2e `e2e/tests/21-ddos-protection.spec.ts:128`<br>unit `crates/opnrs-pf/tests/model_serde.rs:792` |
| `overload_table` | `Option<String>` | live | live scripts/lab/live/configs/ddos.toml:firewall.rules.overload_table<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.rules.overload_table<br>e2e `e2e/tests/21-ddos-protection.spec.ts:129`<br>unit `crates/opnrs-pf/tests/model_serde.rs:793` |
| `overload_flush` | `OverloadFlush` | live | live scripts/lab/live/configs/ddos.toml:firewall.rules.overload_flush<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.rules.overload_flush<br>e2e `e2e/tests/21-ddos-protection.spec.ts:130`<br>unit `crates/opnrs-pf/tests/model_serde.rs:794` |
| `no_sync` | `bool` | live | live scripts/lab/live/configs/ddos.toml:firewall.rules.no_sync<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.rules.no_sync<br>e2e `e2e/tests/21-ddos-protection.spec.ts:93`<br>unit `crates/opnrs-pf/tests/model_serde.rs:795` |
| `delay_ms` | `Option<u32>` | live | live scripts/lab/live/configs/shaper.toml:firewall.rules.delay_ms<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.rules.delay_ms<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:177`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:844` |
| `prio` | `Option<u8>` | live | live scripts/lab/live/configs/shaper.toml:firewall.rules.prio<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.rules.prio<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:178`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:845` |
| `state_limiter` | `Option<String>` | live | live scripts/lab/live/configs/shaper.toml:firewall.rules.state_limiter<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.rules.state_limiter<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:179`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:846` |
| `source_limiter` | `Option<String>` | live | live scripts/lab/live/configs/shaper.toml:firewall.rules.source_limiter<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.rules.source_limiter<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:180`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:847` |
| `shaper_class` | `Option<String>` | unit | unit `crates/opnrs-pf/tests/rule_validation.rs:848` |
| `description` | `String` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.description<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.description<br>unit `crates/opnrs-pf/tests/rule_validation.rs:849` |
| **Action (enum)** | | | |
| `Pass` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.action=pass<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.action=pass<br>unit `crates/opnrs-pf/tests/model_serde.rs:41` |
| `Block` | `variant` | live | live scripts/lab/multi/configs/pf_nat_lan_dmz.toml:firewall.rules.action=block<br>unit `crates/opnrs-pf/tests/model_serde.rs:242` |
| `Reject` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:222` |
| `Match` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:244` |
| **Direction (enum)** | | | |
| `In` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.direction=in<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.direction=in<br>unit `crates/opnrs-pf/tests/model_serde.rs:42` |
| `Out` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.direction=out<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.direction=out<br>unit `crates/opnrs-pf/tests/model_serde.rs:114` |
| `Any` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:261` |
| **AddressFamily (enum)** | | | |
| `Inet` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.family=inet<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.family=inet<br>unit `crates/opnrs-pf/tests/model_serde.rs:69` |
| `Inet6` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:273` |
| `Any` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.family=any<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.family=any<br>unit `crates/opnrs-pf/tests/model_serde.rs:43` |
| **Protocol (enum)** | | | |
| `Any` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.protocol=any<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.protocol=any<br>unit `crates/opnrs-pf/tests/model_serde.rs:44` |
| `Tcp` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.protocol=tcp<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.protocol=tcp<br>unit `crates/opnrs-pf/tests/model_serde.rs:70` |
| `Udp` | `variant` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:firewall.rules.protocol=udp<br>live scripts/lab/multi/configs/dhcrelay_live.toml:firewall.rules.protocol=udp<br>unit `crates/opnrs-pf/tests/model_serde.rs:293` |
| `TcpUdp` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:294` |
| `Icmp` | `variant` | live | live scripts/lab/multi/configs/pf_nat_lan_dmz.toml:firewall.rules.protocol=icmp<br>unit `crates/opnrs-pf/tests/model_serde.rs:295` |
| `Icmp6` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:296` |
| `Gre` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:297` |
| `Esp` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:298` |
| `Ah` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:299` |
| **Endpoint** | | | |
| `negate` | `bool` | unit | unit `crates/opnrs-pf/tests/parity_shaper.rs:29` |
| `address` | `AddressSpec` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.source.address.type<br>live scripts/lab/live/configs/nat_full.toml:nat.outbound.source.address.value<br>unit `crates/opnrs-pf/tests/parity_shaper.rs:30` |
| `port` | `PortSpec` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.source.port.type<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.outbound.source.port.type<br>unit `crates/opnrs-pf/tests/parity_shaper.rs:31` |
| **AddressSpec (enum)** | | | |
| `Any` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.source.address.type=any<br>live scripts/lab/live/configs/acme.toml:firewall.rules.destination.address.type=any<br>unit `crates/opnrs-pf/tests/model_serde.rs:71` |
| `Host` | `String` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.destination.type=host<br>live scripts/lab/live/configs/nat_full.toml:nat.one_to_one.source.type=host<br>unit `crates/opnrs-pf/tests/model_serde.rs:417` |
| `Network` | `String` | live | live scripts/lab/live/configs/nat_full.toml:nat.nptv6.internal.type=network<br>live scripts/lab/live/configs/nat_full.toml:nat.nptv6.external.type=network<br>unit `crates/opnrs-pf/tests/model_serde.rs:228` |
| `Alias` | `String` | live | live scripts/lab/multi/configs/shaper_geoip_live.toml:firewall.rules.destination.address.type=alias<br>unit `crates/opnrs-pf/tests/model_serde.rs:425` |
| `Interface` | `String` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:429` |
| **PortSpec (enum)** | | | |
| `Any` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.source.port.type=any<br>live scripts/lab/live/configs/acme.toml:firewall.rules.destination.port.type=any<br>unit `crates/opnrs-pf/tests/model_serde.rs:444` |
| `Port` | `u16` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.destination.port.type=port<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.destination.port.type=port<br>unit `crates/opnrs-pf/tests/model_serde.rs:182` |
| `Range` | `u16, u16` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:447` |
| `Alias` | `String` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:229` |
| **TcpFlags** | | | |
| `set` | `Vec<TcpFlag>` | e2e | e2e `e2e/tests/01-auth.spec.ts:34`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:688` |
| `keep` | `Vec<TcpFlag>` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:25`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:689` |
| **TcpFlag (enum)** | | | |
| `Fin` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:398` |
| `Syn` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:174` |
| `Rst` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:400` |
| `Psh` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:401` |
| `Ack` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:176` |
| `Urg` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:403` |
| **StateMode (enum)** | | | |
| `Keep` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.state=keep<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.state=keep<br>unit `crates/opnrs-pf/tests/model_serde.rs:49` |
| `Modulate` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:317` |
| `Synproxy` | `variant` | live | live scripts/lab/live/configs/ddos.toml:firewall.rules.state=synproxy<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.rules.state=synproxy<br>unit `crates/opnrs-pf/tests/model_serde.rs:318` |
| `None` | `variant` | live | live scripts/lab/multi/configs/pf_nat_lan_dmz.toml:firewall.rules.state=none<br>unit `crates/opnrs-pf/tests/model_serde.rs:230` |
| **RateSpec** | | | |
| `count` | `u32` | live | live scripts/lab/live/configs/ddos.toml:firewall.rules.max_src_conn_rate.count<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.rules.max_src_conn_rate.count<br>unit `crates/opnrs-pf/tests/model_serde.rs:789` |
| `seconds` | `u32` | live | live scripts/lab/live/configs/ddos.toml:firewall.rules.max_src_conn_rate.seconds<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.rules.max_src_conn_rate.seconds<br>e2e `e2e/tests/21-ddos-protection.spec.ts:143`<br>unit `crates/opnrs-pf/tests/model_serde.rs:790` |
| **SourceTrack (enum)** | | | |
| `Rule` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:629` |
| `Global` | `variant` | live | live scripts/lab/live/configs/ddos.toml:firewall.rules.source_track=global<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.rules.source_track=global<br>unit `crates/opnrs-pf/tests/model_serde.rs:630` |
| **OverloadFlush (enum)** | | | |
| `None` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:61` |
| `Flush` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:611` |
| `Global` | `variant` | live | live scripts/lab/live/configs/ddos.toml:firewall.rules.overload_flush=global<br>live scripts/lab/live/configs-192.168.100.144/ddos.toml:firewall.rules.overload_flush=global<br>unit `crates/opnrs-pf/tests/model_serde.rs:612` |
| **Alias** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/parity_geoip.toml:firewall.aliases.id<br>live scripts/lab/live/configs/visibility.toml:firewall.aliases.id<br>unit `crates/opnrs-pf/tests/model_serde.rs:188` |
| `name` | `String` | live | live scripts/lab/live/configs/parity_geoip.toml:firewall.aliases.name<br>live scripts/lab/live/configs/visibility.toml:firewall.aliases.name<br>unit `crates/opnrs-pf/src/alias.rs:336` |
| `kind` | `AliasKind` | live | live scripts/lab/live/configs/parity_geoip.toml:firewall.aliases.kind<br>live scripts/lab/live/configs/visibility.toml:firewall.aliases.kind<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:244`<br>unit `crates/opnrs-pf/src/alias.rs:337` |
| `content` | `Vec<String>` | live | live scripts/lab/live/configs/parity_geoip.toml:firewall.aliases.content<br>live scripts/lab/live/configs/visibility.toml:firewall.aliases.content<br>e2e `e2e/tests/01-auth.spec.ts:58`<br>unit `crates/opnrs-pf/src/alias.rs:338` |
| `description` | `String` | live | live scripts/lab/live/configs/parity_geoip.toml:firewall.aliases.description<br>live scripts/lab/live/configs/visibility.toml:firewall.aliases.description<br>unit `crates/opnrs-pf/tests/model_serde.rs:192` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/parity_geoip.toml:firewall.aliases.enabled<br>live scripts/lab/live/configs/visibility.toml:firewall.aliases.enabled<br>unit `crates/opnrs-pf/tests/model_serde.rs:193` |
| **AliasKind (enum)** | | | |
| `Host` | `variant` | live | live scripts/lab/live/configs/visibility.toml:firewall.aliases.kind=host<br>live scripts/lab/live/configs-192.168.100.144/visibility.toml:firewall.aliases.kind=host<br>unit `crates/opnrs-pf/tests/model_serde.rs:79` |
| `Network` | `variant` | unit | unit `crates/opnrs-pf/src/alias.rs:337` |
| `Port` | `variant` | unit | unit `crates/opnrs-pf/src/alias.rs:349` |
| `Url` | `variant` | unit | unit `crates/opnrs-pf/src/alias.rs:356` |
| `GeoIp` | `variant` | live | live scripts/lab/live/configs/parity_geoip.toml:firewall.aliases.kind=geo_ip<br>live scripts/lab/live/configs-192.168.100.144/parity_geoip.toml:firewall.aliases.kind=geo_ip<br>unit `crates/opnrs-pf/tests/parity_shaper.rs:62` |
| **Schedule** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.id<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.id<br>unit `crates/opnrs-pf/tests/model_serde.rs:196` |
| `name` | `String` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.name<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.name<br>unit `crates/opnrs-pf/tests/model_serde.rs:197` |
| `days` | `Vec<Weekday>` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.days<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.days<br>unit `crates/opnrs-pf/tests/model_serde.rs:198` |
| `start_time` | `String` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.start_time<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.start_time<br>e2e `e2e/tests/04-network-firewall.spec.ts:163`<br>unit `crates/opnrs-pf/tests/model_serde.rs:199` |
| `end_time` | `String` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.end_time<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.end_time<br>e2e `e2e/tests/04-network-firewall.spec.ts:163`<br>unit `crates/opnrs-pf/tests/model_serde.rs:200` |
| `description` | `String` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.description<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.description<br>unit `crates/opnrs-pf/tests/model_serde.rs:201` |
| **Weekday (enum)** | | | |
| `Mon` | `variant` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.days=mon<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.days=mon<br>unit `crates/opnrs-pf/tests/model_serde.rs:198` |
| `Tue` | `variant` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.days=tue<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.days=tue<br>unit `crates/opnrs-pf/tests/model_serde.rs:360` |
| `Wed` | `variant` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.days=wed<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.days=wed<br>unit `crates/opnrs-pf/tests/model_serde.rs:361` |
| `Thu` | `variant` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.days=thu<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.days=thu<br>unit `crates/opnrs-pf/tests/model_serde.rs:362` |
| `Fri` | `variant` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.days=fri<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.days=fri<br>unit `crates/opnrs-pf/tests/model_serde.rs:198` |
| `Sat` | `variant` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.days=sat<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.days=sat<br>unit `crates/opnrs-pf/tests/model_serde.rs:364` |
| `Sun` | `variant` | live | live scripts/lab/live/configs/schedule.toml:firewall.schedules.days=sun<br>live scripts/lab/live/configs-192.168.100.144/schedule.toml:firewall.schedules.days=sun<br>unit `crates/opnrs-pf/tests/model_serde.rs:365` |
| **TrafficShapingConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.enabled<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.traffic_shaping.enabled<br>unit `crates/opnrs-pf/tests/rule_validation.rs:619` |
| `state_limiters` | `Vec<StateLimiter>` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.state_limiters.name<br>live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.state_limiters.id<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:148`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:620` |
| `source_limiters` | `Vec<SourceLimiter>` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.source_limiters.name<br>live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.source_limiters.id<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:149`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:627` |
| `classes` | `Vec<ShaperClass>` | e2e | e2e `e2e/tests/14-parity-expansion.spec.ts:13`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:637` |
| **StateLimiter** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.state_limiters.name<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.traffic_shaping.state_limiters.name<br>unit `crates/opnrs-pf/tests/rule_validation.rs:621` |
| `id` | `u8` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.state_limiters.id<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.traffic_shaping.state_limiters.id<br>unit `crates/opnrs-pf/tests/rule_validation.rs:622` |
| `limit` | `u32` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.state_limiters.limit<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.traffic_shaping.state_limiters.limit<br>unit `crates/opnrs-pf/tests/rule_validation.rs:623` |
| `rate` | `Option<RateSpec>` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.state_limiters.rate.count<br>live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.state_limiters.rate.seconds<br>e2e `e2e/tests/01-auth.spec.ts:172`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:624` |
| `description` | `String` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.state_limiters.description<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.traffic_shaping.state_limiters.description<br>unit `crates/opnrs-pf/tests/rule_validation.rs:625` |
| **SourceLimiter** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.source_limiters.name<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.traffic_shaping.source_limiters.name<br>unit `crates/opnrs-pf/tests/rule_validation.rs:628` |
| `id` | `u8` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.source_limiters.id<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.traffic_shaping.source_limiters.id<br>unit `crates/opnrs-pf/tests/rule_validation.rs:629` |
| `entries` | `u32` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.source_limiters.entries<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.traffic_shaping.source_limiters.entries<br>e2e `e2e/tests/04-network-firewall.spec.ts:36`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:630` |
| `limit` | `u32` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.source_limiters.limit<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.traffic_shaping.source_limiters.limit<br>unit `crates/opnrs-pf/tests/rule_validation.rs:631` |
| `rate` | `Option<RateSpec>` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.source_limiters.rate.count<br>live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.source_limiters.rate.seconds<br>e2e `e2e/tests/01-auth.spec.ts:172`<br>unit `crates/opnrs-pf/tests/rule_validation.rs:632` |
| `inet_mask` | `Option<u8>` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.source_limiters.inet_mask<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.traffic_shaping.source_limiters.inet_mask<br>unit `crates/opnrs-pf/tests/rule_validation.rs:633` |
| `inet6_mask` | `Option<u8>` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.source_limiters.inet6_mask<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.traffic_shaping.source_limiters.inet6_mask<br>unit `crates/opnrs-pf/tests/rule_validation.rs:634` |
| `description` | `String` | live | live scripts/lab/live/configs/shaper.toml:firewall.traffic_shaping.source_limiters.description<br>live scripts/lab/live/configs-192.168.100.144/shaper.toml:firewall.traffic_shaping.source_limiters.description<br>unit `crates/opnrs-pf/tests/rule_validation.rs:635` |
| **ShaperClass** | | | |
| `name` | `String` | unit | unit `crates/opnrs-pf/tests/parity_shaper.rs:13` |
| `priority` | `u8` | unit | unit `crates/opnrs-pf/tests/parity_shaper.rs:14` |
| `delay_ms` | `Option<u32>` | e2e | e2e `e2e/tests/11-native-network-firewall.spec.ts:177`<br>unit `crates/opnrs-pf/tests/parity_shaper.rs:15` |
| `description` | `String` | unit | unit `crates/opnrs-pf/tests/parity_shaper.rs:16` |

### NAT

`NAT` plugin: port forwards, outbound NAT, 1:1 NAT, NPTv6.

71 parameters: 53 live, 0 e2e, 18 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **AddressFamily (enum)** | | | |
| `Inet` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.family=inet<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.family=inet<br>unit `crates/opnrs-pf/tests/model_serde.rs:69` |
| `Inet6` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:273` |
| `Any` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.family=any<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.family=any<br>unit `crates/opnrs-pf/tests/model_serde.rs:43` |
| **Protocol (enum)** | | | |
| `Any` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.protocol=any<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.protocol=any<br>unit `crates/opnrs-pf/tests/model_serde.rs:44` |
| `Tcp` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.protocol=tcp<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.protocol=tcp<br>unit `crates/opnrs-pf/tests/model_serde.rs:70` |
| `Udp` | `variant` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:firewall.rules.protocol=udp<br>live scripts/lab/multi/configs/dhcrelay_live.toml:firewall.rules.protocol=udp<br>unit `crates/opnrs-pf/tests/model_serde.rs:293` |
| `TcpUdp` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:294` |
| `Icmp` | `variant` | live | live scripts/lab/multi/configs/pf_nat_lan_dmz.toml:firewall.rules.protocol=icmp<br>unit `crates/opnrs-pf/tests/model_serde.rs:295` |
| `Icmp6` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:296` |
| `Gre` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:297` |
| `Esp` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:298` |
| `Ah` | `variant` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:299` |
| **Endpoint** | | | |
| `negate` | `bool` | unit | unit `crates/opnrs-pf/tests/parity_shaper.rs:29` |
| `address` | `AddressSpec` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.source.address.type<br>live scripts/lab/live/configs/nat_full.toml:nat.outbound.source.address.value<br>unit `crates/opnrs-pf/tests/parity_shaper.rs:30` |
| `port` | `PortSpec` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.source.port.type<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.outbound.source.port.type<br>unit `crates/opnrs-pf/tests/parity_shaper.rs:31` |
| **AddressSpec (enum)** | | | |
| `Any` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.source.address.type=any<br>live scripts/lab/live/configs/acme.toml:firewall.rules.destination.address.type=any<br>unit `crates/opnrs-pf/tests/model_serde.rs:71` |
| `Host` | `String` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.destination.type=host<br>live scripts/lab/live/configs/nat_full.toml:nat.one_to_one.source.type=host<br>unit `crates/opnrs-pf/tests/model_serde.rs:417` |
| `Network` | `String` | live | live scripts/lab/live/configs/nat_full.toml:nat.nptv6.internal.type=network<br>live scripts/lab/live/configs/nat_full.toml:nat.nptv6.external.type=network<br>unit `crates/opnrs-pf/tests/model_serde.rs:228` |
| `Alias` | `String` | live | live scripts/lab/multi/configs/shaper_geoip_live.toml:firewall.rules.destination.address.type=alias<br>unit `crates/opnrs-pf/tests/model_serde.rs:425` |
| `Interface` | `String` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:429` |
| **PortSpec (enum)** | | | |
| `Any` | `variant` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.source.port.type=any<br>live scripts/lab/live/configs/acme.toml:firewall.rules.destination.port.type=any<br>unit `crates/opnrs-pf/tests/model_serde.rs:444` |
| `Port` | `u16` | live | live scripts/lab/live/configs/acme.toml:firewall.rules.destination.port.type=port<br>live scripts/lab/live/configs/bgp.toml:firewall.rules.destination.port.type=port<br>unit `crates/opnrs-pf/tests/model_serde.rs:182` |
| `Range` | `u16, u16` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:447` |
| `Alias` | `String` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:229` |
| **NatConfig** | | | |
| `mode` | `OutboundNatMode` | live | live scripts/lab/live/configs/nat_full.toml:nat.mode<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.mode<br>unit `crates/opnrs-pf/tests/native_parity.rs:224` |
| `port_forwards` | `Vec<PortForward>` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.id<br>live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.enabled<br>unit `crates/opnrs-pf/tests/nat_validation.rs:64` |
| `outbound` | `Vec<OutboundRule>` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.id<br>live scripts/lab/live/configs/nat_full.toml:nat.outbound.enabled<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:182`<br>unit `crates/opnrs-pf/tests/nat_validation.rs:65` |
| `one_to_one` | `Vec<OneToOneNat>` | live | live scripts/lab/live/configs/nat_full.toml:nat.one_to_one.id<br>live scripts/lab/live/configs/nat_full.toml:nat.one_to_one.enabled<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:217`<br>unit `crates/opnrs-pf/tests/nat_validation.rs:483` |
| `nptv6` | `Vec<Nptv6Rule>` | live | live scripts/lab/live/configs/nat_full.toml:nat.nptv6.id<br>live scripts/lab/live/configs/nat_full.toml:nat.nptv6.enabled<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:218`<br>unit `crates/opnrs-pf/tests/nat_validation.rs:566` |
| **OutboundNatMode (enum)** | | | |
| `Manual` | `variant` | live | live scripts/lab/live/configs/nat_full.toml:nat.mode=manual<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.mode=manual<br>unit `crates/opnrs-pf/tests/native_parity.rs:129` |
| `Automatic` | `variant` | unit | unit `crates/opnrs-pf/tests/native_parity.rs:182` |
| `Hybrid` | `variant` | unit | unit `crates/opnrs-pf/tests/native_parity.rs:183` |
| `Disabled` | `variant` | unit | unit `crates/opnrs-pf/tests/native_parity.rs:184` |
| **PortForward** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.id<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.port_forwards.id<br>unit `crates/opnrs-pf/tests/nat_validation.rs:31` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.enabled<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.port_forwards.enabled<br>unit `crates/opnrs-pf/tests/nat_validation.rs:32` |
| `interface` | `String` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.interface<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.port_forwards.interface<br>unit `crates/opnrs-pf/tests/nat_validation.rs:33` |
| `family` | `AddressFamily` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.family<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.port_forwards.family<br>e2e `e2e/tests/04-network-firewall.spec.ts:21`<br>unit `crates/opnrs-pf/tests/nat_validation.rs:34` |
| `protocol` | `Protocol` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.protocol<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.port_forwards.protocol<br>unit `crates/opnrs-pf/tests/nat_validation.rs:35` |
| `source` | `AddressSpec` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.source.type<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.port_forwards.source.type<br>unit `crates/opnrs-pf/tests/nat_validation.rs:36` |
| `destination` | `AddressSpec` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.destination.type<br>live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.destination.value<br>unit `crates/opnrs-pf/tests/nat_validation.rs:37` |
| `destination_port` | `u16` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.destination_port<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.port_forwards.destination_port<br>e2e `e2e/tests/04-network-firewall.spec.ts:264`<br>unit `crates/opnrs-pf/tests/nat_validation.rs:38` |
| `redirect_target` | `IpAddr` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.redirect_target<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.port_forwards.redirect_target<br>e2e `e2e/tests/04-network-firewall.spec.ts:264`<br>unit `crates/opnrs-pf/tests/nat_validation.rs:39` |
| `redirect_port` | `u16` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.redirect_port<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.port_forwards.redirect_port<br>e2e `e2e/tests/04-network-firewall.spec.ts:264`<br>unit `crates/opnrs-pf/tests/nat_validation.rs:40` |
| `nat_reflection` | `bool` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.nat_reflection<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.port_forwards.nat_reflection<br>e2e `e2e/tests/22-interface-conditionals.spec.ts:163`<br>unit `crates/opnrs-pf/tests/nat_validation.rs:41` |
| `reflection_interfaces` | `Vec<String>` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.reflection_interfaces<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.port_forwards.reflection_interfaces<br>e2e `e2e/tests/22-interface-conditionals.spec.ts:164`<br>unit `crates/opnrs-pf/tests/nat_validation.rs:42` |
| `description` | `String` | live | live scripts/lab/live/configs/nat_full.toml:nat.port_forwards.description<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.port_forwards.description<br>unit `crates/opnrs-pf/tests/nat_validation.rs:43` |
| **OutboundRule** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.id<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.outbound.id<br>unit `crates/opnrs-pf/tests/nat_validation.rs:49` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.enabled<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.outbound.enabled<br>unit `crates/opnrs-pf/tests/nat_validation.rs:50` |
| `interface` | `String` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.interface<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.outbound.interface<br>unit `crates/opnrs-pf/tests/nat_validation.rs:51` |
| `family` | `AddressFamily` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.family<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.outbound.family<br>e2e `e2e/tests/04-network-firewall.spec.ts:21`<br>unit `crates/opnrs-pf/tests/nat_validation.rs:52` |
| `protocol` | `Protocol` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.protocol<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.outbound.protocol<br>unit `crates/opnrs-pf/tests/nat_validation.rs:53` |
| `source` | `Endpoint` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.source.address.type<br>live scripts/lab/live/configs/nat_full.toml:nat.outbound.source.address.value<br>unit `crates/opnrs-pf/tests/nat_validation.rs:54` |
| `destination` | `Endpoint` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.destination.address.type<br>live scripts/lab/live/configs/nat_full.toml:nat.outbound.destination.port.type<br>unit `crates/opnrs-pf/tests/nat_validation.rs:55` |
| `target` | `OutboundTarget` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.target.interface_address<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.outbound.target.interface_address<br>unit `crates/opnrs-pf/tests/nat_validation.rs:56` |
| `static_port` | `bool` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.static_port<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.outbound.static_port<br>unit `crates/opnrs-pf/tests/nat_validation.rs:57` |
| `description` | `String` | live | live scripts/lab/live/configs/nat_full.toml:nat.outbound.description<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.outbound.description<br>unit `crates/opnrs-pf/tests/nat_validation.rs:58` |
| **OutboundTarget (enum)** | | | |
| `InterfaceAddress` | `String` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:147` |
| `Address` | `IpAddr` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:487` |
| `Alias` | `String` | unit | unit `crates/opnrs-pf/tests/model_serde.rs:491` |
| **OneToOneNat** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/nat_full.toml:nat.one_to_one.id<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.one_to_one.id<br>unit `crates/opnrs-pf/tests/nat_validation.rs:477` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/nat_full.toml:nat.one_to_one.enabled<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.one_to_one.enabled<br>unit `crates/opnrs-pf/tests/native_parity.rs:801` |
| `interface` | `Option<String>` | unit | unit `crates/opnrs-pf/tests/native_parity.rs:794` |
| `source` | `AddressSpec` | live | live scripts/lab/live/configs/nat_full.toml:nat.one_to_one.source.type<br>live scripts/lab/live/configs/nat_full.toml:nat.one_to_one.source.value<br>unit `crates/opnrs-pf/tests/nat_validation.rs:478` |
| `target` | `AddressSpec` | live | live scripts/lab/live/configs/nat_full.toml:nat.one_to_one.target.type<br>live scripts/lab/live/configs/nat_full.toml:nat.one_to_one.target.value<br>unit `crates/opnrs-pf/tests/nat_validation.rs:479` |
| `description` | `String` | live | live scripts/lab/live/configs/nat_full.toml:nat.one_to_one.description<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.one_to_one.description<br>unit `crates/opnrs-pf/tests/native_parity.rs:1307` |
| **Nptv6Rule** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/nat_full.toml:nat.nptv6.id<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.nptv6.id<br>unit `crates/opnrs-pf/tests/nat_validation.rs:560` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/nat_full.toml:nat.nptv6.enabled<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.nptv6.enabled<br>unit `crates/opnrs-pf/tests/native_parity.rs:823` |
| `interface` | `Option<String>` | unit | unit `crates/opnrs-pf/tests/native_parity.rs:816` |
| `internal` | `AddressSpec` | live | live scripts/lab/live/configs/nat_full.toml:nat.nptv6.internal.type<br>live scripts/lab/live/configs/nat_full.toml:nat.nptv6.internal.value<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:218`<br>unit `crates/opnrs-pf/tests/nat_validation.rs:561` |
| `external` | `AddressSpec` | live | live scripts/lab/live/configs/nat_full.toml:nat.nptv6.external.type<br>live scripts/lab/live/configs/nat_full.toml:nat.nptv6.external.value<br>e2e `e2e/tests/15-manpages.spec.ts:20`<br>unit `crates/opnrs-pf/tests/nat_validation.rs:562` |
| `description` | `String` | live | live scripts/lab/live/configs/nat_full.toml:nat.nptv6.description<br>live scripts/lab/live/configs-192.168.100.144/nat_full.toml:nat.nptv6.description<br>unit `crates/opnrs-pf/tests/native_parity.rs:1386` |

### DHCP

`DHCPv4 Server` plugin.

24 parameters: 19 live, 3 e2e, 2 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **DhcpConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.enabled<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.enabled<br>unit `crates/opnrs-services/tests/dhcp.rs:47` |
| `authoritative` | `bool` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.authoritative<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.authoritative<br>e2e `e2e/tests/05-services-vpn.spec.ts:20`<br>unit `crates/opnrs-services/tests/dhcp.rs:48` |
| `default_lease_time` | `u32` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.default_lease_time<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.default_lease_time<br>e2e `e2e/tests/05-services-vpn.spec.ts:20`<br>unit `crates/opnrs-services/tests/dhcp.rs:49` |
| `max_lease_time` | `u32` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.max_lease_time<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.max_lease_time<br>e2e `e2e/tests/05-services-vpn.spec.ts:20`<br>unit `crates/opnrs-services/tests/dhcp.rs:50` |
| `interfaces` | `Vec<DhcpInterface>` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.interfaces.interface<br>live scripts/lab/live/configs/dhcpd.toml:dhcp.interfaces.subnet<br>unit `crates/opnrs-services/tests/dhcp.rs:51` |
| **DhcpInterface** | | | |
| `interface` | `String` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.interfaces.interface<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.interface<br>unit `crates/opnrs-services/tests/dhcp.rs:23` |
| `subnet` | `Ipv4Addr` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.interfaces.subnet<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.subnet<br>e2e `e2e/tests/05-services-vpn.spec.ts:27`<br>unit `crates/opnrs-services/tests/dhcp.rs:24` |
| `subnet_bits` | `u8` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.interfaces.subnet_bits<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.subnet_bits<br>e2e `e2e/tests/05-services-vpn.spec.ts:27`<br>unit `crates/opnrs-services/tests/dhcp.rs:25` |
| `range_start` | `Ipv4Addr` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.interfaces.range_start<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.range_start<br>e2e `e2e/tests/05-services-vpn.spec.ts:27`<br>unit `crates/opnrs-services/tests/dhcp.rs:26` |
| `range_end` | `Ipv4Addr` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.interfaces.range_end<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.range_end<br>e2e `e2e/tests/05-services-vpn.spec.ts:27`<br>unit `crates/opnrs-services/tests/dhcp.rs:27` |
| `routers` | `Vec<Ipv4Addr>` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.interfaces.routers<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.routers<br>e2e `e2e/tests/05-services-vpn.spec.ts:28`<br>unit `crates/opnrs-services/tests/dhcp.rs:28` |
| `dns_servers` | `Vec<Ipv4Addr>` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.interfaces.dns_servers<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.dns_servers<br>e2e `e2e/tests/03-system.spec.ts:13`<br>unit `crates/opnrs-services/tests/dhcp.rs:29` |
| `domain` | `Option<String>` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.interfaces.domain<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.domain<br>unit `crates/opnrs-services/tests/dhcp.rs:30` |
| `ntp_servers` | `Vec<Ipv4Addr>` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.interfaces.ntp_servers<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.ntp_servers<br>e2e `e2e/tests/05-services-vpn.spec.ts:28`<br>unit `crates/opnrs-services/tests/dhcp.rs:31` |
| `domain_search` | `Vec<String>` | live | live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.domain_search<br>live scripts/lab/live/configs-192.168.100.144/dhcpd_advanced.toml:dhcp.interfaces.domain_search<br>e2e `e2e/tests/12-native-services.spec.ts:217`<br>unit `crates/opnrs-services/tests/dhcp.rs:32` |
| `next_server` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.next_server<br>live scripts/lab/live/configs-192.168.100.144/dhcpd_advanced.toml:dhcp.interfaces.next_server<br>e2e `e2e/tests/12-native-services.spec.ts:218`<br>unit `crates/opnrs-services/tests/dhcp.rs:33` |
| `boot_file` | `Option<String>` | live | live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.boot_file<br>live scripts/lab/live/configs-192.168.100.144/dhcpd_advanced.toml:dhcp.interfaces.boot_file<br>e2e `e2e/tests/12-native-services.spec.ts:219`<br>unit `crates/opnrs-services/tests/dhcp.rs:34` |
| `tftp_server` | `Option<String>` | live | live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.tftp_server<br>live scripts/lab/live/configs-192.168.100.144/dhcpd_advanced.toml:dhcp.interfaces.tftp_server<br>e2e `e2e/tests/12-native-services.spec.ts:220`<br>unit `crates/opnrs-services/tests/dhcp.rs:35` |
| `reservations` | `Vec<DhcpReservation>` | e2e | e2e `e2e/tests/05-services-vpn.spec.ts:15`<br>unit `crates/opnrs-services/tests/dhcp.rs:36` |
| `description` | `String` | live | live scripts/lab/live/configs/dhcpd.toml:dhcp.interfaces.description<br>live scripts/lab/live/configs/dhcpd_advanced.toml:dhcp.interfaces.description<br>unit `crates/opnrs-services/tests/dhcp.rs:41` |
| **DhcpReservation** | | | |
| `mac` | `String` | e2e | e2e `e2e/tests/05-services-vpn.spec.ts:39`<br>unit `crates/opnrs-services/tests/dhcp.rs:14` |
| `ip` | `Ipv4Addr` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:151`<br>unit `crates/opnrs-services/tests/dhcp.rs:15` |
| `hostname` | `Option<String>` | unit | unit `crates/opnrs-services/tests/dhcp.rs:16` |
| `description` | `String` | unit | unit `crates/opnrs-services/tests/dhcp.rs:17` |

### DNS / Unbound

`Unbound DNS` plugin.

57 parameters: 34 live, 4 e2e, 19 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **DnsConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/dns_advanced.toml:dns.enabled<br>live scripts/lab/live/configs/parity_dns_feeds.toml:dns.enabled<br>unit `crates/opnrs-services/tests/dns.rs:42` |
| `port` | `u16` | live | live scripts/lab/live/configs/dns_advanced.toml:dns.port<br>live scripts/lab/live/configs/parity_dns_feeds.toml:dns.port<br>unit `crates/opnrs-services/tests/dns.rs:146` |
| `interfaces` | `Vec<IpAddr>` | live | live scripts/lab/live/configs/dns_advanced.toml:dns.interfaces<br>live scripts/lab/live/configs/parity_dns_feeds.toml:dns.interfaces<br>unit `crates/opnrs-services/tests/dns.rs:43` |
| `access_control` | `Vec<String>` | live | live scripts/lab/live/configs/dns_advanced.toml:dns.access_control<br>live scripts/lab/live/configs/parity_dns_feeds.toml:dns.access_control<br>e2e `e2e/tests/05-services-vpn.spec.ts:66`<br>unit `crates/opnrs-services/tests/dns.rs:44` |
| `dnssec` | `bool` | live | live scripts/lab/live/configs/dns_advanced.toml:dns.dnssec<br>live scripts/lab/live/configs/parity_dns_feeds.toml:dns.dnssec<br>unit `crates/opnrs-services/tests/dns.rs:149` |
| `harden` | `bool` | live | live scripts/lab/multi/configs/squid_suricata_live.toml:dns.harden<br>unit `crates/opnrs-services/tests/dns.rs:150` |
| `hide_identity` | `bool` | live | live scripts/lab/multi/configs/squid_suricata_live.toml:dns.hide_identity<br>unit `crates/opnrs-services/tests/dns.rs:151` |
| `hide_version` | `bool` | live | live scripts/lab/multi/configs/squid_suricata_live.toml:dns.hide_version<br>unit `crates/opnrs-services/tests/dns.rs:152` |
| `prefetch` | `bool` | live | live scripts/lab/multi/configs/squid_suricata_live.toml:dns.prefetch<br>unit `crates/opnrs-services/tests/dns.rs:153` |
| `qname_minimisation` | `bool` | live | live scripts/lab/multi/configs/squid_suricata_live.toml:dns.qname_minimisation<br>unit `crates/opnrs-services/tests/dns.rs:154` |
| `num_threads` | `u8` | e2e | e2e `e2e/tests/05-services-vpn.spec.ts:68`<br>unit `crates/opnrs-services/tests/dns.rs:155` |
| `msg_cache_size` | `u64` | unit | unit `crates/opnrs-services/tests/dns.rs:156` |
| `rrset_cache_size` | `u64` | unit | unit `crates/opnrs-services/tests/dns.rs:157` |
| `cache_min_ttl` | `u32` | unit | unit `crates/opnrs-services/tests/dns.rs:158` |
| `cache_max_ttl` | `u32` | unit | unit `crates/opnrs-services/tests/dns.rs:159` |
| `forwarders` | `Vec<DnsForwarder>` | live | live scripts/lab/live/configs/unwind.toml:dns.forwarders.address<br>live scripts/lab/live/configs-192.168.100.144/unwind.toml:dns.forwarders.address<br>unit `crates/opnrs-services/tests/dns.rs:160` |
| `host_overrides` | `Vec<HostOverride>` | live | live scripts/lab/live/configs/parity_dns_feeds.toml:dns.host_overrides.id<br>live scripts/lab/live/configs/parity_dns_feeds.toml:dns.host_overrides.hostname<br>unit `crates/opnrs-services/tests/dns.rs:178` |
| `domain_overrides` | `Vec<DomainOverride>` | unit | unit `crates/opnrs-services/tests/dns.rs:195` |
| `tls_upstream` | `bool` | e2e | e2e `e2e/tests/12-native-services.spec.ts:190`<br>unit `crates/opnrs-services/tests/dns.rs:199` |
| `dns64_prefix` | `Option<Ipv6Net>` | live | live scripts/lab/live/configs/dns_advanced.toml:dns.dns64_prefix<br>live scripts/lab/live/configs-192.168.100.144/dns_advanced.toml:dns.dns64_prefix<br>e2e `e2e/tests/12-native-services.spec.ts:192`<br>unit `crates/opnrs-services/tests/dns.rs:200` |
| `blocklists` | `Vec<DnsBlocklist>` | live | live scripts/lab/live/configs/dns_advanced.toml:dns.blocklists.id<br>live scripts/lab/live/configs/dns_advanced.toml:dns.blocklists.name<br>e2e `e2e/tests/12-native-services.spec.ts:195`<br>unit `crates/opnrs-services/tests/dns.rs:201` |
| `subscriptions` | `Vec<DnsBlocklistSubscription>` | e2e | e2e `e2e/tests/14-parity-expansion.spec.ts:114`<br>unit `crates/opnrs-services/tests/dns.rs:202` |
| `register_dhcp_leases` | `bool` | live | live scripts/lab/live/configs/dns_advanced.toml:dns.register_dhcp_leases<br>live scripts/lab/live/configs-192.168.100.144/dns_advanced.toml:dns.register_dhcp_leases<br>e2e `e2e/tests/12-native-services.spec.ts:191`<br>unit `crates/opnrs-services/tests/dns.rs:203` |
| `local_domain` | `Option<String>` | unit | unit `crates/opnrs-services/tests/dns.rs:204` |
| **DnsForwarder** | | | |
| `address` | `IpAddr` | live | live scripts/lab/live/configs/unwind.toml:dns.forwarders.address<br>live scripts/lab/live/configs-192.168.100.144/unwind.toml:dns.forwarders.address<br>unit `crates/opnrs-services/tests/dns.rs:162` |
| `port` | `Option<u16>` | unit | unit `crates/opnrs-services/tests/dns.rs:163` |
| **HostOverride** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/parity_dns_feeds.toml:dns.host_overrides.id<br>live scripts/lab/live/configs/unbound.toml:dns.host_overrides.id<br>unit `crates/opnrs-services/tests/dns.rs:22` |
| `hostname` | `String` | live | live scripts/lab/live/configs/parity_dns_feeds.toml:dns.host_overrides.hostname<br>live scripts/lab/live/configs/unbound.toml:dns.host_overrides.hostname<br>unit `crates/opnrs-services/tests/dns.rs:23` |
| `domain` | `String` | live | live scripts/lab/live/configs/parity_dns_feeds.toml:dns.host_overrides.domain<br>live scripts/lab/live/configs/unbound.toml:dns.host_overrides.domain<br>unit `crates/opnrs-services/tests/dns.rs:24` |
| `record_type` | `DnsRecordType` | live | live scripts/lab/live/configs/parity_dns_feeds.toml:dns.host_overrides.record_type<br>live scripts/lab/live/configs/unbound.toml:dns.host_overrides.record_type<br>e2e `e2e/tests/05-services-vpn.spec.ts:80`<br>unit `crates/opnrs-services/tests/dns.rs:18` |
| `value` | `String` | live | live scripts/lab/live/configs/parity_dns_feeds.toml:dns.host_overrides.value<br>live scripts/lab/live/configs/unbound.toml:dns.host_overrides.value<br>unit `crates/opnrs-services/tests/dns.rs:26` |
| `description` | `String` | live | live scripts/lab/live/configs/parity_dns_feeds.toml:dns.host_overrides.description<br>live scripts/lab/live/configs/unbound.toml:dns.host_overrides.description<br>unit `crates/opnrs-services/tests/dns.rs:27` |
| **DnsRecordType (enum)** | | | |
| `A` | `variant` | live | live scripts/lab/live/configs/parity_dns_feeds.toml:dns.host_overrides.record_type=a<br>live scripts/lab/live/configs/unbound.toml:dns.host_overrides.record_type=a<br>unit `crates/opnrs-services/tests/dns.rs:121` |
| `Aaaa` | `variant` | live | live scripts/lab/multi/configs/dns_live.toml:dns.host_overrides.record_type=aaaa<br>unit `crates/opnrs-services/tests/dns.rs:122` |
| **DomainOverride** | | | |
| `id` | `Id` | unit | unit `crates/opnrs-services/tests/dns.rs:33` |
| `domain` | `String` | unit | unit `crates/opnrs-services/tests/dns.rs:34` |
| `servers` | `Vec<IpAddr>` | unit | unit `crates/opnrs-services/tests/dns.rs:35` |
| `description` | `String` | unit | unit `crates/opnrs-services/tests/dns.rs:36` |
| **DnsBlocklist** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/dns_advanced.toml:dns.blocklists.id<br>live scripts/lab/live/configs-192.168.100.144/dns_advanced.toml:dns.blocklists.id<br>unit `crates/opnrs-services/tests/dns.rs:945` |
| `name` | `String` | live | live scripts/lab/live/configs/dns_advanced.toml:dns.blocklists.name<br>live scripts/lab/live/configs-192.168.100.144/dns_advanced.toml:dns.blocklists.name<br>unit `crates/opnrs-services/tests/dns.rs:946` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/dns_advanced.toml:dns.blocklists.enabled<br>live scripts/lab/live/configs-192.168.100.144/dns_advanced.toml:dns.blocklists.enabled<br>unit `crates/opnrs-services/tests/dns.rs:947` |
| `domains` | `Vec<String>` | live | live scripts/lab/live/configs/dns_advanced.toml:dns.blocklists.domains<br>live scripts/lab/live/configs-192.168.100.144/dns_advanced.toml:dns.blocklists.domains<br>e2e `e2e/tests/12-native-services.spec.ts:41`<br>unit `crates/opnrs-services/tests/dns.rs:948` |
| **DnsBlocklistSubscription** | | | |
| `id` | `Id` | unit | unit `crates/opnrs-services/tests/dns.rs:1135` |
| `name` | `String` | live (script) | script scripts/lab/live/test_parity_dns_feeds.sh:108<br>unit `crates/opnrs-services/tests/dns.rs:1136` |
| `url` | `String` | live (script) | script scripts/lab/live/test_parity_dns_feeds.sh:108<br>unit `crates/opnrs-services/tests/dns.rs:1137` |
| `format` | `DnsFeedFormat` | live (script) | script scripts/lab/live/test_parity_dns_feeds.sh:125<br>unit `crates/opnrs-services/tests/dns.rs:1138` |
| `enabled` | `bool` | live (script) | script scripts/lab/live/test_parity_dns_feeds.sh:125<br>unit `crates/opnrs-services/tests/dns.rs:1139` |
| `refresh_interval_secs` | `u32` | live (script) | script scripts/lab/live/test_parity_dns_feeds.sh:113<br>unit `crates/opnrs-services/tests/dns.rs:1140` |
| `domains` | `Vec<String>` | e2e | e2e `e2e/tests/12-native-services.spec.ts:41`<br>unit `crates/opnrs-services/tests/dns.rs:1141` |
| `last_synced_at` | `Option<u64>` | unit | unit `crates/opnrs-services/tests/dns.rs:1142` |
| `last_status` | `Option<String>` | unit | unit `crates/opnrs-services/tests/dns.rs:1143` |
| `last_count` | `usize` | unit | unit `crates/opnrs-services/tests/dns.rs:1144` |
| `description` | `String` | live (script) | script scripts/lab/live/test_parity_dns_feeds.sh:125<br>unit `crates/opnrs-services/tests/dns.rs:1145` |
| **DnsFeedFormat (enum)** | | | |
| `Hosts` | `variant` | unit | unit `crates/opnrs-services/tests/dns.rs:1172` |
| `Domains` | `variant` | unit | unit `crates/opnrs-services/tests/dns.rs:1173` |
| `Adblock` | `variant` | unit | unit `crates/opnrs-services/tests/dns.rs:1174` |
| `Auto` | `variant` | unit | unit `crates/opnrs-services/tests/dns.rs:1138` |

### RAD

`Router Advertisements` plugin.

15 parameters: 15 live, 0 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **RadConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/rad.toml:rad.enabled<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.enabled<br>unit `crates/opnrs-services/tests/rad.rs:39` |
| `interfaces` | `Vec<RadInterface>` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.interface<br>live scripts/lab/live/configs/rad.toml:rad.interfaces.router_lifetime<br>unit `crates/opnrs-services/tests/rad.rs:40` |
| **RadInterface** | | | |
| `interface` | `String` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.interface<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.interfaces.interface<br>unit `crates/opnrs-services/tests/rad.rs:26` |
| `prefixes` | `Vec<RadPrefix>` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.prefixes.prefix<br>live scripts/lab/live/configs/rad.toml:rad.interfaces.prefixes.autonomous<br>e2e `e2e/tests/05-services-vpn.spec.ts:108`<br>unit `crates/opnrs-services/tests/rad.rs:27` |
| `rdnss` | `Vec<Ipv6Addr>` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.rdnss<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.interfaces.rdnss<br>e2e `e2e/tests/05-services-vpn.spec.ts:108`<br>unit `crates/opnrs-services/tests/rad.rs:28` |
| `dnssl` | `Vec<String>` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.dnssl<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.interfaces.dnssl<br>e2e `e2e/tests/05-services-vpn.spec.ts:108`<br>unit `crates/opnrs-services/tests/rad.rs:29` |
| `router_lifetime` | `u16` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.router_lifetime<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.interfaces.router_lifetime<br>e2e `e2e/tests/05-services-vpn.spec.ts:109`<br>unit `crates/opnrs-services/tests/rad.rs:30` |
| `managed` | `bool` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.managed<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.interfaces.managed<br>e2e `e2e/tests/05-services-vpn.spec.ts:109`<br>unit `crates/opnrs-services/tests/rad.rs:31` |
| `other` | `bool` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.other<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.interfaces.other<br>e2e `e2e/tests/05-services-vpn.spec.ts:109`<br>unit `crates/opnrs-services/tests/rad.rs:32` |
| `auto_prefix` | `bool` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.auto_prefix<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.interfaces.auto_prefix<br>e2e `e2e/tests/05-services-vpn.spec.ts:109`<br>unit `crates/opnrs-services/tests/rad.rs:33` |
| **RadPrefix** | | | |
| `prefix` | `Ipv6Net` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.prefixes.prefix<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.interfaces.prefixes.prefix<br>e2e `e2e/tests/05-services-vpn.spec.ts:120`<br>unit `crates/opnrs-services/tests/rad.rs:16` |
| `autonomous` | `bool` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.prefixes.autonomous<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.interfaces.prefixes.autonomous<br>unit `crates/opnrs-services/tests/rad.rs:17` |
| `on_link` | `bool` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.prefixes.on_link<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.interfaces.prefixes.on_link<br>unit `crates/opnrs-services/tests/rad.rs:18` |
| `preferred_lifetime` | `u32` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.prefixes.preferred_lifetime<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.interfaces.prefixes.preferred_lifetime<br>unit `crates/opnrs-services/tests/rad.rs:19` |
| `valid_lifetime` | `u32` | live | live scripts/lab/live/configs/rad.toml:rad.interfaces.prefixes.valid_lifetime<br>live scripts/lab/live/configs-192.168.100.144/rad.toml:rad.interfaces.prefixes.valid_lifetime<br>unit `crates/opnrs-services/tests/rad.rs:20` |

### NTP

`NTP` plugin.

4 parameters: 3 live, 1 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **NtpConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/ntpd.toml:ntp.enabled<br>live scripts/lab/live/configs-192.168.100.144/ntpd.toml:ntp.enabled<br>unit `crates/opnrs-services/tests/ntp.rs:19` |
| `servers` | `Vec<String>` | live | live scripts/lab/live/configs/ntpd.toml:ntp.servers<br>live scripts/lab/live/configs-192.168.100.144/ntpd.toml:ntp.servers<br>unit `crates/opnrs-services/tests/ntp.rs:20` |
| `listen` | `Vec<String>` | live | live scripts/lab/live/configs/ntpd.toml:ntp.listen<br>live scripts/lab/live/configs-192.168.100.144/ntpd.toml:ntp.listen<br>unit `crates/opnrs-services/tests/ntp.rs:25` |
| `constraints` | `Vec<String>` | e2e | e2e `e2e/tests/05-services-vpn.spec.ts:126`<br>unit `crates/opnrs-services/tests/ntp.rs:26` |

### WireGuard

`WireGuard` plugin.

19 parameters: 17 live, 2 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **WireGuardConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.enabled<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.enabled<br>unit `crates/opnrs-services/tests/wireguard.rs:60` |
| `interfaces` | `Vec<WgInterface>` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.id<br>live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.name<br>unit `crates/opnrs-services/tests/wireguard.rs:61` |
| **WgInterface** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.id<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.id<br>unit `crates/opnrs-services/tests/wireguard.rs:40` |
| `name` | `String` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.name<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.name<br>unit `crates/opnrs-services/tests/wireguard.rs:41` |
| `description` | `String` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.description<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.description<br>unit `crates/opnrs-services/tests/wireguard.rs:42` |
| `private_key` | `String` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.private_key<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.private_key<br>e2e `e2e/tests/05-services-vpn.spec.ts:141`<br>unit `crates/opnrs-services/tests/wireguard.rs:43` |
| `listen_port` | `Option<u16>` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.listen_port<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.listen_port<br>unit `crates/opnrs-services/tests/wireguard.rs:44` |
| `rtable` | `Option<u8>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:20`<br>unit `crates/opnrs-services/tests/wireguard.rs:45` |
| `addresses` | `Vec<IpNet>` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.addresses<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.addresses<br>unit `crates/opnrs-services/tests/wireguard.rs:46` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.enabled<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.enabled<br>unit `crates/opnrs-services/tests/wireguard.rs:47` |
| `peers` | `Vec<WgPeer>` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.peers.id<br>live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.peers.description<br>e2e `e2e/tests/05-services-vpn.spec.ts:153`<br>unit `crates/opnrs-services/tests/wireguard.rs:48` |
| **WgPeer** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.peers.id<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.peers.id<br>unit `crates/opnrs-services/tests/wireguard.rs:27` |
| `description` | `String` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.peers.description<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.peers.description<br>unit `crates/opnrs-services/tests/wireguard.rs:28` |
| `public_key` | `String` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.peers.public_key<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.peers.public_key<br>e2e `e2e/tests/05-services-vpn.spec.ts:154`<br>unit `crates/opnrs-services/tests/wireguard.rs:29` |
| `preshared_key` | `Option<String>` | e2e | e2e `e2e/tests/05-services-vpn.spec.ts:154`<br>unit `crates/opnrs-services/tests/wireguard.rs:30` |
| `endpoint` | `Option<String>` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.peers.endpoint<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.peers.endpoint<br>unit `crates/opnrs-services/tests/wireguard.rs:31` |
| `allowed_ips` | `Vec<IpNet>` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.peers.allowed_ips<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.peers.allowed_ips<br>e2e `e2e/tests/05-services-vpn.spec.ts:155`<br>unit `crates/opnrs-services/tests/wireguard.rs:32` |
| `persistent_keepalive` | `Option<u16>` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.peers.persistent_keepalive<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.peers.persistent_keepalive<br>e2e `e2e/tests/05-services-vpn.spec.ts:155`<br>unit `crates/opnrs-services/tests/wireguard.rs:33` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/wireguard.toml:wireguard.interfaces.peers.enabled<br>live scripts/lab/live/configs-192.168.100.144/wireguard.toml:wireguard.interfaces.peers.enabled<br>unit `crates/opnrs-services/tests/wireguard.rs:34` |

### Routing: BGP

`Dynamic Routing` plugin, BGP section (bgpd).

15 parameters: 11 live, 4 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **BgpConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/bgp.toml:bgp.enabled<br>live scripts/lab/live/configs-192.168.100.144/bgp.toml:bgp.enabled<br>unit `crates/opnrs-services/tests/routing.rs:27` |
| `asn` | `u32` | live | live scripts/lab/live/configs/bgp.toml:bgp.asn<br>live scripts/lab/live/configs-192.168.100.144/bgp.toml:bgp.asn<br>e2e `e2e/tests/05-services-vpn.spec.ts:180`<br>unit `crates/opnrs-services/tests/routing.rs:28` |
| `router_id` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/bgp.toml:bgp.router_id<br>live scripts/lab/live/configs-192.168.100.144/bgp.toml:bgp.router_id<br>e2e `e2e/tests/05-services-vpn.spec.ts:180`<br>unit `crates/opnrs-services/tests/routing.rs:29` |
| `neighbors` | `Vec<BgpNeighbor>` | live | live scripts/lab/live/configs/bgp.toml:bgp.neighbors.address<br>live scripts/lab/live/configs/bgp.toml:bgp.neighbors.remote_as<br>e2e `e2e/tests/05-services-vpn.spec.ts:177`<br>unit `crates/opnrs-services/tests/routing.rs:30` |
| `networks` | `Vec<IpNet>` | live | live scripts/lab/live/configs/bgp.toml:bgp.networks<br>live scripts/lab/live/configs-192.168.100.144/bgp.toml:bgp.networks<br>unit `crates/opnrs-services/tests/routing.rs:31` |
| `log_updates` | `bool` | live | live scripts/lab/live/configs/bgp.toml:bgp.log_updates<br>live scripts/lab/live/configs-192.168.100.144/bgp.toml:bgp.log_updates<br>e2e `e2e/tests/05-services-vpn.spec.ts:180`<br>unit `crates/opnrs-services/tests/routing.rs:32` |
| `rtable` | `Option<u8>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:20`<br>unit `crates/opnrs-services/tests/routing.rs:33` |
| `fib_update` | `bool` | e2e | e2e `e2e/tests/05-services-vpn.spec.ts:197`<br>unit `crates/opnrs-services/tests/routing.rs:34` |
| **BgpNeighbor** | | | |
| `address` | `IpAddr` | live | live scripts/lab/live/configs/bgp.toml:bgp.neighbors.address<br>live scripts/lab/live/configs-192.168.100.144/bgp.toml:bgp.neighbors.address<br>unit `crates/opnrs-services/tests/routing.rs:15` |
| `remote_as` | `u32` | live | live scripts/lab/live/configs/bgp.toml:bgp.neighbors.remote_as<br>live scripts/lab/live/configs-192.168.100.144/bgp.toml:bgp.neighbors.remote_as<br>e2e `e2e/tests/05-services-vpn.spec.ts:183`<br>unit `crates/opnrs-services/tests/routing.rs:1073` |
| `description` | `String` | live | live scripts/lab/live/configs/bgp.toml:bgp.neighbors.description<br>live scripts/lab/live/configs-192.168.100.144/bgp.toml:bgp.neighbors.description<br>unit `crates/opnrs-services/tests/routing.rs:17` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/bgp.toml:bgp.neighbors.enabled<br>live scripts/lab/live/configs-192.168.100.144/bgp.toml:bgp.neighbors.enabled<br>unit `crates/opnrs-services/tests/routing.rs:18` |
| `multihop` | `Option<u8>` | e2e | e2e `e2e/tests/05-services-vpn.spec.ts:183`<br>unit `crates/opnrs-services/tests/routing.rs:19` |
| `passive` | `bool` | e2e | e2e `e2e/tests/05-services-vpn.spec.ts:200`<br>unit `crates/opnrs-services/tests/routing.rs:20` |
| `password` | `Option<String>` | live | live scripts/lab/live/configs/bgp.toml:bgp.neighbors.password<br>live scripts/lab/live/configs-192.168.100.144/bgp.toml:bgp.neighbors.password<br>unit `crates/opnrs-services/tests/routing.rs:21` |

### Routing: OSPF

`Dynamic Routing` plugin, OSPF section (ospfd).

13 parameters: 12 live, 1 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **OspfConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/ospf.toml:ospf.enabled<br>live scripts/lab/live/configs-192.168.100.144/ospf.toml:ospf.enabled<br>unit `crates/opnrs-services/tests/routing.rs:93` |
| `router_id` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/ospf.toml:ospf.router_id<br>live scripts/lab/live/configs-192.168.100.144/ospf.toml:ospf.router_id<br>e2e `e2e/tests/05-services-vpn.spec.ts:180`<br>unit `crates/opnrs-services/tests/routing.rs:94` |
| `areas` | `Vec<OspfArea>` | live | live scripts/lab/live/configs/ospf.toml:ospf.areas.area_id<br>live scripts/lab/live/configs/ospf.toml:ospf.areas.interfaces.name<br>e2e `e2e/tests/05-services-vpn.spec.ts:199`<br>unit `crates/opnrs-services/tests/routing.rs:95` |
| `fib_update` | `bool` | live | live scripts/lab/live/configs/ospf.toml:ospf.fib_update<br>live scripts/lab/live/configs-192.168.100.144/ospf.toml:ospf.fib_update<br>e2e `e2e/tests/05-services-vpn.spec.ts:197`<br>unit `crates/opnrs-services/tests/routing.rs:99` |
| `rdomain` | `Option<u8>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-services/tests/routing.rs:100` |
| **OspfArea** | | | |
| `area_id` | `Ipv4Addr` | live | live scripts/lab/live/configs/ospf.toml:ospf.areas.area_id<br>live scripts/lab/live/configs-192.168.100.144/ospf.toml:ospf.areas.area_id<br>e2e `e2e/tests/05-services-vpn.spec.ts:199`<br>unit `crates/opnrs-services/tests/routing.rs:96` |
| `interfaces` | `Vec<OspfInterface>` | live | live scripts/lab/live/configs/ospf.toml:ospf.areas.interfaces.name<br>live scripts/lab/live/configs/ospf.toml:ospf.areas.interfaces.family<br>unit `crates/opnrs-services/tests/routing.rs:97` |
| **OspfInterface** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/ospf.toml:ospf.areas.interfaces.name<br>live scripts/lab/live/configs-192.168.100.144/ospf.toml:ospf.areas.interfaces.name<br>unit `crates/opnrs-services/tests/routing.rs:75` |
| `family` | `OspfAddressFamily` | live | live scripts/lab/live/configs/ospf.toml:ospf.areas.interfaces.family<br>live scripts/lab/live/configs-192.168.100.144/ospf.toml:ospf.areas.interfaces.family<br>e2e `e2e/tests/04-network-firewall.spec.ts:21`<br>unit `crates/opnrs-services/tests/routing.rs:76` |
| `passive` | `bool` | live | live scripts/lab/live/configs/ospf.toml:ospf.areas.interfaces.passive<br>live scripts/lab/live/configs-192.168.100.144/ospf.toml:ospf.areas.interfaces.passive<br>e2e `e2e/tests/05-services-vpn.spec.ts:200`<br>unit `crates/opnrs-services/tests/routing.rs:77` |
| `metric` | `Option<u16>` | live | live scripts/lab/live/configs/ospf.toml:ospf.areas.interfaces.metric<br>live scripts/lab/live/configs-192.168.100.144/ospf.toml:ospf.areas.interfaces.metric<br>e2e `e2e/tests/05-services-vpn.spec.ts:200`<br>unit `crates/opnrs-services/tests/routing.rs:78` |
| **OspfAddressFamily (enum)** | | | |
| `Inet` | `variant` | live | live scripts/lab/live/configs/ospf.toml:ospf.areas.interfaces.family=inet<br>live scripts/lab/live/configs-192.168.100.144/ospf.toml:ospf.areas.interfaces.family=inet<br>unit `crates/opnrs-services/tests/routing.rs:76` |
| `Inet6` | `variant` | live | live scripts/lab/live/configs/ospf.toml:ospf.areas.interfaces.family=inet6<br>live scripts/lab/live/configs-192.168.100.144/ospf.toml:ospf.areas.interfaces.family=inet6<br>unit `crates/opnrs-services/tests/routing.rs:85` |

### Routing: RIP

`Dynamic Routing` plugin, RIP section (ripd).

14 parameters: 13 live, 1 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **RipConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/rip.toml:rip.enabled<br>live scripts/lab/live/configs-192.168.100.144/rip.toml:rip.enabled<br>unit `crates/opnrs-services/tests/rip.rs:16` |
| `interfaces` | `Vec<RipInterface>` | live | live scripts/lab/live/configs/rip.toml:rip.interfaces.name<br>live scripts/lab/live/configs/rip.toml:rip.interfaces.family<br>unit `crates/opnrs-services/tests/rip.rs:17` |
| `fib_update` | `bool` | live | live scripts/lab/live/configs/rip.toml:rip.fib_update<br>live scripts/lab/live/configs-192.168.100.144/rip.toml:rip.fib_update<br>e2e `e2e/tests/05-services-vpn.spec.ts:197`<br>unit `crates/opnrs-services/tests/rip.rs:26` |
| `redistribute_connected` | `bool` | live | live scripts/lab/live/configs/rip.toml:rip.redistribute_connected<br>live scripts/lab/live/configs-192.168.100.144/rip.toml:rip.redistribute_connected<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:94`<br>unit `crates/opnrs-services/tests/rip.rs:27` |
| `split_horizon` | `bool` | live | live scripts/lab/live/configs/rip.toml:rip.split_horizon<br>live scripts/lab/live/configs-192.168.100.144/rip.toml:rip.split_horizon<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:95`<br>unit `crates/opnrs-services/tests/rip.rs:28` |
| `ipv6_ignore_interfaces` | `Vec<String>` | live | live scripts/lab/live/configs/rip.toml:rip.ipv6_ignore_interfaces<br>live scripts/lab/live/configs-192.168.100.144/rip.toml:rip.ipv6_ignore_interfaces<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:98`<br>unit `crates/opnrs-services/tests/rip.rs:29` |
| `ipv6_advertise_statics` | `bool` | live | live scripts/lab/live/configs/rip.toml:rip.ipv6_advertise_statics<br>live scripts/lab/live/configs-192.168.100.144/rip.toml:rip.ipv6_advertise_statics<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:96`<br>unit `crates/opnrs-services/tests/rip.rs:30` |
| `ipv6_log_updates` | `bool` | live | live scripts/lab/live/configs/rip.toml:rip.ipv6_log_updates<br>live scripts/lab/live/configs-192.168.100.144/rip.toml:rip.ipv6_log_updates<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:97`<br>unit `crates/opnrs-services/tests/rip.rs:31` |
| `rdomain` | `Option<u8>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-services/tests/rip.rs:32` |
| **RipInterface** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/rip.toml:rip.interfaces.name<br>live scripts/lab/live/configs-192.168.100.144/rip.toml:rip.interfaces.name<br>unit `crates/opnrs-services/tests/rip.rs:8` |
| `family` | `RipFamily` | live | live scripts/lab/live/configs/rip.toml:rip.interfaces.family<br>live scripts/lab/live/configs-192.168.100.144/rip.toml:rip.interfaces.family<br>e2e `e2e/tests/04-network-firewall.spec.ts:21`<br>unit `crates/opnrs-services/tests/rip.rs:20` |
| `cost` | `Option<u8>` | live | live scripts/lab/live/configs/rip.toml:rip.interfaces.cost<br>live scripts/lab/live/configs-192.168.100.144/rip.toml:rip.interfaces.cost<br>unit `crates/opnrs-services/tests/rip.rs:10` |
| **RipFamily (enum)** | | | |
| `Inet` | `variant` | live | live scripts/lab/live/configs/rip.toml:rip.interfaces.family=inet<br>live scripts/lab/live/configs-192.168.100.144/rip.toml:rip.interfaces.family=inet<br>unit `crates/opnrs-services/tests/rip.rs:20` |
| `Inet6` | `variant` | live | live scripts/lab/live/configs/rip.toml:rip.interfaces.family=inet6<br>live scripts/lab/live/configs-192.168.100.144/rip.toml:rip.interfaces.family=inet6<br>unit `crates/opnrs-services/tests/rip.rs:24` |

### Routing: EIGRP

`Dynamic Routing` plugin, EIGRP section (eigrpd).

9 parameters: 8 live, 1 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **EigrpConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/eigrp.toml:eigrp.enabled<br>live scripts/lab/live/configs-192.168.100.144/eigrp.toml:eigrp.enabled<br>unit `crates/opnrs-services/tests/eigrp.rs:11` |
| `router_id` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/eigrp.toml:eigrp.router_id<br>live scripts/lab/live/configs-192.168.100.144/eigrp.toml:eigrp.router_id<br>e2e `e2e/tests/05-services-vpn.spec.ts:180`<br>unit `crates/opnrs-services/tests/eigrp.rs:12` |
| `ipv4_asn` | `Option<u32>` | live | live scripts/lab/live/configs/eigrp.toml:eigrp.ipv4_asn<br>live scripts/lab/live/configs-192.168.100.144/eigrp.toml:eigrp.ipv4_asn<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:114`<br>unit `crates/opnrs-services/tests/eigrp.rs:13` |
| `ipv4_interfaces` | `Vec<String>` | live | live scripts/lab/live/configs/eigrp.toml:eigrp.ipv4_interfaces<br>live scripts/lab/live/configs-192.168.100.144/eigrp.toml:eigrp.ipv4_interfaces<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:115`<br>unit `crates/opnrs-services/tests/eigrp.rs:14` |
| `ipv4_redistribute_connected` | `bool` | live | live scripts/lab/live/configs/eigrp.toml:eigrp.ipv4_redistribute_connected<br>live scripts/lab/live/configs-192.168.100.144/eigrp.toml:eigrp.ipv4_redistribute_connected<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:116`<br>unit `crates/opnrs-services/tests/eigrp.rs:15` |
| `ipv6_asn` | `Option<u32>` | live | live scripts/lab/live/configs/eigrp.toml:eigrp.ipv6_asn<br>live scripts/lab/live/configs-192.168.100.144/eigrp.toml:eigrp.ipv6_asn<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:117`<br>unit `crates/opnrs-services/tests/eigrp.rs:16` |
| `ipv6_interfaces` | `Vec<String>` | live | live scripts/lab/live/configs/eigrp.toml:eigrp.ipv6_interfaces<br>live scripts/lab/live/configs-192.168.100.144/eigrp.toml:eigrp.ipv6_interfaces<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:118`<br>unit `crates/opnrs-services/tests/eigrp.rs:17` |
| `ipv6_redistribute_connected` | `bool` | live | live scripts/lab/live/configs/eigrp.toml:eigrp.ipv6_redistribute_connected<br>live scripts/lab/live/configs-192.168.100.144/eigrp.toml:eigrp.ipv6_redistribute_connected<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:119`<br>unit `crates/opnrs-services/tests/eigrp.rs:18` |
| `rdomain` | `Option<u8>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-services/tests/eigrp.rs:19` |

### Routing: LDP

`Dynamic Routing` plugin, LDP section (ldpd).

57 parameters: 43 live, 7 e2e, 7 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **LdpConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/ldp.toml:ldp.enabled<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.enabled<br>unit `crates/opnrs-services/tests/ldp.rs:76` |
| `router_id` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/ldp.toml:ldp.router_id<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.router_id<br>e2e `e2e/tests/05-services-vpn.spec.ts:180`<br>unit `crates/opnrs-services/tests/ldp.rs:77` |
| `transport_preference` | `LdpTransportPreference` | live | live scripts/lab/live/configs/ldp.toml:ldp.transport_preference<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.transport_preference<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:148`<br>unit `crates/opnrs-services/tests/ldp.rs:78` |
| `ipv4_enabled` | `bool` | live | live scripts/lab/live/configs/ldp.toml:ldp.ipv4_enabled<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_enabled<br>e2e `e2e/tests/08-network-daemons.spec.ts:98`<br>unit `crates/opnrs-services/tests/ldp.rs:79` |
| `ipv4_interfaces` | `Vec<LdpInterface>` | live | live scripts/lab/live/configs/ldp.toml:ldp.ipv4_interfaces<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_interfaces.name<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:115`<br>unit `crates/opnrs-services/tests/ldp.rs:80` |
| `ipv4_targeted_neighbors` | `Vec<LdpTargetedNeighbor>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_targeted_neighbors.address<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_targeted_neighbors.targeted_hello_holdtime<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:154`<br>unit `crates/opnrs-services/tests/ldp.rs:81` |
| `ipv6_enabled` | `bool` | live | live scripts/lab/live/configs/ldp.toml:ldp.ipv6_enabled<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv6_enabled<br>e2e `e2e/tests/08-network-daemons.spec.ts:103`<br>unit `crates/opnrs-services/tests/ldp.rs:82` |
| `ipv6_transport_address` | `Option<Ipv6Addr>` | live | live scripts/lab/live/configs/ldp.toml:ldp.ipv6_transport_address<br>live scripts/lab/live/configs-192.168.100.144/ldp.toml:ldp.ipv6_transport_address<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:161`<br>unit `crates/opnrs-services/tests/ldp.rs:83` |
| `ipv6_interfaces` | `Vec<LdpInterface>` | live | live scripts/lab/live/configs/ldp.toml:ldp.ipv6_interfaces<br>live scripts/lab/live/configs-192.168.100.144/ldp.toml:ldp.ipv6_interfaces<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:118`<br>unit `crates/opnrs-services/tests/ldp.rs:84` |
| `ipv6_targeted_neighbors` | `Vec<LdpTargetedNeighbor>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:163`<br>unit `crates/opnrs-services/tests/ldp.rs:85` |
| `ds_cisco_interop` | `bool` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ds_cisco_interop<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.ds_cisco_interop<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:151`<br>unit `crates/opnrs-services/tests/ldp.rs:109` |
| `fib_update` | `Option<bool>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.fib_update<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.fib_update<br>e2e `e2e/tests/05-services-vpn.spec.ts:197`<br>unit `crates/opnrs-config/tests/rdomain_rtable.rs:53` |
| `rdomain` | `Option<u8>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:49`<br>unit `crates/opnrs-config/tests/rdomain_rtable.rs:61` |
| `tcp_md5sig` | `Vec<LdpMd5Sig>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.tcp_md5sig.action<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.tcp_md5sig.secret<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:240`<br>unit `crates/opnrs-services/tests/ldp.rs:1236` |
| `ipv4_explicit_null` | `Option<bool>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_explicit_null<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.ipv4_explicit_null<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:155`<br>unit `crates/opnrs-services/tests/ldp.rs:112` |
| `ipv4_gtsm_enable` | `Option<bool>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_gtsm_enable<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.ipv4_gtsm_enable<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:156`<br>unit `crates/opnrs-services/tests/ldp.rs:113` |
| `ipv4_keepalive` | `Option<u16>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_keepalive<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.ipv4_keepalive<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:157`<br>unit `crates/opnrs-services/tests/ldp.rs:114` |
| `ipv4_targeted_hello_accept` | `Option<bool>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_targeted_hello_accept<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.ipv4_targeted_hello_accept<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:158`<br>unit `crates/opnrs-services/tests/ldp.rs:115` |
| `ipv4_transport_address` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_transport_address<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.ipv4_transport_address<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:159`<br>unit `crates/opnrs-services/tests/ldp.rs:116` |
| `ipv6_explicit_null` | `Option<bool>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:164`<br>unit `crates/opnrs-services/tests/ldp.rs:117` |
| `ipv6_gtsm_enable` | `Option<bool>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:165`<br>unit `crates/opnrs-services/tests/ldp.rs:118` |
| `ipv6_keepalive` | `Option<u16>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:166`<br>unit `crates/opnrs-services/tests/ldp.rs:119` |
| `ipv6_targeted_hello_accept` | `Option<bool>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:167`<br>unit `crates/opnrs-services/tests/ldp.rs:120` |
| `neighbors` | `Vec<LdpNeighbor>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.neighbors.lsr_id<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.neighbors.keepalive<br>e2e `e2e/tests/05-services-vpn.spec.ts:177`<br>unit `crates/opnrs-services/tests/ldp.rs:1094` |
| `l2vpns` | `Vec<LdpL2vpn>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.name<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.kind<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:245`<br>unit `crates/opnrs-services/tests/ldp.rs:1098` |
| **LdpTransportPreference (enum)** | | | |
| `Ipv4` | `variant` | live | live scripts/lab/live/configs/ldp.toml:ldp.transport_preference=ipv4<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.transport_preference=ipv4<br>unit `crates/opnrs-services/tests/ldp.rs:78` |
| `Ipv6` | `variant` | unit | unit `crates/opnrs-services/tests/ldp.rs:108` |
| **LdpInterface** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_interfaces.name<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.ipv4_interfaces.name<br>unit `crates/opnrs-services/tests/ldp.rs:20` |
| `link_hello_holdtime` | `Option<u16>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_interfaces.link_hello_holdtime<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.ipv4_interfaces.link_hello_holdtime<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:239`<br>unit `crates/opnrs-services/tests/ldp.rs:28` |
| `link_hello_interval` | `Option<u16>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_interfaces.link_hello_interval<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.ipv4_interfaces.link_hello_interval<br>unit `crates/opnrs-services/tests/ldp.rs:29` |
| **LdpTargetedNeighbor** | | | |
| `address` | `IpAddr` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_targeted_neighbors.address<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.ipv4_targeted_neighbors.address<br>unit `crates/opnrs-services/tests/ldp.rs:35` |
| `targeted_hello_holdtime` | `Option<u16>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_targeted_neighbors.targeted_hello_holdtime<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.ipv4_targeted_neighbors.targeted_hello_holdtime<br>unit `crates/opnrs-services/tests/ldp.rs:50` |
| `targeted_hello_interval` | `Option<u16>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.ipv4_targeted_neighbors.targeted_hello_interval<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.ipv4_targeted_neighbors.targeted_hello_interval<br>unit `crates/opnrs-services/tests/ldp.rs:51` |
| **LdpMd5Sig (enum)** | | | |
| `Password` | `{ #[serde(default)] secret: String, #[serde(default, skip_serializing_if = "Option::is_none")] prefix: Option<IpNet>, }` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.tcp_md5sig.action=password<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.neighbors.md5sig.action=password<br>unit `crates/opnrs-services/tests/ldp.rs:61` |
| `Key` | `{ #[serde(default)] secret: String, #[serde(default, skip_serializing_if = "Option::is_none")] prefix: Option<IpNet>, }` | unit | unit `crates/opnrs-services/tests/ldp.rs:61` |
| `Disable` | `{ #[serde(default, skip_serializing_if = "Option::is_none")] prefix: Option<IpNet>, }` | unit | unit `crates/opnrs-services/tests/ldp.rs:62` |
| **LdpNeighbor** | | | |
| `lsr_id` | `Ipv4Addr` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.neighbors.lsr_id<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.neighbors.lsr_id<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:243`<br>unit `crates/opnrs-services/tests/ldp.rs:139` |
| `keepalive` | `Option<u16>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.neighbors.keepalive<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.neighbors.keepalive<br>e2e `e2e/tests/20-network-extended.spec.ts:91`<br>unit `crates/opnrs-services/tests/ldp.rs:140` |
| `gtsm_enable` | `Option<bool>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.neighbors.gtsm_enable<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.neighbors.gtsm_enable<br>unit `crates/opnrs-services/tests/ldp.rs:141` |
| `gtsm_hops` | `Option<u8>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.neighbors.gtsm_hops<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.neighbors.gtsm_hops<br>unit `crates/opnrs-services/tests/ldp.rs:142` |
| `md5sig` | `Vec<LdpMd5Sig>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.neighbors.md5sig.action<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.neighbors.md5sig.secret<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:244`<br>unit `crates/opnrs-services/tests/ldp.rs:143` |
| **LdpL2vpn** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.name<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.l2vpns.name<br>unit `crates/opnrs-services/tests/ldp.rs:149` |
| `kind` | `LdpL2vpnKind` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.kind<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.l2vpns.kind<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:244`<br>unit `crates/opnrs-services/tests/ldp.rs:150` |
| `bridge` | `Option<String>` | e2e | e2e `e2e/tests/18-routing-rdomain.spec.ts:21`<br>unit `crates/opnrs-services/tests/ldp.rs:151` |
| `interfaces` | `Vec<String>` | unit | unit `crates/opnrs-services/tests/ldp.rs:152` |
| `mtu` | `Option<u16>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.mtu<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.l2vpns.mtu<br>unit `crates/opnrs-services/tests/ldp.rs:153` |
| `pw_type` | `Option<LdpPwType>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.pw_type<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.l2vpns.pw_type<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:247`<br>unit `crates/opnrs-services/tests/ldp.rs:154` |
| `pseudowires` | `Vec<LdpPseudowire>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.pseudowires.interface<br>live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.pseudowires.pw_id<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:205`<br>unit `crates/opnrs-services/tests/ldp.rs:155` |
| **LdpL2vpnKind (enum)** | | | |
| `Vpls` | `variant` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.kind=vpls<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.l2vpns.kind=vpls<br>unit `crates/opnrs-services/tests/ldp.rs:150` |
| **LdpPwType (enum)** | | | |
| `Ethernet` | `variant` | unit | unit `crates/opnrs-web/tests/routing_rdomain_ui.rs:618` |
| `EthernetTagged` | `variant` | unit | unit `crates/opnrs-services/tests/ldp.rs:154` |
| **LdpPseudowire** | | | |
| `interface` | `String` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.pseudowires.interface<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.l2vpns.pseudowires.interface<br>unit `crates/opnrs-services/tests/ldp.rs:156` |
| `pw_id` | `u32` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.pseudowires.pw_id<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.l2vpns.pseudowires.pw_id<br>e2e `e2e/tests/18-routing-rdomain.spec.ts:249`<br>unit `crates/opnrs-services/tests/ldp.rs:157` |
| `neighbor_id` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.pseudowires.neighbor_id<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.l2vpns.pseudowires.neighbor_id<br>unit `crates/opnrs-services/tests/ldp.rs:158` |
| `neighbor_addr` | `Option<IpAddr>` | unit | unit `crates/opnrs-services/tests/ldp.rs:159` |
| `control_word` | `Option<bool>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.pseudowires.control_word<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.l2vpns.pseudowires.control_word<br>unit `crates/opnrs-services/tests/ldp.rs:160` |
| `status_tlv` | `Option<bool>` | live | live scripts/lab/live/configs/ldp_advanced.toml:ldp.l2vpns.pseudowires.status_tlv<br>live scripts/lab/live/configs-192.168.100.144/ldp_advanced.toml:ldp.l2vpns.pseudowires.status_tlv<br>unit `crates/opnrs-services/tests/ldp.rs:161` |

### Routing: DVMRP

`Dynamic Routing` plugin, DVMRP section (dvmrpd).

8 parameters: 8 live, 0 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **DvmrpConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/dvmrp.toml:dvmrp.enabled<br>live scripts/lab/live/configs-192.168.100.144/dvmrp.toml:dvmrp.enabled<br>unit `crates/opnrs-services/tests/dvmrp.rs:15` |
| `mfc_update` | `bool` | live | live scripts/lab/live/configs/dvmrp.toml:dvmrp.mfc_update<br>live scripts/lab/live/configs-192.168.100.144/dvmrp.toml:dvmrp.mfc_update<br>unit `crates/opnrs-services/tests/dvmrp.rs:16` |
| `robustness` | `Option<u8>` | live | live scripts/lab/live/configs/dvmrp.toml:dvmrp.robustness<br>live scripts/lab/live/configs-192.168.100.144/dvmrp.toml:dvmrp.robustness<br>unit `crates/opnrs-services/tests/dvmrp.rs:17` |
| `interfaces` | `Vec<DvmrpInterface>` | live | live scripts/lab/live/configs/dvmrp.toml:dvmrp.interfaces.name<br>live scripts/lab/live/configs/dvmrp.toml:dvmrp.interfaces.passive<br>unit `crates/opnrs-services/tests/dvmrp.rs:18` |
| **DvmrpInterface** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/dvmrp.toml:dvmrp.interfaces.name<br>live scripts/lab/live/configs-192.168.100.144/dvmrp.toml:dvmrp.interfaces.name<br>unit `crates/opnrs-services/tests/dvmrp.rs:6` |
| `passive` | `bool` | live | live scripts/lab/live/configs/dvmrp.toml:dvmrp.interfaces.passive<br>live scripts/lab/live/configs-192.168.100.144/dvmrp.toml:dvmrp.interfaces.passive<br>e2e `e2e/tests/05-services-vpn.spec.ts:200`<br>unit `crates/opnrs-services/tests/dvmrp.rs:7` |
| `metric` | `Option<u8>` | live | live scripts/lab/live/configs/dvmrp.toml:dvmrp.interfaces.metric<br>live scripts/lab/live/configs-192.168.100.144/dvmrp.toml:dvmrp.interfaces.metric<br>e2e `e2e/tests/05-services-vpn.spec.ts:200`<br>unit `crates/opnrs-services/tests/dvmrp.rs:8` |
| `igmp_version` | `Option<u8>` | live | live scripts/lab/live/configs/dvmrp.toml:dvmrp.interfaces.igmp_version<br>live scripts/lab/live/configs-192.168.100.144/dvmrp.toml:dvmrp.interfaces.igmp_version<br>unit `crates/opnrs-services/tests/dvmrp.rs:9` |

### Routing: mrouted

`Dynamic Routing` plugin, multicast routing section (mrouted).

12 parameters: 7 live, 2 e2e, 3 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **MroutedConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/mrouted.toml:mrouted.enabled<br>live scripts/lab/live/configs-192.168.100.144/mrouted.toml:mrouted.enabled<br>unit `crates/opnrs-services/tests/mrouted.rs:30` |
| `cache_lifetime` | `Option<u32>` | live | live scripts/lab/live/configs/mrouted.toml:mrouted.cache_lifetime<br>live scripts/lab/live/configs-192.168.100.144/mrouted.toml:mrouted.cache_lifetime<br>unit `crates/opnrs-services/tests/mrouted.rs:31` |
| `pruning` | `bool` | live | live scripts/lab/live/configs/mrouted.toml:mrouted.pruning<br>live scripts/lab/live/configs-192.168.100.144/mrouted.toml:mrouted.pruning<br>unit `crates/opnrs-services/tests/mrouted.rs:32` |
| `interfaces` | `Vec<MroutedInterface>` | live | live scripts/lab/live/configs/mrouted.toml:mrouted.interfaces.name<br>live scripts/lab/live/configs/mrouted.toml:mrouted.interfaces.metric<br>unit `crates/opnrs-services/tests/mrouted.rs:33` |
| `tunnels` | `Vec<MroutedTunnel>` | e2e | e2e `e2e/tests/07-daemons-ui.spec.ts:44`<br>unit `crates/opnrs-services/tests/mrouted.rs:41` |
| **MroutedInterface** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/mrouted.toml:mrouted.interfaces.name<br>live scripts/lab/live/configs-192.168.100.144/mrouted.toml:mrouted.interfaces.name<br>unit `crates/opnrs-services/tests/mrouted.rs:13` |
| `metric` | `Option<u8>` | live | live scripts/lab/live/configs/mrouted.toml:mrouted.interfaces.metric<br>live scripts/lab/live/configs-192.168.100.144/mrouted.toml:mrouted.interfaces.metric<br>e2e `e2e/tests/05-services-vpn.spec.ts:200`<br>unit `crates/opnrs-services/tests/mrouted.rs:14` |
| `threshold` | `Option<u8>` | live | live scripts/lab/live/configs/mrouted.toml:mrouted.interfaces.threshold<br>live scripts/lab/live/configs-192.168.100.144/mrouted.toml:mrouted.interfaces.threshold<br>unit `crates/opnrs-services/tests/mrouted.rs:15` |
| **MroutedTunnel** | | | |
| `local` | `Ipv4Addr` | unit | unit `crates/opnrs-services/tests/mrouted.rs:21` |
| `remote` | `Ipv4Addr` | unit | unit `crates/opnrs-services/tests/mrouted.rs:22` |
| `metric` | `Option<u8>` | e2e | e2e `e2e/tests/05-services-vpn.spec.ts:200`<br>unit `crates/opnrs-services/tests/mrouted.rs:23` |
| `threshold` | `Option<u8>` | unit | unit `crates/opnrs-services/tests/mrouted.rs:24` |

### IPsec (iked/isakmpd/sasyncd)

`IPsec` plugin.

46 parameters: 36 live, 0 e2e, 10 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **IpsecConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/iked.toml:ipsec.enabled<br>live scripts/lab/live/configs/ipsec_native.toml:ipsec.enabled<br>unit `crates/opnrs-services/tests/ipsec.rs:74` |
| `tunnels` | `Vec<IpsecTunnel>` | live | live scripts/lab/live/configs/iked.toml:ipsec.tunnels.name<br>live scripts/lab/live/configs/iked.toml:ipsec.tunnels.version<br>e2e `e2e/tests/07-daemons-ui.spec.ts:44`<br>unit `crates/opnrs-services/tests/ipsec.rs:75` |
| `sasyncd_enabled` | `bool` | live | live scripts/lab/live/configs/sasyncd.toml:ipsec.sasyncd_enabled<br>live scripts/lab/live/configs-192.168.100.144/sasyncd.toml:ipsec.sasyncd_enabled<br>unit `crates/opnrs-services/tests/ipsec.rs:96` |
| `sasyncd_peers` | `Vec<IpAddr>` | live | live scripts/lab/live/configs/sasyncd.toml:ipsec.sasyncd_peers<br>live scripts/lab/live/configs-192.168.100.144/sasyncd.toml:ipsec.sasyncd_peers<br>unit `crates/opnrs-services/tests/ipsec.rs:97` |
| `sasyncd_interface` | `Option<String>` | live | live scripts/lab/live/configs/sasyncd.toml:ipsec.sasyncd_interface<br>live scripts/lab/live/configs-192.168.100.144/sasyncd.toml:ipsec.sasyncd_interface<br>unit `crates/opnrs-services/tests/ipsec.rs:98` |
| `sasyncd_sharedkey` | `Option<String>` | live | live scripts/lab/live/configs/sasyncd.toml:ipsec.sasyncd_sharedkey<br>live scripts/lab/live/configs-192.168.100.144/sasyncd.toml:ipsec.sasyncd_sharedkey<br>unit `crates/opnrs-services/tests/ipsec.rs:99` |
| `sasyncd_control` | `SasyncdControl` | live | live scripts/lab/live/configs/sasyncd.toml:ipsec.sasyncd_control<br>live scripts/lab/live/configs-192.168.100.144/sasyncd.toml:ipsec.sasyncd_control<br>unit `crates/opnrs-services/tests/ipsec.rs:102` |
| `radius` | `Option<IpsecRadiusConfig>` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.radius.server<br>live scripts/lab/live/configs/ipsec_native.toml:ipsec.radius.port<br>e2e `e2e/tests/10-auth-aaa-backup.spec.ts:127`<br>unit `crates/opnrs-services/tests/ipsec.rs:103` |
| **IpsecTunnel** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/iked.toml:ipsec.tunnels.name<br>live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.name<br>unit `crates/opnrs-services/tests/ipsec.rs:27` |
| `version` | `IpsecIkeVersion` | live | live scripts/lab/live/configs/iked.toml:ipsec.tunnels.version<br>live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.version<br>unit `crates/opnrs-plugins/tests/extra_plugins.rs:59` |
| `mode` | `IpsecMode` | live | live scripts/lab/live/configs/iked.toml:ipsec.tunnels.mode<br>live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.mode<br>unit `crates/opnrs-services/tests/ipsec.rs:29` |
| `local_gateway` | `IpAddr` | live | live scripts/lab/live/configs/iked.toml:ipsec.tunnels.local_gateway<br>live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.local_gateway<br>e2e `e2e/tests/07-daemons-ui.spec.ts:48`<br>unit `crates/opnrs-services/tests/ipsec.rs:30` |
| `remote_gateway` | `IpAddr` | live | live scripts/lab/live/configs/iked.toml:ipsec.tunnels.remote_gateway<br>live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.remote_gateway<br>e2e `e2e/tests/07-daemons-ui.spec.ts:49`<br>unit `crates/opnrs-services/tests/ipsec.rs:31` |
| `local_network` | `IpNet` | live | live scripts/lab/live/configs/iked.toml:ipsec.tunnels.local_network<br>live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.local_network<br>e2e `e2e/tests/07-daemons-ui.spec.ts:50`<br>unit `crates/opnrs-services/tests/ipsec.rs:32` |
| `remote_network` | `IpNet` | live | live scripts/lab/live/configs/iked.toml:ipsec.tunnels.remote_network<br>live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.remote_network<br>e2e `e2e/tests/07-daemons-ui.spec.ts:51`<br>unit `crates/opnrs-services/tests/ipsec.rs:33` |
| `psk` | `Option<String>` | live | live scripts/lab/live/configs/iked.toml:ipsec.tunnels.psk<br>live scripts/lab/live/configs/isakmpd.toml:ipsec.tunnels.psk<br>e2e `e2e/tests/07-daemons-ui.spec.ts:52`<br>unit `crates/opnrs-services/tests/ipsec.rs:34` |
| `auth` | `IpsecAuth` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.auth<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.tunnels.auth<br>unit `crates/opnrs-services/tests/ipsec.rs:35` |
| `local_cert_path` | `Option<String>` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.local_cert_path<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.tunnels.local_cert_path<br>e2e `e2e/tests/12-native-services.spec.ts:248`<br>unit `crates/opnrs-services/tests/ipsec.rs:36` |
| `local_key_path` | `Option<String>` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.local_key_path<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.tunnels.local_key_path<br>e2e `e2e/tests/12-native-services.spec.ts:249`<br>unit `crates/opnrs-services/tests/ipsec.rs:37` |
| `ca_path` | `Option<String>` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.ca_path<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.tunnels.ca_path<br>e2e `e2e/tests/12-native-services.spec.ts:250`<br>unit `crates/opnrs-services/tests/ipsec.rs:38` |
| `srcid` | `Option<String>` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.srcid<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.tunnels.srcid<br>e2e `e2e/tests/12-native-services.spec.ts:251`<br>unit `crates/opnrs-services/tests/ipsec.rs:39` |
| `dstid` | `Option<String>` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.dstid<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.tunnels.dstid<br>e2e `e2e/tests/12-native-services.spec.ts:252`<br>unit `crates/opnrs-services/tests/ipsec.rs:40` |
| `config_pool` | `Option<IpNet>` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.config_pool<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.tunnels.config_pool<br>e2e `e2e/tests/12-native-services.spec.ts:253`<br>unit `crates/opnrs-services/tests/ipsec.rs:41` |
| `request_address` | `bool` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.request_address<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.tunnels.request_address<br>unit `crates/opnrs-services/tests/ipsec.rs:42` |
| `dns_servers` | `Vec<IpAddr>` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.dns_servers<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.tunnels.dns_servers<br>e2e `e2e/tests/03-system.spec.ts:13`<br>unit `crates/opnrs-services/tests/ipsec.rs:43` |
| `ikeauth` | `Option<IpsecAuthMethod>` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.ikeauth<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.tunnels.ikeauth<br>e2e `e2e/tests/12-native-services.spec.ts:247`<br>unit `crates/opnrs-services/tests/ipsec.rs:44` |
| **IpsecIkeVersion (enum)** | | | |
| `Ikev2` | `variant` | live | live scripts/lab/live/configs/iked.toml:ipsec.tunnels.version=ikev2<br>live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.version=ikev2<br>unit `crates/opnrs-services/tests/ipsec.rs:51` |
| `Ikev1` | `variant` | live | live scripts/lab/live/configs/isakmpd.toml:ipsec.tunnels.version=ikev1<br>live scripts/lab/live/configs-192.168.100.144/isakmpd.toml:ipsec.tunnels.version=ikev1<br>unit `crates/opnrs-services/tests/ipsec.rs:63` |
| **IpsecMode (enum)** | | | |
| `Active` | `variant` | live | live scripts/lab/live/configs/iked.toml:ipsec.tunnels.mode=active<br>live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.mode=active<br>unit `crates/opnrs-services/tests/ipsec.rs:29` |
| `Passive` | `variant` | live | live scripts/lab/live/configs/sasyncd.toml:ipsec.tunnels.mode=passive<br>live scripts/lab/live/configs-192.168.100.144/sasyncd.toml:ipsec.tunnels.mode=passive<br>unit `crates/opnrs-services/tests/ipsec.rs:195` |
| **IpsecAuth (enum)** | | | |
| `Psk` | `variant` | unit | unit `crates/opnrs-services/tests/ipsec.rs:35` |
| `Certificate` | `variant` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.tunnels.auth=certificate<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.tunnels.auth=certificate<br>unit `crates/opnrs-services/tests/ipsec.rs:572` |
| **IpsecAuthMethod (enum)** | | | |
| `Ecdsa256` | `variant` | unit | unit `crates/opnrs-services/tests/ipsec.rs:1208` |
| `Ecdsa384` | `variant` | unit | unit `crates/opnrs-services/tests/ipsec.rs:1355` |
| `Ecdsa521` | `variant` | unit | unit `crates/opnrs-services/tests/ipsec.rs:1356` |
| `Rsa` | `variant` | unit | unit `crates/opnrs-services/tests/ipsec.rs:1357` |
| `EapRadius` | `variant` | unit | unit `crates/opnrs-services/tests/ipsec.rs:1031` |
| `EapMschapV2` | `variant` | unit | unit `crates/opnrs-services/tests/ipsec.rs:1158` |
| **SasyncdControl (enum)** | | | |
| `Iked` | `variant` | live | live scripts/lab/live/configs/sasyncd.toml:ipsec.sasyncd_control=iked<br>live scripts/lab/live/configs-192.168.100.144/sasyncd.toml:ipsec.sasyncd_control=iked<br>unit `crates/opnrs-services/tests/ipsec.rs:102` |
| `Isakmpd` | `variant` | unit | unit `crates/opnrs-services/tests/ipsec.rs:208` |
| `All` | `variant` | unit | unit `crates/opnrs-services/tests/ipsec.rs:209` |
| `None` | `variant` | unit | unit `crates/opnrs-services/tests/ipsec.rs:210` |
| **IpsecRadiusConfig** | | | |
| `server` | `IpAddr` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.radius.server<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.radius.server<br>unit `crates/opnrs-services/tests/ipsec.rs:1231` |
| `port` | `Option<u16>` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.radius.port<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.radius.port<br>unit `crates/opnrs-services/tests/ipsec.rs:1232` |
| `secret` | `String` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.radius.secret<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.radius.secret<br>unit `crates/opnrs-services/tests/ipsec.rs:1233` |
| `nas_id` | `Option<String>` | live | live scripts/lab/live/configs/ipsec_native.toml:ipsec.radius.nas_id<br>live scripts/lab/live/configs-192.168.100.144/ipsec_native.toml:ipsec.radius.nas_id<br>unit `crates/opnrs-services/tests/ipsec.rs:1234` |

### Relayd

`Relayd` plugin.

95 parameters: 11 live, 36 e2e, 48 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **RelaydConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/relayd.toml:relayd.enabled<br>live scripts/lab/live/configs-192.168.100.144/relayd.toml:relayd.enabled<br>unit `crates/opnrs-services/tests/relayd.rs:96` |
| `relays` | `Vec<RelaydRelay>` | live | live scripts/lab/live/configs/relayd.toml:relayd.relays.name<br>live scripts/lab/live/configs/relayd.toml:relayd.relays.listen_address<br>e2e `e2e/tests/15-relayd-full.spec.ts:13`<br>unit `crates/opnrs-services/tests/relayd.rs:97` |
| `timeout_ms` | `Option<u32>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:183`<br>unit `crates/opnrs-services/tests/relayd.rs:236` |
| `interval_secs` | `Option<u32>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:184`<br>unit `crates/opnrs-services/tests/relayd.rs:237` |
| `prefork` | `Option<u32>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:185`<br>unit `crates/opnrs-services/tests/relayd.rs:238` |
| `log_level` | `Option<RelaydLogLevel>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:186`<br>unit `crates/opnrs-services/tests/relayd.rs:239` |
| `log_state_changes` | `bool` | unit | unit `crates/opnrs-services/tests/relayd.rs:240` |
| `log_host_checks` | `bool` | unit | unit `crates/opnrs-services/tests/relayd.rs:241` |
| `log_connection_errors` | `bool` | unit | unit `crates/opnrs-services/tests/relayd.rs:243` |
| `log_connection` | `bool` | unit | unit `crates/opnrs-services/tests/relayd.rs:242` |
| `socket_path` | `Option<String>` | unit | unit `crates/opnrs-services/tests/relayd.rs:244` |
| `agentx` | `Option<RelaydAgentx>` | unit | unit `crates/opnrs-services/tests/relayd.rs:245` |
| `redirects` | `Vec<RelaydRedirect>` | unit | unit `crates/opnrs-services/tests/relayd.rs:249` |
| `routers` | `Vec<RelaydRouter>` | e2e | e2e `e2e/tests/05-services-vpn.spec.ts:28`<br>unit `crates/opnrs-services/tests/relayd.rs:250` |
| **RelaydRelay** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/relayd.toml:relayd.relays.name<br>live scripts/lab/live/configs-192.168.100.144/relayd.toml:relayd.relays.name<br>unit `crates/opnrs-services/tests/relayd.rs:22` |
| `listen_address` | `IpAddr` | live | live scripts/lab/live/configs/relayd.toml:relayd.relays.listen_address<br>live scripts/lab/live/configs-192.168.100.144/relayd.toml:relayd.relays.listen_address<br>unit `crates/opnrs-services/tests/relayd.rs:23` |
| `listen_port` | `u16` | live | live scripts/lab/live/configs/relayd.toml:relayd.relays.listen_port<br>live scripts/lab/live/configs-192.168.100.144/relayd.toml:relayd.relays.listen_port<br>unit `crates/opnrs-services/tests/relayd.rs:24` |
| `protocol` | `RelaydProtocol` | live | live scripts/lab/live/configs/relayd.toml:relayd.relays.protocol<br>live scripts/lab/live/configs-192.168.100.144/relayd.toml:relayd.relays.protocol<br>unit `crates/opnrs-services/tests/relayd.rs:25` |
| `backends` | `Vec<RelaydBackend>` | live | live scripts/lab/live/configs/relayd.toml:relayd.relays.backends.address<br>live scripts/lab/live/configs/relayd.toml:relayd.relays.backends.port<br>unit `crates/opnrs-services/tests/relayd.rs:26` |
| `check_path` | `Option<String>` | live | live scripts/lab/live/configs/relayd.toml:relayd.relays.check_path<br>live scripts/lab/live/configs-192.168.100.144/relayd.toml:relayd.relays.check_path<br>unit `crates/opnrs-services/tests/relayd.rs:27` |
| `mode` | `RelaydMode` | unit | unit `crates/opnrs-services/tests/relayd.rs:28` |
| `mode_key` | `Option<String>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:66`<br>unit `crates/opnrs-services/tests/relayd.rs:29` |
| `check` | `RelaydCheck` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:41`<br>unit `crates/opnrs-services/tests/relayd.rs:30` |
| `listen_tls` | `bool` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:43`<br>unit `crates/opnrs-services/tests/relayd.rs:31` |
| `forward_tls` | `bool` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:44`<br>unit `crates/opnrs-services/tests/relayd.rs:32` |
| `transparent` | `bool` | unit | unit `crates/opnrs-services/tests/relayd.rs:33` |
| `retry` | `Option<u16>` | e2e | e2e `e2e/tests/01-auth.spec.ts:172`<br>unit `crates/opnrs-services/tests/relayd.rs:34` |
| `proxy_protocol` | `Option<RelaydProxyProtocol>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:70`<br>unit `crates/opnrs-services/tests/relayd.rs:35` |
| `session_timeout_secs` | `Option<u32>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:71`<br>unit `crates/opnrs-services/tests/relayd.rs:36` |
| `table_disabled` | `bool` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:48`<br>unit `crates/opnrs-services/tests/relayd.rs:37` |
| `table_retry` | `Option<u16>` | unit | unit `crates/opnrs-services/tests/relayd.rs:38` |
| `table_timeout_ms` | `Option<u32>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:73`<br>unit `crates/opnrs-services/tests/relayd.rs:39` |
| `table_interval_secs` | `Option<u32>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:74`<br>unit `crates/opnrs-services/tests/relayd.rs:40` |
| `demote_group` | `Option<String>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:75`<br>unit `crates/opnrs-services/tests/relayd.rs:41` |
| `http_websockets` | `bool` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:52`<br>unit `crates/opnrs-services/tests/relayd.rs:42` |
| `http_headerlen` | `Option<u32>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:77`<br>unit `crates/opnrs-services/tests/relayd.rs:43` |
| `tcp_nodelay` | `bool` | unit | unit `crates/opnrs-services/tests/relayd.rs:44` |
| `tcp_sack` | `bool` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:54`<br>unit `crates/opnrs-services/tests/relayd.rs:45` |
| `tcp_splice` | `bool` | unit | unit `crates/opnrs-services/tests/relayd.rs:46` |
| `tls_ciphers` | `Option<String>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:79`<br>unit `crates/opnrs-services/tests/relayd.rs:47` |
| **RelaydProtocol (enum)** | | | |
| `Http` | `variant` | live | live scripts/lab/live/configs/relayd.toml:relayd.relays.protocol=http<br>live scripts/lab/live/configs-192.168.100.144/relayd.toml:relayd.relays.protocol=http<br>unit `crates/opnrs-services/tests/relayd.rs:25` |
| `Tcp` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:103` |
| **RelaydBackend** | | | |
| `address` | `IpAddr` | live | live scripts/lab/live/configs/relayd.toml:relayd.relays.backends.address<br>live scripts/lab/live/configs-192.168.100.144/relayd.toml:relayd.relays.backends.address<br>unit `crates/opnrs-services/tests/relayd.rs:15` |
| `port` | `u16` | live | live scripts/lab/live/configs/relayd.toml:relayd.relays.backends.port<br>live scripts/lab/live/configs-192.168.100.144/relayd.toml:relayd.relays.backends.port<br>unit `crates/opnrs-services/tests/relayd.rs:1310` |
| **RelaydMode (enum)** | | | |
| `RoundRobin` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:28` |
| `Hash` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:138` |
| `LoadBalance` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:139` |
| `Random` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:140` |
| `SourceHash` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:141` |
| `LeastStates` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:142` |
| **RelaydCheck (enum)** | | | |
| `None` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:30` |
| `Tcp` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:68` |
| `Icmp` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:87` |
| `Tls` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:494` |
| `Http` | `{ path: String, #[serde(default)] host: Option<String>, #[serde(default)] expect: HttpExpect, }` | unit | unit `crates/opnrs-services/tests/relayd.rs:269` |
| `Https` | `{ path: String, #[serde(default)] host: Option<String>, #[serde(default)] expect: HttpExpect, }` | unit | unit `crates/opnrs-services/tests/relayd.rs:213` |
| `Script` | `{ path: String, }` | unit | unit `crates/opnrs-services/tests/relayd.rs:512` |
| `Send` | `{ #[serde(default)] data: String, expect: String, #[serde(default)] tls: bool, }` | unit | unit `crates/opnrs-services/tests/relayd.rs:518` |
| `Binary` | `{ send: String, expect: String, #[serde(default)] tls: bool, }` | unit | unit `crates/opnrs-services/tests/relayd.rs:534` |
| **HttpExpect (enum)** | | | |
| `Code` | `u16` | unit | unit `crates/opnrs-services/tests/relayd.rs:216` |
| `Digest` | `String` | unit | unit `crates/opnrs-services/tests/relayd.rs:281` |
| **RelaydProxyProtocol (enum)** | | | |
| `V1` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:939` |
| `V2` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:222` |
| **RelaydLogLevel (enum)** | | | |
| `Brief` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:299` |
| `Verbose` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:239` |
| **RelaydAgentx** | | | |
| `context` | `Option<String>` | e2e | e2e `e2e/tests/01-auth.spec.ts:20`<br>unit `crates/opnrs-services/tests/relayd.rs:246` |
| `path` | `Option<String>` | unit | unit `crates/opnrs-services/tests/relayd.rs:247` |
| **RelaydRedirect** | | | |
| `name` | `String` | unit | unit `crates/opnrs-services/tests/relayd.rs:60` |
| `listen_address` | `IpAddr` | unit | unit `crates/opnrs-services/tests/relayd.rs:61` |
| `listen_port` | `u16` | unit | unit `crates/opnrs-services/tests/relayd.rs:62` |
| `proto` | `RelaydRedirectProto` | e2e | e2e `e2e/tests/20-network-extended.spec.ts:206`<br>unit `crates/opnrs-services/tests/relayd.rs:63` |
| `backends` | `Vec<RelaydBackend>` | unit | unit `crates/opnrs-services/tests/relayd.rs:64` |
| `pftag` | `Option<String>` | unit | unit `crates/opnrs-services/tests/relayd.rs:65` |
| `session_timeout_secs` | `Option<u32>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:71`<br>unit `crates/opnrs-services/tests/relayd.rs:66` |
| `sticky_address` | `bool` | unit | unit `crates/opnrs-services/tests/relayd.rs:67` |
| `check` | `RelaydCheck` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:41`<br>unit `crates/opnrs-services/tests/relayd.rs:68` |
| `mode` | `RelaydMode` | unit | unit `crates/opnrs-services/tests/relayd.rs:69` |
| `mode_key` | `Option<String>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:66`<br>unit `crates/opnrs-services/tests/relayd.rs:70` |
| `table_disabled` | `bool` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:48`<br>unit `crates/opnrs-services/tests/relayd.rs:71` |
| `table_retry` | `Option<u16>` | unit | unit `crates/opnrs-services/tests/relayd.rs:72` |
| `table_timeout_ms` | `Option<u32>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:73`<br>unit `crates/opnrs-services/tests/relayd.rs:73` |
| `table_interval_secs` | `Option<u32>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:74`<br>unit `crates/opnrs-services/tests/relayd.rs:74` |
| `demote_group` | `Option<String>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:75`<br>unit `crates/opnrs-services/tests/relayd.rs:75` |
| `disabled` | `bool` | e2e | e2e `e2e/tests/03-system.spec.ts:155`<br>unit `crates/opnrs-services/tests/relayd.rs:76` |
| **RelaydRedirectProto (enum)** | | | |
| `Tcp` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:63` |
| `Udp` | `variant` | unit | unit `crates/opnrs-services/tests/relayd.rs:1113` |
| **RelaydRouter** | | | |
| `name` | `String` | unit | unit `crates/opnrs-services/tests/relayd.rs:82` |
| `routes` | `Vec<IpNet>` | e2e | e2e `e2e/tests/01-auth.spec.ts:14`<br>unit `crates/opnrs-services/tests/relayd.rs:83` |
| `gateways` | `Vec<RelaydBackend>` | unit | unit `crates/opnrs-services/tests/relayd.rs:84` |
| `rtable` | `Option<u8>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:20`<br>unit `crates/opnrs-services/tests/relayd.rs:85` |
| `rtlabel` | `Option<String>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:137`<br>unit `crates/opnrs-services/tests/relayd.rs:86` |
| `check` | `RelaydCheck` | e2e | e2e `e2e/tests/04-network-firewall.spec.ts:41`<br>unit `crates/opnrs-services/tests/relayd.rs:87` |
| `mode` | `RelaydMode` | unit | unit `crates/opnrs-services/tests/relayd.rs:88` |
| `mode_key` | `Option<String>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:66`<br>unit `crates/opnrs-services/tests/relayd.rs:89` |
| `table_disabled` | `bool` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:48`<br>unit `crates/opnrs-services/tests/relayd.rs:90` |

### NPPPD

`NPPPD` plugin.

15 parameters: 14 live, 0 e2e, 1 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **NpppdConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/npppd.toml:npppd.enabled<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.enabled<br>unit `crates/opnrs-services/tests/npppd.rs:28` |
| `protocol` | `NpppdProtocol` | live | live scripts/lab/live/configs/npppd.toml:npppd.protocol<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.protocol<br>unit `crates/opnrs-services/tests/npppd.rs:29` |
| `listen` | `Vec<IpAddr>` | live | live scripts/lab/live/configs/npppd.toml:npppd.listen<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.listen<br>unit `crates/opnrs-services/tests/npppd.rs:30` |
| `max_sessions` | `Option<u32>` | live | live scripts/lab/live/configs/npppd.toml:npppd.max_sessions<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.max_sessions<br>e2e `e2e/tests/07-daemons-ui.spec.ts:66`<br>unit `crates/opnrs-services/tests/npppd.rs:31` |
| `pool_start` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/npppd.toml:npppd.pool_start<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.pool_start<br>e2e `e2e/tests/07-daemons-ui.spec.ts:67`<br>unit `crates/opnrs-services/tests/npppd.rs:32` |
| `pool_end` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/npppd.toml:npppd.pool_end<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.pool_end<br>e2e `e2e/tests/07-daemons-ui.spec.ts:68`<br>unit `crates/opnrs-services/tests/npppd.rs:33` |
| `local_address` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/npppd.toml:npppd.local_address<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.local_address<br>e2e `e2e/tests/07-daemons-ui.spec.ts:69`<br>unit `crates/opnrs-services/tests/npppd.rs:34` |
| `dns_servers` | `Vec<IpAddr>` | live | live scripts/lab/live/configs/npppd.toml:npppd.dns_servers<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.dns_servers<br>e2e `e2e/tests/03-system.spec.ts:13`<br>unit `crates/opnrs-services/tests/npppd.rs:35` |
| `pppx_interface` | `String` | live | live scripts/lab/live/configs/npppd.toml:npppd.pppx_interface<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.pppx_interface<br>e2e `e2e/tests/07-daemons-ui.spec.ts:70`<br>unit `crates/opnrs-services/tests/npppd.rs:36` |
| `users` | `Vec<NpppdUser>` | live | live scripts/lab/live/configs/npppd.toml:npppd.users.name<br>live scripts/lab/live/configs/npppd.toml:npppd.users.password<br>unit `crates/opnrs-services/tests/npppd.rs:37` |
| **NpppdProtocol (enum)** | | | |
| `L2tp` | `variant` | live | live scripts/lab/live/configs/npppd.toml:npppd.protocol=l2tp<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.protocol=l2tp<br>unit `crates/opnrs-services/tests/npppd.rs:29` |
| `Pptp` | `variant` | unit | unit `crates/opnrs-services/tests/npppd.rs:97` |
| **NpppdUser** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/npppd.toml:npppd.users.name<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.users.name<br>unit `crates/opnrs-services/tests/npppd.rs:18` |
| `password` | `String` | live | live scripts/lab/live/configs/npppd.toml:npppd.users.password<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.users.password<br>unit `crates/opnrs-services/tests/npppd.rs:19` |
| `framed_ip` | `Option<Ipv4Addr>` | live | live scripts/lab/live/configs/npppd.toml:npppd.users.framed_ip<br>live scripts/lab/live/configs-192.168.100.144/npppd.toml:npppd.users.framed_ip<br>e2e `e2e/tests/07-daemons-ui.spec.ts:77`<br>unit `crates/opnrs-services/tests/npppd.rs:20` |

### NSD

`NSD Authoritative DNS` plugin.

17 parameters: 12 live, 0 e2e, 5 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **NsdConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/nsd.toml:nsd.enabled<br>live scripts/lab/live/configs-192.168.100.144/nsd.toml:nsd.enabled<br>unit `crates/opnrs-services/tests/nsd.rs:43` |
| `listen` | `Vec<IpAddr>` | live | live scripts/lab/live/configs/nsd.toml:nsd.listen<br>live scripts/lab/live/configs-192.168.100.144/nsd.toml:nsd.listen<br>unit `crates/opnrs-services/tests/nsd.rs:44` |
| `port` | `u16` | live | live scripts/lab/live/configs/nsd.toml:nsd.port<br>live scripts/lab/live/configs-192.168.100.144/nsd.toml:nsd.port<br>unit `crates/opnrs-services/tests/nsd.rs:45` |
| `zones` | `Vec<NsdZone>` | live | live scripts/lab/live/configs/nsd.toml:nsd.zones.name<br>live scripts/lab/live/configs/nsd.toml:nsd.zones.default_ttl<br>unit `crates/opnrs-services/tests/nsd.rs:46` |
| **NsdZone** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/nsd.toml:nsd.zones.name<br>live scripts/lab/live/configs-192.168.100.144/nsd.toml:nsd.zones.name<br>unit `crates/opnrs-services/tests/nsd.rs:22` |
| `default_ttl` | `u32` | live | live scripts/lab/live/configs/nsd.toml:nsd.zones.default_ttl<br>live scripts/lab/live/configs-192.168.100.144/nsd.toml:nsd.zones.default_ttl<br>unit `crates/opnrs-services/tests/nsd.rs:23` |
| `records` | `Vec<NsdRecord>` | live | live scripts/lab/live/configs/nsd.toml:nsd.zones.records.name<br>live scripts/lab/live/configs/nsd.toml:nsd.zones.records.record_type<br>unit `crates/opnrs-services/tests/nsd.rs:24` |
| **NsdRecord** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/nsd.toml:nsd.zones.records.name<br>live scripts/lab/live/configs-192.168.100.144/nsd.toml:nsd.zones.records.name<br>unit `crates/opnrs-services/tests/nsd.rs:13` |
| `record_type` | `NsdRecordType` | live | live scripts/lab/live/configs/nsd.toml:nsd.zones.records.record_type<br>live scripts/lab/live/configs-192.168.100.144/nsd.toml:nsd.zones.records.record_type<br>e2e `e2e/tests/05-services-vpn.spec.ts:80`<br>unit `crates/opnrs-services/tests/nsd.rs:28` |
| `value` | `String` | live | live scripts/lab/live/configs/nsd.toml:nsd.zones.records.value<br>live scripts/lab/live/configs-192.168.100.144/nsd.toml:nsd.zones.records.value<br>unit `crates/opnrs-services/tests/nsd.rs:15` |
| `ttl` | `Option<u32>` | unit | unit `crates/opnrs-services/tests/nsd.rs:16` |
| **NsdRecordType (enum)** | | | |
| `A` | `variant` | live | live scripts/lab/live/configs/nsd.toml:nsd.zones.records.record_type=a<br>live scripts/lab/live/configs-192.168.100.144/nsd.toml:nsd.zones.records.record_type=a<br>unit `crates/opnrs-services/tests/nsd.rs:25` |
| `Aaaa` | `variant` | live | live scripts/lab/live/configs/nsd.toml:nsd.zones.records.record_type=aaaa<br>live scripts/lab/live/configs-192.168.100.144/nsd.toml:nsd.zones.records.record_type=aaaa<br>unit `crates/opnrs-services/tests/nsd.rs:32` |
| `Cname` | `variant` | unit | unit `crates/opnrs-services/tests/nsd.rs:33` |
| `Mx` | `variant` | unit | unit `crates/opnrs-services/tests/nsd.rs:34` |
| `Ns` | `variant` | unit | unit `crates/opnrs-services/tests/nsd.rs:35` |
| `Txt` | `variant` | unit | unit `crates/opnrs-services/tests/nsd.rs:36` |

### Inetd

`Inetd` plugin.

18 parameters: 11 live, 0 e2e, 7 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **InetdConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/inetd.toml:inetd.enabled<br>live scripts/lab/live/configs-192.168.100.144/inetd.toml:inetd.enabled<br>unit `crates/opnrs-services/tests/inetd.rs:62` |
| `services` | `Vec<InetdService>` | live | live scripts/lab/live/configs/inetd.toml:inetd.services.service<br>live scripts/lab/live/configs/inetd.toml:inetd.services.bind_address<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:45`<br>unit `crates/opnrs-services/tests/inetd.rs:63` |
| **InetdService** | | | |
| `service` | `String` | live | live scripts/lab/live/configs/inetd.toml:inetd.services.service<br>live scripts/lab/live/configs-192.168.100.144/inetd.toml:inetd.services.service<br>e2e `e2e/tests/07-daemons-ui.spec.ts:18`<br>unit `crates/opnrs-services/tests/inetd.rs:22` |
| `bind_address` | `Option<IpAddr>` | live | live scripts/lab/live/configs/inetd.toml:inetd.services.bind_address<br>live scripts/lab/live/configs-192.168.100.144/inetd.toml:inetd.services.bind_address<br>e2e `e2e/tests/16-spamd.spec.ts:49`<br>unit `crates/opnrs-services/tests/inetd.rs:38` |
| `socket_type` | `InetdSocketType` | live | live scripts/lab/live/configs/inetd.toml:inetd.services.socket_type<br>live scripts/lab/live/configs-192.168.100.144/inetd.toml:inetd.services.socket_type<br>unit `crates/opnrs-services/tests/inetd.rs:24` |
| `protocol` | `InetdProtocol` | live | live scripts/lab/live/configs/inetd.toml:inetd.services.protocol<br>live scripts/lab/live/configs-192.168.100.144/inetd.toml:inetd.services.protocol<br>unit `crates/opnrs-services/tests/inetd.rs:25` |
| `wait` | `bool` | live | live scripts/lab/live/configs/inetd.toml:inetd.services.wait<br>live scripts/lab/live/configs-192.168.100.144/inetd.toml:inetd.services.wait<br>unit `crates/opnrs-services/tests/inetd.rs:26` |
| `max_instances` | `Option<u8>` | unit | unit `crates/opnrs-services/tests/inetd.rs:27` |
| `user` | `String` | live | live scripts/lab/live/configs/inetd.toml:inetd.services.user<br>live scripts/lab/live/configs-192.168.100.144/inetd.toml:inetd.services.user<br>unit `crates/opnrs-services/tests/inetd.rs:28` |
| `internal` | `bool` | live | live scripts/lab/live/configs/inetd.toml:inetd.services.internal<br>live scripts/lab/live/configs-192.168.100.144/inetd.toml:inetd.services.internal<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:218`<br>unit `crates/opnrs-services/tests/inetd.rs:29` |
| `program` | `String` | unit | unit `crates/opnrs-services/tests/inetd.rs:30` |
| `args` | `Vec<String>` | unit | unit `crates/opnrs-services/tests/inetd.rs:31` |
| **InetdSocketType (enum)** | | | |
| `Stream` | `variant` | live | live scripts/lab/live/configs/inetd.toml:inetd.services.socket_type=stream<br>live scripts/lab/live/configs-192.168.100.144/inetd.toml:inetd.services.socket_type=stream<br>unit `crates/opnrs-services/tests/inetd.rs:39` |
| `Dgram` | `variant` | unit | unit `crates/opnrs-services/tests/inetd.rs:53` |
| **InetdProtocol (enum)** | | | |
| `Tcp` | `variant` | live | live scripts/lab/live/configs/inetd.toml:inetd.services.protocol=tcp<br>live scripts/lab/live/configs-192.168.100.144/inetd.toml:inetd.services.protocol=tcp<br>unit `crates/opnrs-services/tests/inetd.rs:19` |
| `Udp` | `variant` | unit | unit `crates/opnrs-services/tests/inetd.rs:19` |
| `Tcp6` | `variant` | unit | unit `crates/opnrs-services/tests/inetd.rs:18` |
| `Udp6` | `variant` | unit | unit `crates/opnrs-services/tests/inetd.rs:18` |

### Ifstated

`Ifstated` plugin.

9 parameters: 8 live, 1 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **IfstatedConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/ifstated.toml:ifstated.enabled<br>live scripts/lab/live/configs-192.168.100.144/ifstated.toml:ifstated.enabled<br>unit `crates/opnrs-services/tests/ifstated.rs:29` |
| `init_state` | `Option<String>` | live | live scripts/lab/live/configs/ifstated.toml:ifstated.init_state<br>live scripts/lab/live/configs-192.168.100.144/ifstated.toml:ifstated.init_state<br>unit `crates/opnrs-services/tests/ifstated.rs:30` |
| `states` | `Vec<IfstatedState>` | live | live scripts/lab/live/configs/ifstated.toml:ifstated.states.name<br>live scripts/lab/live/configs/ifstated.toml:ifstated.states.init_commands<br>unit `crates/opnrs-services/tests/ifstated.rs:31` |
| **IfstatedState** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/ifstated.toml:ifstated.states.name<br>live scripts/lab/live/configs-192.168.100.144/ifstated.toml:ifstated.states.name<br>unit `crates/opnrs-services/tests/ifstated.rs:20` |
| `init_commands` | `Vec<String>` | live | live scripts/lab/live/configs/ifstated.toml:ifstated.states.init_commands<br>live scripts/lab/live/configs-192.168.100.144/ifstated.toml:ifstated.states.init_commands<br>unit `crates/opnrs-services/tests/ifstated.rs:21` |
| `transitions` | `Vec<IfstatedTransition>` | live | live scripts/lab/live/configs/ifstated.toml:ifstated.states.transitions.expression<br>live scripts/lab/live/configs/ifstated.toml:ifstated.states.transitions.set_state<br>unit `crates/opnrs-plugins/tests/extra_plugins.rs:201` |
| **IfstatedTransition** | | | |
| `expression` | `String` | live | live scripts/lab/live/configs/ifstated.toml:ifstated.states.transitions.expression<br>live scripts/lab/live/configs-192.168.100.144/ifstated.toml:ifstated.states.transitions.expression<br>unit `crates/opnrs-services/tests/ifstated.rs:8` |
| `commands` | `Vec<String>` | e2e | e2e `e2e/tests/06-ops-security.spec.ts:10`<br>unit `crates/opnrs-services/tests/ifstated.rs:9` |
| `set_state` | `Option<String>` | live | live scripts/lab/live/configs/ifstated.toml:ifstated.states.transitions.set_state<br>live scripts/lab/live/configs-192.168.100.144/ifstated.toml:ifstated.states.transitions.set_state<br>unit `crates/opnrs-services/tests/ifstated.rs:10` |

### DHCP client / SLAAC

`DHCP/SLAAC Clients` plugin.

18 parameters: 18 live, 0 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **DhcpClientConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.enabled<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.enabled<br>unit `crates/opnrs-services/src/dhcpclient.rs:317` |
| `rapid_commit` | `bool` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.rapid_commit<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.rapid_commit<br>e2e `e2e/tests/08-network-daemons.spec.ts:46`<br>unit `crates/opnrs-services/src/dhcpclient.rs:318` |
| `v4_interfaces` | `Vec<DhcpV4ClientInterface>` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.v4_interfaces.name<br>live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.v4_interfaces.ignore_dns<br>e2e `e2e/tests/08-network-daemons.spec.ts:74`<br>unit `crates/opnrs-services/src/dhcpclient.rs:319` |
| `prefix_delegation` | `Vec<Dhcp6PrefixDelegation>` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.prefix_delegation.upstream_interface<br>live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.prefix_delegation.downstream_interfaces.interface<br>e2e `e2e/tests/08-network-daemons.spec.ts:77`<br>unit `crates/opnrs-services/src/dhcpclient.rs:329` |
| `slaacd` | `bool` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.slaacd<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.slaacd<br>e2e `e2e/tests/08-network-daemons.spec.ts:47`<br>unit `crates/opnrs-services/src/dhcpclient.rs:342` |
| `resolvd` | `bool` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.resolvd<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.resolvd<br>e2e `e2e/tests/08-network-daemons.spec.ts:48`<br>unit `crates/opnrs-services/src/dhcpclient.rs:343` |
| **DhcpV4ClientInterface** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.v4_interfaces.name<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.v4_interfaces.name<br>unit `crates/opnrs-services/src/dhcpclient.rs:320` |
| `ignore_dns` | `bool` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.v4_interfaces.ignore_dns<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.v4_interfaces.ignore_dns<br>e2e `e2e/tests/08-network-daemons.spec.ts:53`<br>unit `crates/opnrs-services/src/dhcpclient.rs:321` |
| `ignore_routes` | `bool` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.v4_interfaces.ignore_routes<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.v4_interfaces.ignore_routes<br>unit `crates/opnrs-services/src/dhcpclient.rs:322` |
| `prefer_ipv6` | `bool` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.v4_interfaces.prefer_ipv6<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.v4_interfaces.prefer_ipv6<br>e2e `e2e/tests/08-network-daemons.spec.ts:54`<br>unit `crates/opnrs-services/src/dhcpclient.rs:323` |
| `send_hostname` | `Option<String>` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.v4_interfaces.send_hostname<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.v4_interfaces.send_hostname<br>e2e `e2e/tests/08-network-daemons.spec.ts:75`<br>unit `crates/opnrs-services/src/dhcpclient.rs:324` |
| `no_hostname` | `bool` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.v4_interfaces.no_hostname<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.v4_interfaces.no_hostname<br>unit `crates/opnrs-services/src/dhcpclient.rs:325` |
| `client_id` | `Option<String>` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.v4_interfaces.client_id<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.v4_interfaces.client_id<br>unit `crates/opnrs-services/src/dhcpclient.rs:326` |
| `vendor_class_id` | `Option<String>` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.v4_interfaces.vendor_class_id<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.v4_interfaces.vendor_class_id<br>e2e `e2e/tests/08-network-daemons.spec.ts:76`<br>unit `crates/opnrs-services/src/dhcpclient.rs:327` |
| **Dhcp6PrefixDelegation** | | | |
| `upstream_interface` | `String` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.prefix_delegation.upstream_interface<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.prefix_delegation.upstream_interface<br>e2e `e2e/tests/08-network-daemons.spec.ts:77`<br>unit `crates/opnrs-services/src/dhcpclient.rs:330` |
| `downstream_interfaces` | `Vec<Dhcp6Downstream>` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.prefix_delegation.downstream_interfaces.interface<br>live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.prefix_delegation.downstream_interfaces.prefix_len<br>e2e `e2e/tests/08-network-daemons.spec.ts:78`<br>unit `crates/opnrs-services/src/dhcpclient.rs:331` |
| **Dhcp6Downstream** | | | |
| `interface` | `String` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.prefix_delegation.downstream_interfaces.interface<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.prefix_delegation.downstream_interfaces.interface<br>unit `crates/opnrs-services/src/dhcpclient.rs:333` |
| `prefix_len` | `u8` | live | live scripts/lab/live/configs/dhcpclient.toml:dhcpclient.prefix_delegation.downstream_interfaces.prefix_len<br>live scripts/lab/live/configs-192.168.100.144/dhcpclient.toml:dhcpclient.prefix_delegation.downstream_interfaces.prefix_len<br>e2e `e2e/tests/08-network-daemons.spec.ts:79`<br>unit `crates/opnrs-services/src/dhcpclient.rs:334` |

### DHCP relay

`DHCP Relay` plugin.

14 parameters: 13 live, 1 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **DhcpRelayConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.enabled<br>live scripts/lab/live/configs-192.168.100.144/dhcrelay.toml:dhcrelay.enabled<br>unit `crates/opnrs-services/src/dhcrelay.rs:257` |
| `ipv4` | `Option<DhcpRelayV4>` | live | live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv4.listen_interface<br>live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv4.servers<br>e2e `e2e/tests/08-network-daemons.spec.ts:113`<br>unit `crates/opnrs-services/src/dhcrelay.rs:258` |
| `ipv6` | `Option<DhcpRelayV6>` | live | live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv6.listen_interface<br>live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv6.destinations<br>e2e `e2e/tests/08-network-daemons.spec.ts:61`<br>unit `crates/opnrs-services/src/dhcrelay.rs:266` |
| **DhcpRelayV4** | | | |
| `listen_interface` | `String` | live | live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv4.listen_interface<br>live scripts/lab/live/configs-192.168.100.144/dhcrelay.toml:dhcrelay.ipv4.listen_interface<br>e2e `e2e/tests/08-network-daemons.spec.ts:115`<br>unit `crates/opnrs-services/src/dhcrelay.rs:259` |
| `servers` | `Vec<IpAddr>` | live | live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv4.servers<br>live scripts/lab/live/configs-192.168.100.144/dhcrelay.toml:dhcrelay.ipv4.servers<br>unit `crates/opnrs-services/src/dhcrelay.rs:260` |
| `add_agent_info` | `bool` | live | live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv4.add_agent_info<br>live scripts/lab/live/configs-192.168.100.144/dhcrelay.toml:dhcrelay.ipv4.add_agent_info<br>e2e `e2e/tests/08-network-daemons.spec.ts:101`<br>unit `crates/opnrs-services/src/dhcrelay.rs:261` |
| `replace_agent_info` | `bool` | live | live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv4.replace_agent_info<br>live scripts/lab/live/configs-192.168.100.144/dhcrelay.toml:dhcrelay.ipv4.replace_agent_info<br>unit `crates/opnrs-services/src/dhcrelay.rs:262` |
| `circuit_id` | `Option<String>` | live | live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv4.circuit_id<br>live scripts/lab/live/configs-192.168.100.144/dhcrelay.toml:dhcrelay.ipv4.circuit_id<br>unit `crates/opnrs-services/src/dhcrelay.rs:263` |
| `remote_id` | `Option<String>` | live | live scripts/lab/multi/configs/dhcrelay_live.toml:dhcrelay.ipv4.remote_id<br>unit `crates/opnrs-services/src/dhcrelay.rs:264` |
| **DhcpRelayV6** | | | |
| `listen_interface` | `String` | live | live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv6.listen_interface<br>live scripts/lab/live/configs-192.168.100.144/dhcrelay.toml:dhcrelay.ipv6.listen_interface<br>e2e `e2e/tests/08-network-daemons.spec.ts:115`<br>unit `crates/opnrs-services/src/dhcrelay.rs:267` |
| `destinations` | `Vec<String>` | live | live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv6.destinations<br>live scripts/lab/live/configs-192.168.100.144/dhcrelay.toml:dhcrelay.ipv6.destinations<br>e2e `e2e/tests/08-network-daemons.spec.ts:116`<br>unit `crates/opnrs-services/src/dhcrelay.rs:268` |
| `lightweight` | `bool` | live | live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv6.lightweight<br>live scripts/lab/live/configs-192.168.100.144/dhcrelay.toml:dhcrelay.ipv6.lightweight<br>unit `crates/opnrs-services/src/dhcrelay.rs:269` |
| `interface_id` | `Option<String>` | e2e | e2e `e2e/tests/05-services-vpn.spec.ts:154`<br>unit `crates/opnrs-services/src/dhcrelay.rs:270` |
| `remote_id` | `Option<String>` | live | live scripts/lab/live/configs/dhcrelay.toml:dhcrelay.ipv6.remote_id<br>live scripts/lab/live/configs-192.168.100.144/dhcrelay.toml:dhcrelay.ipv6.remote_id<br>unit `crates/opnrs-services/src/dhcrelay.rs:271` |

### HTTP server

`HTTP Server` plugin.

12 parameters: 11 live, 0 e2e, 1 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **HttpdConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/httpd.toml:httpd.enabled<br>live scripts/lab/live/configs-192.168.100.144/httpd.toml:httpd.enabled<br>unit `crates/opnrs-services/src/httpd.rs:347` |
| `prefork` | `Option<u8>` | live | live scripts/lab/live/configs/httpd.toml:httpd.prefork<br>live scripts/lab/live/configs-192.168.100.144/httpd.toml:httpd.prefork<br>e2e `e2e/tests/15-relayd-full.spec.ts:185`<br>unit `crates/opnrs-services/src/httpd.rs:348` |
| `servers` | `Vec<HttpdServer>` | live | live scripts/lab/live/configs/httpd.toml:httpd.servers.name<br>live scripts/lab/live/configs/httpd.toml:httpd.servers.listen_address<br>unit `crates/opnrs-services/src/httpd.rs:349` |
| **HttpdServer** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/httpd.toml:httpd.servers.name<br>live scripts/lab/live/configs-192.168.100.144/httpd.toml:httpd.servers.name<br>unit `crates/opnrs-services/src/httpd.rs:350` |
| `listen_address` | `String` | live | live scripts/lab/live/configs/httpd.toml:httpd.servers.listen_address<br>live scripts/lab/live/configs-192.168.100.144/httpd.toml:httpd.servers.listen_address<br>unit `crates/opnrs-services/src/httpd.rs:351` |
| `listen_port` | `u16` | live | live scripts/lab/live/configs/httpd.toml:httpd.servers.listen_port<br>live scripts/lab/live/configs-192.168.100.144/httpd.toml:httpd.servers.listen_port<br>unit `crates/opnrs-services/src/httpd.rs:352` |
| `root` | `String` | live | live scripts/lab/live/configs/httpd.toml:httpd.servers.root<br>live scripts/lab/live/configs-192.168.100.144/httpd.toml:httpd.servers.root<br>unit `crates/opnrs-services/src/httpd.rs:353` |
| `index_content` | `String` | live | live scripts/lab/live/configs/httpd.toml:httpd.servers.index_content<br>live scripts/lab/live/configs-192.168.100.144/httpd.toml:httpd.servers.index_content<br>unit `crates/opnrs-services/src/httpd.rs:354` |
| `locations` | `Vec<HttpdLocation>` | live | live scripts/lab/live/configs/httpd.toml:httpd.servers.locations.path<br>live scripts/lab/live/configs/httpd.toml:httpd.servers.locations.redirect<br>e2e `e2e/tests/08-network-daemons.spec.ts:164`<br>unit `crates/opnrs-services/src/httpd.rs:355` |
| **HttpdLocation** | | | |
| `path` | `String` | live | live scripts/lab/live/configs/httpd.toml:httpd.servers.locations.path<br>live scripts/lab/live/configs-192.168.100.144/httpd.toml:httpd.servers.locations.path<br>unit `crates/opnrs-services/src/httpd.rs:356` |
| `root` | `Option<String>` | unit | unit `crates/opnrs-services/src/httpd.rs:357` |
| `redirect` | `Option<String>` | live | live scripts/lab/live/configs/httpd.toml:httpd.servers.locations.redirect<br>live scripts/lab/live/configs-192.168.100.144/httpd.toml:httpd.servers.locations.redirect<br>unit `crates/opnrs-services/src/httpd.rs:358` |

### Unwind

`Unwind Resolver` plugin.

19 parameters: 12 live, 0 e2e, 2 unit, 5 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **UnwindConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/unwind.toml:unwind.enabled<br>live scripts/lab/live/configs-192.168.100.144/unwind.toml:unwind.enabled<br>unit `crates/opnrs-services/src/unwind.rs:295` |
| `forwarders` | `Vec<UnwindForwarder>` | live | live scripts/lab/live/configs/unwind.toml:unwind.forwarders.address<br>live scripts/lab/live/configs/unwind.toml:unwind.forwarders.port<br>unit `crates/opnrs-services/src/unwind.rs:296` |
| `blocklist` | `Vec<String>` | live | live scripts/lab/live/configs/unwind.toml:unwind.blocklist<br>live scripts/lab/live/configs-192.168.100.144/unwind.toml:unwind.blocklist<br>e2e `e2e/tests/12-native-services.spec.ts:186`<br>unit `crates/opnrs-services/src/unwind.rs:302` |
| `log_blocked` | `bool` | live | live scripts/lab/live/configs/unwind.toml:unwind.log_blocked<br>live scripts/lab/live/configs-192.168.100.144/unwind.toml:unwind.log_blocked<br>e2e `e2e/tests/08-network-daemons.spec.ts:179`<br>unit `crates/opnrs-services/src/unwind.rs:303` |
| `force` | `Vec<UnwindForce>` | live | live scripts/lab/live/configs/unwind.toml:unwind.force.resolver<br>live scripts/lab/live/configs/unwind.toml:unwind.force.domains<br>e2e `e2e/tests/08-network-daemons.spec.ts:190`<br>unit `crates/opnrs-services/src/unwind.rs:304` |
| **UnwindForwarder** | | | |
| `address` | `IpAddr` | live | live scripts/lab/live/configs/unwind.toml:unwind.forwarders.address<br>live scripts/lab/live/configs-192.168.100.144/unwind.toml:unwind.forwarders.address<br>unit `crates/opnrs-services/src/unwind.rs:297` |
| `port` | `Option<u16>` | live | live scripts/lab/live/configs/unwind.toml:unwind.forwarders.port<br>live scripts/lab/live/configs-192.168.100.144/unwind.toml:unwind.forwarders.port<br>unit `crates/opnrs-services/src/unwind.rs:298` |
| `tls` | `bool` | live | live scripts/lab/live/configs/unwind.toml:unwind.forwarders.tls<br>live scripts/lab/live/configs-192.168.100.144/unwind.toml:unwind.forwarders.tls<br>e2e `e2e/tests/08-network-daemons.spec.ts:202`<br>unit `crates/opnrs-services/src/unwind.rs:299` |
| `auth_name` | `Option<String>` | unit | unit `crates/opnrs-services/src/unwind.rs:300` |
| **UnwindForce** | | | |
| `resolver` | `UnwindResolverType` | live | live scripts/lab/live/configs/unwind.toml:unwind.force.resolver<br>live scripts/lab/live/configs-192.168.100.144/unwind.toml:unwind.force.resolver<br>e2e `e2e/tests/08-network-daemons.spec.ts:128`<br>unit `crates/opnrs-services/src/unwind.rs:305` |
| `domains` | `Vec<String>` | live | live scripts/lab/live/configs/unwind.toml:unwind.force.domains<br>live scripts/lab/live/configs-192.168.100.144/unwind.toml:unwind.force.domains<br>e2e `e2e/tests/12-native-services.spec.ts:41`<br>unit `crates/opnrs-services/src/unwind.rs:306` |
| `accept_bogus` | `bool` | live | live scripts/lab/live/configs/unwind.toml:unwind.force.accept_bogus<br>live scripts/lab/live/configs-192.168.100.144/unwind.toml:unwind.force.accept_bogus<br>e2e `e2e/tests/08-network-daemons.spec.ts:189`<br>unit `crates/opnrs-services/src/unwind.rs:307` |
| **UnwindResolverType (enum)** | | | |
| `Dot` | `variant` | unit | unit `crates/opnrs-services/src/unwind.rs:317` |
| `OdotForwarder` | `variant` | none | none |
| `Forwarder` | `variant` | live | live scripts/lab/live/configs/unwind.toml:unwind.force.resolver=forwarder<br>live scripts/lab/live/configs-192.168.100.144/unwind.toml:unwind.force.resolver=forwarder<br>unit `crates/opnrs-services/src/unwind.rs:305` |
| `Recursor` | `variant` | none | none |
| `OdotAutoconf` | `variant` | none | none |
| `Autoconf` | `variant` | none | none |
| `Stub` | `variant` | none | none |

### SNMP

`SNMP Agent` plugin.

33 parameters: 24 live, 0 e2e, 2 unit, 7 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **SnmpdConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.enabled<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.enabled<br>unit `crates/opnrs-services/src/snmpd.rs:512` |
| `listen_address` | `IpAddr` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.listen_address<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.listen_address<br>unit `crates/opnrs-services/src/snmpd.rs:513` |
| `listen_port` | `u16` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.listen_port<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.listen_port<br>unit `crates/opnrs-services/src/snmpd.rs:514` |
| `read_only_community` | `Option<String>` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.read_only_community<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.read_only_community<br>e2e `e2e/tests/08-network-daemons.spec.ts:269`<br>unit `crates/opnrs-services/src/snmpd.rs:515` |
| `seclevel` | `SnmpSecLevel` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.seclevel<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.seclevel<br>unit `crates/opnrs-services/src/snmpd.rs:516` |
| `system_contact` | `Option<String>` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.system_contact<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.system_contact<br>unit `crates/opnrs-services/src/snmpd.rs:517` |
| `system_location` | `Option<String>` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.system_location<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.system_location<br>unit `crates/opnrs-services/src/snmpd.rs:518` |
| `system_name` | `Option<String>` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.system_name<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.system_name<br>unit `crates/opnrs-services/src/snmpd.rs:519` |
| `users` | `Vec<SnmpUser>` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.users.name<br>live scripts/lab/live/configs/snmpd.toml:snmpd.users.auth_key<br>unit `crates/opnrs-services/src/snmpd.rs:520` |
| `oids` | `Vec<SnmpOid>` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.oids.oid<br>live scripts/lab/live/configs/snmpd.toml:snmpd.oids.name<br>e2e `e2e/tests/08-network-daemons.spec.ts:286`<br>unit `crates/opnrs-services/src/snmpd.rs:527` |
| **SnmpSecLevel (enum)** | | | |
| `None` | `variant` | unit | unit `crates/opnrs-services/src/snmpd.rs:587` |
| `Auth` | `variant` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.seclevel=auth<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.seclevel=auth<br>unit `crates/opnrs-services/src/snmpd.rs:516` |
| `Enc` | `variant` | unit | unit `crates/opnrs-services/src/snmpd.rs:615` |
| **SnmpUser** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.users.name<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.users.name<br>unit `crates/opnrs-services/src/snmpd.rs:521` |
| `auth_key` | `Option<String>` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.users.auth_key<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.users.auth_key<br>e2e `e2e/tests/08-network-daemons.spec.ts:270`<br>unit `crates/opnrs-services/src/snmpd.rs:522` |
| `auth_protocol` | `SnmpAuthProtocol` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.users.auth_protocol<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.users.auth_protocol<br>unit `crates/opnrs-services/src/snmpd.rs:523` |
| `enc_key` | `Option<String>` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.users.enc_key<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.users.enc_key<br>e2e `e2e/tests/08-network-daemons.spec.ts:271`<br>unit `crates/opnrs-services/src/snmpd.rs:524` |
| `enc_cipher` | `SnmpEncCipher` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.users.enc_cipher<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.users.enc_cipher<br>unit `crates/opnrs-services/src/snmpd.rs:525` |
| **SnmpAuthProtocol (enum)** | | | |
| `Md5` | `variant` | none | none |
| `Sha1` | `variant` | none | none |
| `Sha224` | `variant` | none | none |
| `Sha256` | `variant` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.users.auth_protocol=sha256<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.users.auth_protocol=sha256<br>unit `crates/opnrs-services/src/snmpd.rs:523` |
| `Sha384` | `variant` | none | none |
| `Sha512` | `variant` | none | none |
| **SnmpEncCipher (enum)** | | | |
| `Des` | `variant` | none | none |
| `Aes` | `variant` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.users.enc_cipher=aes<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.users.enc_cipher=aes<br>unit `crates/opnrs-services/src/snmpd.rs:525` |
| **SnmpOid** | | | |
| `oid` | `String` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.oids.oid<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.oids.oid<br>unit `crates/opnrs-services/src/snmpd.rs:528` |
| `name` | `String` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.oids.name<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.oids.name<br>unit `crates/opnrs-services/src/snmpd.rs:529` |
| `read_write` | `bool` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.oids.read_write<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.oids.read_write<br>unit `crates/opnrs-services/src/snmpd.rs:530` |
| `value_type` | `SnmpOidType` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.oids.value_type<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.oids.value_type<br>unit `crates/opnrs-services/src/snmpd.rs:531` |
| `value` | `String` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.oids.value<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.oids.value<br>unit `crates/opnrs-services/src/snmpd.rs:532` |
| **SnmpOidType (enum)** | | | |
| `String` | `variant` | live | live scripts/lab/live/configs/snmpd.toml:snmpd.oids.value_type=string<br>live scripts/lab/live/configs-192.168.100.144/snmpd.toml:snmpd.oids.value_type=string<br>unit `crates/opnrs-services/src/snmpd.rs:531` |
| `Integer` | `variant` | none | none |

### LLDP

`LLDP` plugin.

1 parameters: 1 live, 0 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **LldpdConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/lldpd.toml:lldpd.enabled<br>live scripts/lab/live/configs-192.168.100.144/lldpd.toml:lldpd.enabled |

### SMTP

`SMTP Server` plugin.

9 parameters: 5 live, 2 e2e, 2 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **SmtpdConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/smtpd.toml:smtpd.enabled<br>live scripts/lab/live/configs-192.168.100.144/smtpd.toml:smtpd.enabled<br>unit `crates/opnrs-services/src/smtpd.rs:178` |
| `listen_address` | `IpAddr` | live | live scripts/lab/live/configs/smtpd.toml:smtpd.listen_address<br>live scripts/lab/live/configs-192.168.100.144/smtpd.toml:smtpd.listen_address<br>unit `crates/opnrs-services/src/smtpd.rs:179` |
| `listen_port` | `u16` | live | live scripts/lab/live/configs/smtpd.toml:smtpd.listen_port<br>live scripts/lab/live/configs-192.168.100.144/smtpd.toml:smtpd.listen_port<br>unit `crates/opnrs-services/src/smtpd.rs:180` |
| `hostname` | `Option<String>` | live | live scripts/lab/live/configs/smtpd.toml:smtpd.hostname<br>live scripts/lab/live/configs-192.168.100.144/smtpd.toml:smtpd.hostname<br>unit `crates/opnrs-services/src/smtpd.rs:181` |
| `local_delivery` | `bool` | live | live scripts/lab/live/configs/smtpd.toml:smtpd.local_delivery<br>live scripts/lab/live/configs-192.168.100.144/smtpd.toml:smtpd.local_delivery<br>e2e `e2e/tests/08-network-daemons.spec.ts:305`<br>unit `crates/opnrs-services/src/smtpd.rs:182` |
| `relay` | `Option<SmtpdRelay>` | e2e | e2e `e2e/tests/08-network-daemons.spec.ts:40`<br>unit `crates/opnrs-services/src/smtpd.rs:183` |
| **SmtpdRelay** | | | |
| `host` | `String` | unit | unit `crates/opnrs-services/src/smtpd.rs:184` |
| `port` | `u16` | unit | unit `crates/opnrs-services/src/smtpd.rs:185` |
| `tls` | `bool` | e2e | e2e `e2e/tests/08-network-daemons.spec.ts:202`<br>unit `crates/opnrs-services/src/smtpd.rs:186` |

### FTP/TFTP proxies

`FTP/TFTP Proxies` plugin (ftp-proxy, tftp-proxy).

18 parameters: 16 live, 0 e2e, 2 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **ProxiesConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/proxies.toml:proxies.enabled<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.enabled<br>unit `crates/opnrs-services/src/proxies.rs:332` |
| `ftp` | `Option<FtpProxyConfig>` | live | live scripts/lab/live/configs/proxies.toml:proxies.ftp.interface<br>live scripts/lab/live/configs/proxies.toml:proxies.ftp.listen_address<br>e2e `e2e/tests/08-network-daemons.spec.ts:349`<br>unit `crates/opnrs-services/src/proxies.rs:333` |
| `tftp` | `Option<TftpProxyConfig>` | live | live scripts/lab/live/configs/proxies.toml:proxies.tftp.interface<br>live scripts/lab/live/configs/proxies.toml:proxies.tftp.listen_address<br>e2e `e2e/tests/08-network-daemons.spec.ts:352`<br>unit `crates/opnrs-services/src/proxies.rs:344` |
| **FtpProxyConfig** | | | |
| `interface` | `String` | live | live scripts/lab/live/configs/proxies.toml:proxies.ftp.interface<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.ftp.interface<br>unit `crates/opnrs-services/src/proxies.rs:334` |
| `listen_address` | `IpAddr` | live | live scripts/lab/live/configs/proxies.toml:proxies.ftp.listen_address<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.ftp.listen_address<br>unit `crates/opnrs-services/src/proxies.rs:335` |
| `listen_port` | `u16` | live | live scripts/lab/live/configs/proxies.toml:proxies.ftp.listen_port<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.ftp.listen_port<br>unit `crates/opnrs-services/src/proxies.rs:336` |
| `source_address` | `Option<IpAddr>` | unit | unit `crates/opnrs-services/src/proxies.rs:337` |
| `ipv6` | `bool` | live | live scripts/lab/live/configs/proxies.toml:proxies.ftp.ipv6<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.ftp.ipv6<br>e2e `e2e/tests/08-network-daemons.spec.ts:61`<br>unit `crates/opnrs-services/src/proxies.rs:338` |
| `anonymous_only` | `bool` | live | live scripts/lab/live/configs/proxies.toml:proxies.ftp.anonymous_only<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.ftp.anonymous_only<br>e2e `e2e/tests/08-network-daemons.spec.ts:351`<br>unit `crates/opnrs-services/src/proxies.rs:339` |
| `max_sessions` | `Option<u32>` | live | live scripts/lab/live/configs/proxies.toml:proxies.ftp.max_sessions<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.ftp.max_sessions<br>e2e `e2e/tests/07-daemons-ui.spec.ts:66`<br>unit `crates/opnrs-services/src/proxies.rs:340` |
| `timeout` | `Option<u32>` | unit | unit `crates/opnrs-services/src/proxies.rs:341` |
| `tag` | `Option<String>` | live | live scripts/lab/live/configs/proxies.toml:proxies.ftp.tag<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.ftp.tag<br>unit `crates/opnrs-services/src/proxies.rs:342` |
| **TftpProxyConfig** | | | |
| `interface` | `String` | live | live scripts/lab/live/configs/proxies.toml:proxies.tftp.interface<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.tftp.interface<br>unit `crates/opnrs-services/src/proxies.rs:345` |
| `listen_address` | `IpAddr` | live | live scripts/lab/live/configs/proxies.toml:proxies.tftp.listen_address<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.tftp.listen_address<br>unit `crates/opnrs-services/src/proxies.rs:346` |
| `listen_port` | `u16` | live | live scripts/lab/live/configs/proxies.toml:proxies.tftp.listen_port<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.tftp.listen_port<br>unit `crates/opnrs-services/src/proxies.rs:347` |
| `ipv6` | `bool` | live | live scripts/lab/live/configs/proxies.toml:proxies.tftp.ipv6<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.tftp.ipv6<br>e2e `e2e/tests/08-network-daemons.spec.ts:61`<br>unit `crates/opnrs-services/src/proxies.rs:348` |
| `transwait` | `u32` | live | live scripts/lab/live/configs/proxies.toml:proxies.tftp.transwait<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.tftp.transwait<br>e2e `e2e/tests/08-network-daemons.spec.ts:353`<br>unit `crates/opnrs-services/src/proxies.rs:349` |
| `verbose` | `bool` | live | live scripts/lab/live/configs/proxies.toml:proxies.tftp.verbose<br>live scripts/lab/live/configs-192.168.100.144/proxies.toml:proxies.tftp.verbose<br>e2e `e2e/tests/08-network-daemons.spec.ts:354`<br>unit `crates/opnrs-services/src/proxies.rs:350` |

### HA (CARP/pfsync/config sync)

`High Availability` plugin.

29 parameters: 26 live, 2 e2e, 1 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **HaConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/ha.toml:ha.enabled<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.enabled<br>unit `crates/opnrs-services/tests/ha.rs:42` |
| `pfsync` | `PfsyncConfig` | live | live scripts/lab/live/configs/ha.toml:ha.pfsync.enabled<br>live scripts/lab/live/configs/ha.toml:ha.pfsync.device<br>e2e `e2e/tests/20-network-extended.spec.ts:34`<br>unit `crates/opnrs-services/tests/ha.rs:43` |
| `config_sync` | `HaConfigSync` | live | live scripts/lab/live/configs/ha.toml:ha.config_sync.enabled<br>live scripts/lab/live/configs/ha.toml:ha.config_sync.peer_url<br>unit `crates/opnrs-services/tests/ha.rs:52` |
| `carp` | `Vec<CarpInterface>` | live | live scripts/lab/live/configs/ha.toml:ha.carp.id<br>live scripts/lab/live/configs/ha.toml:ha.carp.device<br>e2e `e2e/tests/11-native-network-firewall.spec.ts:119`<br>unit `crates/opnrs-services/tests/ha.rs:60` |
| `preempt` | `bool` | live | live scripts/lab/live/configs/ha.toml:ha.preempt<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.preempt<br>unit `crates/opnrs-services/tests/ha.rs:61` |
| **PfsyncConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/ha.toml:ha.pfsync.enabled<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.pfsync.enabled<br>unit `crates/opnrs-services/tests/ha.rs:44` |
| `device` | `String` | live | live scripts/lab/live/configs/ha.toml:ha.pfsync.device<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.pfsync.device<br>unit `crates/opnrs-services/tests/ha.rs:45` |
| `syncdev` | `Option<String>` | live | live scripts/lab/live/configs/ha.toml:ha.pfsync.syncdev<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.pfsync.syncdev<br>e2e `e2e/tests/20-network-extended.spec.ts:218`<br>unit `crates/opnrs-services/tests/ha.rs:46` |
| `syncpeer` | `Option<IpAddr>` | e2e | e2e `e2e/tests/20-network-extended.spec.ts:227`<br>unit `crates/opnrs-services/tests/ha.rs:47` |
| `defer` | `bool` | live | live scripts/lab/live/configs/ha.toml:ha.pfsync.defer<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.pfsync.defer<br>e2e `e2e/tests/20-network-extended.spec.ts:229`<br>unit `crates/opnrs-services/tests/ha.rs:48` |
| `maxupd` | `Option<u8>` | e2e | e2e `e2e/tests/20-network-extended.spec.ts:219`<br>unit `crates/opnrs-services/tests/ha.rs:49` |
| `description` | `String` | live | live scripts/lab/live/configs/ha.toml:ha.pfsync.description<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.pfsync.description<br>unit `crates/opnrs-services/tests/ha.rs:50` |
| **HaConfigSync** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/ha.toml:ha.config_sync.enabled<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.config_sync.enabled<br>unit `crates/opnrs-services/tests/ha.rs:53` |
| `peer_url` | `String` | live | live scripts/lab/live/configs/ha.toml:ha.config_sync.peer_url<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.config_sync.peer_url<br>unit `crates/opnrs-services/tests/ha.rs:54` |
| `peer_token` | `Option<String>` | unit | unit `crates/opnrs-services/tests/ha.rs:55` |
| `auto_push` | `bool` | live | live scripts/lab/live/configs/ha.toml:ha.config_sync.auto_push<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.config_sync.auto_push<br>unit `crates/opnrs-services/tests/ha.rs:56` |
| `verify_tls` | `bool` | live | live scripts/lab/live/configs/ha.toml:ha.config_sync.verify_tls<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.config_sync.verify_tls<br>unit `crates/opnrs-services/tests/ha.rs:57` |
| `timeout_secs` | `u32` | live | live scripts/lab/live/configs/ha.toml:ha.config_sync.timeout_secs<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.config_sync.timeout_secs<br>unit `crates/opnrs-services/tests/ha.rs:58` |
| **CarpInterface** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/ha.toml:ha.carp.id<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.carp.id<br>unit `crates/opnrs-services/tests/ha.rs:20` |
| `device` | `String` | live | live scripts/lab/live/configs/ha.toml:ha.carp.device<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.carp.device<br>unit `crates/opnrs-services/tests/ha.rs:21` |
| `parent` | `String` | live | live scripts/lab/live/configs/ha.toml:ha.carp.parent<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.carp.parent<br>e2e `e2e/tests/04-network-firewall.spec.ts:85`<br>unit `crates/opnrs-services/tests/ha.rs:22` |
| `address` | `IpAddr` | live | live scripts/lab/live/configs/ha.toml:ha.carp.address<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.carp.address<br>unit `crates/opnrs-services/tests/ha.rs:23` |
| `prefix_len` | `u8` | live | live scripts/lab/live/configs/ha.toml:ha.carp.prefix_len<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.carp.prefix_len<br>e2e `e2e/tests/08-network-daemons.spec.ts:79`<br>unit `crates/opnrs-config/tests/native_parity.rs:91` |
| `vhid` | `u8` | live | live scripts/lab/live/configs/ha.toml:ha.carp.vhid<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.carp.vhid<br>unit `crates/opnrs-config/tests/native_parity.rs:92` |
| `advbase` | `u8` | live | live scripts/lab/live/configs/ha.toml:ha.carp.advbase<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.carp.advbase<br>unit `crates/opnrs-services/tests/ha.rs:26` |
| `advskew` | `u8` | live | live scripts/lab/live/configs/ha.toml:ha.carp.advskew<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.carp.advskew<br>unit `crates/opnrs-services/tests/ha.rs:27` |
| `pass` | `Option<String>` | live | live scripts/lab/live/configs/ha.toml:ha.carp.pass<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.carp.pass<br>e2e `e2e/tests/04-network-firewall.spec.ts:21`<br>unit `crates/opnrs-services/tests/ha.rs:28` |
| `description` | `String` | live | live scripts/lab/live/configs/ha.toml:ha.carp.description<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.carp.description<br>unit `crates/opnrs-services/tests/ha.rs:29` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/ha.toml:ha.carp.enabled<br>live scripts/lab/live/configs-192.168.100.144/ha.toml:ha.carp.enabled<br>unit `crates/opnrs-services/tests/ha.rs:30` |

### ACME

`ACME Certificates` plugin.

21 parameters: 18 live, 0 e2e, 3 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **AcmeConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/acme.toml:acme.enabled<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.enabled<br>unit `crates/opnrs-services/tests/acme.rs:37` |
| `challenge_dir` | `Option<String>` | live | live scripts/lab/live/configs/acme.toml:acme.challenge_dir<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.challenge_dir<br>unit `crates/opnrs-services/tests/acme.rs:38` |
| `authorities` | `Vec<AcmeAuthority>` | live | live scripts/lab/live/configs/acme.toml:acme.authorities.id<br>live scripts/lab/live/configs/acme.toml:acme.authorities.name<br>e2e `e2e/tests/12-native-services.spec.ts:40`<br>unit `crates/opnrs-services/tests/acme.rs:39` |
| `domains` | `Vec<AcmeDomain>` | live | live scripts/lab/live/configs/acme.toml:acme.domains.id<br>live scripts/lab/live/configs/acme.toml:acme.domains.handle<br>e2e `e2e/tests/12-native-services.spec.ts:41`<br>unit `crates/opnrs-services/tests/acme.rs:40` |
| **AcmeAuthority** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/acme.toml:acme.authorities.id<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.authorities.id<br>unit `crates/opnrs-services/tests/acme.rs:10` |
| `name` | `String` | live | live scripts/lab/live/configs/acme.toml:acme.authorities.name<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.authorities.name<br>unit `crates/opnrs-services/tests/acme.rs:11` |
| `api_url` | `String` | live | live scripts/lab/live/configs/acme.toml:acme.authorities.api_url<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.authorities.api_url<br>unit `crates/opnrs-services/tests/acme.rs:12` |
| `account_key_path` | `String` | live | live scripts/lab/live/configs/acme.toml:acme.authorities.account_key_path<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.authorities.account_key_path<br>unit `crates/opnrs-services/tests/acme.rs:13` |
| `contact` | `Vec<String>` | live | live scripts/lab/live/configs/acme.toml:acme.authorities.contact<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.authorities.contact<br>unit `crates/opnrs-services/tests/acme.rs:14` |
| **AcmeDomain** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/acme.toml:acme.domains.id<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.domains.id<br>unit `crates/opnrs-services/tests/acme.rs:20` |
| `handle` | `String` | live | live scripts/lab/live/configs/acme.toml:acme.domains.handle<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.domains.handle<br>e2e `e2e/tests/12-native-services.spec.ts:41`<br>unit `crates/opnrs-services/tests/acme.rs:21` |
| `domain` | `Option<String>` | live | live scripts/lab/live/configs/acme.toml:acme.domains.domain<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.domains.domain<br>unit `crates/opnrs-services/tests/acme.rs:22` |
| `alternative_names` | `Vec<String>` | unit | unit `crates/opnrs-services/tests/acme.rs:23` |
| `domain_key_path` | `String` | live | live scripts/lab/live/configs/acme.toml:acme.domains.domain_key_path<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.domains.domain_key_path<br>unit `crates/opnrs-services/tests/acme.rs:24` |
| `certificate_path` | `String` | live | live scripts/lab/live/configs/acme.toml:acme.domains.certificate_path<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.domains.certificate_path<br>unit `crates/opnrs-services/tests/acme.rs:25` |
| `full_chain_path` | `String` | live | live scripts/lab/live/configs/acme.toml:acme.domains.full_chain_path<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.domains.full_chain_path<br>unit `crates/opnrs-services/tests/acme.rs:26` |
| `challenge_dir` | `Option<String>` | unit | unit `crates/opnrs-services/tests/acme.rs:27` |
| `profile` | `Option<String>` | unit | unit `crates/opnrs-services/tests/acme.rs:28` |
| `authority` | `Option<String>` | live | live scripts/lab/live/configs/acme.toml:acme.domains.authority<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.domains.authority<br>e2e `e2e/tests/12-native-services.spec.ts:25`<br>unit `crates/opnrs-services/tests/acme.rs:29` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/acme.toml:acme.domains.enabled<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.domains.enabled<br>unit `crates/opnrs-services/tests/acme.rs:30` |
| `description` | `String` | live | live scripts/lab/live/configs/acme.toml:acme.domains.description<br>live scripts/lab/live/configs-192.168.100.144/acme.toml:acme.domains.description<br>unit `crates/opnrs-services/tests/acme.rs:31` |

### Dynamic DNS

`Dynamic DNS` plugin.

15 parameters: 9 live, 0 e2e, 6 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **DdnsConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/ddns_http.toml:ddns.enabled<br>live scripts/lab/live/configs-192.168.100.144/ddns_http.toml:ddns.enabled<br>unit `crates/opnrs-services/tests/ddns.rs:24` |
| `update_interval_secs` | `u32` | live | live scripts/lab/live/configs/ddns_http.toml:ddns.update_interval_secs<br>live scripts/lab/live/configs-192.168.100.144/ddns_http.toml:ddns.update_interval_secs<br>unit `crates/opnrs-services/tests/ddns.rs:25` |
| `services` | `Vec<DdnsService>` | live | live scripts/lab/live/configs/ddns_http.toml:ddns.services.id<br>live scripts/lab/live/configs/ddns_http.toml:ddns.services.name<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:45`<br>unit `crates/opnrs-services/tests/ddns.rs:26` |
| **DdnsService** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/ddns_http.toml:ddns.services.id<br>live scripts/lab/live/configs-192.168.100.144/ddns_http.toml:ddns.services.id<br>unit `crates/opnrs-services/tests/ddns.rs:14` |
| `name` | `String` | live | live scripts/lab/live/configs/ddns_http.toml:ddns.services.name<br>live scripts/lab/live/configs-192.168.100.144/ddns_http.toml:ddns.services.name<br>unit `crates/opnrs-services/tests/ddns.rs:15` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/ddns_http.toml:ddns.services.enabled<br>live scripts/lab/live/configs-192.168.100.144/ddns_http.toml:ddns.services.enabled<br>unit `crates/opnrs-services/tests/ddns.rs:16` |
| `description` | `String` | live | live scripts/lab/live/configs/ddns_http.toml:ddns.services.description<br>live scripts/lab/live/configs-192.168.100.144/ddns_http.toml:ddns.services.description<br>unit `crates/opnrs-services/tests/ddns.rs:17` |
| `provider` | `DdnsProvider` | live | live scripts/lab/live/configs/ddns_http.toml:ddns.services.provider.type<br>live scripts/lab/live/configs/ddns_http.toml:ddns.services.provider.update_url<br>unit `crates/opnrs-web/src/ddns_runtime.rs:340` |
| **DdnsProvider (enum)** | | | |
| `DynDns2` | `{ server: String, hostname: String, username: String, password: String, }` | unit | unit `crates/opnrs-services/tests/ddns.rs:30` |
| `Http` | `{ update_url: String, #[serde(default)] method: HttpMethod, #[serde(default)] username: Option<String>, #[serde(default)] password: Option<String>, }` | live | live scripts/lab/live/configs/ddns_http.toml:ddns.services.provider.type=http<br>live scripts/lab/live/configs-192.168.100.144/ddns_http.toml:ddns.services.provider.type=http<br>unit `crates/opnrs-services/tests/ddns.rs:40` |
| `Rfc2136` | `{ server: IpAddr, #[serde(default = "default_dns_port")] port: u16, zone: String, record: String, #[serde(default = "default_ttl")] ttl: u32, key_name: String, key_secret: String, #[serde(default)] key_algorithm: TsigAlgorithm, }` | unit | unit `crates/opnrs-services/tests/ddns.rs:50` |
| **HttpMethod (enum)** | | | |
| `Get` | `variant` | unit | unit `crates/opnrs-services/tests/ddns.rs:83` |
| `Post` | `variant` | unit | unit `crates/opnrs-services/tests/ddns.rs:42` |
| **TsigAlgorithm (enum)** | | | |
| `HmacSha256` | `variant` | unit | unit `crates/opnrs-services/tests/ddns.rs:58` |
| `HmacSha512` | `variant` | unit | unit `crates/opnrs-services/tests/ddns.rs:218` |

### Captive portal

`Captive Portal` plugin.

66 parameters: 42 live, 4 e2e, 20 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **CaptivePortalConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/captiveportal.toml:captiveportal.enabled<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.enabled<br>unit `crates/opnrs-services/tests/captiveportal.rs:26` |
| `interfaces` | `Vec<String>` | live | live scripts/lab/live/configs/captiveportal.toml:captiveportal.interfaces<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.interfaces<br>unit `crates/opnrs-services/tests/captiveportal.rs:27` |
| `portal_port` | `u16` | live | live scripts/lab/live/configs/captiveportal.toml:captiveportal.portal_port<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.portal_port<br>unit `crates/opnrs-services/tests/captiveportal.rs:28` |
| `redirect_url` | `Option<String>` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:29` |
| `auth_mode` | `PortalAuthMode` | live | live scripts/lab/live/configs/captiveportal.toml:captiveportal.auth_mode<br>live scripts/lab/live/configs/parity_captiveportal_advanced.toml:captiveportal.auth_mode<br>unit `crates/opnrs-services/tests/captiveportal.rs:30` |
| `password_hash` | `Option<String>` | e2e | e2e `e2e/tests/03-system.spec.ts:189`<br>unit `crates/opnrs-services/tests/captiveportal.rs:31` |
| `title` | `String` | live | live scripts/lab/live/configs/captiveportal.toml:captiveportal.title<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.title<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:159`<br>unit `crates/opnrs-services/tests/captiveportal.rs:32` |
| `welcome_text` | `String` | live | live scripts/lab/live/configs/captiveportal.toml:captiveportal.welcome_text<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.welcome_text<br>unit `crates/opnrs-services/tests/captiveportal.rs:33` |
| `session_timeout_secs` | `u32` | live | live scripts/lab/live/configs/captiveportal.toml:captiveportal.session_timeout_secs<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.session_timeout_secs<br>e2e `e2e/tests/15-relayd-full.spec.ts:71`<br>unit `crates/opnrs-services/tests/captiveportal.rs:34` |
| `idle_timeout_secs` | `u32` | live | live scripts/lab/live/configs/captiveportal.toml:captiveportal.idle_timeout_secs<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.idle_timeout_secs<br>unit `crates/opnrs-services/tests/captiveportal.rs:35` |
| `allowed_hosts` | `Vec<String>` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:36` |
| `vouchers` | `Vec<PortalVoucher>` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:captiveportal.vouchers.id<br>live scripts/lab/multi/configs/captiveportal_client_live.toml:captiveportal.vouchers.code<br>unit `crates/opnrs-services/tests/captiveportal.rs:37` |
| `auth_methods` | `Vec<PortalAuthMode>` | live | live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.auth_methods<br>live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.auth_methods<br>e2e `e2e/tests/22-interface-conditionals.spec.ts:26`<br>unit `crates/opnrs-services/tests/captiveportal.rs:38` |
| `ldap` | `Option<LdapConfig>` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.enabled<br>live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.url<br>e2e `e2e/tests/10-auth-aaa-backup.spec.ts:126`<br>unit `crates/opnrs-services/tests/captiveportal.rs:39` |
| `active_directory` | `Option<LdapConfig>` | live | live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.enabled<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.url<br>e2e `e2e/tests/22-interface-conditionals.spec.ts:25`<br>unit `crates/opnrs-services/tests/captiveportal.rs:40` |
| `radius` | `Option<RadiusConfig>` | e2e | e2e `e2e/tests/10-auth-aaa-backup.spec.ts:127`<br>unit `crates/opnrs-services/tests/captiveportal.rs:41` |
| `template` | `PortalTemplateConfig` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:42` |
| **PortalAuthMode (enum)** | | | |
| `ClickThrough` | `variant` | live | live scripts/lab/live/configs/captiveportal.toml:captiveportal.auth_mode=click_through<br>live scripts/lab/live/configs/parity_captiveportal_advanced.toml:captiveportal.auth_mode=click_through<br>unit `crates/opnrs-services/tests/captiveportal.rs:30` |
| `Password` | `variant` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:177` |
| `Voucher` | `variant` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:captiveportal.auth_methods=voucher<br>unit `crates/opnrs-services/tests/captiveportal.rs:185` |
| `LocalUsers` | `variant` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:captiveportal.auth_methods=local_users<br>unit `crates/opnrs-services/tests/captiveportal.rs:207` |
| `Ldap` | `variant` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.auth_methods=ldap<br>unit `crates/opnrs-services/tests/captiveportal.rs:228` |
| `ActiveDirectory` | `variant` | live | live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.auth_methods=active_directory<br>unit `crates/opnrs-services/tests/captiveportal.rs:211` |
| `Radius` | `variant` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:232` |
| **PortalVoucher** | | | |
| `id` | `Id` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:captiveportal.vouchers.id<br>unit `crates/opnrs-services/tests/captiveportal.rs:14` |
| `code` | `String` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:captiveportal.vouchers.code<br>e2e `e2e/tests/01-auth.spec.ts:17`<br>unit `crates/opnrs-services/tests/captiveportal.rs:15` |
| `description` | `String` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:captiveportal.vouchers.description<br>unit `crates/opnrs-services/tests/captiveportal.rs:16` |
| `max_clients` | `u8` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:captiveportal.vouchers.max_clients<br>unit `crates/opnrs-services/tests/captiveportal.rs:17` |
| `session_timeout_secs` | `Option<u32>` | e2e | e2e `e2e/tests/15-relayd-full.spec.ts:71`<br>unit `crates/opnrs-services/tests/captiveportal.rs:18` |
| `expires_at` | `Option<u64>` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:19` |
| `enabled` | `bool` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:captiveportal.vouchers.enabled<br>unit `crates/opnrs-services/tests/captiveportal.rs:20` |
| **LdapConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.enabled<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.enabled<br>unit `crates/opnrs-services/tests/captiveportal.rs:48` |
| `url` | `String` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.url<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.url<br>unit `crates/opnrs-services/tests/captiveportal.rs:49` |
| `bind_dn` | `Option<String>` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:50` |
| `bind_password` | `Option<String>` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:51` |
| `base_dn` | `String` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.base_dn<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.base_dn<br>unit `crates/opnrs-services/tests/captiveportal.rs:52` |
| `user_filter` | `String` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.user_filter<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.user_filter<br>unit `crates/opnrs-services/tests/captiveportal.rs:53` |
| `group_attribute` | `String` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.group_attribute<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.group_attribute<br>unit `crates/opnrs-services/tests/captiveportal.rs:54` |
| `timeout_secs` | `u32` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.timeout_secs<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.timeout_secs<br>unit `crates/opnrs-services/tests/captiveportal.rs:55` |
| `tls_ca_path` | `Option<String>` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.tls_ca_path<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.tls_ca_path<br>unit `crates/opnrs-services/tests/captiveportal.rs:56` |
| `verify_tls` | `bool` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.verify_tls<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.verify_tls<br>unit `crates/opnrs-services/tests/captiveportal.rs:57` |
| `description` | `String` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.description<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.description<br>unit `crates/opnrs-services/tests/captiveportal.rs:58` |
| **RadiusConfig** | | | |
| `enabled` | `bool` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:80` |
| `server` | `String` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:81` |
| `port` | `u16` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:82` |
| `secret` | `String` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:83` |
| `nas_identifier` | `Option<String>` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:196<br>unit `crates/opnrs-services/tests/captiveportal.rs:84` |
| `timeout_secs` | `u32` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:85` |
| `retries` | `u8` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:86` |
| `group_attribute` | `Option<u8>` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:87` |
| `accounting_enabled` | `bool` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:196<br>unit `crates/opnrs-services/tests/captiveportal.rs:88` |
| `accounting_port` | `u16` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:196<br>unit `crates/opnrs-services/tests/captiveportal.rs:89` |
| `description` | `String` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:90` |
| **PortalTemplateConfig** | | | |
| `layout` | `PortalLayout` | e2e | e2e `e2e/tests/02-dashboard-visual.spec.ts:90`<br>unit `crates/opnrs-web/tests/portal.rs:501` |
| `accent_color` | `String` | unit | unit `crates/opnrs-web/tests/portal.rs:502` |
| `background_color` | `String` | unit | unit `crates/opnrs-web/tests/portal.rs:503` |
| `logo_url` | `Option<String>` | unit | unit `crates/opnrs-web/tests/portal.rs:504` |
| `header_html` | `String` | unit | unit `crates/opnrs-web/tests/portal.rs:505` |
| `footer_html` | `String` | unit | unit `crates/opnrs-web/tests/portal.rs:506` |
| `custom_css` | `String` | unit | unit `crates/opnrs-web/tests/portal.rs:507` |
| `terms_text` | `String` | unit | unit `crates/opnrs-web/tests/portal.rs:508` |
| `success_text` | `String` | unit | unit `crates/opnrs-web/tests/portal.rs:509` |
| `logged_out_text` | `String` | unit | unit `crates/opnrs-web/tests/portal.rs:510` |
| **PortalLayout (enum)** | | | |
| `Card` | `variant` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:330` |
| `Split` | `variant` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:426` |
| `Banner` | `variant` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:429` |

### Pflow

`Flow Export (pflow)` plugin.

8 parameters: 7 live, 0 e2e, 1 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **PflowConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/pflow.toml:pflow.enabled<br>live scripts/lab/live/configs-192.168.100.144/pflow.toml:pflow.enabled<br>unit `crates/opnrs-services/tests/pflow.rs:7` |
| `device` | `String` | live | live scripts/lab/live/configs/pflow.toml:pflow.device<br>live scripts/lab/live/configs-192.168.100.144/pflow.toml:pflow.device<br>unit `crates/opnrs-services/tests/pflow.rs:8` |
| `source` | `Option<IpAddr>` | live | live scripts/lab/live/configs/pflow.toml:pflow.source<br>live scripts/lab/live/configs-192.168.100.144/pflow.toml:pflow.source<br>unit `crates/opnrs-services/tests/pflow.rs:9` |
| `destination` | `Option<SocketAddr>` | live | live scripts/lab/live/configs/pflow.toml:pflow.destination<br>live scripts/lab/live/configs-192.168.100.144/pflow.toml:pflow.destination<br>unit `crates/opnrs-services/tests/pflow.rs:10` |
| `protocol` | `PflowProtocol` | live | live scripts/lab/live/configs/pflow.toml:pflow.protocol<br>live scripts/lab/live/configs-192.168.100.144/pflow.toml:pflow.protocol<br>unit `crates/opnrs-services/tests/pflow.rs:11` |
| `mtu` | `Option<u16>` | live | live scripts/lab/live/configs/pflow.toml:pflow.mtu<br>live scripts/lab/live/configs-192.168.100.144/pflow.toml:pflow.mtu<br>unit `crates/opnrs-services/tests/pflow.rs:12` |
| **PflowProtocol (enum)** | | | |
| `V5` | `variant` | unit | unit `crates/opnrs-services/tests/pflow.rs:11` |
| `Ipfix` | `variant` | live | live scripts/lab/live/configs/pflow.toml:pflow.protocol=ipfix<br>live scripts/lab/live/configs-192.168.100.144/pflow.toml:pflow.protocol=ipfix<br>unit `crates/opnrs-services/tests/pflow.rs:67` |

### Syslog

`System Logging` plugin.

10 parameters: 8 live, 0 e2e, 2 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **SyslogConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/syslog.toml:syslog.enabled<br>live scripts/lab/live/configs-192.168.100.144/syslog.toml:syslog.enabled<br>unit `crates/opnrs-services/tests/syslog.rs:6` |
| `include_default` | `bool` | live | live scripts/lab/live/configs/syslog.toml:syslog.include_default<br>live scripts/lab/live/configs-192.168.100.144/syslog.toml:syslog.include_default<br>unit `crates/opnrs-services/tests/syslog.rs:7` |
| `remote_servers` | `Vec<SyslogServer>` | live | live scripts/lab/live/configs/syslog.toml:syslog.remote_servers.host<br>live scripts/lab/live/configs/syslog.toml:syslog.remote_servers.port<br>e2e `e2e/tests/12-native-services.spec.ts:145`<br>unit `crates/opnrs-services/tests/syslog.rs:8` |
| **SyslogServer** | | | |
| `host` | `String` | live | live scripts/lab/live/configs/syslog.toml:syslog.remote_servers.host<br>live scripts/lab/live/configs-192.168.100.144/syslog.toml:syslog.remote_servers.host<br>unit `crates/opnrs-services/tests/syslog.rs:10` |
| `port` | `Option<u16>` | live | live scripts/lab/live/configs/syslog.toml:syslog.remote_servers.port<br>live scripts/lab/live/configs-192.168.100.144/syslog.toml:syslog.remote_servers.port<br>unit `crates/opnrs-services/tests/syslog.rs:11` |
| `protocol` | `SyslogProtocol` | live | live scripts/lab/live/configs/syslog.toml:syslog.remote_servers.protocol<br>live scripts/lab/live/configs-192.168.100.144/syslog.toml:syslog.remote_servers.protocol<br>unit `crates/opnrs-services/tests/syslog.rs:12` |
| `facility` | `Option<String>` | unit | unit `crates/opnrs-services/tests/syslog.rs:13` |
| `filter` | `String` | live | live scripts/lab/live/configs/syslog.toml:syslog.remote_servers.filter<br>live scripts/lab/live/configs-192.168.100.144/syslog.toml:syslog.remote_servers.filter<br>script scripts/lab/live/test_visibility.sh:60<br>e2e `e2e/tests/02-dashboard-visual.spec.ts:25`<br>unit `crates/opnrs-services/tests/syslog.rs:14` |
| **SyslogProtocol (enum)** | | | |
| `Udp` | `variant` | live | live scripts/lab/live/configs/syslog.toml:syslog.remote_servers.protocol=udp<br>live scripts/lab/live/configs-192.168.100.144/syslog.toml:syslog.remote_servers.protocol=udp<br>unit `crates/opnrs-services/tests/syslog.rs:12` |
| `Tcp` | `variant` | unit | unit `crates/opnrs-services/tests/syslog.rs:26` |

### Monitoring / alerts

`Monitoring & Alerts` plugin.

38 parameters: 7 live, 7 e2e, 24 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **MonitorConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/monitoring.toml:monitoring.enabled<br>live scripts/lab/live/configs-192.168.100.144/monitoring.toml:monitoring.enabled<br>unit `crates/opnrs-services/tests/monitor.rs:36` |
| `sample_interval_secs` | `u32` | live | live scripts/lab/live/configs/monitoring.toml:monitoring.sample_interval_secs<br>live scripts/lab/live/configs-192.168.100.144/monitoring.toml:monitoring.sample_interval_secs<br>unit `crates/opnrs-services/tests/monitor.rs:37` |
| `retention_days` | `u32` | live | live scripts/lab/live/configs/monitoring.toml:monitoring.retention_days<br>live scripts/lab/live/configs-192.168.100.144/monitoring.toml:monitoring.retention_days<br>unit `crates/opnrs-services/tests/monitor.rs:38` |
| `prometheus_enabled` | `bool` | live | live scripts/lab/live/configs/monitoring.toml:monitoring.prometheus_enabled<br>live scripts/lab/live/configs-192.168.100.144/monitoring.toml:monitoring.prometheus_enabled<br>e2e `e2e/tests/12-native-services.spec.ts:157`<br>unit `crates/opnrs-services/tests/monitor.rs:39` |
| `prometheus_public` | `bool` | live | live scripts/lab/live/configs/monitoring.toml:monitoring.prometheus_public<br>live scripts/lab/live/configs-192.168.100.144/monitoring.toml:monitoring.prometheus_public<br>e2e `e2e/tests/12-native-services.spec.ts:158`<br>unit `crates/opnrs-services/tests/monitor.rs:40` |
| `prometheus_token` | `Option<String>` | unit | unit `crates/opnrs-services/tests/monitor.rs:41` |
| `alert_rules` | `Vec<AlertRule>` | e2e | e2e `e2e/tests/12-native-services.spec.ts:177`<br>unit `crates/opnrs-services/tests/monitor.rs:42` |
| `webhooks` | `Vec<WebhookTarget>` | e2e | e2e `e2e/tests/12-native-services.spec.ts:149`<br>unit `crates/opnrs-services/tests/monitor.rs:43` |
| `smtp` | `Option<SmtpConfig>` | e2e | e2e `e2e/tests/22-interface-conditionals.spec.ts:275`<br>unit `crates/opnrs-services/tests/monitor.rs:44` |
| **AlertRule** | | | |
| `id` | `Id` | unit | unit `crates/opnrs-services/tests/monitor.rs:21` |
| `name` | `String` | unit | unit `crates/opnrs-services/tests/monitor.rs:22` |
| `metric` | `AlertMetric` | e2e | e2e `e2e/tests/05-services-vpn.spec.ts:200`<br>unit `crates/opnrs-web/tests/native_api.rs:691` |
| `threshold` | `f64` | unit | unit `crates/opnrs-services/tests/monitor.rs:24` |
| `duration_secs` | `u32` | unit | unit `crates/opnrs-services/tests/monitor.rs:25` |
| `severity` | `AlertSeverity` | unit | unit `crates/opnrs-services/tests/monitor.rs:26` |
| `webhooks` | `Vec<String>` | e2e | e2e `e2e/tests/12-native-services.spec.ts:149`<br>unit `crates/opnrs-services/tests/monitor.rs:27` |
| `emails` | `Vec<String>` | unit | unit `crates/opnrs-services/tests/monitor.rs:28` |
| `enabled` | `bool` | unit | unit `crates/opnrs-services/tests/monitor.rs:29` |
| `description` | `String` | unit | unit `crates/opnrs-services/tests/monitor.rs:30` |
| **AlertMetric (enum)** | | | |
| `PfStatesHigh` | `variant` | unit | unit `crates/opnrs-services/tests/monitor.rs:42` |
| `Load1High` | `variant` | unit | unit `crates/opnrs-services/tests/monitor.rs:132` |
| `DiskUsagePercentHigh` | `variant` | unit | unit `crates/opnrs-services/tests/monitor.rs:134` |
| `InterfaceDown` | `variant` | unit | unit `crates/opnrs-services/tests/monitor.rs:137` |
| `ServiceDown` | `variant` | unit | unit `crates/opnrs-services/tests/monitor.rs:138` |
| `ConfigDirty` | `variant` | unit | unit `crates/opnrs-services/tests/monitor.rs:139` |
| **AlertSeverity (enum)** | | | |
| `Info` | `variant` | unit | unit `crates/opnrs-services/tests/monitor.rs:100` |
| `Warning` | `variant` | unit | unit `crates/opnrs-services/tests/monitor.rs:26` |
| `Critical` | `variant` | unit | unit `crates/opnrs-services/tests/monitor.rs:148` |
| **WebhookTarget** | | | |
| `id` | `Id` | unit | unit `crates/opnrs-services/tests/monitor.rs:12` |
| `name` | `String` | unit | unit `crates/opnrs-services/tests/monitor.rs:13` |
| `url` | `String` | unit | unit `crates/opnrs-services/tests/monitor.rs:14` |
| `enabled` | `bool` | unit | unit `crates/opnrs-services/tests/monitor.rs:15` |
| **SmtpConfig** | | | |
| `host` | `String` | unit | unit `crates/opnrs-services/tests/monitor.rs:45` |
| `port` | `u16` | unit | unit `crates/opnrs-services/tests/monitor.rs:46` |
| `username` | `Option<String>` | live (script) | script scripts/lab/live/test_aaa_radius.sh:47<br>unit `crates/opnrs-services/tests/monitor.rs:47` |
| `password` | `Option<String>` | live (script) | script scripts/lab/live/test_aaa_radius.sh:47<br>unit `crates/opnrs-services/tests/monitor.rs:48` |
| `from` | `String` | e2e | e2e `e2e/tests/01-auth.spec.ts:1`<br>unit `crates/opnrs-services/tests/monitor.rs:49` |
| `to` | `Vec<String>` | e2e | e2e `e2e/tests/01-auth.spec.ts:5`<br>unit `crates/opnrs-services/tests/monitor.rs:50` |

### AAA (authentication, users, API tokens)

`Authentication (AAA)` plugin, including LDAP/RADIUS backends, users and API tokens.

50 parameters: 33 live, 2 e2e, 15 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **LdapConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.enabled<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.enabled<br>unit `crates/opnrs-services/tests/captiveportal.rs:48` |
| `url` | `String` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.url<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.url<br>unit `crates/opnrs-services/tests/captiveportal.rs:49` |
| `bind_dn` | `Option<String>` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:50` |
| `bind_password` | `Option<String>` | unit | unit `crates/opnrs-services/tests/captiveportal.rs:51` |
| `base_dn` | `String` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.base_dn<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.base_dn<br>unit `crates/opnrs-services/tests/captiveportal.rs:52` |
| `user_filter` | `String` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.user_filter<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.user_filter<br>unit `crates/opnrs-services/tests/captiveportal.rs:53` |
| `group_attribute` | `String` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.group_attribute<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.group_attribute<br>unit `crates/opnrs-services/tests/captiveportal.rs:54` |
| `timeout_secs` | `u32` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.timeout_secs<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.timeout_secs<br>unit `crates/opnrs-services/tests/captiveportal.rs:55` |
| `tls_ca_path` | `Option<String>` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.tls_ca_path<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.tls_ca_path<br>unit `crates/opnrs-services/tests/captiveportal.rs:56` |
| `verify_tls` | `bool` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.verify_tls<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.verify_tls<br>unit `crates/opnrs-services/tests/captiveportal.rs:57` |
| `description` | `String` | live | live scripts/lab/live/configs/captiveportal_ldap.toml:captiveportal.ldap.description<br>live scripts/lab/live/configs/captiveportal_ad.toml:captiveportal.active_directory.description<br>unit `crates/opnrs-services/tests/captiveportal.rs:58` |
| **RadiusConfig** | | | |
| `enabled` | `bool` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:80` |
| `server` | `String` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:81` |
| `port` | `u16` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:82` |
| `secret` | `String` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:83` |
| `nas_identifier` | `Option<String>` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:196<br>unit `crates/opnrs-services/tests/captiveportal.rs:84` |
| `timeout_secs` | `u32` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:85` |
| `retries` | `u8` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:86` |
| `group_attribute` | `Option<u8>` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:87` |
| `accounting_enabled` | `bool` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:196<br>unit `crates/opnrs-services/tests/captiveportal.rs:88` |
| `accounting_port` | `u16` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:196<br>unit `crates/opnrs-services/tests/captiveportal.rs:89` |
| `description` | `String` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-services/tests/captiveportal.rs:90` |
| **AuthConfig** | | | |
| `enabled` | `bool` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-auth/src/aaa.rs:1133` |
| `ldap` | `Option<LdapConfig>` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>e2e `e2e/tests/10-auth-aaa-backup.spec.ts:126`<br>unit `crates/opnrs-auth/src/aaa.rs:1134` |
| `radius` | `Option<RadiusConfig>` | e2e | e2e `e2e/tests/10-auth-aaa-backup.spec.ts:127`<br>unit `crates/opnrs-auth/src/aaa.rs:1135` |
| `fallback_to_local` | `bool` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-auth/src/aaa.rs:1136` |
| `default_external_role` | `Role` | live (script) | script scripts/lab/live/test_aaa_radius.sh:50<br>unit `crates/opnrs-auth/src/aaa.rs:1137` |
| `group_role_mappings` | `Vec<GroupRoleMapping>` | unit | unit `crates/opnrs-auth/src/aaa.rs:1138` |
| **Role (enum)** | | | |
| `Admin` | `variant` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:users.username=admin<br>live scripts/lab/multi/configs/captiveportal_client_live.toml:users.role=admin<br>unit `crates/opnrs-auth/src/user.rs:289` |
| `Operator` | `variant` | unit | unit `crates/opnrs-auth/src/user.rs:289` |
| `Viewer` | `variant` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:users.role=viewer<br>unit `crates/opnrs-auth/src/user.rs:289` |
| **GroupRoleMapping** | | | |
| `attribute_value` | `String` | unit | unit `crates/opnrs-auth/src/aaa.rs:1140` |
| `role` | `Role` | unit | unit `crates/opnrs-auth/src/aaa.rs:1141` |
| **User** | | | |
| `id` | `Id` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:users.id<br>unit `crates/opnrs-auth/src/user.rs:313` |
| `username` | `String` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:users.username<br>script scripts/lab/live/test_auth_backup.sh:44<br>e2e `e2e/tests/03-system.spec.ts:80`<br>unit `crates/opnrs-auth/src/user.rs:314` |
| `password_hash` | `String` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:users.password_hash<br>e2e `e2e/tests/03-system.spec.ts:189`<br>unit `crates/opnrs-auth/src/user.rs:315` |
| `role` | `Role` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:users.role<br>script scripts/lab/live/test_auth_backup.sh:44<br>e2e `e2e/tests/03-system.spec.ts:82`<br>unit `crates/opnrs-auth/src/user.rs:316` |
| `description` | `String` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:users.description<br>script scripts/lab/live/test_auth_backup.sh:44<br>e2e `e2e/tests/03-system.spec.ts:83`<br>unit `crates/opnrs-auth/src/user.rs:317` |
| `disabled` | `bool` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:users.disabled<br>e2e `e2e/tests/03-system.spec.ts:155`<br>unit `crates/opnrs-auth/src/user.rs:318` |
| `totp_secret` | `Option<String>` | unit | unit `crates/opnrs-auth/src/user.rs:319` |
| `totp_enabled` | `bool` | live | live scripts/lab/multi/configs/captiveportal_client_live.toml:users.totp_enabled<br>unit `crates/opnrs-auth/src/user.rs:320` |
| `permissions` | `Vec<String>` | unit | unit `crates/opnrs-auth/src/user.rs:321` |
| **ApiToken** | | | |
| `id` | `Id` | unit | unit `crates/opnrs-auth/tests/tokens_limiter.rs:172` |
| `name` | `String` | unit | unit `crates/opnrs-auth/tests/tokens_limiter.rs:173` |
| `token_hash` | `String` | unit | unit `crates/opnrs-auth/tests/tokens_limiter.rs:174` |
| `role` | `Role` | unit | unit `crates/opnrs-auth/tests/tokens_limiter.rs:175` |
| `description` | `String` | unit | unit `crates/opnrs-auth/tests/tokens_limiter.rs:176` |
| `disabled` | `bool` | e2e | e2e `e2e/tests/03-system.spec.ts:155`<br>unit `crates/opnrs-auth/tests/tokens_limiter.rs:177` |
| `expires_at` | `Option<u64>` | unit | unit `crates/opnrs-auth/tests/tokens_limiter.rs:178` |
| `created_at` | `u64` | unit | unit `crates/opnrs-auth/tests/tokens_limiter.rs:179` |

### Backup

`Automatic Backups` plugin.

6 parameters: 6 live, 0 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **BackupConfig** | | | |
| `enabled` | `bool` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:218<br>unit `crates/opnrs-config/src/backup.rs:139` |
| `passphrase` | `Option<String>` | live (script) | script scripts/lab/live/test_auth_backup.sh:28<br>e2e `e2e/tests/10-auth-aaa-backup.spec.ts:158`<br>unit `crates/opnrs-config/src/backup.rs:140` |
| `interval_secs` | `u32` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:218<br>e2e `e2e/tests/15-relayd-full.spec.ts:184`<br>unit `crates/opnrs-services/tests/relayd.rs:237` |
| `remote_url` | `Option<String>` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:218<br>unit `crates/opnrs-web/tests/url_redaction.rs:20` |
| `remote_token` | `Option<String>` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:218<br>unit `crates/opnrs-web/tests/url_redaction.rs:23` |
| `keep` | `u16` | live (script) | script scripts/lab/live/test_parity_aaa_security.sh:218<br>e2e `e2e/tests/04-network-firewall.spec.ts:25`<br>unit `crates/opnrs-config/tests/config_tests.rs:104` |

### Squid

`Squid Proxy` plugin.

12 parameters: 10 live, 0 e2e, 2 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **SquidConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/parity_squid.toml:squid.enabled<br>live scripts/lab/live/configs-192.168.100.144/parity_squid.toml:squid.enabled<br>unit `crates/opnrs-services/tests/parity_features.rs:14` |
| `listen_port` | `u16` | live | live scripts/lab/live/configs/parity_squid.toml:squid.listen_port<br>live scripts/lab/live/configs-192.168.100.144/parity_squid.toml:squid.listen_port |
| `listen_address` | `IpAddr` | unit | unit `crates/opnrs-web/tests/gateway_extra.rs:845` |
| `allowed_networks` | `Vec<String>` | live | live scripts/lab/live/configs/parity_squid.toml:squid.allowed_networks<br>live scripts/lab/live/configs-192.168.100.144/parity_squid.toml:squid.allowed_networks<br>unit `crates/opnrs-services/tests/parity_features.rs:15` |
| `blocked_domains` | `Vec<String>` | live | live scripts/lab/live/configs/parity_squid.toml:squid.blocked_domains<br>live scripts/lab/live/configs-192.168.100.144/parity_squid.toml:squid.blocked_domains<br>e2e `e2e/tests/14-parity-expansion.spec.ts:33`<br>unit `crates/opnrs-services/tests/parity_features.rs:16` |
| `cache_mem_mb` | `u32` | live | live scripts/lab/live/configs/parity_squid.toml:squid.cache_mem_mb<br>live scripts/lab/live/configs-192.168.100.144/parity_squid.toml:squid.cache_mem_mb<br>unit `crates/opnrs-web/tests/parity_expansion.rs:367` |
| `cache_dir_mb` | `u32` | live | live scripts/lab/live/configs/parity_squid.toml:squid.cache_dir_mb<br>live scripts/lab/live/configs-192.168.100.144/parity_squid.toml:squid.cache_dir_mb<br>unit `crates/opnrs-web/tests/parity_expansion.rs:368` |
| `max_object_mb` | `u32` | live | live scripts/lab/live/configs/parity_squid.toml:squid.max_object_mb<br>live scripts/lab/live/configs-192.168.100.144/parity_squid.toml:squid.max_object_mb<br>unit `crates/opnrs-web/tests/parity_expansion.rs:369` |
| `transparent_interfaces` | `Vec<String>` | unit | unit `crates/opnrs-services/tests/parity_features.rs:17` |
| `dns_nameservers` | `Vec<IpAddr>` | live | live scripts/lab/multi/configs/squid_suricata_live.toml:squid.dns_nameservers<br>unit `crates/opnrs-web/tests/parity_expansion.rs:371` |
| `cache_enabled` | `bool` | live | live scripts/lab/live/configs/parity_squid.toml:squid.cache_enabled<br>live scripts/lab/live/configs-192.168.100.144/parity_squid.toml:squid.cache_enabled<br>unit `crates/opnrs-web/tests/parity_expansion.rs:366` |
| `description` | `String` | live | live scripts/lab/live/configs/parity_squid.toml:squid.description<br>live scripts/lab/live/configs-192.168.100.144/parity_squid.toml:squid.description |

### Suricata

`Suricata IDS` plugin.

13 parameters: 12 live, 0 e2e, 1 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **SuricataConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/parity_suricata.toml:suricata.enabled<br>live scripts/lab/live/configs-192.168.100.144/parity_suricata.toml:suricata.enabled<br>unit `crates/opnrs-services/tests/parity_features.rs:77` |
| `interfaces` | `Vec<String>` | live | live scripts/lab/live/configs/parity_suricata.toml:suricata.interfaces<br>live scripts/lab/live/configs-192.168.100.144/parity_suricata.toml:suricata.interfaces<br>unit `crates/opnrs-services/tests/parity_features.rs:78` |
| `mode` | `SuricataMode` | live | live scripts/lab/live/configs/parity_suricata.toml:suricata.mode<br>live scripts/lab/live/configs-192.168.100.144/parity_suricata.toml:suricata.mode<br>unit `crates/opnrs-services/tests/parity_features.rs:81` |
| `home_net` | `Vec<String>` | live | live scripts/lab/live/configs/parity_suricata.toml:suricata.home_net<br>live scripts/lab/live/configs-192.168.100.144/parity_suricata.toml:suricata.home_net<br>unit `crates/opnrs-services/tests/parity_features.rs:79` |
| `external_net` | `Vec<String>` | live | live scripts/lab/live/configs/parity_suricata.toml:suricata.external_net<br>live scripts/lab/live/configs-192.168.100.144/parity_suricata.toml:suricata.external_net<br>unit `crates/opnrs-services/tests/parity_features.rs:80` |
| `rule_files` | `Vec<String>` | live | live scripts/lab/live/configs/parity_suricata.toml:suricata.rule_files<br>live scripts/lab/live/configs-192.168.100.144/parity_suricata.toml:suricata.rule_files<br>unit `crates/opnrs-services/tests/parity_features.rs:95` |
| `default_rule_path` | `String` | live | live scripts/lab/live/configs/parity_suricata.toml:suricata.default_rule_path<br>live scripts/lab/live/configs-192.168.100.144/parity_suricata.toml:suricata.default_rule_path<br>unit `crates/opnrs-services/tests/suricata_paths.rs:49` |
| `update_interval_hours` | `u32` | live | live scripts/lab/live/configs/parity_suricata.toml:suricata.update_interval_hours<br>live scripts/lab/live/configs-192.168.100.144/parity_suricata.toml:suricata.update_interval_hours<br>unit `crates/opnrs-web/tests/parity_expansion.rs:411` |
| `eve_enabled` | `bool` | live | live scripts/lab/live/configs/parity_suricata.toml:suricata.eve_enabled<br>live scripts/lab/live/configs-192.168.100.144/parity_suricata.toml:suricata.eve_enabled<br>unit `crates/opnrs-web/tests/parity_expansion.rs:412` |
| `eve_path` | `String` | live | live scripts/lab/live/configs/parity_suricata.toml:suricata.eve_path<br>live scripts/lab/live/configs-192.168.100.144/parity_suricata.toml:suricata.eve_path<br>unit `crates/opnrs-services/tests/suricata_paths.rs:41` |
| `description` | `String` | live | live scripts/lab/live/configs/parity_suricata.toml:suricata.description<br>live scripts/lab/live/configs-192.168.100.144/parity_suricata.toml:suricata.description |
| **SuricataMode (enum)** | | | |
| `Ids` | `variant` | live | live scripts/lab/live/configs/parity_suricata.toml:suricata.mode=ids<br>live scripts/lab/live/configs-192.168.100.144/parity_suricata.toml:suricata.mode=ids<br>unit `crates/opnrs-services/tests/parity_features.rs:81` |
| `Ips` | `variant` | unit | unit `crates/opnrs-services/tests/parity_features.rs:104` |

### OpenVPN

`OpenVPN` plugin.

31 parameters: 24 live, 0 e2e, 6 unit, 1 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **OpenVpnConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.enabled<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.enabled<br>unit `crates/opnrs-services/tests/parity_features.rs:115` |
| `instances` | `Vec<OpenVpnInstance>` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.id<br>live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.name<br>e2e `e2e/tests/14-parity-expansion.spec.ts:61`<br>unit `crates/opnrs-services/tests/parity_features.rs:116` |
| **OpenVpnInstance** | | | |
| `id` | `Id` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.id<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.id<br>unit `crates/opnrs-services/tests/parity_features.rs:118` |
| `name` | `String` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.name<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.name<br>script scripts/lab/live/test_ha_sync.sh:26<br>unit `crates/opnrs-services/tests/parity_features.rs:119` |
| `enabled` | `bool` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.enabled<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.enabled |
| `role` | `OpenVpnRole` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.role<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.role<br>script scripts/lab/live/test_ha_sync.sh:26<br>unit `crates/opnrs-services/tests/parity_features.rs:120` |
| `proto` | `OpenVpnProto` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.proto<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.proto<br>e2e `e2e/tests/20-network-extended.spec.ts:206`<br>unit `crates/opnrs-services/tests/parity_features.rs:121` |
| `port` | `u16` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.port<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.port<br>unit `crates/opnrs-services/tests/parity_features.rs:122` |
| `dev` | `String` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.dev<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.dev<br>unit `crates/opnrs-services/tests/parity_features.rs:123` |
| `server_network` | `Option<IpNet>` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.server_network<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.server_network<br>unit `crates/opnrs-services/tests/parity_features.rs:124` |
| `remote_host` | `Option<String>` | unit | unit `crates/opnrs-services/tests/parity_features.rs:139` |
| `remote_port` | `Option<u16>` | unit | unit `crates/opnrs-services/tests/parity_features.rs:140` |
| `ca_path` | `String` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.ca_path<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.ca_path<br>e2e `e2e/tests/12-native-services.spec.ts:250`<br>unit `crates/opnrs-services/tests/parity_features.rs:125` |
| `cert_path` | `String` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.cert_path<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.cert_path<br>unit `crates/opnrs-services/tests/parity_features.rs:126` |
| `key_path` | `String` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.key_path<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.key_path<br>unit `crates/opnrs-services/tests/parity_features.rs:127` |
| `tls_key_path` | `Option<String>` | none | none |
| `auth_user` | `Option<String>` | unit | unit `crates/opnrs-services/tests/parity_features.rs:144` |
| `auth_password` | `Option<String>` | unit | unit `crates/opnrs-services/tests/parity_features.rs:145` |
| `cipher` | `String` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.cipher<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.cipher<br>unit `crates/opnrs-web/tests/parity_expansion.rs:439` |
| `auth` | `String` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.auth<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.auth |
| `client_to_client` | `bool` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.client_to_client<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.client_to_client<br>unit `crates/opnrs-services/tests/parity_features.rs:130` |
| `redirect_gateway` | `bool` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.redirect_gateway<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.redirect_gateway<br>unit `crates/opnrs-services/tests/parity_features.rs:146` |
| `push_routes` | `Vec<IpNet>` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.push_routes<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.push_routes<br>unit `crates/opnrs-services/tests/parity_features.rs:128` |
| `push_dns` | `Vec<IpAddr>` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.push_dns<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.push_dns<br>unit `crates/opnrs-services/tests/parity_features.rs:129` |
| `keepalive_interval` | `u32` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.keepalive_interval<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.keepalive_interval<br>unit `crates/opnrs-web/tests/parity_expansion.rs:441` |
| `keepalive_timeout` | `u32` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.keepalive_timeout<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.keepalive_timeout<br>unit `crates/opnrs-web/tests/parity_expansion.rs:442` |
| `description` | `String` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.description<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.description<br>script scripts/lab/live/test_parity_aaa_security.sh:168 |
| **OpenVpnRole (enum)** | | | |
| `Server` | `variant` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.role=server<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.role=server<br>unit `crates/opnrs-services/tests/parity_features.rs:120` |
| `Client` | `variant` | unit | unit `crates/opnrs-services/tests/parity_features.rs:136` |
| **OpenVpnProto (enum)** | | | |
| `Udp` | `variant` | live | live scripts/lab/live/configs/parity_openvpn.toml:openvpn.instances.proto=udp<br>live scripts/lab/live/configs-192.168.100.144/parity_openvpn.toml:openvpn.instances.proto=udp<br>unit `crates/opnrs-services/tests/parity_features.rs:121` |
| `Tcp` | `variant` | unit | unit `crates/opnrs-services/tests/parity_features.rs:137` |

### GeoIP

`GeoIP` plugin.

5 parameters: 5 live, 0 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **GeoIpConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/parity_geoip.toml:geoip.enabled<br>live scripts/lab/live/configs-192.168.100.144/parity_geoip.toml:geoip.enabled<br>script scripts/lab/live/test_parity_geoip.sh:117<br>unit `crates/opnrs-services/tests/parity_features.rs:270` |
| `blocks_path` | `String` | live | live scripts/lab/live/configs/parity_geoip.toml:geoip.blocks_path<br>live scripts/lab/live/configs-192.168.100.144/parity_geoip.toml:geoip.blocks_path<br>script scripts/lab/live/test_parity_geoip.sh:117<br>unit `crates/opnrs-services/tests/parity_features.rs:271` |
| `locations_path` | `Option<String>` | live | live scripts/lab/live/configs/parity_geoip.toml:geoip.locations_path<br>live scripts/lab/live/configs-192.168.100.144/parity_geoip.toml:geoip.locations_path<br>script scripts/lab/live/test_parity_geoip.sh:117<br>unit `crates/opnrs-services/tests/parity_features.rs:272` |
| `ipv6_blocks_path` | `Option<String>` | live (script) | script scripts/lab/live/test_parity_geoip.sh:117 |
| `description` | `String` | live | live scripts/lab/live/configs/parity_geoip.toml:geoip.description<br>live scripts/lab/live/configs-192.168.100.144/parity_geoip.toml:geoip.description<br>script scripts/lab/live/test_parity_geoip.sh:117 |

### RADIUS server

`RADIUS Server` plugin (radiusd).

25 parameters: 18 live, 0 e2e, 7 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **RadiusdConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.enabled<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.enabled<br>unit `crates/opnrs-services/src/radiusd.rs:729` |
| `listeners` | `Vec<RadiusdListener>` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.listeners.address<br>live scripts/lab/live/configs/radiusd.toml:radiusd.listeners.accounting<br>e2e `e2e/tests/17-gateway-extra.spec.ts:84`<br>unit `crates/opnrs-services/src/radiusd.rs:730` |
| `clients` | `Vec<RadiusdClient>` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.clients.network<br>live scripts/lab/live/configs/radiusd.toml:radiusd.clients.secret<br>unit `crates/opnrs-services/src/radiusd.rs:735` |
| `modules` | `Vec<RadiusdModule>` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.modules.name<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.modules.name<br>e2e `e2e/tests/17-gateway-extra.spec.ts:51`<br>unit `crates/opnrs-services/src/radiusd.rs:740` |
| `authenticate` | `Vec<RadiusdAuthRule>` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.authenticate.patterns<br>live scripts/lab/live/configs/radiusd.toml:radiusd.authenticate.module<br>e2e `e2e/tests/17-gateway-extra.spec.ts:99`<br>unit `crates/opnrs-services/src/radiusd.rs:754` |
| `authentication_filters` | `Vec<RadiusdAuthRule>` | unit | unit `crates/opnrs-services/src/radiusd.rs:759` |
| `accounting` | `Vec<RadiusdAccountRule>` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.accounting.quick<br>live scripts/lab/live/configs/radiusd.toml:radiusd.accounting.patterns<br>e2e `e2e/tests/17-gateway-extra.spec.ts:57`<br>unit `crates/opnrs-services/src/radiusd.rs:732` |
| **RadiusdListener** | | | |
| `address` | `IpAddr` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.listeners.address<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.listeners.address<br>unit `crates/opnrs-services/src/radiusd.rs:707` |
| `accounting` | `bool` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.listeners.accounting<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.listeners.accounting<br>e2e `e2e/tests/17-gateway-extra.spec.ts:57`<br>unit `crates/opnrs-services/src/radiusd.rs:708` |
| `port` | `Option<u16>` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.listeners.port<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.listeners.port<br>unit `crates/opnrs-services/src/radiusd.rs:709` |
| **RadiusdClient** | | | |
| `network` | `IpNet` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.clients.network<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.clients.network<br>unit `crates/opnrs-services/src/radiusd.rs:736` |
| `secret` | `String` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.clients.secret<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.clients.secret<br>unit `crates/opnrs-services/src/radiusd.rs:737` |
| `msgauth_required` | `bool` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.clients.msgauth_required<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.clients.msgauth_required<br>e2e `e2e/tests/17-gateway-extra.spec.ts:37`<br>unit `crates/opnrs-services/src/radiusd.rs:738` |
| **RadiusdModule** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.modules.name<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.modules.name<br>unit `crates/opnrs-services/src/radiusd.rs:741` |
| `path` | `Option<String>` | unit | unit `crates/opnrs-services/src/radiusd.rs:742` |
| `options` | `Vec<RadiusdModuleOption>` | unit | unit `crates/opnrs-services/src/radiusd.rs:743` |
| **RadiusdModuleOption** | | | |
| `key` | `String` | unit | unit `crates/opnrs-services/src/radiusd.rs:745` |
| `value` | `String` | unit | unit `crates/opnrs-services/src/radiusd.rs:746` |
| **RadiusdAuthRule** | | | |
| `patterns` | `Vec<String>` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.authenticate.patterns<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.authenticate.patterns<br>e2e `e2e/tests/17-gateway-extra.spec.ts:99`<br>unit `crates/opnrs-services/src/radiusd.rs:755` |
| `module` | `String` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.authenticate.module<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.authenticate.module<br>e2e `e2e/tests/17-gateway-extra.spec.ts:30`<br>unit `crates/opnrs-services/src/radiusd.rs:756` |
| `decorate_by` | `Vec<String>` | unit | unit `crates/opnrs-services/src/radiusd.rs:757` |
| **RadiusdAccountRule** | | | |
| `quick` | `bool` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.accounting.quick<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.accounting.quick<br>e2e `e2e/tests/04-network-firewall.spec.ts:25`<br>unit `crates/opnrs-plugins/tests/gateway_extra_plugins.rs:141` |
| `patterns` | `Vec<String>` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.accounting.patterns<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.accounting.patterns<br>e2e `e2e/tests/17-gateway-extra.spec.ts:99`<br>unit `crates/opnrs-services/tests/radiusd.rs:65` |
| `module` | `String` | live | live scripts/lab/live/configs/radiusd.toml:radiusd.accounting.module<br>live scripts/lab/live/configs-192.168.100.144/radiusd.toml:radiusd.accounting.module<br>e2e `e2e/tests/17-gateway-extra.spec.ts:30`<br>unit `crates/opnrs-services/tests/radiusd.rs:66` |
| `decorate_by` | `Vec<String>` | unit | unit `crates/opnrs-services/tests/radiusd.rs:67` |

### TFTP server

`TFTP Server` plugin.

12 parameters: 6 live, 6 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **TftpdConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/tftpd.toml:tftpd.enabled<br>live scripts/lab/live/configs-192.168.100.144/tftpd.toml:tftpd.enabled<br>unit `crates/opnrs-services/tests/tftpd.rs:64` |
| `directory` | `String` | live | live scripts/lab/live/configs/tftpd.toml:tftpd.directory<br>live scripts/lab/live/configs-192.168.100.144/tftpd.toml:tftpd.directory<br>e2e `e2e/tests/12-native-services.spec.ts:22`<br>unit `crates/opnrs-services/tests/tftpd.rs:65` |
| `listen_address` | `Option<IpAddr>` | live | live scripts/lab/live/configs/tftpd.toml:tftpd.listen_address<br>live scripts/lab/live/configs-192.168.100.144/tftpd.toml:tftpd.listen_address<br>unit `crates/opnrs-services/tests/tftpd.rs:66` |
| `port` | `Option<u16>` | live | live scripts/lab/live/configs/tftpd.toml:tftpd.port<br>live scripts/lab/live/configs-192.168.100.144/tftpd.toml:tftpd.port<br>unit `crates/opnrs-services/tests/tftpd.rs:67` |
| `ipv4_only` | `bool` | live | live scripts/lab/live/configs/tftpd.toml:tftpd.ipv4_only<br>live scripts/lab/live/configs-192.168.100.144/tftpd.toml:tftpd.ipv4_only<br>e2e `e2e/tests/17-gateway-extra.spec.ts:112`<br>unit `crates/opnrs-services/tests/tftpd.rs:68` |
| `ipv6_only` | `bool` | e2e | e2e `e2e/tests/17-gateway-extra.spec.ts:130`<br>unit `crates/opnrs-services/tests/tftpd.rs:69` |
| `create_files` | `bool` | e2e | e2e `e2e/tests/17-gateway-extra.spec.ts:113`<br>unit `crates/opnrs-services/tests/tftpd.rs:70` |
| `write` | `bool` | e2e | e2e `e2e/tests/17-gateway-extra.spec.ts:114`<br>unit `crates/opnrs-services/tests/tftpd.rs:71` |
| `ip_subdirs` | `bool` | e2e | e2e `e2e/tests/17-gateway-extra.spec.ts:115`<br>unit `crates/opnrs-services/tests/tftpd.rs:72` |
| `rewrite_socket` | `Option<String>` | e2e | e2e `e2e/tests/17-gateway-extra.spec.ts:134`<br>unit `crates/opnrs-services/tests/tftpd.rs:73` |
| `verbose` | `bool` | live | live scripts/lab/live/configs/tftpd.toml:tftpd.verbose<br>live scripts/lab/live/configs-192.168.100.144/tftpd.toml:tftpd.verbose<br>e2e `e2e/tests/08-network-daemons.spec.ts:354`<br>unit `crates/opnrs-services/tests/tftpd.rs:74` |
| `foreground` | `bool` | e2e | e2e `e2e/tests/17-gateway-extra.spec.ts:136`<br>unit `crates/opnrs-services/tests/tftpd.rs:75` |

### RPKI-to-Router (rtrd)

`rtrd` plugin.

7 parameters: 5 live, 2 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **RtrdConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/rtrd.toml:rtrd.enabled<br>live scripts/lab/live/configs-192.168.100.144/rtrd.toml:rtrd.enabled<br>unit `crates/opnrs-services/tests/rtrd.rs:80` |
| `bind_address` | `IpAddr` | live | live scripts/lab/live/configs/rtrd.toml:rtrd.bind_address<br>live scripts/lab/live/configs-192.168.100.144/rtrd.toml:rtrd.bind_address<br>e2e `e2e/tests/16-spamd.spec.ts:49`<br>unit `crates/opnrs-services/tests/rtrd.rs:81` |
| `max_version` | `u8` | live | live scripts/lab/live/configs/rtrd.toml:rtrd.max_version<br>live scripts/lab/live/configs-192.168.100.144/rtrd.toml:rtrd.max_version<br>e2e `e2e/tests/17-gateway-extra.spec.ts:159`<br>unit `crates/opnrs-services/tests/rtrd.rs:82` |
| `port` | `u16` | live | live scripts/lab/live/configs/rtrd.toml:rtrd.port<br>live scripts/lab/live/configs-192.168.100.144/rtrd.toml:rtrd.port<br>unit `crates/opnrs-services/tests/rtrd.rs:83` |
| `socket` | `Option<String>` | live | live scripts/lab/live/configs/rtrd.toml:rtrd.socket<br>live scripts/lab/live/configs-192.168.100.144/rtrd.toml:rtrd.socket<br>e2e `e2e/tests/17-gateway-extra.spec.ts:161`<br>unit `crates/opnrs-services/tests/rtrd.rs:84` |
| `verbose` | `bool` | e2e | e2e `e2e/tests/08-network-daemons.spec.ts:354`<br>unit `crates/opnrs-services/tests/rtrd.rs:85` |
| `foreground` | `bool` | e2e | e2e `e2e/tests/17-gateway-extra.spec.ts:136`<br>unit `crates/opnrs-services/tests/rtrd.rs:86` |

### BGP looking glass (bgplgd)

`bgplgd` plugin.

6 parameters: 5 live, 1 e2e, 0 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **BgplgdConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/bgplgd.toml:bgplgd.enabled<br>live scripts/lab/live/configs-192.168.100.144/bgplgd.toml:bgplgd.enabled<br>unit `crates/opnrs-services/tests/bgplgd.rs:19` |
| `socket` | `Option<String>` | live | live scripts/lab/live/configs/bgplgd.toml:bgplgd.socket<br>live scripts/lab/live/configs-192.168.100.144/bgplgd.toml:bgplgd.socket<br>e2e `e2e/tests/17-gateway-extra.spec.ts:161`<br>unit `crates/opnrs-services/src/bgplgd.rs:133` |
| `bgpd_socket` | `Option<String>` | live | live scripts/lab/live/configs/bgplgd.toml:bgplgd.bgpd_socket<br>live scripts/lab/live/configs-192.168.100.144/bgplgd.toml:bgplgd.bgpd_socket<br>e2e `e2e/tests/17-gateway-extra.spec.ts:185`<br>unit `crates/opnrs-services/src/bgplgd.rs:134` |
| `bgpctl_path` | `Option<String>` | live | live scripts/lab/live/configs/bgplgd.toml:bgplgd.bgpctl_path<br>live scripts/lab/live/configs-192.168.100.144/bgplgd.toml:bgplgd.bgpctl_path<br>e2e `e2e/tests/17-gateway-extra.spec.ts:186`<br>unit `crates/opnrs-services/src/bgplgd.rs:135` |
| `user` | `Option<String>` | live | live scripts/lab/live/configs/bgplgd.toml:bgplgd.user<br>live scripts/lab/live/configs-192.168.100.144/bgplgd.toml:bgplgd.user<br>unit `crates/opnrs-services/src/bgplgd.rs:136` |
| `foreground` | `bool` | e2e | e2e `e2e/tests/17-gateway-extra.spec.ts:136`<br>unit `crates/opnrs-services/src/bgplgd.rs:137` |

### Spamd

`Spamd` plugin.

52 parameters: 29 live, 1 e2e, 22 unit, 0 none.

| Parameter | Type | Level | Covered by |
|---|---|---|---|
| **SpamdConfig** | | | |
| `enabled` | `bool` | live | live scripts/lab/live/configs/spamd.toml:spamd.enabled<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.enabled<br>unit `crates/opnrs-services/tests/spamd.rs:12` |
| `mode` | `SpamdMode` | live | live scripts/lab/live/configs/spamd.toml:spamd.mode<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.mode<br>unit `crates/opnrs-services/tests/spamd.rs:931` |
| `error_code` | `SpamdErrorCode` | live | live scripts/lab/live/configs/spamd.toml:spamd.error_code<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.error_code<br>e2e `e2e/tests/16-spamd.spec.ts:48`<br>unit `crates/opnrs-services/tests/spamd.rs:932` |
| `max_connections` | `u32` | live | live scripts/lab/live/configs/spamd.toml:spamd.max_connections<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.max_connections<br>unit `crates/opnrs-services/tests/spamd.rs:936` |
| `max_black` | `Option<u32>` | unit | unit `crates/opnrs-services/tests/spamd.rs:933` |
| `bind_address` | `IpAddr` | live | live scripts/lab/live/configs/spamd.toml:spamd.bind_address<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.bind_address<br>e2e `e2e/tests/16-spamd.spec.ts:49`<br>unit `crates/opnrs-services/tests/spamd.rs:895` |
| `port` | `u16` | live | live scripts/lab/live/configs/spamd.toml:spamd.port<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.port<br>unit `crates/opnrs-services/tests/spamd.rs:896` |
| `banner_hostname` | `Option<String>` | live | live scripts/lab/live/configs/spamd.toml:spamd.banner_hostname<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.banner_hostname<br>e2e `e2e/tests/16-spamd.spec.ts:53`<br>unit `crates/opnrs-services/tests/spamd.rs:941` |
| `banner_version` | `Option<String>` | live | live scripts/lab/live/configs/spamd.toml:spamd.banner_version<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.banner_version<br>unit `crates/opnrs-services/tests/spamd.rs:942` |
| `tls_cert` | `Option<String>` | unit | unit `crates/opnrs-services/tests/spamd.rs:934` |
| `tls_key` | `Option<String>` | unit | unit `crates/opnrs-services/tests/spamd.rs:935` |
| `passtime_minutes` | `u32` | live | live scripts/lab/live/configs/spamd.toml:spamd.passtime_minutes<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.passtime_minutes<br>unit `crates/opnrs-services/tests/spamd.rs:938` |
| `greyexp_hours` | `u32` | live | live scripts/lab/live/configs/spamd.toml:spamd.greyexp_hours<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.greyexp_hours<br>unit `crates/opnrs-services/tests/spamd.rs:939` |
| `whiteexp_hours` | `u32` | live | live scripts/lab/live/configs/spamd.toml:spamd.whiteexp_hours<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.whiteexp_hours<br>unit `crates/opnrs-services/tests/spamd.rs:940` |
| `grey_stutter_seconds` | `u32` | live | live scripts/lab/live/configs/spamd.toml:spamd.grey_stutter_seconds<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.grey_stutter_seconds<br>unit `crates/opnrs-services/tests/spamd.rs:946` |
| `char_delay_seconds` | `u32` | live | live scripts/lab/live/configs/spamd.toml:spamd.char_delay_seconds<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.char_delay_seconds<br>unit `crates/opnrs-services/tests/spamd.rs:947` |
| `receive_window` | `Option<u32>` | unit | unit `crates/opnrs-services/tests/spamd.rs:948` |
| `debug` | `bool` | unit | unit `crates/opnrs-services/tests/spamd.rs:937` |
| `verbose` | `bool` | e2e | e2e `e2e/tests/08-network-daemons.spec.ts:354`<br>unit `crates/opnrs-services/tests/spamd.rs:949` |
| `low_priority_mx` | `Option<IpAddr>` | unit | unit `crates/opnrs-services/tests/spamd.rs:944` |
| `sync_listen` | `Option<String>` | unit | unit `crates/opnrs-services/tests/spamd.rs:34` |
| `sync_targets` | `Vec<String>` | unit | unit `crates/opnrs-services/tests/spamd.rs:33` |
| `sync_key` | `Option<String>` | live | live scripts/lab/live/configs/spamd.toml:spamd.sync_key<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.sync_key<br>e2e `e2e/tests/16-spamd.spec.ts:54`<br>unit `crates/opnrs-services/tests/spamd.rs:35` |
| `allowed_domains` | `Vec<String>` | live | live scripts/lab/live/configs/spamd.toml:spamd.allowed_domains<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.allowed_domains<br>e2e `e2e/tests/16-spamd.spec.ts:52`<br>unit `crates/opnrs-services/tests/spamd.rs:32` |
| `lists` | `Vec<SpamdList>` | live | live scripts/lab/live/configs/spamd.toml:spamd.lists.name<br>live scripts/lab/live/configs/spamd.toml:spamd.lists.capability<br>e2e `e2e/tests/03-system.spec.ts:214`<br>unit `crates/opnrs-services/tests/spamd.rs:13` |
| `all_order` | `Vec<String>` | live | live scripts/lab/live/configs/spamd.toml:spamd.all_order<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.all_order<br>e2e `e2e/tests/16-spamd.spec.ts:11`<br>unit `crates/opnrs-services/tests/spamd.rs:31` |
| `pf_interfaces` | `Vec<String>` | live | live scripts/lab/live/configs/spamd.toml:spamd.pf_interfaces<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.pf_interfaces<br>e2e `e2e/tests/16-spamd.spec.ts:51`<br>unit `crates/opnrs-services/tests/spamd.rs:36` |
| `pf_smtp_port` | `u16` | live | live scripts/lab/live/configs/spamd.toml:spamd.pf_smtp_port<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.pf_smtp_port<br>unit `crates/opnrs-services/tests/spamd.rs:894` |
| `spamlogd_enabled` | `bool` | live | live scripts/lab/live/configs/spamd.toml:spamd.spamlogd_enabled<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.spamlogd_enabled<br>e2e `e2e/tests/22-interface-conditionals.spec.ts:314`<br>unit `crates/opnrs-services/tests/spamd.rs:1032` |
| `spamlogd_debug` | `bool` | unit | unit `crates/opnrs-services/tests/spamd.rs:1033` |
| `spamlogd_inbound_only` | `bool` | unit | unit `crates/opnrs-services/tests/spamd.rs:1034` |
| `spamlogd_interface` | `Option<String>` | unit | unit `crates/opnrs-services/tests/spamd.rs:1035` |
| `spamlogd_pflog_interface` | `String` | unit | unit `crates/opnrs-services/tests/spamd.rs:1036` |
| `spamlogd_whiteexp` | `Option<u16>` | unit | unit `crates/opnrs-services/tests/spamd.rs:1037` |
| `spamlogd_sync_targets` | `Vec<String>` | unit | unit `crates/opnrs-services/tests/spamd.rs:1038` |
| **SpamdMode (enum)** | | | |
| `Greylist` | `variant` | live | live scripts/lab/live/configs/spamd.toml:spamd.mode=greylist<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.mode=greylist<br>unit `crates/opnrs-services/tests/spamd.rs:59` |
| `BlacklistOnly` | `variant` | unit | unit `crates/opnrs-services/tests/spamd.rs:141` |
| **SpamdErrorCode (enum)** | | | |
| `Code450` | `variant` | live | live scripts/lab/live/configs/spamd.toml:spamd.error_code=450<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.error_code=450<br>unit `crates/opnrs-services/tests/spamd.rs:60` |
| `Code550` | `variant` | unit | unit `crates/opnrs-services/tests/spamd.rs:62` |
| **SpamdList** | | | |
| `name` | `String` | live | live scripts/lab/live/configs/spamd.toml:spamd.lists.name<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.lists.name<br>unit `crates/opnrs-services/tests/spamd.rs:15` |
| `capability` | `SpamdListCapability` | live | live scripts/lab/live/configs/spamd.toml:spamd.lists.capability<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.lists.capability<br>e2e `e2e/tests/16-spamd.spec.ts:87`<br>unit `crates/opnrs-services/tests/spamd.rs:16` |
| `message` | `Option<String>` | live | live scripts/lab/live/configs/spamd.toml:spamd.lists.message<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.lists.message<br>unit `crates/opnrs-services/tests/spamd.rs:17` |
| `message_file` | `Option<String>` | unit | unit `crates/opnrs-services/tests/spamd.rs:18` |
| `method` | `SpamdListMethod` | live | live scripts/lab/live/configs/spamd.toml:spamd.lists.method<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.lists.method<br>unit `crates/opnrs-services/tests/spamd.rs:19` |
| `source` | `String` | live | live scripts/lab/live/configs/spamd.toml:spamd.lists.source<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.lists.source<br>unit `crates/opnrs-services/tests/spamd.rs:20` |
| **SpamdListCapability (enum)** | | | |
| `Black` | `variant` | live | live scripts/lab/live/configs/spamd.toml:spamd.lists.capability=black<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.lists.capability=black<br>unit `crates/opnrs-services/tests/spamd.rs:16` |
| `White` | `variant` | unit | unit `crates/opnrs-services/tests/spamd.rs:24` |
| **SpamdListMethod (enum)** | | | |
| `Http` | `variant` | unit | unit `crates/opnrs-services/tests/spamd.rs:19` |
| `Https` | `variant` | unit | unit `crates/opnrs-services/tests/spamd.rs:159` |
| `Ftp` | `variant` | unit | unit `crates/opnrs-services/tests/spamd.rs:228` |
| `File` | `variant` | live | live scripts/lab/live/configs/spamd.toml:spamd.lists.method=file<br>live scripts/lab/live/configs-192.168.100.144/spamd.toml:spamd.lists.method=file<br>unit `crates/opnrs-services/tests/spamd.rs:27` |
| `Exec` | `variant` | unit | unit `crates/opnrs-services/tests/spamd.rs:244` |

## Prioritized gap list (highest risk first)

Ranked by security/availability impact and by how weak the current evidence is. "unit only" is better than "none", but neither exercises the real daemon.

1. **AAA LDAP backend (admin/API authentication).** `AuthConfig.ldap` is never configured live. AAA RADIUS is live-tested through the API by `scripts/lab/live/test_aaa_radius.sh` and `test_parity_aaa_security.sh`, and captive portal LDAP/AD now has a live ldapd test (`scripts/lab/live/test_captiveportal_ldap.sh`), but the AAA administrator login path is unit/e2e only (`crates/opnrs-auth/src/aaa.rs`, `crates/opnrs-web/tests/auth_aaa.rs`, `e2e/tests/10-auth-aaa-backup.spec.ts`).
2. **pf timeouts and optimization.** No live fixture sets `firewall.settings.timeouts` or `optimization`. Covered by `e2e/tests/04-network-firewall.spec.ts` and `21-ddos-protection.spec.ts`, plus unit render/validation in `crates/opnrs-pf/tests/render.rs` and `ddos_protection.rs`.
3. **pf adaptive syncookies under flood.** `test_syncookies_flood.sh` floods spoofed SYNs against `syncookies_off.toml` and `syncookies_always.toml` and asserts state-table growth and legitimate-connection behavior. The `adaptive` mode used by `ddos.toml` is only asserted as a pf.conf line in `test_ddos.sh`; no test checks adaptive activation under flood.
4. **IPsec EAP-RADIUS / EAP-MSCHAPv2 authentication.** `IpsecAuthMethod::{EapRadius,EapMschapV2}` are only unit-tested (`crates/opnrs-services/tests/ipsec.rs`); no live IPsec test uses them. This is the RADIUS/AAA path inside IPsec.
5. **SNMPv3 auth protocols and privacy ciphers.** `SnmpAuthProtocol::{Md5,Sha1,Sha224,Sha384,Sha512}`, `SnmpEncCipher::Des` and `SnmpOidType::Integer` have no test reference; `snmpd.toml` uses sha256, aes and a string OID.
6. **Unwind resolver types.** Only `forwarder` is tested (`unwind.toml` plus a unit test in `crates/opnrs-services/src/unwind.rs`); `DoT`, `oDoT-forwarder`, `recursor`, `oDoT-autoconf`, `autoconf` and `stub` have no reference in any corpus.
7. **HA pfsync tuning and config-sync token.** `PfsyncConfig.syncpeer` and `maxupd` are e2e only (`e2e/tests/20-network-extended.spec.ts`), and `HaConfigSync.peer_token` is unit only. CARP interfaces, pfsync device/defer and sasyncd failover are live-tested.
8. **Relayd redirects and logging options.** `RelaydConfig.redirects` and the `log_*` switches are unit only (`crates/opnrs-services/tests/relayd.rs`); live fixtures exercise relays and routers but not redirects.
9. **Monitoring alert rules and notification channels.** `monitoring.toml` covers only the daemon basics. `AlertRule` fields, `AlertMetric`/`AlertSeverity` variants and most `SmtpConfig` are e2e or unit only (`crates/opnrs-services/tests/monitor.rs`, `e2e/tests/12-native-services.spec.ts`).
10. **Config surface with no exercise at all.** `OpenVpnInstance.tls_key_path` (parsed by `crates/opnrs-web/src/ui/parity.rs` but never set in a test) and `PluginsConfig.settings` (only the TOML roundtrip in `crates/opnrs-config/tests/config_tests.rs`; no plugin reads it) are the only remaining fields with no test reference.
