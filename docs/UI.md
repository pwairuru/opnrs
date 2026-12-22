# Web UI

The UI uses server-rendered Axum 0.8 and Askama 0.12 templates at `/` with a matching JSON API under
`/api/v1`. It follows OPNsense's layout and interaction model and keeps zero inline scripts or
styles (strict CSP).

## Layout and visual language

The reference is the OPNsense 24.x default light theme (`crates/opnrs-web/static/app.css`, 2,500+
lines).

The top navbar (`.page-head nav.navbar`) is white, about 55 px tall, with a subtle shadow. On the
left are the brand logo (`/static/logo.svg`, orange `#C03E14` mark) and wordmark. On the right are
the menu search box (`#menu-search`) and the account button (`#account-toggle`), which shows
`username@hostname.domain` and the role badge. The button opens the account and appearance popover
(`#account-menu`) with Theme, Primary colour, Interface size and Logout. On narrow screens the
username hides and the role badge stays visible.

The sidebar (`aside.page-side#navigation`) is fixed, 230 px wide, white, with a right border. It
has collapsible menu groups for each section (Lobby, System, Interfaces, Firewall, Services, VPN,
Routing, Status, Diagnostics) with inline SVG icons, chevrons and an active item highlight. Under
960 px it collapses into an off-canvas drawer (hamburger `#nav-toggle`, body class `nav-open`).

The content area uses a `#F7F7F7` background and a page header strip (`#FBFBFB`) with a breadcrumb
(`section / page`), a large `h1` and an action slot. It also has panels (white cards with `#E5E5E5`
border), striped tables, forms (`.form-grid` with 1 to 3 columns), buttons (primary `#C03E14`),
badges, alerts, empty states and a footer with the version.

Themes use `html[data-theme="opnsense"|"opnsense-dark"]` with CSS custom properties (101 tokens).
The account popover offers Light, Dark and System options. System follows the browser
`prefers-color-scheme` setting and updates live when the operating system changes. The preference
is stored in browser `localStorage` under `opnrs.theme` as `opnsense`, `opnsense-dark` or `system`.
The `html[data-theme-preference]` attribute records the selected preference, while `data-theme`
holds the resolved light or dark theme. `/static/theme.js` applies the stored value before first
paint, and `web.theme` supplies the server default for new browsers and pages.

The account popover offers six primary colour presets (OPNrs Orange, Ocean Blue, Forest, Indigo,
Plum and Slate), a native custom colour picker and Reset. The choice is stored in `localStorage`
under `opnrs.accent`. `/static/theme.js` derives hover, active, link, focus, soft background, role
badge, selection, table hover, apply accent and login glow tokens for the resolved light or dark
theme, and chooses readable button text. The default orange leaves the stylesheet tokens untouched.
The logo and favicon remain the fixed brand mark.

The account popover has a Compact switch for interface size, stored in `localStorage` under
`opnrs.density` and reflected as `html[data-density="standard"|"compact"]`. Compact reduces the
base font to 13px, shrinks buttons, inputs, table cells, panels, sidebar and navbar spacing, and
keeps touch targets at least 36px on phones and coarse pointers.

Icons come from an inline SVG sprite in `base.html`: `#icon-laptop`, `server`, `network`, `shield`,
`services`, `tag`, `clock`, `globe`, `radio`, `lock`, `route`, `settings`, `sun`, `moon`,
`activity`, `tool`, `search` and `arrow-left/right`.

For responsive layout, grids collapse, tables scroll horizontally, and mobile gets a drawer and
backdrop.

## Templates (`crates/opnrs-web/templates/`)

- `base.html`: icon sprite, navbar, sidebar, page header, apply banner, flash/error alerts,
  `{% block content %}`, footer, toast container, `<meta name="csrf-token">`.
- `login.html`: branded centered login card (logo, title, subtitle, error alert, CSRF hidden
  input, `next` hidden field, footer version/host).
- `error.html`: branded error page (`Error <status>`, message, validation issue list, back link).
- `partials/ip_fields.html`, `partials/ip_fields_default.html`: IPv4/IPv6/MTU form fields
  (mode none/dhcp/static, address, prefix bits, MTU; IPv6 none/autoconf/static: no DHCPv6 option,
  unsupported by OpenBSD base).
- `partials/endpoint_src.html`, `partials/endpoint_dst.html`: source/destination endpoint fields
  (negate, address type any/host/network/alias/interface + value, port type any/port/range/alias +
  value).
- `dashboard.html`: charts grid + 5 widgets (system info, firewall/pf, interfaces table, services
  badges, routing table) + configuration notes.
- `system_general.html`, `system_users.html`, `system_user_edit.html`, `system_tokens.html`,
  `system_plugins.html`, `system_backup.html`, `system_audit.html`, `system_password.html`.
- `network_interfaces.html`, `network_interface_edit.html`, `network_vlans.html`,
  `network_vlan_edit.html`, `network_bridges.html`, `network_bridge_edit.html`,
  `network_trunks.html`, `network_trunk_edit.html`, `network_gateways.html`,
  `network_gateway_edit.html`, `network_routes.html`, `network_route_edit.html`,
  `network_settings.html`.
- `firewall_rules.html`, `firewall_rule_edit.html`, `firewall_aliases.html`,
  `firewall_alias_edit.html`, `firewall_schedules.html`, `firewall_schedule_edit.html`,
  `firewall_settings.html`, `firewall_port_forward.html`, `firewall_port_forward_edit.html`,
  `firewall_outbound.html`, `firewall_outbound_edit.html`.
- `services_dhcp.html`, `services_dns.html`, `services_rad.html`, `services_ntp.html`,
  `services_wireguard.html`, `routing_bgp.html`, `routing_ospf.html`.
- `services_dhcpclient.html`, `services_dhcrelay.html`, `services_httpd.html`,
  `services_unwind.html`, `services_snmpd.html`, `services_lldpd.html`, `services_smtpd.html`,
  `services_proxies.html`, `services_ftpd.html`, `services_rarpd.html`,
  `services_webfilter.html`, `services_antivirus.html`, plus
  `services_relayd/nsd/inetd/ifstated.html`, `vpn_ipsec.html`, `vpn_npppd.html`, and the
  extra routing pages.
- `status_interfaces.html`, `status_routes.html`, `status_services.html`,
  `diagnostics_ping.html`, `diagnostics_traceroute.html`, `diagnostics_dns.html`.

Every template struct owns a `common: PageCommon` (username, role, csrf token, theme, app version,
hostname/domain, title, breadcrumb labels, menu tree with active states, dirty flag, flash
message/kind, error message). Flash messages come from `?flash=<text>&kind=success|danger|warning|info`
on redirects.

## Pages map

| Path | Handler (Rust) | Menu label | Notes |
|---|---|---|---|
| `/login`, POST `/login` | `ui/mod.rs` | - | Login form, rate-limited, CSRF double submit, safe `next`. |
| POST `/logout`, `/apply` | `ui/mod.rs` | - | Logout; apply (operator+). |
| `/` | `ui/dashboard.rs` | Lobby ▸ Dashboard | Widgets + SVG charts. |
| `/system/general` | `ui/system.rs` | General Settings | Hostname/domain/TZ/DNS/TLS. |
| `/system/users[/{id}/edit]` | `ui/system.rs` | Users | Create/edit/role/disable/password/delete (admin). |
| `/system/password` | `ui/system.rs` | Change Password | Self password change (revokes sessions). |
| `/system/tokens` | `ui/system.rs` | API Tokens | Create (secret once), delete (admin). |
| `/system/plugins` | `ui/system.rs` | Plugins | Enable/disable with dependency validation (admin). |
| `/system/backup` | `ui/system.rs` | Backups & Revisions | Revisions list, rollback, export link, import textarea (admin). |
| `/system/audit` | `ui/system.rs` | Audit Log | Last 200 audit events (admin). |
| `/interfaces/assignments[/edit/{name}]` | `ui/network.rs` | Interfaces | Physical interface config. |
| `/interfaces/vlans`, `/interfaces/bridges`, `/interfaces/trunks` (+ edit) | `ui/network.rs` | VLANs/Bridges/Trunks | VLAN/svlan with rxprio/txprio, bridge, trunk protocols (OpenBSD 8.0 excludes LACP on trunk). |
| `/interfaces/aggr[/edit/{id}]` | `ui/network.rs` | Link Aggregation (LACP) | `aggr(4)` members, lacpmode active/passive, lacptimeout slow/fast, rdomain, addressing. |
| `/interfaces/mpls[/edit/{id}]` | `ui/network.rs` | MPLS | MPE/MPW/MPIP interfaces with label, tunneldomain, pseudowire neighbor, PWE control-word/FAT options. |
| `/interfaces/rdomains[/edit/{id}]` | `ui/network.rs` | Routing Domains | rdomain registry, assigned devices/routes summary, `<service>_rtable` rc.d mapping. |
| `/interfaces/pppoe`, `/interfaces/tunnels`, `/interfaces/ha` | `ui/native_network.rs` | PPPoE/Tunnels/HA | Full PPPoE peer/SPPP options, GIF/GRE/MGRE/EGRE/NVGRE/VXLAN modes and generic tunnel options, CARP/pfsync/config sync. |
| `/interfaces/gateways`, `/interfaces/routes` (+ edit) | `ui/network.rs` | Gateways / Static Routes | Gateways and static routes. |
| `/interfaces/settings` | `ui/network.rs` | Settings | Router sysctl tunables overview. |
| `/firewall/rules[/new|/{id}/edit]` | `ui/firewall.rs` | Firewall ▸ Rules | List with move up/down, toggle, edit, delete; editor includes the DDoS protection and connection limits fieldset. |
| `/firewall/aliases[/{id}/edit]` | `ui/firewall.rs` | Aliases | Host/network/port/URL aliases. |
| `/firewall/schedules[/{id}/edit]` | `ui/firewall.rs` | Schedules | Weekday + time windows. |
| `/firewall/settings` | `ui/firewall.rs` | Settings | pf options, syncookies, state-defaults, reassembly, limits and timeouts. |
| `/firewall/ddos` | firewall UI module | DDoS Protection | Global protection summary, live pf counters, overload tables with Flush/Delete actions and protected rule summary. |
| `/firewall/shaper` | `ui/native_firewall.rs` | Traffic Shaping | Native PF bandwidth queues and policies plus state/source limiters and priority/delay classes. |
| `/services/captiveportal` | `ui/native_services.rs` | Services ▸ Captive Portal | Portal auth methods, vouchers, sessions, template settings and MAC/IP/network bypass entries. |
| `/firewall/nat/port_forward[/{id}/edit]` | `ui/firewall.rs` | Port Forward | Destination NAT. |
| `/firewall/nat/outbound[/{id}/edit]` | `ui/firewall.rs` | Outbound NAT | Source NAT (`match ... nat-to`). |
| `/services/dhcp`, `/services/dns`, `/services/rad`, `/services/ntp` | `ui/services.rs` | Services ▸ … | Service forms + list add/remove sub-forms. |
| `/services/relayd`, `/services/nsd`, `/services/inetd`, `/services/ifstated` | `ui/edge.rs` | Services ▸ … | Relayd global/relay/redirect/router forms (all scheduling modes, checks, TLS, proxy-protocol, rtable), NSD zones/records, inetd services, ifstated state machine. |
| `/services/spamd` | `ui/spamd.rs` | Services ▸ Spamd | Full spamd/spamlogd options, lists and `all:` order, allowed domains, PF diversion interfaces; sync key is write-only and redacted. |
| `/services/radiusd` | `ui/gateway_extra.rs` | Services ▸ RADIUS Server | radiusd listeners, clients, modules/options and authenticate/filter/accounting rules; shared secrets are write-only and redacted. |
| `/services/tftpd`, `/services/bgplgd`, `/routing/rtrd` | `ui/gateway_extra.rs` | Services/Routing ▸ … | TFTP server, BGP looking-glass FastCGI server and RPKI-to-Router cache settings with rendered flag previews. |
| `/services/ftpd`, `/services/rarpd` | `ui/gateway_extra.rs` | Services ▸ FTP Server / Reverse ARP | All ftpd(8) flags with previews, allowed networks, passive ports and anonymous confirmation; rarpd interfaces/flags and MAC/hostname/IP entry CRUD with managed /etc/hosts block. |
| `/services/webfilter` | `ui/webfilter.rs` | Services ▸ Web Filter | Web filter settings, policy tester, policy/category/category-source/block-page forms, source sync status and sync actions. |
| `/services/antivirus` | `ui/webfilter.rs` | Services ▸ Antivirus | Capability panel (package/memory readiness) and optional ClamAV/c-icap/Squid ICAP settings. |
| `/services/squid` | `ui/parity.rs` | Services ▸ Squid Proxy | Adds proxy-user CRUD (write-only passwords hashed APR1-MD5 crypt), delay pools and SSL bump settings to the existing Squid form. |
| `/services/dhcpclient`, `/services/dhcrelay` | `ui/net_extra.rs` | Services ▸ … | DHCPv4/DHCPv6-PD/SLAAC client daemons and dual-stack DHCP relay; v4 client interfaces and PD rules; relayv4/v6 settings. |
| `/services/httpd`, `/services/unwind`, `/services/lldpd` | `ui/net_extra.rs` | Services ▸ … | HTTP servers/locations and generated index docs, unwind forwarders/blocklist/force rules, LLDP toggle. |
| `/services/snmpd` | `ui/net_extra.rs` | Services ▸ … | SNMP listener/community/system fields, SNMPv3 users and custom OIDs; community/auth/enc keys are write-only and never rendered back (only "set" indicators). |
| `/services/smtpd`, `/services/proxies` | `ui/net_extra.rs` | Services ▸ … | Local delivery/outbound relay SMTP settings; FTP/TFTP proxy listener/interface/pf-anchor settings. |
| `/vpn/wireguard` | `ui/services.rs` | VPN ▸ WireGuard | Interfaces/peers; secrets never rendered. |
| `/vpn/ipsec` | `ui/ipsec.rs` | VPN ▸ IPsec | IKEv2/IKEv1 tunnels and sasyncd failover; PSK/shared key only shown as `set`. |
| `/vpn/npppd` | `ui/npppd.rs` | VPN ▸ PPTP/L2TP | L2TP/PPTP settings and local users; passwords never rendered. |
| `/routing/bgp`, `/routing/ospf` | `ui/services.rs` | Routing ▸ BGP/OSPF | Dual-stack BGP and unified OSPF (per-interface `inet`/`inet6` family selector renders `ospfd` + `ospf6d`). |
| `/routing/rip`, `/routing/eigrp`, `/routing/ldp`, `/routing/dvmrp`, `/routing/mrouted` | `ui/routing_extra.rs` | Routing ▸ … | Unified RIP/RIPng (ripd + route6d), dual-stack EIGRP/LDP, DVMRP, mrouted. |
| `/status/interfaces`, `/status/routes`, `/status/services` | `ui/diagnostics.rs` | Status ▸ … | Live parsed status; `/status/services` includes Start/Stop/Restart actions for operators. |
| `/diagnostics/ping|traceroute|dns` | `ui/diagnostics.rs` | Diagnostics ▸ … | Validated commands, output in `.code-output`. |
| `/diagnostics/tables` | `ui/diagnostics.rs` | Diagnostics ▸ Firewall Tables | Live pf tables with a per-table Flush action (CSRF, write role, audited). |

## Web filter, legacy services, portal bypass and shaping UI

The web filter page `/services/webfilter` has a settings form (enabled, default allow/deny,
authentication requirement, match logging, description), an inline policy tester with escaped
result table, and CRUD forms for policies (subject any/user/group/network, categories, domains,
paths, keywords, action, schedule, block page, antivirus flag, logging), categories, category
sources (domain list or hosts file, URL, interval, optional SHA-256) and block pages. Source rows
show cached status/count and have per-source and sync-all actions. Device MAC subjects are not
offered because OpenBSD Squid lacks a MAC ACL type. `/services/antivirus` shows ClamAV/c-icap
package and memory capability status and edits the optional scanning stack settings.

Legacy pages `/services/ftpd` and `/services/rarpd` expose every model field with flag previews.
The rarpd page adds MAC/hostname/IPv4 entry forms and explains the managed `/etc/ethers` and
`/etc/hosts` block. The captive portal page adds a bypass entries panel with a spoofing warning,
active/expired/disabled status badges, add and delete forms.

The Squid page adds proxy user rows (passwords accepted write-only and hashed with APR1-MD5 crypt;
hashes are redacted on read), delay pool CRUD and SSL bump settings with a trust/legal warning.
The traffic shaping page `/firewall/shaper` adds native bandwidth queue definitions and shaping
policies alongside the existing limiters/classes, with help text stating that PF queueing is
egress-only and requires one default leaf queue per interface. The firewall rule editor adds a
`queue` selector populated from explicit queues and generated `pol_<name>` policy queues.

## Firewall DDoS protection

### Firewall settings

The `/firewall/settings` form adds a syncookies select (`never`, `adaptive` or `always`; default `adaptive`), state-defaults checkboxes for `pflow` and `no-sync`, and a reassemble select with default, yes, no, yes with `no-df` and no with `no-df` choices. It has limit inputs for states, src-nodes, frags, tables, table-entries, anchors and pktdelay-pkts. The form does not offer a `limit_src_states` input because OpenBSD 8.0 `pfctl` rejects `set limit src-states`; per-rule `max-src-states` is the supported option.

### Rule editor

The new and edit rule forms (`/firewall/rules/new`, `/firewall/rules/{id}/edit`) add a "DDoS protection and connection limits" fieldset.

| Form field | Control | pf option |
|---|---|---|
| `max_src_states` | Number input | `max-src-states` |
| `max_src_nodes` | Number input | `max-src-nodes` |
| `max_src_conn` | Number input | `max-src-conn` |
| `max_src_conn_rate_count`, `max_src_conn_rate_seconds` | Number inputs | `max-src-conn-rate C/S` |
| `source_track` | Select: empty (none), `rule` or `global` | `source-track` |
| `overload_table` | Text input | `overload <table>` |
| `overload_flush` | Select: empty or `none`, `flush` or `global` | Flush suffix on `overload` |
| `no_sync` | Checkbox | `no-sync` |

Form posts that omit the new fields remain valid and default to empty or false.

### DDoS protection page

The Firewall menu includes a "DDoS Protection" entry for `/firewall/ddos`. The entry and page are gated by the firewall plugin, so disabling the plugin removes the menu entry and returns the plugin-disabled 404. The page shows:

- Global protection summary with a link to `/firewall/settings`.
- Live pf counters parsed from `pfctl -s info` when available: state entries, state limit, source limit and synproxy.
- Overload tables referenced by enabled rules, populated from `pfctl -t NAME -T show`, with a Flush button per table (`POST /firewall/ddos/tables/{name}/flush`) and a delete button per entry (`POST /firewall/ddos/tables/{name}/entries/delete`). An empty state explains when no rule uses overload tables.
- Protected and rate-limited rules with a limits summary and edit links.

Flush and delete actions require a write role (operator or admin) and CSRF protection, and they write the `firewall.table.flush` and `firewall.table.delete` audit events. Viewers see the page read-only and their POSTs are rejected with 403. The Diagnostics Firewall Tables page (`/diagnostics/tables`) adds a Flush button per table that posts to `/diagnostics/tables/{name}/flush` with the same CSRF, write-role and audit checks.

## Dashboard

The dashboard is an operational overview built from the cached `SystemStatus` snapshot and the
retained metric history. It starts with a health banner (firewall state, configuration state,
interface count and command failures), six metric tiles (firewall, system load, memory, storage,
interfaces up and enabled services), three live charts and five detail widgets (System
Information, Firewall (pf), Interfaces, Services and Routing Table).

`collect_status` collects the fast status commands (`uname -sr`, `ifconfig -a`, IPv4 and IPv6
routes, `pfctl -s info`, `netstat -i -b -n`) plus host health commands (`uptime`, `vmstat`,
`df -h /`). Host metrics are stored under `metrics` on `SystemStatus`: three load averages, CPU
user/sys/idle percentages, memory used/free MiB and root filesystem size/used/available/percent.
`pfctl -s info` also records half-open TCP, searches (total and per-second rate), inserts and
removals. The enabled-services list from `rcctl ls on` is cached with a 300 s TTL and refreshed
in the background, so slow `rcctl` runs do not block page loads or the 5 s sampler.

`opnrs-web/src/status.rs` parses `netstat -i -b -n` `<Link>` rows into per-interface cumulative
counters. `collect_status` calls `AppState::record_metrics`, storing up to 60 `MetricSample`s
(`at`, `pf_entries`, `rx_bytes`, `tx_bytes`, `dirty`) in a mutex-protected `VecDeque`.

`ui/dashboard.rs` builds the chart view models:

| Panel | Content |
|---|---|
| Interface Traffic | RX/TX bytes per second over the last 40 intervals. The SVG plot has five Y-axis rate ticks (`0 B/s` up to the scaled axis maximum) and X-axis local-time labels (`HH:MM:SS`) at the first, middle and last sample, with endpoint dots and a peak/sample meta row. |
| PF State Table | `pf_entries` history with integer Y-axis ticks and local-time X-axis labels, plus current, peak and sample count. |
| Interface Traffic Volume | Per-interface horizontal RX/TX bars scaled to the busiest interface, with human-readable totals (`B`, `KiB`, `MiB`, `GiB`, `TiB`). |

With fewer than one interval of history the two line charts show a "Collecting traffic samples..."
placeholder; `opnrsd serve` samples every 5 s in a background blocking task. `--simulate`
advances counters on each `netstat` call so charts fill after about 10 s.

The dashboard polls `GET /api/v1/status/charts` every 5 s. `static/app.js` updates the SVG
polylines, Y/X tick marks, endpoint dots, legends, peak/sample meta, interface bars and the "last
update" clock in place without reloading the page. The endpoint reads only the retained metric
history and cached status snapshot and runs no commands. Page and API status reads also use the
cached `SystemStatus` snapshot.

The detail widgets show host resource metrics and configuration state, pf state and counter
details with firewall rule/alias/NAT counts, an interface table with link state and RX/TX totals,
enabled rc.d services plus configured feature chips (DNS, DHCPv4, NTP, Router Advertisements,
WireGuard), and default IPv4/IPv6 gateways above the route table.

Unit and integration tests cover metric parsers, byte formatting, rate computation, counter
resets, axis ticks, plot bounds, bars, cached status serving and the live charts endpoint.

## Forms, CSRF, flash and error UX

- Every state-changing form includes `<input type="hidden" name="_csrf" value="{{ common.csrf_token }}">`.
  Handlers call `verify_form(&actor, &form)` (constant-time compare). A missing or wrong token
  returns a 403 branded error page.
- Successful mutations redirect (303) to the page with `?flash=<message>&kind=success`. The
  handlers render validation and invalid-input errors as branded HTML error pages (400/403/404/409/422)
  listing validation issues (`path: message`).
- Deletes/rollbacks/imports use `js-confirm` `data-confirm` attributes handled by delegated
  listeners in `app.js` (no inline `onclick`).
- The base template renders an orange `.apply-banner` whenever `dirty` is set; its form posts to
  `/apply` and redirects with success/failure flash.
- Disabled plugins own no UI entries: their sidebar items are omitted, direct pages/forms and
  their API endpoints return a branded 404 (message "plugin <id> is disabled"), and re-enabling restores
  them immediately. The dashboard hides the `Firewall (pf)` widget and `Add firewall rule` action
  when the `firewall` plugin is disabled. Dependency validation still blocks disabling a plugin
  while enabled plugins depend on it.
- When the daemon runs with `--simulate`, every UI page shows a non-dismissible red
  `.simulation-banner` (`id="simulation-banner"`, role=alert) stating that interfaces, routes, pf
  states and traffic counters are mocked (the simulator uses fake em0/em1/wg0 data). The banner is
  absent on real OpenBSD deployments (`/api/v1/health` and `/api/v1/status` expose
  `"simulated": false`). The simulation banner is intentionally not an `.alert` inside page
  content, so flash messages keep their existing selector/layout.

## Dynamic form fields and interface selection

Optional form sections are hidden until their controlling selection makes them relevant. The browser helper in `static/app.js` reads `data-show-when` attributes on any element. Conditions use `field:value`, comma-separated values, `field:checked`, `*` for non-empty values, `!` to invert a clause, `&&` for AND and `||` for OR. For example, the captive portal LDAP backend uses `data-show-when="auth_methods:ldap || auth_mode:ldap"`, and the firewall TCP flags fieldset uses `data-show-when="protocol:tcp"` with the flag controls nested under `data-show-when="use_flags:checked"`.

Hidden controls are still submitted by default so stored values and write-only secrets are preserved when a section is collapsed. Add `data-disable-when-hidden` when a hidden control would otherwise fail cross-field validation, such as disabled firewall TCP flags, ICMP type fields, routing family options or relayd health check fields. The helper disables descendants inside those elements while hidden and re-enables them when shown again.

Single interface selections use `<select>` populated from configured devices, and multi-interface selections use `<select multiple>`. `PageCommon.devices` carries the configured device names for every page, while `ui::interface_options` marks selected values and keeps previously stored names that are no longer in the configured list. Multi-select handlers parse repeated form keys with `ui::form_list`, which also accepts legacy newline or comma separated submissions from API clients and older forms. Constrained values such as PF TCP flags use multi-selects instead of free text.

Guardrail tests in `crates/opnrs-web/tests/ui_interface_controls.rs` scan the templates for interface fields regressing to text inputs, textareas or datalists, verify that core optional sections keep their `data-show-when` markers, and exercise repeated multi-select submissions. The Playwright spec `e2e/tests/22-interface-conditionals.spec.ts` covers conditional visibility, multi-select persistence and TCP flag comboboxes in a browser.

## Static assets (`crates/opnrs-web/static/`)

- `app.css` (~50 KB / 2,500 lines): theme variables, layout, components, chart styles, responsive
  rules, focus-visible outlines, reduced-motion support.
- `theme.js`: synchronous pre-paint script that applies `opnrs.theme`, `opnrs.accent` and
  `opnrs.density` from `localStorage`, resolves the System theme, derives accent tokens for the
  resolved light or dark theme and exposes `window.opnrsAppearance` for the account popover.
- `app.js` (~17 KB): strict-mode IIFE with the account and appearance popover, mobile nav toggle,
  sidebar accordion, menu search with restore, delegated confirm dialogs, toasts
  (`window.opnrsToast`), copy-to-clipboard, CSRF-aware `window.opnrsApi(path, options)` fetch helper,
  and `data-show-when` conditional field handling.
- `logo.svg`, `favicon.svg`: self-hosted brand marks (shield + flame + brick motif, `#C03E14`).
- Served from embedded `include_str!` with explicit `Content-Type` and
  `Cache-Control: public, max-age=0, must-revalidate`.

## Accessibility and security in UI

- Semantic landmarks (`header`, `aside`, `nav`, `main`, `footer`), labels on all inputs, ARIA
  labels on icon buttons, visible focus styles.
- No inline `<script>` or `style=` attributes anywhere in templates; only same-origin static
  assets under CSP; HTML auto-escaped by Askama. XSS/template-injection tests and Playwright
  `06-ops-security` verify escaping and that injected scripts never execute.
- Secrets are never placed in HTML: WireGuard private/preshared keys and BGP passwords are masked
  (`(configured, hidden)`, `set`); token secrets are shown once on creation response only.

## Screenshots

The Playwright suite generates these in `e2e/screenshots/`: `login.png`, `dashboard.png`,
`dashboard-charts.png`, `dashboard-dark.png`, `dashboard-mobile.png`,
`dashboard-mobile-sidebar.png`, `theme-toggle-light.png`, `theme-toggle-dark.png`,
`account-menu-open.png`, `account-menu-compact.png`, `account-menu-mobile.png`, `login-mobile.png`, `system-*.png`, `interfaces.png`,
`gateways.png`, `firewall-rules.png`, `firewall-rule-edit.png`, `firewall-aliases.png`,
`nat-*.png`, `services-*.png`, `vpn-wireguard.png`, `routing-*.png`, `status-*.png`,
`diagnostics-dns.png`, `dashboard-after-apply.png`.

## Man page documentation

Every page owned by a plugin renders a small `Docs` button (`button[data-docs-open]`) in `.page-actions`. The button opens a non-modal right-side drawer, `#docs-drawer`, that is hidden and marked `aria-hidden="true"` until opened. Opening sets `aria-hidden="false"`; pressing Escape or using the drawer close button hides it again and resets the trigger's `aria-expanded="false"`. There is no backdrop element and the page behind the drawer stays interactive.

Each plugin declares its manuals in `PluginInfo::manpages`, and the drawer shows only those entries for the current page's plugin as tabs (`button[data-doc-tab]`). Tabs carry `data-doc-label`, `data-doc-source` (`internal` or `external`) and either `data-doc-endpoint` or `data-doc-href`. On `/interfaces/trunks` the tabs are `trunk(4)`, `ifconfig(8)` and `hostname.if(5)`.

Internal entries are local OpenBSD manual pages. Selecting one fetches `/help/man/{plugin}/{name}/{section}` as JSON and renders the response into `#docs-viewer .docs-prose`. The server renders these pages locally with `mandoc`; under `--simulate` it returns a generated sample with a `Simulation mode` note and NAME, SYNOPSIS, DESCRIPTION and EXAMPLES sections. The available sections appear as `.docs-section-chip[data-doc-section]` buttons that jump to that section. When an online copy exists, the footer link marked `data-docs-external` points to `https://man.openbsd.org/`.

External entries do not load remote content. Selecting an external tab shows a `.docs-external-card` inside `#docs-viewer` with an `a[target="_blank"]` link whose `rel` includes `noopener` and whose `href` is the plugin's configured `https://` URL. The browser makes no request to the external site until the user follows the link.

Man page content follows the same strict CSP as the rest of the UI: no inline scripts or style attributes are added. Drawer behavior lives in the static `app.js` asset and its styling in `app.css`.

On narrow viewports the right-side drawer is constrained to the viewport width and height so it does not overflow a mobile screen (tested at 390 x 844), and the close button remains inside the drawer.
