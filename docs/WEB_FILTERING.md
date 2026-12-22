# Web filtering, shaping and inspection: research and OPNrs implementation

This document records how established firewalls solve per-user web filtering,
traffic shaping, block pages, captive portal bypass, caching proxies and
optional antivirus scanning, and documents the OPNrs implementation that grew
out of that research.

Implemented in OPNrs:

- Web filter policy engine, category files and source updates:
  `crates/opnrs-services/src/webfilter.rs`, the `webfilter` plugin, `[webfilter]`
  configuration, `/api/v1/webfilter`, `/services/webfilter`.
- Squid proxy extensions for proxy users, SSL bump settings, delay pools,
  custom block pages and optional ICAP antivirus:
  `crates/opnrs-services/src/squid.rs`, `crates/opnrs-services/src/antivirus.rs`,
  the `antivirus` plugin, `[squid]`, `[antivirus]`, `/api/v1/squid`,
  `/api/v1/antivirus`, `/services/squid`, `/services/antivirus`.
- Captive portal bypass entries for MAC, IPv4, IPv6 and subnet sources, with
  runtime MAC-to-PF-table tracking: `crates/opnrs-services/src/captiveportal.rs`,
  `crates/opnrs-web/src/portal_bypass.rs`, `/services/captiveportal`.
- OpenBSD 8.0 native PF bandwidth queues and shaping policies:
  `crates/opnrs-pf` (`traffic_shaping.queues`, `traffic_shaping.policies`,
  filter rule `queue`), `/api/v1/shaper`, `/firewall/shaper`.

The main products studied are OPNsense, pfSense, Cyberoam (now Sophos), Sophos
Firewall, FortiGate, and the open source components they build on: Squid, ClamAV
and OpenBSD PF. The implementation sections below describe what OPNrs actually
does; the earlier sections remain the design research and comparison.

## Identity comes first: who is the user?

Every per-user feature, filtering, shaping, quotas, reporting, needs a reliable answer
to one question: which authenticated identity owns this packet or this request?
Products answer it in different ways, and the answer determines what is possible.

### Explicit proxy authentication

The client talks to the proxy and the proxy asks for credentials. Squid supports
Basic authentication through helper programs, and OPNsense exposes the local user
database, LDAP and RADIUS as authenticators. Group
membership is what policies are attached to, so OPNsense requires the user to exist
on the firewall (imported from LDAP or created locally) before local groups can be
mapped. This model gives the strongest identity because every request carries the
proxy authorization header.

### Transparent interception

The firewall redirects traffic to the proxy with NAT, so the browser is not aware of
the proxy and cannot be asked for credentials. OPNsense documents that user based
authentication is not possible in transparent mode for this reason, and that only
host or IP based policies work there. Transparent mode is popular because it needs no
client configuration, but it trades identity away.

### Captive portal login

A web page authenticates the user and the firewall maps the resulting session to the
client IP or MAC. OPNsense supports LDAP, RADIUS (including accounting), the local
user manager, vouchers, no authentication, or a combination. The authenticated set is
exposed to PF as an alias such as `__captiveportal_zone_0`, so firewall rules can match
"authenticated users of zone 0" directly. pfSense works the same way with its own
zone model.

### Single sign on agents

Cyberoam built its product identity around user identity instead of IP addresses.
Users authenticate through a portal, a client, or directory integration, and policies
are attached to the user or group object. Sophos and FortiGate have equivalent
mechanisms: Sophos uses AD integration and its STAS agent, FortiGate uses FSSO or
LDAP/RADIUS, and web filter profiles are then applied per user group.

### IP and MAC mapping without a user

When no authentication exists, policies are per device: an IP reservation, a MAC
address, or a subnet. This is simple, but a MAC address is trivially spoofed and an IP
address can be reused by DHCP. It is a device policy, not a user policy, and the
documentation should say so.

### Multiple devices per user

A real per-user limit has to aggregate all devices of that user. That requires the
mapping from several IP addresses to one identity, usually from the authentication
source, a DHCP lease table plus directory data, or an agent. Products that only match
IP addresses quietly turn "per user" into "per device".

## Per-user and per-group web filtering

### OPNsense

OPNsense uses Squid as a forward proxy with a category based filter. The proxy ACL
page manages allowed subnets, unrestricted IPs (no authentication and no blacklist),
banned hosts, whitelists and blacklists written as regular expressions. The separate
OPNProxy plugin adds policies that bind a category set or a custom domain and path
list to users, groups and networks. It needs Redis and is designed for daily policy
updates from the OPNsense dataset.

OPNProxy's decision model is worth copying. A request is matched against the closest
matching policy, where a more specific domain or path beats a broader one. When both
an allow and a deny match, allow wins. With no policy the default is allow once the
user is authenticated, and deny when only network authentication is used. A policy
can match users and networks at the same time, and both conditions must then apply.
The plugin ships a policy tester that reports the matched policy for a user and URL,
which is essential when dozens of rules interact.

OPNsense can filter HTTPS in two modes. "Log SNI information only" allows domain
level decisions without decryption. Full SSL inspection (SSL bump) decrypts traffic
so paths and content can be filtered, at the cost of installing the firewall CA on
every client. OPNsense warns that global policies, including no-bump lists, take
precedence over plugin policies.

The older alternative is SquidGuard or e2guardian with category lists, usually UT1.
They filter by domain, URL and expression, and they do not know about OPNProxy's
policy model.

### Cyberoam

Cyberoam's core marketing claim was identity based security: firewall, web filter,
application filter and QoS policies are attached to users and groups rather than IP
addresses. Authentication happens through a web portal, the Cyberoam client, or
directory integration. Web filter policies contain category based actions for HTTP
and HTTPS, custom categories, URL groups and schedules. Cyberoam documentation states
that a custom web category takes priority over the default category when both match.
A QoS policy attached to the user or group controls that identity's bandwidth. The
transparent proxy is what feeds HTTP and HTTPS reporting and filtering.

### Sophos Firewall

Sophos attaches web policies to firewall rules, and rules can match known users or
groups from AD. A web policy evaluates its rules in order for a given user and site,
and the first match wins. Traffic shaping policies are separate objects that can be
associated with applications, application categories, web categories, users, groups,
firewall rules and WAF rules. When several associations apply to one connection,
Sophos documents this precedence: application, application category, web category,
user, group, firewall rule.

### FortiGate

FortiGate applies a web filter profile through a firewall policy. User groups come
from LDAP, RADIUS or FSSO, and the profile can grant override rights to selected
groups. Categories come from FortiGuard, with local and custom categories layered on
top per profile. This is the same pattern as Sophos: the firewall rule selects the
profile, the profile decides per category, and identity comes from an external
directory or agent.

### pfSense

pfSense offers Squid and SquidGuard as packages, plus pfBlockerNG for DNS based
blocking. Its captive portal is the identity mechanism for guests, with pass-through
MAC and IP entries that can carry bandwidth limits. It does not have a unified
per-user policy engine comparable to OPNProxy out of the box.

### Comparison

| Product | Identity source | Policy attached to | Category source | HTTPS handling |
|---|---|---|---|---|
| OPNsense | Proxy auth (local/LDAP/RADIUS), captive portal | OPNProxy policy per user/group/network | OPNProxy dataset, UT1 via SquidGuard | SNI only or SSL bump |
| Cyberoam | Portal, client, AD integration | User/group for web filter and QoS | Vendor categories plus custom | Transparent proxy, HTTPS controls |
| Sophos | AD, STAS, captive portal | Firewall rule, web policy, shaping policy objects | Sophos categories plus custom | TLS inspection options |
| FortiGate | LDAP/RADIUS/FSSO | Firewall policy with web filter profile | FortiGuard plus local categories | Certificate inspection or full inspection |
| pfSense | Captive portal, Squid auth | Squid/SquidGuard configuration | UT1 and other free lists, pfBlockerNG DNS lists | SNI or SSL bump in Squid |

Design notes for OPNrs: the policy model should have an explicit subject (user,
group, network, device), an explicit matcher (category, domain, path, regex), an
action, a schedule and a priority, and it should be testable from the UI. Allow should
beat deny on equal specificity, like OPNProxy, or the rules become unpredictable.
Identity should come from one auth service shared by proxy, portal and shaping, and
every log line should carry the resolved user.

## Categories: where to get them and how to keep them current

### Commercial databases

Commercial URL classification is sold as a subscription database or API:

- BrightCloud (Webroot) classifies URLs for web and DNS filtering and describes a database of more than 13 billion URLs.
- zvelo sells the zveloDB URL database with nearly 500 categories in more than 200 languages, aimed at OEM filtering products.
- Forcepoint publishes its URL Database with security categories such as phishing and spyware.
- FortiGuard, Sophos, McAfee/Trellix, Symantec and Palo Alto's PAN-DB provide comparable services tied to their products.

Terms differ: some allow an embedded database with periodic downloads, some are
query APIs, some are licensed per appliance or per seat. A product that ships in many
deployments needs an offline or locally cached mode because a firewall cannot stop
filtering when the vendor API is unreachable.

### Free and community lists

- UT1, maintained at Université Toulouse Capitole by Fabrice Prigent, is a free category list under CC BY-SA 4.0. OPNsense documents the full archive at `https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz` as more than 19 MB, with the adult category alone around 15 MB.
- OPNsense ships its own categorized dataset for OPNProxy and refreshes it daily through a cron task.
- DNS blocklists such as Hagezi, OISD, Steven Black and AdGuard cover ads, trackers, malware and some adult content, but they are not a general content taxonomy.
- Threat feeds such as URLhaus, OpenPhish, Spamhaus DBL and SURBL cover malware and phishing hosts and change much faster than content categories.
- Family DNS resolvers (Cloudflare 1.1.1.1 for Families, Quad9, CleanBrowsing, OpenDNS, AdGuard Family) offer a coarse category filter by resolver, with no per-user policy beyond which resolver the client uses.

The free list ecosystem is unstable. Shalla's list was discontinued, the MESD lists
were reported unreachable since 2022, and multiple forum threads document failed UT1
downloads from time to time. An implementation must treat every source as fallible
and keep the last good copy.

### Matching model

There are four practical matchers:

- Domain suffix: `.example.com` matches the domain and all subdomains. This is the only matcher that works on HTTPS without decryption, using SNI or the DNS answer.
- URL path or full URL: requires decryption, because the path is inside TLS.
- Regular expression or keyword: catches leftovers, has false positives, and should be a last resort.
- Content: MIME type, file signature, or weighted phrase scoring as in e2guardian and DansGuardian. It requires decryption and content buffering.

Lists are normally stored as a normalized domain trie with exact and suffix
matching, plus a smaller URL path table. Punycode must be normalized (`xn--` form),
CNAME chains resolved, and unknown hosts given an explicit default. A per-process
cache of recent lookups is what makes this fast at packet rate.

### Keeping categories up to date

A robust update pipeline has these stages:

1. Source registry: each source has a URL, license, format, checksum or signature, expected categories, and an update interval.
2. Scheduler: jittered cron or timer. OPNsense's OPNProxy guidance is once a day because the dataset is updated daily; threat feeds may need hourly pulls.
3. Fetch: conditional GET with ETag or Last-Modified, download to a temporary directory, verify checksum or signature, reject truncated archives.
4. Safe extraction: no absolute paths or `..` in archive entries, size limits, one file format only.
5. Parse and normalize: strip comments, lowercase, punycode, deduplicate, reject invalid entries, count entries per category.
6. Compile: build the lookup structure in a versioned directory, for example `/var/db/opnrs/categories/<source>/<revision>/`.
7. Validate: entry counts within a sanity range of the previous version, sample lookups for known domains, archive readability.
8. Atomic switch: update a `current` symlink or a manifest pointer, keep at least two previous revisions.
9. Reload: push the new data to the proxy through the normal apply transaction, with rollback if the proxy fails health checks.
10. Report: last successful update, age, entry counts, failures. Filtering must continue on the old data when an update fails.

User overrides (per-user allow or block lists) belong in a separate store and are
merged at lookup time. Otherwise every category update wipes them.

### DNS based filtering as a lighter mode

A DNS filter classifies only the queried name, which is enough for domain categories
and malware hosts. It is cheaper than a proxy and works for all protocols, but it
cannot do path or content rules, and it loses identity unless the resolver knows the
client. Per-client resolvers, resolver instances per policy, or a mapping from client
IP to user can restore policy. DoH and DoT clients can bypass the resolver unless it
is blocked or the client is configured.

## Traffic shaping per user and overall

### Concepts

Traffic shaping has two layers: a rate limiter and a scheduler. A pipe or class
represents a link with a bandwidth, a queue, a delay and a loss rate. Queues under a
pipe share its bandwidth by weight or priority. A "mask" or dynamic instance creates
one bucket per client IP or subnet, which is how per-user limits are approximated at
the firewall level. Two limits are always distinct: the aggregate ceiling for the
whole link or group, and the per-user floor or ceiling inside it.

### OPNsense and dummynet

OPNsense implements shaping with ipfw classification and dummynet pipes and queues.
A pipe emulates a link with a bandwidth, a queue and a delay. A queue implements
WF2Q+ weighted sharing inside a pipe: weights are not priorities, a low weight flow
still gets its share. Rules apply a pipe or queue to selected packets by interface,
address, port and direction. A pipe can also be assigned directly in a firewall rule.

The documented per-user recipe creates two pipes, download and upload, with a mask.
The download pipe masks on destination and the upload pipe masks on source, so each
client gets its own dynamic pipe instance of, say, 1 Mbit/s. The rules then match the
LAN network in the appropriate direction. This is per-IP shaping. It becomes per-user
only if each user has one IP or if all of a user's IPs are grouped.

OPNsense also integrates shaping with the captive portal, and its guide describes
sharing bandwidth evenly or prioritizing protocols and addresses. Since OPNsense 25.1.4
(community) and 25.10 (business), the captive portal itself moved from ipfw to pf, but
the shaper is still dummynet based.

### Squid delay pools

Squid has its own bandwidth limiter for proxied traffic, which is the only place where true per-authenticated-user shaping is native:

- Class 1: one aggregate bucket for all clients.
- Class 2: aggregate bucket plus one bucket per host on an 8 bit network.
- Class 3: buckets for subnets and hosts on a 16 bit network.
- Class 4: class 3 plus one bucket per authenticated user.
- Class 5: one bucket per tag returned by an external ACL helper.

`delay_parameters` sets a maximum and a restore rate per bucket, for example `64000/64000` for 512 kbit/s. `delay_access` selects which requests enter a pool. Class 4 is the classic per-user web throttle. Its documented limits matter: only proxied HTTP data is counted, not TCP overhead, one connection can drain a bucket and starve others, and class based pools had IPv6 problems in older Squid versions.

### Sophos and Cyberoam

Sophos shaping policies are objects associated with users, groups, applications,
web categories or rules, with the precedence order listed earlier. The global
settings apply only to outbound traffic to the WAN, while policies apply to forwarded
traffic in both directions. Cyberoam attaches a QoS policy to a user or group, which
sets the bandwidth limit and scheduling for that identity, and its docs describe
prioritizing traffic per user or group.

### OpenBSD PF queues (OpenBSD 8.0)

OpenBSD 8.0 provides native PF bandwidth queues through `queue` declarations and
the `set queue` filter option. A root queue is attached to an interface with
`bandwidth` and optional `max`; child queues name a `parent` and can set
`bandwidth`, `min`, `max`, `burst ... for ...`, `flows` and `qlimit`. Exactly one
default leaf queue is required per interface, and queues live in the main
`pf.conf`, not inside an anchor. Rules assign traffic with `set queue <name>`;
`match out on <iface> ... set queue <name>` assigns a queue without changing the
pass/block decision. Flow queueing (`flows N`) provides fair sharing between
states without separate per-user queues.

The critical constraint remains direction. PF queues shape egress only. To limit
downloads, queue on the LAN interface toward the client; to limit uploads, queue
on the WAN interface. There is no ingress shaper. Static per-user queues can be
rendered for known users or address groups, and dynamic per-IP tables or Squid
delay pools cover changing identities.

OPNrs models this with `TrafficShapingConfig.queues` (`TrafficQueue` entries) and
`TrafficShapingConfig.policies` (`ShapingPolicy` entries). A policy generates a
queue named `pol_<name>` and `match out` rules for its source addresses or for
`any` on an `Overall` policy. Policies validate their interface, parent, source
CIDRs, priority and delay metadata; rank and delay are stored on policy records,
while bandwidth and burst parameters render into queues. Explicit filter rules
can also reference a queue through the `queue` field and the rule editor. The
existing state/source limiters and `set prio`/`set delay` classes remain
available for connection limits and priority marking.

### Overall versus per-user limits

A sane hierarchy has three levels:

1. The physical link ceiling, set slightly below the real link rate so the shaper, not the upstream router, owns the queue.
2. Group shares, for example staff, guests, servers, each with a guarantee and a ceiling.
3. User buckets with a per-user ceiling and, optionally, a guarantee.

A single pipe with a mask gives every client the same ceiling but no aggregate fairness. A parent pipe with weighted child queues gives fair sharing. Combining both requires a hierarchy the scheduler supports, which is natural in HFSC and more limited in dummynet. Burst sizes should be a few hundred milliseconds of traffic, not megabytes.

Design notes for OPNrs: define a shaping policy as scope (overall, group, user, device), direction, guarantee, ceiling, priority and burst. Render it into HFSC queues plus PF rules on the correct interface. Keep the identity to address mapping in one service, update PF tables on login and logout, and expose per-queue counters for the UI. Never shape the same flow twice, once in the proxy and once in PF.

## Custom error and block pages

### Squid error templates

Squid serves local pages from `error_directory`, one template per error, such as
`ERR_ACCESS_DENIED`. `deny_info` maps an ACL to a page name, a local template file, or
a redirect URL, and supports placeholders such as `%U` for the URL and `%D` for error
details. An administrator can therefore show a different page for a category block,
an authentication failure or a quota exhaustion. SquidGuard can redirect the browser
to a CGI page that renders the block reason from templates, and e2guardian serves its
own template pages directly.

### Captive portal pages

The captive portal page is the other block page: it is shown before authentication
and can be customized per zone. OPNsense has a template manager with a default
template, URL redirection, splash and popup options. A blocked user who is not
authenticated sees the portal; an authenticated user who hits a filter rule sees the
proxy error page.

### Firewall level blocking

A plain PF block rule drops the packet silently, and a block return sends a TCP
reset or an ICMP unreachable; either way the browser shows its own generic error.
There is no way to display a custom page for arbitrary blocked traffic at the
firewall layer. To show a page for HTTP you must intercept port 80 and
redirect it to a local web server, which is exactly what a captive portal does.
HTTPS cannot be redirected to a custom page without a certificate error, unless TLS
is intercepted with a trusted CA. This is why a product's block page works for HTTP
and for proxied HTTPS, but a plain HTTPS block usually looks like a browser error.

### Design notes

Error pages should carry the block reason, the matched policy or category, the user,
a retry link, a support or appeal link, and no secrets. Return proper status codes:
403 for a policy block, 407 for proxy authentication required, 429 for a quota. Escape
all substituted values, never reflect an arbitrary URL into a redirect target, keep
pages small and cache static assets, support localization, and log the block event
with user, host, category, reason and policy id. Rate limit repeated blocks so a
looping client cannot flood the audit log.

## Captive portal bypass for MAC or IP

### OPNsense

Each captive portal zone has "Allowed addresses" for IP addresses and subnets and
"Allowed MAC addresses" for devices. Traffic from those entries bypasses the portal
without authentication. The authenticated clients of a zone are kept in an alias
named `__captiveportal_zone_<id>`, which is usable in firewall rules. Client roaming
allows several IPv6 addresses per MAC to be registered. OPNsense also supports the
modern RFC 8910 and RFC 8908 captive portal discovery via DHCP option 114, which
avoids the forced redirect for clients that understand it.

### pfSense

pfSense has a MACs tab with Pass or Block actions per MAC address, a per-entry
bandwidth up and down in kbit/s, and a redirect URL for blocked MACs. A MAC pass
entry remains valid when the client's IP changes. The Allowed IP Address tab does the
same for IP addresses with a direction (From, To, Both) and an optional bandwidth
limit. Allowed Hostnames exempts specific hostnames. The portal configuration also
has pass-through credits per MAC and a blocked MAC redirect page.

### How the bypass is implemented

Bypass entries become pass rules or tables evaluated before the portal's redirect
and default block rules. A MAC entry follows the device rather than its address, so
it survives DHCP changes as long as the portal tracks the MAC and its current
addresses. An IP entry only works while the address stays with the device, usually a
DHCP reservation or a static configuration. Portal infrastructure ports and DNS are
allowed separately for unauthenticated clients, as described in the OPNsense captive
portal documentation.

### Security caveats

MAC address bypass is spoofable by anyone on the segment. IP bypass can be stolen
when the address is reassigned. Bypass should be limited to known devices with
descriptions and audit logs, combined with DHCP static mappings, port security or
client isolation where possible. A stronger alternative is 802.1X or RADIUS MAC
authentication (MAB) on the switch or access point, which authenticates the device
before it reaches the portal network. VLAN separation of trusted and guest devices
is also cleaner than a long bypass list.

Design notes for OPNrs: model bypass entries as zone scoped records with type
(MAC, IPv4, IPv6, subnet), description, optional bandwidth limit, expiry and audit
trail. Render them as explicit PF rules before the portal anchor. Show a warning in
the UI that MAC entries are spoofable.

## Network wide proxy with caching

### Roles of the proxy

A forward proxy is the single choke point for authentication, category filtering,
TLS policy, antivirus scanning, logging and caching. Products like OPNsense,
Sophos and FortiGate can all run in explicit or transparent mode, and the proxy is
where per-user policy actually happens on HTTPS.

### Explicit versus transparent

Explicit mode: the browser is configured with the proxy address, directly or via a
PAC file, or discovered with WPAD. It can authenticate the user. Transparent mode:
a NAT redirect sends HTTP to the proxy, and optionally TLS to a bumping proxy. OPNsense
documents redirecting port 80 to `127.0.0.1:3128` and HTTPS to port 3129 with a CA.
The client has no idea a proxy exists, so it cannot be asked for credentials, and
every HTTPS certificate is re-signed by the firewall CA. The client must trust that
CA or every site shows a warning.

### What caching can store

Squid keeps hot objects in memory (`cache_mem`) and the rest on disk (`cache_dir`).
Common knobs are the cache directory type and size, `maximum_object_size`,
`minimum_object_size`, `refresh_pattern` for freshness heuristics, the replacement
policy and collapsed forwarding for concurrent identical requests.

Caching only helps when the response is cacheable and repeated. Plain HTTP still
works. HTTPS is a CONNECT tunnel and cannot be cached unless the proxy bumps it, and
even then most sites send `Cache-Control: private` or `no-store` for personalized
content. The realistic wins are operating system and package updates, static assets
from cache friendly hosts, and a reverse proxy in front of internal servers. A modern
network is mostly TLS, so a cache should be sold as a bandwidth optimization for
specific flows, not as a universal accelerator.

### SSL bump and its costs

To filter paths, scan files or cache HTTPS, Squid performs SSL bump: it presents a
certificate generated from its own CA to the client, and connects to the server
itself. Squid's own documentation warns that this is a man in the middle attack,
that it may be illegal without consent, and that clients will warn unless the CA is
trusted. Certificate pinning breaks some applications, which is why OPNsense has a
no-bump list and recommends adding every banking site to it. The CA private key
becomes a critical secret. Do not bump sites that require end to end integrity, and
make the policy visible to users.

### Proxy bypass

A proxy is only a control point if clients cannot go around it. OPNsense's guide
blocks direct HTTP and HTTPS from the client network, with the proxy as the only
allowed path. DoH, DoT and QUIC (UDP 443) are other bypass routes that need explicit
treatment. In explicit mode a PAC file can also be ignored by the client.

### ICAP

ICAP separates content adaptation from caching: the proxy sends the request or
response to an ICAP server (for example c-icap), which can scan for viruses, rewrite
content or inject a block page, then return it modified or unmodified. Squid forwards
to `icap://127.0.0.1:1344/squidclamav` in the OPNsense ClamAV setup. The ICAP server
should listen on loopback only.

Design notes for OPNrs: treat the proxy as a set of plugins behind one pipeline:
identity, category decision, TLS policy, AV, cache, shaping, logging. Make caching
optional and measurable (hit ratio, bytes saved), keep the CA key in the same secret
store as other keys, and never enable bumping by default.

## Antivirus scanning, enabled only when needed

### Where scanning happens

Antivirus on a firewall scans streams that pass through it: HTTP and FTP downloads and uploads via the proxy and ICAP, and mail if a mail gateway runs on the same box. It does not protect file shares, USB media or encrypted traffic it cannot see. It is a supplement to endpoint protection, not a replacement.

### ClamAV engine

ClamAV consists of `clamd`, the scanning daemon, and `freshclam`, the signature updater. Clients send a file over a socket with INSTREAM or scan a path. Scanning options cover PE and ELF executables, OLE2 documents with optional macro blocking, PDF, SWF, XML, HWP3, HTML, mail decoding, archives with recursion limits, and blocking of encrypted archives. The signature database is large, so OPNsense documents a minimum of 1.5 GB RAM and recommends 2 GB, otherwise the machine can be killed by the OOM killer.

### OPNsense stack

OPNsense splits the pieces into plugins: `os-clamav` for the engine, `os-cicap` for
the ICAP server, and Squid for the proxy. c-icap settings include timeouts, the number
of server processes, the listen address (loopback by default) and an admin contact.
The antivirus section enables ClamAV, selects the file types to scan, sets the
percentage of data sent for preview, allows a 204 response to avoid retransmitting
data, and decides whether to pass a file when the scan fails ("pass on error", which
is less secure but keeps traffic flowing).

Signature updates come from freshclam, and signatures stored on a RAM disk have to
be downloaded again after a reboot.

### Scan policy

A practical policy scans risky types only: executables, installers, PDF, office
documents, archives and scripts. It sets a size cap above which files pass untouched, limits archive nesting to stop zip bombs, blocks encrypted archives if the business does not need them, and defines a verdict policy: clean passes, malware blocks and logs, scanner error follows fail-open or fail-closed as configured. Quarantine and an alert are useful when blocking.

### Why optional

Scanning costs CPU, RAM, disk and latency, and the signature database is bigger than many small firewall VMs have to spare. It should be off by default, refuse to enable when the memory and disk checks fail, show signature age and update status, and degrade to pass-through with a visible warning if the scanner dies. Per-group enablement is possible if the proxy policy carries a scan flag. EICAR is the standard harmless test file, and the test suite should cover clean, malware, oversized, encrypted archive and scanner-down cases.

Design notes for OPNrs: model antivirus as an optional plugin with a capability check (RAM, disk, engine present), a clear fail-open or fail-closed setting, a per-policy scan toggle, and audit events for every verdict. Never claim that signature AV guarantees protection.

## Implementation in OPNrs

### Models, plugins and configuration

The feature set is split across the existing plugin registry and configuration
model:

| Area | Config section | Plugin | Model and renderer |
|---|---|---|---|
| Web filtering | `[webfilter]` | `webfilter` (depends on `squid`) | `crates/opnrs-services/src/webfilter.rs` |
| Squid proxy extensions | `[squid]` | `squid` (package) | `crates/opnrs-services/src/squid.rs` |
| Optional antivirus | `[antivirus]` | `antivirus` (depends on `squid`, packages `clamav` and `c-icap`) | `crates/opnrs-services/src/antivirus.rs` |
| Captive portal bypass | `[captiveportal].bypass_entries` | `captiveportal` | `crates/opnrs-services/src/captiveportal.rs`, `crates/opnrs-web/src/portal_bypass.rs` |
| PF queue shaping | `[firewall.traffic_shaping]` queues and policies | `shaper` | `crates/opnrs-pf/src/{model,render,validate}.rs` |

`webfilter` and `antivirus` are optional plugins, disabled in the default plugin
list so a default install does not pull packages or extra files. `webfilter`
requires the `squid` plugin and an enabled Squid proxy to take effect. Config
cross-validation rejects schedule references that do not exist, user/group
subjects that have no matching Squid proxy user, and authentication-required
filtering without proxy users. The webfilter engine and block page renderer are
also covered by unit tests; `antivirus` configuration and rendering are covered
by unit tests, and the live capability/status endpoint reports whether the
optional engine packages and memory budget are present.

### Policy model and evaluation

Each `WebFilterPolicy` has a unique name, enabled flag, numeric priority, subject
(`Any`, `User`, `Group`, `Network` CIDR or `Device` MAC), matchers (`categories`,
`domains`, `paths`, `keywords`), action (`Allow` or `Deny`), optional firewall
schedule, optional block page, `scan_antivirus` flag, log flag and description.
Domain entries beginning with `.` match the domain and its subdomains; bare
domains match exactly. Paths are URL path prefixes; keywords are
case-insensitive URL substrings; category matchers test the request host against
the compiled category list. A policy matches when its subject matches and any
of its configured matcher groups matches (OR); rules within one matcher group
share one ACL.

`evaluate_webfilter` is shared by the UI/API tester and the Squid rule renderer:
among matching policies the highest specificity wins (exact domain, suffix
domain, path, keyword, category in descending weight, with a small subject
bonus). Equal specificity gives Allow priority over Deny, then lower numeric
priority, then lexicographic policy name. When `require_authentication` is set,
requests without a user are denied with "authentication required". When no
policy matches, `default_action` applies. The tester returns the matched policy,
reason, specificity, block page and antivirus flag.

The Squid renderer emits ACL and `http_access` lines sorted by static matcher
rank (exact domain, suffix, path, keyword, category), with Allow before Deny,
then priority and name. It includes `allowed_networks` in every rule so webfilter
rules never widen the proxy's client-network ACL. User and group subjects use
`proxy_auth` ACLs and network subjects use `src` CIDRs. Squid 7.7 on OpenBSD
does not build an `arp` or `eui64` ACL type, so a device MAC subject is rejected
by validation with `device_subject_unsupported`; use a network subject or a
captive-portal bypass entry for MAC based policy in this implementation.

### Category sources and updates

`WebFilterConfig` holds custom `WebCategory` definitions and `CategorySource`
subscriptions. A source names one category, a URL, a format (`domain_list` or
`hosts_file`), an update interval, an optional SHA-256 checksum and a cached
domain list with last update time, status and count. The runtime updater
(`crates/opnrs-web/src/webfilter_runtime.rs`) performs an HTTP/HTTPS GET through
the shared `opnrs_runtime` client (8 MiB response cap, redirects not followed),
verifies the optional checksum, normalizes and deduplicates domains, rejects
empty results and applies a sanity threshold against the previous cached count
(new count must be at least one fifth of the previous count). A failed fetch,
checksum mismatch, sanity failure or empty list records an error status and
keeps the last good domain list. Successful updates save a config revision with
an audit event and update the applied snapshot metadata.

The UI and API can sync one source or all due sources, and the daemon runs a
background due-source tick. Category files are rendered on apply to
`/etc/opnrs/webfilter/categories/<category>.txt` with one `.domain` entry per
line for Squid `dstdomain`; a fresh apply makes them visible to Squid. The
source format support in this stage is plain domain lists and hosts files.
Archive extraction such as the UT1 `.tar.gz` bundle is not built in; an
operator can fetch and convert such a bundle to a domain list source.

### Custom block pages and Squid integration

`BlockPage` records have a name, title, HTML body, optional redirect URL and
description. HTML is sanitized against scripts, frames, embeds and inline event
handlers. Placeholders `{{reason}}`, `{{url}}`, `{{user}}`, `{{category}}`,
`{{policy}}` and `{{support_url}}` are HTML-escaped on substitution, and
redirect targets must be valid HTTP(S) URLs. The `webfilter` plugin renders a
page per enabled deny policy to
`/etc/opnrs/webfilter/block_pages/ERR_OPNRS_<name>.html`. Squid only loads
custom `deny_info` templates whose names start with `ERR_` from its
`error_directory`, so the renderer emits
`error_directory /etc/opnrs/webfilter/block_pages` and
`deny_info ERR_OPNRS_<name>.html <acl>` for each local block page, or
`deny_info <redirect_url> <acl>` when the page sets a redirect URL. When no
page is selected the built-in default page is used.

The Squid renderer (`render_squid_conf_full`) extends the existing cache,
allowed-network and blocked-domain configuration:

- Proxy authentication uses `/usr/local/libexec/squid/basic_ncsa_auth` with
  `/etc/opnrs/squid_users`. On OpenBSD 8.0 `basic_ncsa_auth` accepts APR1-MD5
  crypt hashes (`$apr1$...`) and rejects SHA-512 crypt hashes, so `ProxyUser`
  records store APR1-MD5 hashes generated by `hash_proxy_password` and
  validation requires the `$apr1$` prefix. Passwords are never stored in
  plaintext or returned by the API. `redact_squid` and `preserve_squid_secrets`
  replace hashes with `[redacted]` on read and restore them on write.
- SSL bump settings carry CA certificate/key paths, an HTTPS bump listener port,
  no-bump domains and transparent HTTPS interfaces. The PF anchor redirects port
  443 to the bump port on configured interfaces. Bumping is off by default and
  has the legal, trust-store and certificate-pinning caveats described above.
- Delay pools use `SquidDelayPool` records. `scope = authenticated` with
  `per_user = true` emits class 4 pools (per authenticated user); class 1 pools
  are aggregate limits. Limits are configured in kbit/s and converted to bytes
  per second for Squid `delay_parameters`.
- The existing cache settings (`cache_mem_mb`, `cache_dir_mb`,
  `max_object_mb`, `cache_enabled`) remain the caching controls. Transparent
  interception still disables caching for intercepted traffic.

### Captive portal bypass

`CaptivePortalConfig.bypass_entries` holds `PortalBypassEntry` records with an
ID, kind (`mac`, `ipv4`, `ipv6`, `subnet`), value, description, enabled flag,
optional expiry timestamp and optional `bandwidth_kbit`. Validation normalizes
and checks values, rejects duplicate entries and bounds the list. The portal UI
adds and removes entries and warns that MAC addresses are spoofable and IP
addresses can be reassigned.

The portal PF anchor renders active bypass rules before the redirect, allowed
host, authenticated-table and default-block rules. IP, IPv6 and subnet entries
render direct `pass in quick` rules. MAC entries share one
`pass in quick on <iface> from <opnrs_cp_bypass> to any keep state` rule per
interface because OpenBSD `pf.conf` has no MAC source match keyword; the extra
table is declared in `pf.conf` when MAC entries are enabled. The daemon's
`portal_bypass` task refreshes the table every 15 seconds from `arp -an` and
`ndp -an`, maps configured MACs to their current addresses and replaces or
flushes the table. Expired MAC entries are skipped by the runtime refresh;
expired IP/subnet rules are skipped when the anchor is rendered on apply.
`bandwidth_kbit` is metadata for external shaping integration, not a PF rule.

### Optional antivirus

The optional `antivirus` plugin renders `clamd.conf`, `c-icap.conf` and
`squidclamav.conf` under `/etc/opnrs/antivirus/`, and the Squid renderer adds the
ICAP service and adaptation lines when `[antivirus].enabled` is true. Config
options cover scan types, maximum file size, archive depth, scan timeout,
signature update interval, fail-open or fail-closed behavior, clamd socket and
ICAP listener/service name. The plugin declares the `clamav` and `c-icap`
package requirements; the appliance ISO package bundle currently carries Squid,
Suricata and OpenVPN only, so enabling the plugin on an offline bundle requires
those packages to be available online or added to the bundle. The antivirus
status API checks installed package names and host memory against
`min_memory_mb` (1.5 GiB recommended) and the UI shows whether the stack is
ready. `scan_antivirus` on a web filter policy marks requests that should be
scanned; the proxy ICAP path performs the actual scan when the stack is
installed.

### Live verification (OpenBSD 8.0 lab VM, 2026-12-21)

`test_webfilter.sh` passed live on `192.168.100.140`: Squid accepted the generated config,
`basic_ncsa_auth` authenticated the rendered APR1-MD5 user file, the policy tester and category
source sync/checksum-failure paths succeeded, and real proxied requests returned 407/200/403 with
the custom block page. `test_shaper_queues.sh` verified the native PF queue trees and kernel
anchor rules; `test_captiveportal.sh` verified bypass CRUD, anchor rules, expiry handling and
runtime ARP population of `<opnrs_cp_bypass>`; `test_antivirus.sh` verified ClamAV/c-icap config,
ICAP Squid parsing, capability status and validation. See
[PHYSICAL_TESTS.md](PHYSICAL_TESTS.md) for the full result table and the Squid/Nettle 4.0 package
compatibility finding.

### Cross-cutting implementation notes

- Filtering, shaping, portal bypass and antivirus gating live behind the plugin
  registry and the root `Config`; mutations use `mutate_config`, saving revisions
  and writing audit events, and apply remains transactional with validation,
  backup, reload and rollback.
- Category files, block pages and antivirus configuration are artifacts rendered
  by plugins and installed below `--root`. Secrets include Squid proxy password
  hashes and CA private key paths; API responses redact hashes and logs never
  include configuration contents or proxy credentials.
- On OpenBSD the sandbox unveils `/etc`, `/etc/opnrs` and `/var` writable for
  these artifacts; `/etc/hosts` and `/etc/ethers` are writable for `rarpd`, and
  `/usr/local` is executable for package daemons.
- The runtime thread pool is configurable with `--threads`,
  `--blocking-threads`, `OPNRS_THREADS`, `OPNRS_BLOCKING_THREADS` and
  `[web] worker_threads`/`blocking_threads` for resource-constrained hosts (see
  `docs/OPERATIONS.md`).
- Squid remains the policy enforcement point for HTTP and proxied HTTPS. PF
  queues shape egress bandwidth; Squid delay pools shape proxied per-user
  traffic. Use one mechanism or the other for the same flow, not both.
- On the OpenBSD 8.0 lab snapshot packages, `squid-7.7p0v0-krb5` linked with
  `nettle-4.0p0` rejected every Basic proxy credential with
  `Invalid Base64 character in authorization header`: Squid 7.7 calls Nettle's
  `base64_decode_update` with a zero destination length, while Nettle 4.0
  treats that argument as the destination buffer capacity. Direct
  `basic_ncsa_auth` checks and all OPNrs-rendered files are correct; the live
  VM used a local Squid compatibility fix for that package mismatch. Verify a
  Squid package against Nettle 4.0 before relying on proxy authentication on
  that platform, or use a Squid build that does not pass a zero capacity.

## Sources

OPNsense documentation:

- https://docs.opnsense.org/manual/opnproxy.html (OPNProxy policy model)
- https://docs.opnsense.org/manual/captiveportal.html (captive portal, allowed MAC/IP, pf migration)
- https://docs.opnsense.org/manual/shaping.html (dummynet pipes, queues, rules)
- https://docs.opnsense.org/manual/how-tos/shaper_limit_per_user.html (per-client pipe mask)
- https://docs.opnsense.org/manual/how-tos/cachingproxy.html (cache settings, proxy ACLs)
- https://docs.opnsense.org/manual/how-tos/proxywebfilter.html (UT1 categories)
- https://docs.opnsense.org/manual/how-tos/proxytransparent.html (transparent HTTP and SSL bump)
- https://docs.opnsense.org/manual/how-tos/c-icap.html and https://docs.opnsense.org/manual/how-tos/clamav.html (antivirus stack)

Squid documentation:

- https://wiki.squid-cache.org/Features/DelayPools (delay pool classes)
- https://wiki.squid-cache.org/Features/SslBump (SSL bump, legal and security warnings)
- https://www.squid-cache.org/Doc/config/deny_info/ (custom error pages)

pfSense/Netgate documentation:

- https://docs.netgate.com/pfsense/en/latest/captiveportal/mac-address-control.html
- https://docs.netgate.com/pfsense/en/latest/captiveportal/allowed-ip-address.html

Other products:

- https://docs.sophos.com/nsg/sophos-firewall/19.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/SystemServices/TrafficShaping/ (shaping policy precedence)
- https://docs.fortinet.com/document/fortigate/latest/handbook/289797/configuring-profiles (FortiGate web filter profiles)
- Cyberoam user guide, https://jkdeers.jk.gov.in/eersnew/eersnew/orders/Cyberoam%20User%20Guide.pdf (identity based policies, web categories, QoS per user)

Category and blocklist sources:

- https://dsi.ut-capitole.fr/blacklists/index_en.php (UT1)
- https://bcws.brightcloud.com/api-overview.php (BrightCloud)
- https://zvelo.com/zvelodb-url-database (zveloDB)
- https://forcepoint.com/product/feature/forcepoint-url-database (Forcepoint)

OpenBSD:

- https://www.openbsd.org/faq/pf/queueing.html (PF queueing with ALTQ, CBQ, PRIQ, HFSC)
- https://man.openbsd.org/pf.conf (queue and altq syntax)
