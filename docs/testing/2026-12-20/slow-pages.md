# Slow pages on the OpenBSD VM: /system/packages and /status/services

Read-only code analysis of OPNrs at /run/media/wairuru/filos/projects/opnrs.
Measurements come from docs/TEST_REPORT_2026-12-20.md and /tmp/opencode/ui-sweep.md:
86-page GET sweep against `opnrsd serve` on the real OpenBSD 8.0 VM
(192.168.100.140) with the real SystemExecutor, while the live suite and four
other VMs shared the disk. `/system/packages` took 60 to 90 s (three attempts
exceeded the 60 s client timeout, a later one loaded),
`/status/services` exceeded 60 s (finished about 25 s after the timeout). The
same disk was measured at roughly 0.3 MB/s during a 294 MB copy
(docs/TEST_REPORT_2026-12-20.md:92), and the binary under test was a debug build
(docs/TEST_REPORT_2026-12-20.md:16).

## 1. /system/packages

### Handler and template

- Route: `crates/opnrs-web/src/ui/packages.rs:21`
  (`.route("/system/packages", get(packages_page))`).
- Handler: `packages_page`, `crates/opnrs-web/src/ui/packages.rs:91-132`.
  It builds `common_for(...)` (ui/packages.rs:97-103), then calls
  `crate::packages::catalog_status(&state)` (ui/packages.rs:104-105), maps the
  rows and renders `system_packages.html` (ui/packages.rs:130-131).
- Template: `crates/opnrs-web/templates/system_packages.html:1-53`.
  It only reads fields;
  no template method runs a command.
- The same `catalog_status` also backs the REST API `/api/v1/packages`
  (`crates/opnrs-web/src/api_packages.rs:37-44`).

### External commands, files and caching

`catalog_status` (`crates/opnrs-web/src/packages.rs:250-274`):

| Work | Where | Cached? |
|---|---|---|
| Read `<root>/usr/local/share/opnrs/packages/manifest.txt` | `bundle_entries`, packages.rs:31-36, called at packages.rs:253 | No, re-read on every request |
| `pkg_info -e squid-*` | `package_installed`, packages.rs:138-148 (spec at 142-144), called in the loop at packages.rs:255-256 | No, re-run on every request |
| `pkg_info -e suricata-*` | same | No |
| `pkg_info -e openvpn-*` | same | No |
| `registry.dependents_for_package` | packages.rs:257-262 | In-memory, cheap |

Three catalog entries only (`opnrs_services::packages::catalog()`,
crates/opnrs-services/src/packages.rs:25-49). Each command goes through
`run_command` (packages.rs:94-103): `spawn_blocking` around
`SystemExecutor::execute`, which forks, execs, starts two pipe-reader threads
and waits (crates/opnrs-core/src/exec.rs:285-380). The calls run strictly
sequentially because of the `for` loop with `.await` inside.

There is no interface loop and OPNrs makes no network access itself. The
manifest read is one small local file.

### Cost estimate

`pkg_info` on OpenBSD is a hard link to `pkg_add`, a Perl program that loads the
`OpenBSD::*` module set (62 modules, 520 KB, per docs/PERL_REMOVAL.md:49-50) and
reads the package database in `/var/db/pkg`.

- Normal OpenBSD host, warm cache: 0.1 to 0.3 s per `pkg_info`, so the page is
  well under 1 s. Not genuinely slow.
- Loaded VM, cold cache: each invocation touches several MB (perl, libperl,
  shared libraries, modules, pkgdb metadata). At the measured ~0.3 MB/s that is
  roughly 10 to 30 s per invocation, and three sequential invocations give
  30 to 90 s, which brackets the observed 60 to 90 s.

Most likely dominant cost: repeated cold-start of the Perl `pkg_info` process,
three times, serialized. A secondary hypothesis that fits the intermittency
(three timeouts, then a successful load) is that `pkg_info` waits on package
database activity while the live suite runs `pkg_add`/`pkg_delete`
(scripts/lab/live/test_parity_packages.sh and the squid/suricata/openvpn live
tests install and remove packages). The two hypotheses are easy to separate with
debug-level exec logs (see "How to confirm" below).

Verdict: slow only under disk contention (and possibly concurrent package
operations), not genuinely slow on an OpenBSD host. The design is still
wasteful: three processes per view with no cache.

## 2. /status/services

### Handler and template

- Route: `crates/opnrs-web/src/ui/diagnostics.rs:29`
  (`.route("/status/services", get(status_services_page))`).
- Handler: `status_services_page`, `crates/opnrs-web/src/ui/diagnostics.rs:170-220`.
  Inside one `spawn_blocking` (diagnostics.rs:184-198) it:
  1. reads the cached status snapshot and keeps its enabled-services list
     (diagnostics.rs:185-186);
  2. falls back to a full `collect_status` when the snapshot is missing
     (diagnostics.rs:187);
  3. calls `gather_services_with_enabled(&st, cached_enabled)`
     (diagnostics.rs:188).
  On a join error it repeats the same work in the fallback closure
  (diagnostics.rs:192-198).
- Template: `crates/opnrs-web/templates/status_services.html:1-75`.
  It renders pf status, one table row per service and the enabled list. No
  command runs from the template.
- The REST API `/api/v1/services` runs the same `gather_services_with_enabled`
  (`crates/opnrs-web/src/api_services.rs:19-35`).

### External commands, files and caching

`gather_services_with_enabled` (`crates/opnrs-web/src/services_runtime.rs:73-166`):

| Work | Where | Cached? |
|---|---|---|
| `rcctl ls on` | services_runtime.rs:87-108, only when no cached enabled list | Yes: AppState services cache (300 s TTL, background refresh) and the status snapshot's `services` field |
| `managed_services(...)` | services_runtime.rs:78-85 -> opnrs-apply/src/runtime.rs:107-161 | In-memory only |
| `rcctl check <name>` for every managed or enabled service | services_runtime.rs:142-151, spec from `service_command(Check, ...)` at opnrs-apply/src/runtime.rs:64-71 | No cache, no timeout, sequential |

With the cached snapshot present, the page runs N = |managed services union
enabled services| `rcctl check` commands and nothing else. The sweep's dashboard
showed 14 enabled services (docs/TEST_REPORT_2026-12-20.md:42-43). Managed
services are `pf` plus every service contributed by active plugins; with a
typical lab configuration that is easily 15 to 25 more, so N is plausibly
30 to 40.

When the snapshot is missing, the page additionally runs the full
`collect_status` set (`crates/opnrs-web/src/status.rs:342-519`): `uname -sr`,
`ifconfig -a`, `route -n show -inet`, `route -n show -inet6`, `rcctl ls on`
(unless cached), `pfctl -s info`, `netstat -i -b -n`, `uptime`, `vmstat`,
`df -h /`.

The handler reads no files itself; the children read `/etc/rc.conf`,
`/etc/rc.conf.local`, `/etc/rc.d/<name>`, pidfiles and their binaries.

### Cost estimate

Each `rcctl check` is a process tree: rcctl, the `/etc/rc.d/<name>` shell
script (which sources `rc.subr`), and usually `pgrep` or a daemon-specific
check. That is several forks and execs plus script reads per service.

- Normal OpenBSD host, warm cache: 0.05 to 0.2 s per service, so 2 to 8 s for
  N = 30 to 40. Noticeable, but not 60 s. The O(N) design is genuinely heavy,
  the 60 s is not.
- Loaded VM, cold cache: 1 to 3 s per check gives 30 to 120 s, which matches
  the observed >60 s.

Most likely dominant cost: N sequential `rcctl check` invocations, each paying
cold-disk process startup. Secondary factors: no timeout on any check, so one
service whose check blocks can consume the whole budget; and a possible full
`collect_status` if the snapshot is ever missing.

No per-interface loop exists on this page. The fallback runs `ifconfig -a` once.

## 3. Comparison with the 5 s status sampler

The sampler is spawned in `crates/opnrsd/src/main.rs:1139-1174`: every 5 s it
calls `refresh_status_snapshot` (main.rs:1145-1158), which runs the same
`collect_status` command set and stores the result (`crates/opnrs-web/src/status.rs:297-328`,
`crates/opnrs-web/src/state.rs:993-1008`). A separate task refreshes `rcctl ls on`
every 300 s (main.rs:1159-1173).

- `/status/services` reuses the snapshot for pf data and the enabled list, so
  it does not duplicate the sampler's commands when the snapshot exists.
  However, the per-service running state is not part of the snapshot and is not
  cached anywhere, so every page view (and every API call) re-probes all N
  services. Two concurrent clients double the probes.
- If the snapshot is absent (startup, or the request races the first sampler
  tick), the page duplicates the entire sampler collection on the request path,
  concurrently with the sampler, because there is no single-flight lock around
  snapshot collection.
- `/system/packages` does not use the sampler or any snapshot at all. Package
  state is not part of `SystemStatus`, and there is no other cache, so the
  three `pkg_info` calls and the manifest read repeat on every view.

## 4. Genuinely slow versus contention

| Page | Idle OpenBSD host | Loaded VM | Classification |
|---|---|---|---|
| /system/packages | under 1 s (3 local commands) | 30 to 90 s | Contention only (plus possible pkgdb lock wait) |
| /status/services | 2 to 8 s (N process trees) | 30 to 120 s | O(N) design is genuinely heavy; 60 s is contention amplification; missing timeout is a genuine robustness gap |

Neither page touches the network. Both slow pages are the only UI pages that
fork external processes per item on the request path; every other status page
reads the cached snapshot of fast C binaries (`ifconfig`, `pfctl`, `route`,
`netstat`, `vmstat`, `df`, `uptime`).

## 5. Proposed fixes

### /status/services (highest value)

1. Cache the running state instead of probing on every request. Add a
   `running_services` cache to `AppState` next to `services_cache`
   (`crates/opnrs-web/src/state.rs:94-95`, accessors near state.rs:1017-1051),
   refresh it from a background task like the 300 s services task
   (crates/opnrsd/src/main.rs:1159-1173) at a 15 to 30 s interval, and have
   services_runtime.rs:142-151 read it. The UI and the API then share one probe
   per interval instead of N per request.
2. Cheaper alternative to measure on the VM: replace the loop with one
   `rcctl ls started` (and optionally `rcctl ls failed`) and parse it with the
   existing `parse_service_list`. Add
   `list_started_services_command()` beside `list_enabled_services_command()`
   in crates/opnrs-apply/src/runtime.rs:79-81 and change
   services_runtime.rs:142-151 to build a set. Verify on the VM first: if
   `rcctl ls started` internally checks every service it will not be faster.
3. Always add a timeout to each check spec
   (`service_command(...).timeout(5)`, runtime.rs:64-71 or
   services_runtime.rs:143) so one hung rc.d check cannot stall the page.
   Mark check specs `allow_failure()` too: stopped services currently log a
   warning per check through exec.rs:398-405, on the slow log disk.
4. Do not run `collect_status` on the request path
   (crates/opnrs-web/src/ui/diagnostics.rs:187 and 195). Read the snapshot; if
   it is missing, use the services cache or render "unknown" and let the 5 s
   sampler fill it. This also removes the concurrent duplicate collection.
5. If per-service checks stay, run them with bounded concurrency (for example
   4 at a time) instead of sequentially (services_runtime.rs:142-151). This
   helps when latency-bound; on a saturated disk the gain is smaller.

### /system/packages

1. Cache the catalog status with a short TTL. Add a
   `package_status_cache` to `AppState` and read/write it in
   `catalog_status` (crates/opnrs-web/src/packages.rs:250-274), invalidating it
   after a successful install or remove (packages.rs:105-131). One view per
   TTL instead of three Perl startups per view.
2. Collapse the three `pkg_info` calls into one. In
   `package_installed`/`catalog_status` (packages.rs:138-148, 250-274), run a
   single `pkg_info -a` (or read `<root>/var/db/pkg` directory entries) and
   match catalog stems in memory. One Perl startup instead of three, and the
   same result for the API. Update packages_ui.rs:56-58 and 168 accordingly.
3. Add a timeout to the `pkg_info` spec (packages.rs:143, e.g. `.timeout(10)`)
   and `allow_failure()`, so a lock wait or slow disk cannot hang the page and
   absent packages do not log warnings.
4. Optional: cache `bundle_entries` (packages.rs:31-36); the manifest read is
   minor compared with the process startups.

### How to confirm before and after

`SystemExecutor` logs command starts at debug level (exec.rs:279-284) but not
durations. Add an `elapsed_ms` field to a debug completion event, or wrap
`catalog_status` and `gather_services_with_enabled` in tracing spans, then run
the VM with `--log-level debug`. The timestamps will show whether each
`pkg_info` costs 20 to 30 s continuously (disk) or one call waits minutes
(pkgdb lock), and how N splits the services page time. Re-time both pages with
`curl -w '%{time_total}'` on an idle VM, as docs/TEST_REPORT_2026-12-20.md:66-68
already recommends.
