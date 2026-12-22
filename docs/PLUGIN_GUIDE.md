# Plugin guide

Plugins are compiled `Plugin` implementations registered in a `PluginRegistry`. Built-in plugins
live in `crates/opnrs-plugins/src/builtin.rs`; anything implementing the trait can be registered by
a downstream crate or test.

## Trait (`crates/opnrs-plugins/src/lib.rs`)

```rust
pub trait Plugin: Send + Sync {
    fn info(&self) -> PluginInfo;

    /// Plugin-specific validation (typed config sections are validated by Config::validate).
    fn validate(&self, config: &Config) -> ValidationReport { ValidationReport::new() }

    /// Files, validator commands, reload commands and warnings contributed by this plugin.
    fn render(&self, config: &Config) -> Result<RenderOutput> { Ok(RenderOutput::default()) }

    /// Optional pf(4) anchor with plugin-specific rules. Name must match ^[a-z][a-z0-9-]{0,40}$.
    fn pf_anchor(&self, config: &Config) -> Result<Option<(String, String)>> { Ok(None) }

    /// rc.d services enabled with flags in /etc/rc.conf.local.
    fn services(&self, config: &Config) -> Vec<ServiceSpec> { Vec::new() }
}
```

`PluginInfo::new(id, name, version, description)` supports `.author()`, `.builtin(bool)`,
`.depends_on(id)` and `.menu(section, label, path, icon, order)`. Ids must match
`^[a-z][a-z0-9_-]{0,31}$`.

`ServiceSpec::new("daemon", &["-f", "/etc/opnrs/daemon.conf"])` becomes
`daemon_flags="-f /etc/opnrs/daemon.conf"` in the generated `/etc/rc.conf.local`.

## RenderOutput

```rust
pub struct RenderOutput {
    pub artifacts: Vec<Artifact>,      // relative path, content, mode, description, sensitive
    pub validators: Vec<CommandSpec>,  // run after files are staged, before reloads
    pub reloads: Vec<CommandSpec>,     // run after all validators pass
    pub warnings: Vec<String>,
}
```

- `Artifact::text(path, content, 0o644, "description")`, `Artifact::private(path, content, desc)`
  (0600 + sensitive), `Artifact::script(path, content, desc)` (0755). Paths are relative to the
  deployment root, must not start with `/` or contain `..`; sensitive artifacts must not be
  group/world accessible; duplicate paths across all plugins are rejected by `RenderOutput::validate`.
  `Artifact::with_managed_block(begin, end)` marks the artifact content as a marker-delimited block
  merged into an existing file by the apply engine, preserving all unrelated lines (used by
  `rarpd` for `/etc/hosts`).
- `CommandSpec::new(program).args([...])`, `.allow_failure()` (non-zero becomes a warning),
  `.sensitive()` (arguments redacted from logs/errors). Use `@ROOT@` in argument paths for files
  inside the deployment root (`@ROOT@/etc/opnrs/example.conf`); the apply engine replaces it with
  the actual root (on a real firewall, `/`).
- No shell: one program + argument vector.

## Dependency resolution

- `PluginRegistry::register` rejects invalid/duplicate ids, missing names/versions.
- `resolve(enabled)` returns enabled plugins in topological order (dependencies first).
  - unknown plugin id → error
  - dependency not in the enabled list → error ("requires plugin X, which is disabled")
  - missing dependency plugin → error
  - cycle → error with the cycle path
- `validate_config(config)` combines `Config::validate()` with plugin existence/dependency checks
  and each enabled plugin's `validate(config)` (issues prefixed `plugins.<id>.`). Typed config
  sections of disabled plugins are skipped by `Config::validate` so an administrator can disable a
  plugin whose section is temporarily misconfigured.
- Disabled plugins contribute no `menu()`, `render()`, `pf_anchor()` or `services()` output.
  `opnrs-web::plugin_gate` maps UI and API paths to their owning plugin and returns 404 while the
  plugin is disabled (nav entries are already hidden by `PluginRegistry::menu`).
- `PluginRegistry::with_builtins()` registers 48 plugins: `network`, `firewall`, `nat`, `dhcp`,
  `dns`, `rad`, `ntp`, `wireguard`, `routing`, `ipsec`, `relayd`, `npppd`, `nsd`, `inetd`,
  `ifstated`, `dhcpclient`, `dhcrelay`, `httpd`, `unwind`, `snmpd`, `lldpd`, `smtpd`, `proxies`,
  `ha`, `multiwan`, `shaper`, `acme`, `ddns`, `captiveportal`, `pflow`, `syslog`, `monitoring`,
  `aaa`, `backup`, `squid`, `suricata`, `openvpn`, `geoip`, `wireless`, `spamd`, `radiusd`,
  `tftpd`, `rtrd`, `bgplgd`, `ftpd`, `rarpd`, `webfilter`, `antivirus`. Network daemon plugins live
  in `crates/opnrs-plugins/src/net_extra.rs`, native parity plugins in `native.rs`, the
  package-backed/GeoIP/wireless parity plugins in `parity.rs`, the OpenBSD gateway/AAA/spamd
  plugins in `gateway_extra.rs`, legacy services in `legacy.rs`, and web filter/antivirus in
  `webfilter.rs`. `PluginInfo::requires_package(name)`
  declares an OpenBSD package; enabling or disabling that plugin installs or removes the package
  automatically (from the ISO offline bundle when present, otherwise online `pkg_add`).

## Built-in rendering rules

- `render_all(config)` resolves active plugins, calls `render` for each (validating output), collects
  `pf_anchor` bodies, and, when the `firewall` plugin is active, assembles the pf stack through
  `opnrs_pf::render_pf(&config.firewall, nat_if_active, &extra_anchors)`:
  - artifacts: `etc/pf.conf`, `etc/opnrs/pf/opnrs-nat.anchor`, `etc/opnrs/pf/opnrs-filter.anchor`,
    and `etc/opnrs/pf/<anchor>.anchor` for each plugin anchor. The firewall plugin appends the
    implicit `block drop log quick all label "opnrs-default-deny"` to the filter anchor.
  - validators/reloads: `pfctl -nf @ROOT@/etc/pf.conf`, `pfctl -f @ROOT@/etc/pf.conf`, `pfctl -e`
    (allow failure); when `firewall.settings.enabled = false`: no validator and `pfctl -d`
    (allow failure).
  - plugin anchors are loaded by `pf.conf` after the NAT anchor and before the filter anchor.
- `enabled_services(config)` aggregates `services()` from active plugins deduplicated by name.
- `menu(config)` aggregates and sorts (section, order, label) menu entries from active plugins.

## Worked example: `example-blocklist` plugin

```rust
use std::sync::Arc;
use opnrs_config::Config;
use opnrs_core::artifact::{Artifact, RenderOutput};
use opnrs_core::error::Result;
use opnrs_core::exec::CommandSpec;
use opnrs_plugins::{Plugin, PluginInfo, PluginRegistry, ServiceSpec};

struct ExampleBlocklist;

impl Plugin for ExampleBlocklist {
    fn info(&self) -> PluginInfo {
        PluginInfo::new(
            "example-blocklist",
            "Example Blocklist",
            "1.0.0",
            "Writes a blocklist feed consumed by an example daemon",
        )
        .author("Example Author")
        .builtin(false)
        .depends_on("network")
        .menu("Services", "Example Blocklist", "/services/example-blocklist", "tag", 90)
    }

    fn validate(&self, config: &Config) -> opnrs_core::ValidationReport {
        let mut r = opnrs_core::ValidationReport::new();
        if let Some(v) = config.plugins.settings.get("example-blocklist") {
            if !v.is_table() {
                r.error("settings", "expected_table", "expected a table of settings");
            }
        }
        r
    }

    fn render(&self, config: &Config) -> Result<RenderOutput> {
        let enabled = config.plugins.enabled.iter().any(|p| p == "example-blocklist");
        if !enabled {
            return Ok(RenderOutput::new());
        }
        let mut out = RenderOutput::new();
        out.artifacts.push(Artifact::text(
            "etc/opnrs/example-blocklist.conf",
            "# Managed by opnrs - do not edit\nmode block\n",
            0o644,
            "example blocklist configuration",
        ));
        out.validators.push(
            CommandSpec::new("example-daemon")
                .args(["-n", "-f", "@ROOT@/etc/opnrs/example-blocklist.conf"]),
        );
        out.reloads.push(CommandSpec::new("rcctl").args(["restart", "example-daemon"]));
        Ok(out)
    }

    fn pf_anchor(&self, _config: &Config) -> Result<Option<(String, String)>> {
        // Rules for this plugin's table are loaded before the filter anchor.
        Ok(Some((
            "opnrs-plugin-example-blocklist".into(),
            "table <example_block> persist\nexit\n".into(), // replace with real rules
        )))
    }

    fn services(&self, _config: &Config) -> Vec<ServiceSpec> {
        vec![ServiceSpec::new(
            "example-daemon",
            &["-f", "/etc/opnrs/example-blocklist.conf"],
        )]
    }
}

// Registration:
let mut registry = PluginRegistry::with_builtins();
registry.register(Arc::new(ExampleBlocklist)).unwrap();
// Enable it by adding "example-blocklist" to config.plugins.enabled (and its dependency "network").
```

For an anchor body, remember pf syntax; table names and macros are global from `/etc/pf.conf`.
Anchor names must not collide with `opnrs-filter`, `opnrs-nat` or other plugins.

## Testing plugins

Use `MockExecutor`/`SystemExecutor` and `Config::from_json`/`from_toml` as in
`crates/opnrs-plugins/tests/plugin_registry.rs`:

- registry registration failures (invalid id, duplicate, empty name/version)
- resolve order, enabled-only dependencies, cycles, self-dependencies
- `validate_config` prefixes plugin errors under `plugins.<id>.`
- `render_all` artifacts/validators/reloads/warnings, duplicate artifact path conflict, anchor name
  validation/collision, disabled plugin outputs disappear, `enabled_services`, `menu` sorting
- end-to-end apply with a failing validator triggers rollback (`opnrs-apply` tests)

## Man page metadata

Plugins declare per-page documentation with `PluginInfo::manpage`, which appends a `ManPageRef` to `PluginInfo::manpages`:

```rust
use opnrs_plugins::{ManPageRef, PluginInfo};

PluginInfo::new(
    "example-blocklist",
    "Example Blocklist",
    "1.0.0",
    "Writes a blocklist feed consumed by an example daemon",
)
.menu("Services", "Example Blocklist", "/services/example-blocklist", "tag", 90)
.manpage(ManPageRef::internal("ifconfig", 8))
.manpage(ManPageRef::internal("hostname.if", 5))
.manpage(
    ManPageRef::external("example-blocklist", 8)
        .with_url("https://example.org/man/example-blocklist.8"),
)
.manpage(ManPageRef::external_link(
    "Example Blocklist guide",
    "https://example.org/docs/example-blocklist",
))
```

`ManPageRef::internal(name, section)` declares an OpenBSD base manual page with `ManPageSource::Internal`. The section must be 1 through 9, and the name may contain ASCII alphanumerics plus `.`, `_`, `+` and `-`, must start with an alphanumeric character and is limited to 64 characters. Internal pages are rendered locally with `mandoc`; under `--simulate` the UI receives a generated sample page. `ManPageRef::external(name, section)` declares an external reference with `ManPageSource::External`; call `.with_url("https://...")` to set the link target. Without a URL, an external reference with a section links to the matching `https://man.openbsd.org/` page. `ManPageRef::external_link(label, url)` creates an external entry with section 0 and uses the label as the tab text; it requires a URL. External URLs must start with `https://` and contain no whitespace or control characters. The registry validates entries when the plugin is registered.

The UI renders a Docs button and drawer on every page owned by the plugin, using the entries in declaration order. `GET /api/v1/plugins` exposes the same metadata as a `manpages` array of `{name, section, source, url?}` objects, where `source` is `"internal"` or `"external"` and the endpoint omits `url` when it is unset. External tabs open a `target="_blank"` link with `noopener` to the configured `https://` URL; internal tabs fetch `/help/man/{plugin}/{name}/{section}` for local rendering (see [API.md](API.md)).
