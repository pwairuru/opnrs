//! Rendering of `pf.conf`, filter/NAT anchors and plugin anchors.
//!
//! Layout produced by [`render_pf`] / [`render_pf_with_context`]:
//!
//! * `pf.conf` (`PF_CONF_PATH`): header, `set ...` settings, alias tables,
//!   optional extra persistent tables, persistent overload tables referenced
//!   by enabled rules, optional traffic shaping queue and limiter definitions
//!   (when `traffic_shaping.enabled` is true), then `anchor` / `load anchor`
//!   pairs for the filter anchor, the NAT anchor and every plugin anchor.
//! * filter anchor (`FILTER_ANCHOR_NAME`): limiter definitions when shaping is
//!   enabled, all enabled filter rules, including scheduled ones (with a
//!   trailing `# schedule <name>` comment), followed by generated
//!   `match out ... set queue <name>` rules for enabled shaping policies when
//!   shaping is enabled. Queue definitions are never emitted in anchors
//!   because pfctl rejects queue definitions inside anchor files; the filter
//!   anchor resolves queue names against the main `pf.conf` ruleset. A
//!   generated overload block rule is emitted immediately before the first
//!   included rule that references each overload table.
//! * NAT anchor (`NAT_ANCHOR_NAME`): enabled port forwards (and reflected
//!   hairpin rules), 1:1 NAT and NPTv6 `binat-to` rules, then outbound NAT
//!   rules according to [`crate::nat::OutboundNatMode`].
//! * plugin anchors: caller bodies prefixed with the managed header.
//!
//! ## Rendering notes
//!
//! * Address aliases render as `<NAME>` and live as persistent tables in the
//!   main `pf.conf`. Interface addresses render as `(ifname)`.
//! * Port aliases are expanded inline as `{ 80, 443 }` in rules; they never
//!   become tables. If a port alias cannot be resolved (invalid configuration),
//!   the renderer falls back to `<NAME>` so output stays deterministic.
//! * Endpoint negation renders as `! <address>` before the address; per pf
//!   grammar the `!` binds to the address, not to the following `port` clause.
//! * Rule order is `<action> [in|out] [log] [quick] on <if>|on rdomain <n>
//!   [inet|inet6] [proto <p>] from <src> to <dst> [icmp-type|icmp6-type <t>]
//!   [flags <set>/<keep>] [route-to <target>] [reply-to <target>]
//!   [rtable N] [set delay N] [set prio N] [set queue <name>]
//!   [state clause and parenthesized state options for pass rules]
//!   [state limiter "<name>"] [source limiter "<name>"]
//!   [label "<label>"] [# schedule <name>]`.
//!   `Reject` renders as `block return`; non-`pass` actions never emit a state
//!   clause (validation requires `StateMode::None` for them anyway).
//! * `gateway` and `reply_to` names are resolved through
//!   [`RenderContext::routes`]. [`render_pf_with_context`] fails with
//!   [`Error::InvalidInput`] when an enabled rule references an unresolved
//!   route; standalone String helpers omit unresolved names so partial
//!   callers stay infallible.
//! * Limiter definitions, queue definitions, limiter rule references and
//!   generated policy match rules rendered by [`render_pf_with_context`] are
//!   only emitted when `traffic_shaping.enabled` is true, so anchors never
//!   reference undefined queues or limiters. Queue definitions stay in the
//!   main `pf.conf`; the filter anchor carries only limiter definitions and
//!   queue references. Standalone filter anchor helpers render rule options
//!   and shaping limiter definitions verbatim. Shaping policy `priority` and
//!   `delay_ms` fields are validated metadata and are not rendered by the
//!   policy rule generator.
//! * `PfSettings::enabled` is not a pf.conf directive; it is consumed by the
//!   apply layer to decide whether to enable pf. Settings lines are always
//!   rendered.
//!
//! [`render_pf`] logs a debug summary with rule, alias, schedule, NAT and
//! plugin anchor counts plus output sizes. Invalid or colliding plugin anchor
//! names or extra table names log a warning. Generated rule text is never
//! logged.

use crate::alias::{alias_table_line, expand_port_alias, is_pf_reserved_word, is_valid_alias_name};
use crate::model::{
    shaping_source_family, Action, AddressSpec, Alias, Direction, Endpoint, FilterRule,
    FirewallConfig, OverloadFlush, PfSettings, Protocol, ShaperClass, ShapingScope, StateMode,
    TrafficQueue, TrafficShapingConfig, Weekday,
};
use crate::nat::{
    NatConfig, Nptv6Rule, OneToOneNat, OutboundNatMode, OutboundRule, OutboundTarget, PortForward,
};
use opnrs_core::{Error, Result};
use std::collections::{BTreeMap, HashSet};

/// Relative path of the generated main configuration below the deployment root.
pub const PF_CONF_PATH: &str = "etc/pf.conf";
/// Relative directory holding generated anchor files.
pub const PF_ANCHOR_DIR: &str = "etc/opnrs/pf";
/// Built-in anchor holding filter rules.
pub const FILTER_ANCHOR_NAME: &str = "opnrs-filter";
/// Built-in anchor holding NAT rules.
pub const NAT_ANCHOR_NAME: &str = "opnrs-nat";

/// First line of every generated file.
const HEADER: &str = "# Managed by opnrs - do not edit";
/// Absolute directory anchors are loaded from in `pf.conf`.
const ANCHOR_LOAD_DIR: &str = "/etc/opnrs/pf";
/// Default-deny rule appended by the firewall plugin after enabled rules.
const DEFAULT_DENY_LINE: &str = "block drop log quick all label \"opnrs-default-deny\"\n";

/// Output of [`render_pf`]: main `pf.conf` plus anchor file contents.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RenderedPf {
    /// Contents of `/etc/pf.conf`.
    pub pf_conf: String,
    /// Contents of the filter anchor (`opnrs-filter`).
    pub filter_anchor: String,
    /// Contents of the NAT anchor (`opnrs-nat`).
    pub nat_anchor: String,
    /// `(anchor name, file contents)` pairs for plugin anchors, in load order.
    pub plugin_anchors: Vec<(String, String)>,
}

/// Extra rendering context supplied by callers such as the pf stack assembly.
#[derive(Debug, Clone, Copy)]
pub struct RenderContext<'a> {
    /// Gateway/route name to target string (for `route-to` / `reply-to`).
    pub routes: &'a BTreeMap<String, String>,
    /// Automatic outbound NAT rules injected by other plugins.
    pub auto_outbound: &'a [OutboundRule],
    /// Additional persistent table names rendered as `table <NAME> persist`.
    pub extra_tables: &'a [String],
}

/// Derive the pf anchor name for a plugin id:
/// `opnrs-plugin-<id with '_' replaced by '-' and ASCII-lowercased>`.
pub fn anchor_name(plugin_id: &str) -> String {
    format!(
        "opnrs-plugin-{}",
        plugin_id.replace('_', "-").to_ascii_lowercase()
    )
}

/// Whether a plugin anchor name matches `^[a-z][a-z0-9-]{0,40}$`.
fn is_valid_plugin_anchor_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 41 {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Render the complete pf configuration with empty extra context.
///
/// Fails with [`Error::InvalidInput`] if a plugin anchor name is invalid,
/// collides with a built-in anchor (`opnrs-filter`, `opnrs-nat`) or is
/// duplicated.
pub fn render_pf(
    cfg: &FirewallConfig,
    nat: &NatConfig,
    plugin_anchors: &[(String, String)],
) -> Result<RenderedPf> {
    let routes = BTreeMap::new();
    let context = RenderContext {
        routes: &routes,
        auto_outbound: &[],
        extra_tables: &[],
    };
    render_pf_with_context(cfg, nat, plugin_anchors, &context)
}

/// Render the complete pf configuration with routing, automatic outbound NAT
/// and extra table context.
///
/// Fails with [`Error::InvalidInput`] if a plugin anchor name or extra table
/// name is invalid, if an anchor or table name collides or is duplicated, or
/// if an enabled rule references a gateway/reply_to name missing from
/// [`RenderContext::routes`].
/// The renderer is pure and does not invoke `pfctl` or validate the firewall
/// model itself; callers validate with [`crate::validate_firewall`].
pub fn render_pf_with_context(
    cfg: &FirewallConfig,
    nat: &NatConfig,
    plugin_anchors: &[(String, String)],
    ctx: &RenderContext<'_>,
) -> Result<RenderedPf> {
    render_pf_with_context_at(cfg, nat, plugin_anchors, ctx, ANCHOR_LOAD_DIR)
}

/// Render the complete pf configuration with an explicit anchor load directory.
/// Staged applications pass `<root>/etc/opnrs/pf` so `pfctl -nf` and `pfctl -f`
/// load the anchors written below the same deployment root.
pub fn render_pf_with_context_at(
    cfg: &FirewallConfig,
    nat: &NatConfig,
    plugin_anchors: &[(String, String)],
    ctx: &RenderContext<'_>,
    anchor_load_dir: &str,
) -> Result<RenderedPf> {
    let mut seen: HashSet<&str> = HashSet::new();
    seen.insert(FILTER_ANCHOR_NAME);
    seen.insert(NAT_ANCHOR_NAME);
    for (name, _) in plugin_anchors {
        if !is_valid_plugin_anchor_name(name) {
            tracing::warn!(
                event = "pf.render_failed",
                anchor = %name,
                reason = "invalid_anchor_name",
                "cannot render pf configuration"
            );
            return Err(Error::InvalidInput(format!(
                "invalid plugin anchor name `{name}`"
            )));
        }
        if !seen.insert(name.as_str()) {
            tracing::warn!(
                event = "pf.render_failed",
                anchor = %name,
                reason = "anchor_name_collision",
                "cannot render pf configuration"
            );
            return Err(Error::InvalidInput(format!(
                "plugin anchor name `{name}` collides with a built-in or another plugin anchor"
            )));
        }
    }
    validate_extra_tables(cfg, ctx.extra_tables)?;
    let overload_tables = collect_overload_tables(cfg, ctx.extra_tables)?;
    validate_route_references(cfg, ctx.routes)?;

    let mut pf_conf = String::from(HEADER);
    pf_conf.push('\n');
    for line in settings_lines(&cfg.settings) {
        pf_conf.push_str(&line);
        pf_conf.push('\n');
    }
    for alias in &cfg.aliases {
        if let Some(line) = alias_table_line(alias) {
            pf_conf.push_str(&line);
            pf_conf.push('\n');
        }
    }
    for name in ctx.extra_tables {
        pf_conf.push_str(&format!("table <{name}> persist\n"));
    }
    for name in &overload_tables {
        pf_conf.push_str(&format!("table <{name}> persist\n"));
    }
    if cfg.traffic_shaping.enabled {
        for line in traffic_shaping_lines(&cfg.traffic_shaping) {
            pf_conf.push_str(&line);
            pf_conf.push('\n');
        }
    }
    // Evaluation order matters: translation/plugin pass rules must be reachable
    // before the filter anchor's catch-all default-deny rule (appended by the
    // firewall plugin). Outbound NAT uses `match ... nat-to`, so it does not
    // bypass the filter anchor that follows.
    pf_conf.push_str(&anchor_block(NAT_ANCHOR_NAME, anchor_load_dir));
    for (name, _) in plugin_anchors {
        pf_conf.push_str(&anchor_block(name, anchor_load_dir));
    }
    pf_conf.push_str(&anchor_block(FILTER_ANCHOR_NAME, anchor_load_dir));

    let filter_anchor =
        render_filter_anchor_filtered(cfg, |_| true, ctx.routes, cfg.traffic_shaping.enabled);
    let nat_anchor = render_nat_anchor_with_context(nat, &cfg.aliases, ctx.auto_outbound);
    let plugin_anchors: Vec<(String, String)> = plugin_anchors
        .iter()
        .map(|(name, body)| (name.clone(), plugin_anchor_content(body)))
        .collect();

    let rendered = RenderedPf {
        pf_conf,
        filter_anchor,
        nat_anchor,
        plugin_anchors,
    };
    tracing::debug!(
        event = "pf.rendered",
        rules = cfg.rules.len(),
        enabled_rules = cfg.rules.iter().filter(|rule| rule.enabled).count(),
        aliases = cfg.aliases.len(),
        schedules = cfg.schedules.len(),
        extra_tables = ctx.extra_tables.len(),
        overload_tables = overload_tables.len(),
        traffic_shaping_enabled = cfg.traffic_shaping.enabled,
        state_limiters = cfg.traffic_shaping.state_limiters.len(),
        source_limiters = cfg.traffic_shaping.source_limiters.len(),
        shaper_classes = cfg.traffic_shaping.classes.len(),
        traffic_queues = cfg.traffic_shaping.queues.len(),
        shaping_policies = cfg.traffic_shaping.policies.len(),
        port_forwards = nat.port_forwards.len(),
        outbound = nat.outbound.len(),
        auto_outbound = ctx.auto_outbound.len(),
        one_to_one = nat.one_to_one.len(),
        nptv6 = nat.nptv6.len(),
        outbound_mode = nat.mode.as_str(),
        plugin_anchors = rendered.plugin_anchors.len(),
        pf_conf_bytes = rendered.pf_conf.len(),
        filter_anchor_bytes = rendered.filter_anchor.len(),
        nat_anchor_bytes = rendered.nat_anchor.len(),
        "rendered pf configuration"
    );
    Ok(rendered)
}

fn validate_route_references(
    cfg: &FirewallConfig,
    routes: &BTreeMap<String, String>,
) -> Result<()> {
    for (i, rule) in cfg.rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        for (field, name) in [
            ("gateway", rule.gateway.as_deref()),
            ("reply_to", rule.reply_to.as_deref()),
        ] {
            let Some(name) = name else { continue };
            if resolve_route(routes, Some(name)).is_none() {
                tracing::warn!(
                    event = "pf.render_failed",
                    rule = i,
                    field = field,
                    reason = "unresolved_route",
                    "cannot render pf configuration"
                );
                return Err(Error::InvalidInput(format!(
                    "rule {i} references unresolved {field} `{name}`"
                )));
            }
        }
    }
    Ok(())
}

fn validate_extra_tables(cfg: &FirewallConfig, extra_tables: &[String]) -> Result<()> {
    let alias_names: HashSet<String> = cfg
        .aliases
        .iter()
        .map(|alias| alias.name.to_ascii_lowercase())
        .collect();
    let mut seen_exact: HashSet<&str> = HashSet::new();
    let mut seen_folded: HashSet<String> = HashSet::new();
    for name in extra_tables {
        if !is_valid_alias_name(name) || is_pf_reserved_word(name) {
            tracing::warn!(
                event = "pf.render_failed",
                table = %name,
                reason = "invalid_extra_table_name",
                "cannot render pf configuration"
            );
            return Err(Error::InvalidInput(format!(
                "invalid extra table name `{name}`"
            )));
        }
        let folded = name.to_ascii_lowercase();
        if alias_names.contains(&folded) {
            tracing::warn!(
                event = "pf.render_failed",
                table = %name,
                reason = "extra_table_alias_collision",
                "cannot render pf configuration"
            );
            return Err(Error::InvalidInput(format!(
                "extra table name `{name}` collides with an alias"
            )));
        }
        if !seen_exact.insert(name.as_str()) || !seen_folded.insert(folded) {
            tracing::warn!(
                event = "pf.render_failed",
                table = %name,
                reason = "duplicate_extra_table_name",
                "cannot render pf configuration"
            );
            return Err(Error::InvalidInput(format!(
                "duplicate extra table name `{name}`"
            )));
        }
    }
    Ok(())
}

/// Collect overload table names referenced by enabled rules in first-use
/// order. Fails with [`Error::InvalidInput`] for invalid or reserved names
/// and for case-insensitive collisions with aliases or extra table names.
fn collect_overload_tables<'a>(
    cfg: &'a FirewallConfig,
    extra_tables: &[String],
) -> Result<Vec<&'a str>> {
    let alias_names: HashSet<String> = cfg
        .aliases
        .iter()
        .map(|alias| alias.name.to_ascii_lowercase())
        .collect();
    let extra_names: HashSet<String> = extra_tables
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut tables = Vec::new();
    for (i, rule) in cfg.rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        let Some(name) = rule.overload_table.as_deref() else {
            continue;
        };
        if !is_valid_alias_name(name) || is_pf_reserved_word(name) {
            tracing::warn!(
                event = "pf.render_failed",
                rule = i,
                table = %name,
                reason = "invalid_overload_table_name",
                "cannot render pf configuration"
            );
            return Err(Error::InvalidInput(format!(
                "invalid overload table name `{name}`"
            )));
        }
        let folded = name.to_ascii_lowercase();
        if alias_names.contains(&folded) {
            tracing::warn!(
                event = "pf.render_failed",
                rule = i,
                table = %name,
                reason = "overload_table_alias_collision",
                "cannot render pf configuration"
            );
            return Err(Error::InvalidInput(format!(
                "overload table name `{name}` collides with an alias"
            )));
        }
        if extra_names.contains(&folded) {
            tracing::warn!(
                event = "pf.render_failed",
                rule = i,
                table = %name,
                reason = "overload_table_extra_table_collision",
                "cannot render pf configuration"
            );
            return Err(Error::InvalidInput(format!(
                "overload table name `{name}` collides with an extra table"
            )));
        }
        if seen.insert(name) {
            tables.push(name);
        }
    }
    Ok(tables)
}

fn traffic_shaping_lines(shaping: &TrafficShapingConfig) -> Vec<String> {
    let mut lines = queue_lines(shaping);
    lines.extend(traffic_shaping_limiter_lines(shaping));
    lines
}

fn queue_lines(shaping: &TrafficShapingConfig) -> Vec<String> {
    let mut lines = Vec::new();
    let mut queues: Vec<TrafficQueue> = shaping.queues.clone();
    for policy in &shaping.policies {
        if policy.enabled {
            queues.push(policy.to_queue());
        }
    }
    for queue in order_queues(&queues) {
        lines.push(render_queue_line(queue));
    }
    lines
}

fn traffic_shaping_limiter_lines(shaping: &TrafficShapingConfig) -> Vec<String> {
    let mut lines = Vec::new();
    for limiter in &shaping.state_limiters {
        let mut line = format!(
            "state limiter \"{}\" id {} limit {}",
            limiter.name, limiter.id, limiter.limit
        );
        if let Some(rate) = &limiter.rate {
            line.push_str(&format!(" rate {}/{}", rate.count, rate.seconds));
        }
        lines.push(line);
    }
    for limiter in &shaping.source_limiters {
        let mut line = format!(
            "source limiter \"{}\" id {} entries {} limit {}",
            limiter.name, limiter.id, limiter.entries, limiter.limit
        );
        if let Some(rate) = &limiter.rate {
            line.push_str(&format!(" rate {}/{}", rate.count, rate.seconds));
        }
        if let Some(mask) = limiter.inet_mask {
            line.push_str(&format!(" inet mask {mask}"));
        }
        if let Some(mask) = limiter.inet6_mask {
            line.push_str(&format!(" inet6 mask {mask}"));
        }
        lines.push(line);
    }
    lines
}

/// Order queue definitions so every parent is emitted before its children
/// while preserving input order among ready queues. Invalid configurations
/// with cycles or missing parents fall back to input order after the ready
/// queues so rendering stays deterministic and infallible.
fn order_queues(queues: &[TrafficQueue]) -> Vec<&TrafficQueue> {
    let mut ordered = Vec::with_capacity(queues.len());
    let mut done = vec![false; queues.len()];
    let mut emitted: HashSet<&str> = HashSet::new();
    loop {
        let mut progressed = false;
        for (i, queue) in queues.iter().enumerate() {
            if done[i] {
                continue;
            }
            let ready = match queue.parent.as_deref().filter(|parent| !parent.is_empty()) {
                None => true,
                Some(parent) => {
                    emitted.contains(parent)
                        || !queues.iter().any(|candidate| candidate.name == parent)
                }
            };
            if ready {
                ordered.push(queue);
                done[i] = true;
                emitted.insert(queue.name.as_str());
                progressed = true;
            }
        }
        if !progressed {
            for (i, queue) in queues.iter().enumerate() {
                if !done[i] {
                    ordered.push(queue);
                    done[i] = true;
                }
            }
            break;
        }
    }
    ordered
}

fn render_queue_line(queue: &TrafficQueue) -> String {
    let mut line = String::from("queue ");
    line.push_str(&queue.name);
    match queue.parent.as_deref().filter(|parent| !parent.is_empty()) {
        Some(parent) => {
            line.push_str(" parent ");
            line.push_str(parent);
        }
        None => {
            line.push_str(" on ");
            line.push_str(&queue.interface);
        }
    }
    line.push_str(&format!(" bandwidth {}K", queue.bandwidth_kbit));
    if let Some(min) = queue.min_kbit {
        line.push_str(&format!(" min {min}K"));
    }
    if let Some(max) = queue.max_kbit {
        line.push_str(&format!(" max {max}K"));
    }
    if let (Some(burst), Some(ms)) = (queue.burst_kbit, queue.burst_ms) {
        line.push_str(&format!(" burst {burst}K for {ms}ms"));
    }
    if let Some(flows) = queue.flows {
        line.push_str(&format!(" flows {flows}"));
    }
    if let Some(qlimit) = queue.qlimit {
        line.push_str(&format!(" qlimit {qlimit}"));
    }
    if queue.default {
        line.push_str(" default");
    }
    line
}

fn render_policy_match_rules(shaping: &TrafficShapingConfig, out: &mut String) {
    for policy in &shaping.policies {
        if !policy.enabled {
            continue;
        }
        let queue_name = policy.queue_name();
        if policy.sources.is_empty() {
            if policy.scope == ShapingScope::Overall {
                out.push_str(&format!(
                    "match out on {} from any to any set queue {}\n",
                    policy.interface, queue_name
                ));
            }
            continue;
        }
        for source in &policy.sources {
            let mut line = format!("match out on {}", policy.interface);
            if let Some(family) = shaping_source_family(source) {
                let token = family.render();
                if !token.is_empty() {
                    line.push(' ');
                    line.push_str(token);
                }
            }
            line.push_str(" from ");
            line.push_str(source);
            line.push_str(" to any set queue ");
            line.push_str(&queue_name);
            out.push_str(&line);
            out.push('\n');
        }
    }
}

/// Render the filter anchor containing every enabled rule. Scheduled rules are
/// always included and carry a trailing `# schedule <name>` comment.
pub fn render_filter_anchor(cfg: &FirewallConfig) -> String {
    let routes = BTreeMap::new();
    render_filter_anchor_filtered(cfg, |_| true, &routes, true)
}

/// Render the filter anchor for a specific weekday and minute of day
/// (0..1440). Rules without a schedule are always included; scheduled rules
/// are included only while their schedule is active. Rules referencing an
/// unknown schedule are omitted.
pub fn render_filter_anchor_at(cfg: &FirewallConfig, day: Weekday, minute_of_day: u32) -> String {
    let routes = BTreeMap::new();
    render_filter_anchor_filtered(
        cfg,
        |rule| match &rule.schedule {
            None => true,
            Some(name) => cfg
                .schedules
                .iter()
                .find(|schedule| schedule.name == *name)
                .is_some_and(|schedule| schedule.is_active(day, minute_of_day)),
        },
        &routes,
        cfg.traffic_shaping.enabled,
    )
}

fn append_default_deny(cfg: &FirewallConfig, out: &mut String) {
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if cfg.rules.iter().any(|rule| rule.enabled) {
        out.push('\n');
    }
    out.push_str(DEFAULT_DENY_LINE);
}

/// Render the time-filtered filter anchor and append the firewall plugin's
/// default-deny rule with the same spacing as the plugin registry output.
pub fn render_filter_anchor_at_with_default_deny(
    cfg: &FirewallConfig,
    day: Weekday,
    minute_of_day: u32,
) -> String {
    let mut out = render_filter_anchor_at(cfg, day, minute_of_day);
    append_default_deny(cfg, &mut out);
    out
}

/// Render the time-filtered filter anchor using `ctx.routes` for gateway and
/// reply_to resolution, then append the same default-deny rule and spacing as
/// [`render_filter_anchor_at_with_default_deny`].
///
/// Disabled rules and scheduled rules inactive at `day` / `minute_of_day` are
/// omitted. Active scheduled rules keep their trailing `# schedule <name>`
/// comment.
pub fn render_filter_anchor_at_with_context(
    cfg: &FirewallConfig,
    ctx: &RenderContext<'_>,
    day: Weekday,
    minute_of_day: u32,
) -> String {
    let mut out = render_filter_anchor_filtered(
        cfg,
        |rule| match &rule.schedule {
            None => true,
            Some(name) => cfg
                .schedules
                .iter()
                .find(|schedule| schedule.name == *name)
                .is_some_and(|schedule| schedule.is_active(day, minute_of_day)),
        },
        ctx.routes,
        cfg.traffic_shaping.enabled,
    );
    append_default_deny(cfg, &mut out);
    out
}

fn render_filter_anchor_filtered(
    cfg: &FirewallConfig,
    include: impl Fn(&FilterRule) -> bool,
    routes: &BTreeMap<String, String>,
    include_limiters: bool,
) -> String {
    let mut out = String::from(HEADER);
    out.push('\n');
    // OpenBSD 8.0 pfctl resolves limiter names while loading an anchor, so a
    // filter anchor that references a limiter must carry the matching limiter
    // definitions as well. Queue definitions are intentionally omitted:
    // pfctl rejects queue definitions inside anchor files and resolves queue
    // names against the main pf.conf ruleset instead.
    if include_limiters {
        for line in traffic_shaping_limiter_lines(&cfg.traffic_shaping) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    let mut overload_blocks: HashSet<&str> = HashSet::new();
    for rule in &cfg.rules {
        if !rule.enabled || !include(rule) {
            continue;
        }
        if let Some(table) = rule.overload_table.as_deref() {
            if !table.is_empty() && overload_blocks.insert(table) {
                out.push_str(&format!(
                    "block drop log quick from <{table}> label \"opnrs-overload-{table}\"\n"
                ));
            }
        }
        out.push_str(&render_rule(
            rule,
            &cfg.aliases,
            &cfg.traffic_shaping.classes,
            routes,
            include_limiters,
        ));
        out.push('\n');
    }
    if include_limiters {
        render_policy_match_rules(&cfg.traffic_shaping, &mut out);
    }
    out
}

/// Render the NAT anchor (port forwards followed by outbound NAT rules).
///
/// This standalone helper has no firewall context, so port aliases in
/// outbound endpoints cannot be expanded inline; [`render_pf`] resolves them
/// against the firewall's aliases.
pub fn render_nat_anchor(nat: &NatConfig) -> String {
    render_nat_anchor_with_context(nat, &[], &[])
}

fn render_nat_anchor_with_context(
    nat: &NatConfig,
    aliases: &[Alias],
    auto_outbound: &[OutboundRule],
) -> String {
    let mut out = String::from(HEADER);
    out.push('\n');
    for pf in &nat.port_forwards {
        if !pf.enabled {
            continue;
        }
        out.push_str(&render_port_forward_on(pf, &pf.interface));
        out.push('\n');
        if pf.nat_reflection {
            for interface in &pf.reflection_interfaces {
                out.push_str(&render_port_forward_on(pf, interface));
                out.push('\n');
                out.push_str(&render_reflection_out(pf, interface));
                out.push('\n');
            }
        }
    }
    for rule in &nat.one_to_one {
        if !rule.enabled {
            continue;
        }
        out.push_str(&render_one_to_one(rule));
        out.push('\n');
    }
    for rule in &nat.nptv6 {
        if !rule.enabled {
            continue;
        }
        out.push_str(&render_nptv6_rule(rule));
        out.push('\n');
    }
    match nat.mode {
        OutboundNatMode::Manual => {
            render_outbound_rules(&mut out, &nat.outbound, aliases);
        }
        OutboundNatMode::Automatic => {
            render_outbound_rules(&mut out, auto_outbound, aliases);
        }
        OutboundNatMode::Hybrid => {
            render_outbound_rules(&mut out, &nat.outbound, aliases);
            render_outbound_rules(&mut out, auto_outbound, aliases);
        }
        OutboundNatMode::Disabled => {}
    }
    out
}

fn render_outbound_rules(out: &mut String, rules: &[OutboundRule], aliases: &[Alias]) {
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        out.push_str(&render_outbound_rule(rule, aliases));
        out.push('\n');
    }
}

fn anchor_block(name: &str, load_dir: &str) -> String {
    let dir = load_dir.trim_end_matches('/');
    format!("anchor \"{name}\"\nload anchor \"{name}\" from \"{dir}/{name}.anchor\"\n")
}

fn plugin_anchor_content(body: &str) -> String {
    let mut out = String::from(HEADER);
    out.push('\n');
    if body.is_empty() {
        return out;
    }
    out.push_str(body);
    if !body.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn settings_lines(settings: &PfSettings) -> Vec<String> {
    let mut lines = Vec::new();
    for iface in &settings.skip_interfaces {
        lines.push(format!("set skip on {iface}"));
    }
    lines.push(format!(
        "set block-policy {}",
        settings.block_policy.render()
    ));
    lines.push(format!(
        "set state-policy {}",
        settings.state_policy.render()
    ));
    lines.push(format!(
        "set optimization {}",
        settings.optimization.render()
    ));
    lines.push(format!("set syncookies {}", settings.syncookies.render()));
    let state_defaults = settings.state_defaults.render();
    if !state_defaults.is_empty() {
        lines.push(format!("set state-defaults {state_defaults}"));
    }
    if let Some(reassembly) = &settings.reassemble {
        lines.push(format!("set reassemble {}", reassembly.render()));
    }
    if let Some(n) = settings.limit_states {
        lines.push(format!("set limit states {n}"));
    }
    if let Some(n) = settings.limit_src_nodes {
        lines.push(format!("set limit src-nodes {n}"));
    }
    if let Some(n) = settings.limit_frags {
        lines.push(format!("set limit frags {n}"));
    }
    if let Some(n) = settings.limit_tables {
        lines.push(format!("set limit tables {n}"));
    }
    if let Some(n) = settings.limit_table_entries {
        lines.push(format!("set limit table-entries {n}"));
    }
    if let Some(n) = settings.limit_anchors {
        lines.push(format!("set limit anchors {n}"));
    }
    if let Some(n) = settings.limit_pktdelay_pkts {
        lines.push(format!("set limit pktdelay-pkts {n}"));
    }
    for (key, value) in &settings.timeouts {
        lines.push(format!("set timeout {key} {value}"));
    }
    if let Some(iface) = &settings.log_interface {
        lines.push(format!("set loginterface {iface}"));
    }
    lines
}

fn render_endpoint(endpoint: &Endpoint, aliases: &[Alias], out: &mut String) {
    if endpoint.negate {
        out.push_str("! ");
    }
    out.push_str(&endpoint.address.render());
    if let Some(port) = endpoint
        .port
        .render(&|name| expand_port_alias(aliases, name))
    {
        out.push_str(" port ");
        out.push_str(&port);
    }
}

fn resolve_route<'a>(routes: &'a BTreeMap<String, String>, name: Option<&str>) -> Option<&'a str> {
    let name = name.filter(|value| !value.is_empty())?;
    routes
        .get(name)
        .map(String::as_str)
        .filter(|target| !target.is_empty())
}

fn render_rule(
    rule: &FilterRule,
    aliases: &[Alias],
    classes: &[ShaperClass],
    routes: &BTreeMap<String, String>,
    include_limiters: bool,
) -> String {
    let mut line = String::new();
    line.push_str(match rule.action {
        Action::Pass => "pass",
        Action::Block => "block",
        Action::Reject => "block return",
        Action::Match => "match",
    });
    match rule.direction {
        Direction::In => line.push_str(" in"),
        Direction::Out => line.push_str(" out"),
        Direction::Any => {}
    }
    if rule.log {
        line.push_str(" log");
    }
    if rule.quick {
        line.push_str(" quick");
    }
    if let Some(rdomain) = rule.rdomain {
        line.push_str(" on rdomain ");
        line.push_str(&rdomain.to_string());
    } else {
        line.push_str(" on ");
        line.push_str(&rule.interface);
    }
    let family = rule.family.render();
    if !family.is_empty() {
        line.push(' ');
        line.push_str(family);
    }
    let protocol = rule.protocol.render();
    if !protocol.is_empty() {
        line.push_str(" proto ");
        line.push_str(protocol);
    }
    line.push_str(" from ");
    render_endpoint(&rule.source, aliases, &mut line);
    line.push_str(" to ");
    render_endpoint(&rule.destination, aliases, &mut line);
    if let Some(icmp_type) = &rule.icmp_type {
        if !icmp_type.is_empty() {
            if rule.protocol == Protocol::Icmp6 {
                line.push_str(" icmp6-type ");
            } else {
                line.push_str(" icmp-type ");
            }
            line.push_str(icmp_type);
        }
    }
    if let Some(flags) = &rule.tcp_flags {
        line.push_str(" flags ");
        line.push_str(&flags.render());
    }
    if let Some(target) = resolve_route(routes, rule.gateway.as_deref()) {
        line.push_str(" route-to ");
        line.push_str(target);
    }
    if let Some(target) = resolve_route(routes, rule.reply_to.as_deref()) {
        line.push_str(" reply-to ");
        line.push_str(target);
    }
    if let Some(rtable) = rule.rtable {
        line.push_str(" rtable ");
        line.push_str(&rtable.to_string());
    }
    let class = rule
        .shaper_class
        .as_deref()
        .and_then(|name| classes.iter().find(|class| class.name == name));
    let delay = rule.delay_ms.or_else(|| class.and_then(|c| c.delay_ms));
    let prio = rule.prio.or_else(|| class.map(|c| c.priority));
    if let Some(delay) = delay {
        line.push_str(" set delay ");
        line.push_str(&delay.to_string());
    }
    if let Some(prio) = prio {
        line.push_str(" set prio ");
        line.push_str(&prio.to_string());
    }
    if include_limiters {
        if let Some(name) = &rule.queue {
            if !name.is_empty() {
                line.push_str(" set queue ");
                line.push_str(name);
            }
        }
    }
    if rule.action == Action::Pass {
        line.push(' ');
        line.push_str(rule.state.render());
        let options = state_option_list(rule);
        if !options.is_empty() {
            line.push_str(" (");
            line.push_str(&options.join(", "));
            line.push(')');
        }
        if include_limiters {
            if let Some(name) = &rule.state_limiter {
                if !name.is_empty() {
                    line.push_str(" state limiter \"");
                    line.push_str(name);
                    line.push('"');
                }
            }
            if let Some(name) = &rule.source_limiter {
                if !name.is_empty() {
                    line.push_str(" source limiter \"");
                    line.push_str(name);
                    line.push('"');
                }
            }
        }
    }
    if !rule.label.is_empty() {
        line.push_str(" label \"");
        line.push_str(&rule.label);
        line.push('"');
    }
    if let Some(schedule) = &rule.schedule {
        if !schedule.is_empty() {
            line.push_str(" # schedule ");
            line.push_str(schedule);
        }
    }
    line
}

/// State options rendered in a single parenthesized list after the state
/// clause of a stateful pass rule, in canonical pf order.
fn state_option_list(rule: &FilterRule) -> Vec<String> {
    if rule.action != Action::Pass || rule.state == StateMode::None {
        return Vec::new();
    }
    let mut options = Vec::new();
    if let Some(value) = rule.max_src_states {
        options.push(format!("max-src-states {value}"));
    }
    if let Some(value) = rule.max_src_nodes {
        options.push(format!("max-src-nodes {value}"));
    }
    if let Some(value) = rule.max_src_conn {
        options.push(format!("max-src-conn {value}"));
    }
    if let Some(rate) = &rule.max_src_conn_rate {
        options.push(format!("max-src-conn-rate {}/{}", rate.count, rate.seconds));
    }
    if let Some(track) = rule.source_track {
        options.push(format!("source-track {}", track.render()));
    }
    if let Some(table) = rule
        .overload_table
        .as_deref()
        .filter(|name| !name.is_empty())
    {
        let mut option = format!("overload <{table}>");
        match rule.overload_flush {
            OverloadFlush::None => {}
            OverloadFlush::Flush => option.push_str(" flush"),
            OverloadFlush::Global => option.push_str(" flush global"),
        }
        options.push(option);
    }
    if rule.no_sync {
        options.push("no-sync".to_string());
    }
    if rule.pflow {
        options.push("pflow".to_string());
    }
    options
}

fn render_port_forward_on(pf: &PortForward, interface: &str) -> String {
    let mut line = String::from("pass in quick on ");
    line.push_str(interface);
    let family = pf.family.render();
    if !family.is_empty() {
        line.push(' ');
        line.push_str(family);
    }
    let protocol = pf.protocol.render();
    if !protocol.is_empty() {
        line.push_str(" proto ");
        line.push_str(protocol);
    }
    line.push_str(" from ");
    line.push_str(&pf.source.render());
    line.push_str(" to ");
    line.push_str(&pf.destination.render());
    line.push_str(" port ");
    line.push_str(&pf.destination_port.to_string());
    line.push_str(" rdr-to ");
    line.push_str(&pf.redirect_target.to_string());
    line.push_str(" port ");
    line.push_str(&pf.redirect_port.to_string());
    line
}

fn render_reflection_out(pf: &PortForward, interface: &str) -> String {
    let mut line = String::from("pass out quick on ");
    line.push_str(interface);
    let family = pf.family.render();
    if !family.is_empty() {
        line.push(' ');
        line.push_str(family);
    }
    let protocol = pf.protocol.render();
    if !protocol.is_empty() {
        line.push_str(" proto ");
        line.push_str(protocol);
    }
    line.push_str(" from ");
    line.push_str(&pf.source.render());
    line.push_str(" to ");
    line.push_str(&pf.redirect_target.to_string());
    line.push_str(" port ");
    line.push_str(&pf.redirect_port.to_string());
    line.push_str(" received-on ");
    line.push_str(interface);
    line.push_str(" nat-to (");
    line.push_str(interface);
    line.push_str(") keep state");
    line
}

fn render_binat_rule(
    interface: Option<&str>,
    source: &AddressSpec,
    target: &AddressSpec,
) -> String {
    let mut line = String::from("match");
    if let Some(iface) = interface.filter(|iface| !iface.is_empty()) {
        line.push_str(" on ");
        line.push_str(iface);
    }
    line.push_str(" from ");
    line.push_str(&source.render());
    line.push_str(" to any binat-to ");
    line.push_str(&target.render());
    line
}

fn render_one_to_one(rule: &OneToOneNat) -> String {
    render_binat_rule(rule.interface.as_deref(), &rule.source, &rule.target)
}

fn render_nptv6_rule(rule: &Nptv6Rule) -> String {
    render_binat_rule(rule.interface.as_deref(), &rule.internal, &rule.external)
}

fn render_outbound_rule(rule: &OutboundRule, aliases: &[Alias]) -> String {
    let mut line = String::from("match out on ");
    line.push_str(&rule.interface);
    let family = rule.family.render();
    if !family.is_empty() {
        line.push(' ');
        line.push_str(family);
    }
    let protocol = rule.protocol.render();
    if !protocol.is_empty() {
        line.push_str(" proto ");
        line.push_str(protocol);
    }
    line.push_str(" from ");
    render_endpoint(&rule.source, aliases, &mut line);
    line.push_str(" to ");
    render_endpoint(&rule.destination, aliases, &mut line);
    line.push_str(" nat-to ");
    match &rule.target {
        OutboundTarget::InterfaceAddress(ifname) => {
            line.push('(');
            line.push_str(ifname);
            line.push(')');
        }
        OutboundTarget::Address(ip) => line.push_str(&ip.to_string()),
        OutboundTarget::Alias(name) => {
            line.push('<');
            line.push_str(name);
            line.push('>');
        }
    }
    if rule.static_port {
        line.push_str(" static-port");
    }
    line
}
