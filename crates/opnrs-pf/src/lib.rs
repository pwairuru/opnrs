//! OpenBSD pf(4) configuration model, validation, rendering and analysis.
//!
//! * [`model`] — serializable configuration data structures and defaults
//! * [`alias`] — alias and schedule naming/content validation helpers
//! * [`nat`] — port forwards and outbound NAT models
//! * [`validate`] — structured validation over the whole configuration
//! * [`render`] — `pf.conf`, filter/NAT anchor and plugin anchor rendering
//! * [`analyze`] — conservative, deterministic shadowed-rule analysis
//!
//! Validation, shadow analysis and rendering log summaries through the
//! `tracing` facade with section and finding counts. Generated rule text is
//! not copied into log events.

pub mod alias;
pub mod analyze;
pub mod model;
pub mod nat;
pub mod render;
pub mod validate;

pub use alias::{
    is_pf_reserved_word, is_valid_alias_name, is_valid_host_entry, is_valid_interface_name,
    is_valid_limiter_name, is_valid_network_entry, is_valid_port_entry, is_valid_schedule_name,
    is_valid_url_entry,
};
pub use analyze::{find_shadowed_rules, ShadowedRule};
pub use model::{
    Action, AddressFamily, AddressSpec, Alias, AliasKind, BlockPolicy, Direction, Endpoint,
    FilterRule, FirewallConfig, OverloadFlush, PfOptimization, PfSettings, PortSpec, Protocol,
    RateSpec, Reassembly, Schedule, ShaperClass, ShapingPolicy, ShapingScope, SourceLimiter,
    SourceTrack, StateDefaults, StateLimiter, StateMode, StatePolicy, Syncookies, TcpFlag,
    TcpFlags, TrafficQueue, TrafficShapingConfig, Weekday,
};
pub use nat::{
    NatConfig, Nptv6Rule, OneToOneNat, OutboundNatMode, OutboundRule, OutboundTarget, PortForward,
};
pub use render::{
    anchor_name, render_filter_anchor, render_filter_anchor_at,
    render_filter_anchor_at_with_context, render_filter_anchor_at_with_default_deny,
    render_nat_anchor, render_pf, render_pf_with_context, render_pf_with_context_at, RenderContext,
    RenderedPf, FILTER_ANCHOR_NAME, NAT_ANCHOR_NAME, PF_ANCHOR_DIR, PF_CONF_PATH,
};
pub use validate::validate_firewall;
