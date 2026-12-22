//! Transactional application of configuration to the OpenBSD system.
//!
//! [`engine::build_output`] turns the configuration into a complete
//! [`RenderOutput`](opnrs_core::artifact::RenderOutput): plugin files,
//! system files (`/etc/rc.conf.local`, `/etc/sysctl.conf`), validator commands
//! and reload commands. [`engine::apply`] executes that plan safely:
//!
//! 1. validate everything (config, plugin graph, generated artifacts),
//! 2. back up every file that will be replaced,
//! 3. install files atomically with exact permissions,
//! 4. run daemon config tests (`pfctl -nf`, `dhcpd -n`, `unbound-checkconf`, …),
//! 5. run reload commands,
//! 6. on any failure restore every touched file (and best-effort reload the
//!    restored configuration).
//!
//! The apply lifecycle emits structured `tracing` events for plan counts,
//! backups, file writes, validator and reload outcomes, rollback and final
//! summary. Commands in log events always use
//! [`CommandSpec::redacted`](opnrs_core::exec::CommandSpec::redacted), and
//! rendered file contents, configuration values and secrets are never logged.

pub mod engine;
pub mod runtime;
pub mod system;

pub use engine::{
    apply, artifact_bytes, artifact_paths, build_output, build_output_at_root,
    build_output_with_routes, describe_command, find_artifact, recover_interrupted_apply,
    ApplyOptions, ApplyRecoveryReport, ApplyReport,
};
pub use runtime::{
    list_all_services_command, list_enabled_services_command, managed_services, parse_service_list,
    service_command, valid_service_name, ManagedService, ServiceAction,
};
pub use system::{
    managed_service_names, render_rc_conf_local, render_sysctl_conf, render_sysctl_conf_for,
    render_sysctl_conf_for_features, sysctl_entries, sysctl_entries_for,
    sysctl_entries_for_features, system_output, SYSCTL_ENTRIES,
};
