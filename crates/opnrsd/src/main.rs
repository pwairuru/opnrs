//! `opnrsd`: OPNrs firewall/router daemon and administration CLI for OpenBSD.

mod sandbox;
mod startup;

use clap::{Args, Parser, Subcommand};
use opnrs_apply::{apply, build_output_at_root, ApplyOptions};
use opnrs_auth::{validate_username, PasswordHasher, PasswordPolicy, Role, SystemClock, User};
use opnrs_config::{Config, ConfigStore, TlsConfig};
use opnrs_core::crypto::random_token;
use opnrs_core::exec::SystemExecutor;
use opnrs_core::fs::atomic_write;
use opnrs_core::Id;
use opnrs_logging::{LogColor, LogFormat, LoggingOptions};
use opnrs_plugins::PluginRegistry;
use opnrs_web::{router, AppPaths, AppState};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::startup::{BannerFields, DEFAULT_LOG_SUBPATH};

type AnyError = Box<dyn Error>;
type AnyResult<T> = Result<T, AnyError>;

fn boxed(msg: impl Into<String>) -> AnyError {
    Box::new(std::io::Error::other(msg.into()))
}

/// Collect configured static IP addresses for the captive portal interfaces.
/// Binding to these addresses avoids exposing the plain-HTTP portal on every
/// interface (including WAN or loopback).
fn portal_bind_addresses(cfg: &Config) -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    for name in &cfg.captiveportal.interfaces {
        let ipv4 = |ipv4: &opnrs_net::Ipv4Config| -> Option<std::net::IpAddr> {
            if ipv4.mode == opnrs_net::Ipv4Mode::Static {
                ipv4.address.map(std::net::IpAddr::V4)
            } else {
                None
            }
        };
        let ipv6 = |ipv6: &opnrs_net::Ipv6Config| -> Option<std::net::IpAddr> {
            if ipv6.mode == opnrs_net::Ipv6Mode::Static {
                ipv6.address.map(std::net::IpAddr::V6)
            } else {
                None
            }
        };
        let mut add = |ip: Option<std::net::IpAddr>| {
            if let Some(ip) = ip {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        };
        if let Some(iface) = cfg.network.interfaces.iter().find(|i| &i.name == name) {
            add(ipv4(&iface.ipv4));
            add(ipv6(&iface.ipv6));
        }
        if let Some(vlan) = cfg.network.vlans.iter().find(|v| &v.device == name) {
            add(ipv4(&vlan.ipv4));
            add(ipv6(&vlan.ipv6));
        }
        if let Some(bridge) = cfg.network.bridges.iter().find(|b| &b.device == name) {
            add(ipv4(&bridge.ipv4));
            add(ipv6(&bridge.ipv6));
        }
        if let Some(trunk) = cfg.network.trunks.iter().find(|t| &t.device == name) {
            add(ipv4(&trunk.ipv4));
            add(ipv6(&trunk.ipv6));
        }
        if let Some(tunnel) = cfg.network.tunnels.iter().find(|t| &t.device == name) {
            add(ipv4(&tunnel.ipv4));
            add(ipv6(&tunnel.ipv6));
        }
        if let Some(radio) = cfg.wireless.radios.iter().find(|r| &r.interface == name) {
            add(ipv4(&radio.ipv4));
            add(ipv6(&radio.ipv6));
        }
    }
    out
}

/// Extract live unicast addresses for one portal interface from `ifconfig`
/// output. This lets DHCP, SLAAC and runtime-assigned addresses be bound in
/// addition to statically configured ones.
fn portal_live_addresses(ifconfig_output: &str, interface: &str) -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    for status in opnrs_net::parse_ifconfig(ifconfig_output) {
        if status.name != interface {
            continue;
        }
        for addr in status.addresses {
            let ip = addr.address;
            let usable = match ip {
                std::net::IpAddr::V4(v4) => {
                    !(v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast())
                }
                std::net::IpAddr::V6(v6) => {
                    !(v6.is_unspecified() || v6.is_multicast() || v6.segments()[0] == 0xfe80)
                }
            };
            if usable && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// Return the stable error code for logging without the error message.
///
/// Generic errors and serialization failures can include bytes from
/// configuration files in their Display text, so the final error event logs
/// only a machine-readable code. The human-readable message still goes to
/// stderr for the operator.
fn error_log_code(error: &(dyn Error + 'static)) -> &'static str {
    error
        .downcast_ref::<opnrs_core::Error>()
        .map(opnrs_core::Error::code)
        .unwrap_or("command_error")
}

#[derive(Parser, Debug)]
#[command(
    name = "opnrsd",
    version,
    about = "OPNrs firewall, router and gateway daemon for OpenBSD"
)]
struct Cli {
    #[command(flatten)]
    logging: LoggingArgs,
    #[command(flatten)]
    runtime: RuntimeArgs,
    #[command(subcommand)]
    command: Option<Commands>,
}

/// Global runtime sizing flags accepted before or after a subcommand.
#[derive(Args, Debug, Clone, Default)]
struct RuntimeArgs {
    /// Tokio worker threads, 1-256 (env OPNRS_THREADS)
    #[arg(
        long,
        value_name = "N",
        global = true,
        env = "OPNRS_THREADS",
        value_parser = parse_worker_threads
    )]
    threads: Option<usize>,
    /// Maximum Tokio blocking pool threads, 1-1024 (env OPNRS_BLOCKING_THREADS)
    #[arg(
        long,
        value_name = "N",
        global = true,
        env = "OPNRS_BLOCKING_THREADS",
        value_parser = parse_blocking_threads
    )]
    blocking_threads: Option<usize>,
}

const MAX_WORKER_THREADS: usize = 256;
const MAX_BLOCKING_THREADS: usize = 1024;
const MIN_BLOCKING_THREADS: usize = 4;
const MAX_DEFAULT_BLOCKING_THREADS: usize = 64;

fn parse_worker_threads(value: &str) -> Result<usize, String> {
    let parsed: usize = value.parse().map_err(|_| {
        format!("invalid worker thread count `{value}`: expected an integer between 1 and {MAX_WORKER_THREADS}")
    })?;
    if !(1..=MAX_WORKER_THREADS).contains(&parsed) {
        return Err(format!(
            "worker thread count must be between 1 and {MAX_WORKER_THREADS}, got {parsed}"
        ));
    }
    Ok(parsed)
}

fn parse_blocking_threads(value: &str) -> Result<usize, String> {
    let parsed: usize = value.parse().map_err(|_| {
        format!("invalid blocking thread count `{value}`: expected an integer between 1 and {MAX_BLOCKING_THREADS}")
    })?;
    if !(1..=MAX_BLOCKING_THREADS).contains(&parsed) {
        return Err(format!(
            "blocking thread count must be between 1 and {MAX_BLOCKING_THREADS}, got {parsed}"
        ));
    }
    Ok(parsed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RuntimeSettings {
    worker_threads: usize,
    blocking_threads: usize,
}

fn default_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1)
}

/// Bound the blocking pool instead of using Tokio's default of 512 threads.
fn derived_blocking_threads(worker_threads: usize) -> usize {
    worker_threads
        .saturating_mul(4)
        .clamp(MIN_BLOCKING_THREADS, MAX_DEFAULT_BLOCKING_THREADS)
}

/// Resolve the effective Tokio runtime sizes.
///
/// CLI flags and environment variables are already merged by clap into
/// `worker_override` and `blocking_override`, so they take precedence over the
/// configuration file values. Missing worker threads fall back to the
/// available CPU count; missing blocking threads use a bounded value derived
/// from the worker thread count.
fn resolve_runtime_settings(
    worker_override: Option<usize>,
    blocking_override: Option<usize>,
    config_worker: Option<u16>,
    config_blocking: Option<u16>,
) -> RuntimeSettings {
    let worker_threads = match worker_override {
        Some(n) => n.clamp(1, MAX_WORKER_THREADS),
        None => match config_worker {
            Some(n) if (1..=(MAX_WORKER_THREADS as u16)).contains(&n) => usize::from(n),
            _ => default_worker_threads(),
        },
    };
    let blocking_threads = match blocking_override {
        Some(n) => n.clamp(1, MAX_BLOCKING_THREADS),
        None => match config_blocking {
            Some(n) if (1..=(MAX_BLOCKING_THREADS as u16)).contains(&n) => usize::from(n),
            _ => derived_blocking_threads(worker_threads),
        },
    };
    RuntimeSettings {
        worker_threads,
        blocking_threads,
    }
}

/// Locate the configuration file for the selected command before the async
/// runtime starts. `Version` has no `CommonArgs` and no config file; no
/// subcommand means the default `serve` root.
fn command_config_path(command: Option<&Commands>) -> Option<PathBuf> {
    let common = match command {
        None => return Some(CommonArgs::default().paths().config_path),
        Some(Commands::Serve(args)) => &args.common,
        Some(Commands::Init(args)) => &args.common,
        Some(Commands::Validate(args)) => &args.common,
        Some(Commands::Render(args)) => &args.common,
        Some(Commands::Apply(args)) => &args.common,
        Some(Commands::SandboxCheck(args)) => &args.common,
        Some(Commands::Version) => return None,
    };
    Some(common.paths().config_path)
}

/// Best-effort read of `web.worker_threads` and `web.blocking_threads` before
/// logging and validation are available. Missing or unparsable files fall back
/// to runtime defaults; normal command startup reports configuration errors.
fn read_runtime_config_threads(path: &Path) -> (Option<u16>, Option<u16>) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return (None, None);
    };
    match Config::from_toml(&text) {
        Ok(config) => (config.web.worker_threads, config.web.blocking_threads),
        Err(_) => (None, None),
    }
}

/// Global logging flags accepted before or after a subcommand.
#[derive(Args, Debug, Clone)]
struct LoggingArgs {
    /// Filter directives for log output, such as info or warn,opnrs_web=debug (env OPNRS_LOG)
    #[arg(
        long,
        value_name = "FILTER",
        global = true,
        env = "OPNRS_LOG",
        default_value = "info"
    )]
    log_level: String,
    /// Log record format: text or json (env OPNRS_LOG_FORMAT)
    #[arg(
        long,
        value_name = "FORMAT",
        global = true,
        env = "OPNRS_LOG_FORMAT",
        default_value = "text",
        value_parser = parse_log_format
    )]
    log_format: LogFormat,
    /// Console color mode: auto, always or never (env OPNRS_LOG_COLOR)
    #[arg(
        long,
        value_name = "MODE",
        global = true,
        env = "OPNRS_LOG_COLOR",
        default_value = "auto",
        value_parser = parse_log_color
    )]
    log_color: LogColor,
    /// Append logs to this file; serve defaults to `<root>/var/log/opnrs/opnrsd.log` (env OPNRS_LOG_FILE)
    #[arg(long, value_name = "PATH", global = true, env = "OPNRS_LOG_FILE")]
    log_file: Option<PathBuf>,
    /// Disable the log file sink, including the default serve log file
    #[arg(long, global = true)]
    no_log_file: bool,
    /// Disable console logging to stderr
    #[arg(long, global = true)]
    no_log_console: bool,
}

impl Default for LoggingArgs {
    fn default() -> Self {
        Self {
            log_level: "info".to_string(),
            log_format: LogFormat::Text,
            log_color: LogColor::Auto,
            log_file: None,
            no_log_file: false,
            no_log_console: false,
        }
    }
}

fn parse_log_format(value: &str) -> Result<LogFormat, String> {
    value.parse()
}

fn parse_log_color(value: &str) -> Result<LogColor, String> {
    value.parse()
}

/// Build logging options from flags, environment values and defaults.
///
/// `serve_root` is `Some` for `serve` and the default serve command. Those
/// commands write to `<root>/var/log/opnrs/opnrsd.log` unless a file is
/// given or the file sink is disabled. Other commands have no file sink
/// unless one is configured.
fn resolve_logging(logging: &LoggingArgs, serve_root: Option<&Path>) -> LoggingOptions {
    let file = if logging.no_log_file {
        None
    } else if let Some(path) = &logging.log_file {
        Some(path.clone())
    } else {
        serve_root.map(|root| root.join(DEFAULT_LOG_SUBPATH))
    };
    LoggingOptions {
        filter: logging.log_level.clone(),
        format: logging.log_format,
        color: logging.log_color,
        console: !logging.no_log_console,
        file,
    }
}

fn command_label(command: &Commands) -> &'static str {
    match command {
        Commands::Serve(_) => "serve",
        Commands::Init(_) => "init",
        Commands::Validate(_) => "validate",
        Commands::Render(_) => "render",
        Commands::Apply(_) => "apply",
        Commands::Version => "version",
        Commands::SandboxCheck(_) => "sandbox-check",
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the web UI, REST API and management daemon
    Serve(ServeArgs),
    /// Create a new configuration with an initial administrator
    Init(InitArgs),
    /// Validate the configuration and plugin graph
    Validate(ValidateArgs),
    /// Render generated files and commands (optionally into a directory)
    Render(RenderArgs),
    /// Apply the configuration transactionally to the deployment root
    Apply(ApplyArgs),
    /// Print version information
    Version,
    /// Show the OpenBSD unveil/pledge sandbox specification
    SandboxCheck(ValidateArgs),
}

#[derive(Args, Debug, Clone)]
struct CommonArgs {
    /// Deployment root (use a directory for staging/tests)
    #[arg(long, default_value = "/")]
    root: PathBuf,
    /// Path to config.toml (defaults to `<root>/etc/opnrs/config.toml`)
    #[arg(long)]
    config: Option<PathBuf>,
}

impl CommonArgs {
    fn paths(&self) -> AppPaths {
        let mut paths = AppPaths::under(&self.root);
        if let Some(cfg) = &self.config {
            paths.config_path = cfg.clone();
        }
        paths
    }
}

#[derive(Args, Debug, Clone)]
struct ServeArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// Override web listen address (e.g. 127.0.0.1:8080)
    #[arg(long)]
    listen: Option<String>,
    /// TLS certificate chain (PEM) for the web UI
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    /// TLS private key (PEM) for the web UI
    #[arg(long)]
    tls_key: Option<PathBuf>,
    /// Initial administrator username (only used when no users exist)
    #[arg(long, default_value = "admin")]
    admin_user: String,
    /// Initial administrator password (or env OPNRS_ADMIN_PASSWORD); generated if absent
    #[arg(long, env = "OPNRS_ADMIN_PASSWORD", hide_env_values = true)]
    admin_password: Option<String>,
    /// Disable OpenBSD unveil/pledge sandboxing (not recommended)
    #[arg(long)]
    no_sandbox: bool,
    /// Local demo/test mode: emulate OpenBSD commands instead of executing
    /// them (never use on a production firewall)
    #[arg(long)]
    simulate: bool,
}

impl Default for ServeArgs {
    fn default() -> Self {
        ServeArgs {
            common: CommonArgs {
                root: PathBuf::from("/"),
                config: None,
            },
            listen: None,
            tls_cert: None,
            tls_key: None,
            admin_user: "admin".into(),
            admin_password: None,
            no_sandbox: false,
            simulate: false,
        }
    }
}

#[derive(Args, Debug, Clone)]
struct InitArgs {
    #[command(flatten)]
    common: CommonArgs,
    #[arg(long, default_value = "admin")]
    admin_user: String,
    #[arg(long, env = "OPNRS_ADMIN_PASSWORD", hide_env_values = true)]
    admin_password: Option<String>,
    #[arg(long)]
    hostname: Option<String>,
    #[arg(long)]
    domain: Option<String>,
    #[arg(long)]
    timezone: Option<String>,
    #[arg(long)]
    listen: Option<String>,
    /// Overwrite an existing configuration
    #[arg(long)]
    force: bool,
}

#[derive(Args, Debug, Clone, Default)]
struct ValidateArgs {
    #[command(flatten)]
    common: CommonArgs,
}

impl Default for CommonArgs {
    fn default() -> Self {
        CommonArgs {
            root: PathBuf::from("/"),
            config: None,
        }
    }
}

#[derive(Args, Debug, Clone)]
struct RenderArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// Write artifacts below this directory instead of only printing a plan
    #[arg(long)]
    output_dir: Option<PathBuf>,
}

#[derive(Args, Debug, Clone, Default)]
struct ApplyArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// Validate and show the plan without touching files or running commands
    #[arg(long)]
    dry_run: bool,
    /// Directory for pre-change snapshots
    #[arg(long)]
    backup_dir: Option<PathBuf>,
}

fn main() {
    let cli = Cli::parse();
    let (config_worker, config_blocking) = command_config_path(cli.command.as_ref())
        .as_deref()
        .map(read_runtime_config_threads)
        .unwrap_or((None, None));
    let runtime_settings = resolve_runtime_settings(
        cli.runtime.threads,
        cli.runtime.blocking_threads,
        config_worker,
        config_blocking,
    );
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(runtime_settings.worker_threads)
        .max_blocking_threads(runtime_settings.blocking_threads)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("opnrsd: failed to start Tokio runtime: {e}");
            std::process::exit(1);
        }
    };
    runtime.block_on(async_main(cli, runtime_settings));
}

async fn async_main(cli: Cli, runtime_settings: RuntimeSettings) {
    let default_serve = cli.command.is_none();
    let command = cli.command.unwrap_or(Commands::Serve(ServeArgs::default()));
    let label = if default_serve {
        "serve (default)"
    } else {
        command_label(&command)
    };

    let serve_root = match &command {
        Commands::Serve(args) => Some(args.common.root.as_path()),
        _ => None,
    };
    let logging_options = resolve_logging(&cli.logging, serve_root);
    let logging_guard = match opnrs_logging::init(&logging_options) {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("opnrsd: logging error: {e}");
            std::process::exit(1);
        }
    };

    if let Commands::Serve(args) = &command {
        let paths = args.common.paths();
        let fields = BannerFields {
            command: label.to_string(),
            root: paths.root.clone(),
            config: paths.config_path.clone(),
            listen: args.listen.clone(),
            tls_cert: args.tls_cert.clone(),
            tls_key: args.tls_key.clone(),
            admin_user: args.admin_user.clone(),
            admin_password_set: args
                .admin_password
                .as_deref()
                .is_some_and(|password| !password.is_empty()),
            no_sandbox: args.no_sandbox,
            simulate: args.simulate,
            log_filter: logging_guard.filter().to_string(),
            log_format: logging_guard.format(),
            log_color: logging_guard.color(),
            log_file: logging_guard.log_file().map(Path::to_path_buf),
            log_console: logging_guard.console(),
            invocation: startup::process_invocation(),
            environment: startup::process_environment_entries(),
        };
        let banner = startup::build_banner(&fields, startup::utc_now_rfc3339());
        opnrs_logging::log_banner(&banner);
    }

    tracing::info!(
        worker_threads = runtime_settings.worker_threads,
        blocking_threads = runtime_settings.blocking_threads,
        "configured Tokio runtime"
    );

    let result = match command {
        Commands::Serve(args) => cmd_serve(args).await,
        Commands::Init(args) => cmd_init(args),
        Commands::Validate(args) => cmd_validate(args),
        Commands::Render(args) => cmd_render(args),
        Commands::Apply(args) => cmd_apply(args),
        Commands::Version => {
            println!(
                "opnrsd {} ({})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS
            );
            Ok(0)
        }
        Commands::SandboxCheck(args) => cmd_sandbox_check(args),
    };
    match result {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            let code = error_log_code(e.as_ref());
            tracing::error!(code, "opnrsd command failed");
            eprintln!("opnrsd: error: {e}");
            std::process::exit(1);
        }
    }
}

fn registry() -> Arc<PluginRegistry> {
    Arc::new(PluginRegistry::with_builtins())
}

/// Create the initial admin user when the config has no users.
/// Returns `Some((username, generated_password))` only if a password was generated.
fn ensure_admin(
    config: &mut Config,
    username: &str,
    password: Option<&str>,
    hasher: &PasswordHasher,
) -> AnyResult<Option<(String, String)>> {
    if !config.users.is_empty() {
        return Ok(None);
    }
    let username = username.trim().to_ascii_lowercase();
    validate_username(&username)?;
    let policy = PasswordPolicy::default();
    let (password, generated) = match password {
        Some(p) if !p.is_empty() => (p.to_string(), false),
        _ => (random_token(15), true),
    };
    policy.validate(&username, &password)?;
    let hash = hasher.hash(&password)?;
    config.users.push(User {
        id: Id::new(),
        username: username.clone(),
        password_hash: hash,
        role: Role::Admin,
        description: "Initial administrator".into(),
        disabled: false,
        totp_secret: None,
        totp_enabled: false,
        permissions: Vec::new(),
    });
    if generated {
        Ok(Some((username, password)))
    } else {
        Ok(None)
    }
}

fn print_generated(credentials: Option<(String, String)>) {
    if let Some((user, password)) = credentials {
        eprintln!("OPNrs: created initial administrator `{user}` with generated password:");
        eprintln!("  {password}");
        eprintln!("OPNrs: log in and change this password immediately.");
    }
}

/// Write generated serve credentials to a root-only file instead of the log
/// stream. When the daemon is started by rc.d, stderr goes to syslog through
/// the logger, so printing the password there would leak it into daemon logs.
fn write_generated_credentials(
    paths: &AppPaths,
    credentials: Option<(String, String)>,
) -> AnyResult<()> {
    let Some((user, password)) = credentials else {
        return Ok(());
    };
    let path = paths.root.join("root/opnrs-initial-admin.txt");
    let body = format!("OPNrs initial administrator\nusername: {user}\npassword: {password}\n");
    atomic_write(&path, body.as_bytes(), 0o600).map_err(|e| {
        boxed(format!(
            "cannot write initial administrator credentials to {}: {e}",
            path.display()
        ))
    })?;
    eprintln!(
        "OPNrs: created initial administrator `{user}`; credentials written to {}",
        path.display()
    );
    eprintln!("OPNrs: log in and change this password immediately.");
    Ok(())
}

fn print_report_errors(report: &opnrs_core::ValidationReport) {
    for issue in report.issues() {
        let sev = match issue.severity {
            opnrs_core::Severity::Error => "error",
            opnrs_core::Severity::Warning => "warning",
        };
        eprintln!("{sev}: {} [{}]: {}", issue.path, issue.code, issue.message);
    }
}

fn cmd_init(args: InitArgs) -> AnyResult<i32> {
    let paths = args.common.paths();
    tracing::info!(
        root = %paths.root.display(),
        config = %paths.config_path.display(),
        force = args.force,
        "initializing OPNrs configuration"
    );
    let store = ConfigStore::new(&paths.config_path, &paths.history_dir);
    if store.exists() && !args.force {
        return Err(boxed(format!(
            "configuration already exists at {} (use --force to overwrite)",
            paths.config_path.display()
        )));
    }
    let mut config = Config::default();
    if let Some(h) = &args.hostname {
        config.system.hostname = h.clone();
    }
    if let Some(d) = &args.domain {
        config.system.domain = d.clone();
    }
    if let Some(t) = &args.timezone {
        config.system.timezone = t.clone();
    }
    if let Some(l) = &args.listen {
        config.web.listen = l.clone();
    }
    let users_before = config.users.len();
    let hasher = PasswordHasher::production();
    let generated = ensure_admin(
        &mut config,
        &args.admin_user,
        args.admin_password.as_deref(),
        &hasher,
    )?;
    if config.users.len() > users_before {
        let admin_user = config
            .users
            .last()
            .map(|user| user.username.clone())
            .unwrap_or_else(|| args.admin_user.clone());
        tracing::info!(
            admin_user = %admin_user,
            generated_password = generated.is_some(),
            "created initial administrator"
        );
    }
    let registry = registry();
    let report = registry.validate_config(&config);
    if !report.is_valid() {
        tracing::warn!(
            errors = report.error_count(),
            warnings = report.warning_count(),
            "configuration validation failed during init"
        );
        print_report_errors(&report);
        return Ok(1);
    }
    store.save(&config, "opnrsd init")?;
    tracing::info!(
        config = %paths.config_path.display(),
        hostname = %config.system.hostname,
        listen = %config.web.listen,
        "configuration saved"
    );
    print_generated(generated);
    println!(
        "Initialized OPNrs configuration at {}",
        paths.config_path.display()
    );
    println!(
        "Web UI will listen on {} (edit [web] to enable TLS)",
        config.web.listen
    );
    Ok(0)
}

fn load_existing(paths: &AppPaths) -> AnyResult<Config> {
    let store = ConfigStore::new(&paths.config_path, &paths.history_dir);
    store
        .load_or_recover()
        .map(|(config, _recovery)| config)
        .map_err(|e| {
            boxed(format!(
                "cannot load configuration {}: {e} (run `opnrsd init` first)",
                paths.config_path.display()
            ))
        })
}

fn cmd_validate(args: ValidateArgs) -> AnyResult<i32> {
    let paths = args.common.paths();
    let config = load_existing(&paths)?;
    let registry = registry();
    let report = registry.validate_config(&config);
    print_report_errors(&report);
    if report.is_valid() {
        tracing::info!(
            config = %paths.config_path.display(),
            errors = report.error_count(),
            warnings = report.warning_count(),
            "configuration validation passed"
        );
        println!(
            "configuration is valid ({} warning(s))",
            report.warning_count()
        );
        Ok(0)
    } else {
        tracing::warn!(
            config = %paths.config_path.display(),
            errors = report.error_count(),
            warnings = report.warning_count(),
            "configuration validation failed"
        );
        println!(
            "configuration is invalid ({} error(s))",
            report.error_count()
        );
        Ok(1)
    }
}

fn cmd_render(args: RenderArgs) -> AnyResult<i32> {
    let paths = args.common.paths();
    let config = load_existing(&paths)?;
    let registry = registry();
    // When writing into an output directory, anchor load paths in pf.conf must
    // point at that directory's anchors rather than the host /etc/opnrs/pf.
    let output_root = args
        .output_dir
        .clone()
        .unwrap_or_else(|| args.common.root.clone());
    let output = build_output_at_root(&registry, &config, None, &output_root)?;
    let output_dir = args
        .output_dir
        .as_ref()
        .map(|dir| dir.display().to_string());
    if let Some(dir) = &args.output_dir {
        // Reject symlinked parents/directories and any artifact path component
        // below the output directory before writing as root. Check every path
        // first so a rejected artifact cannot leave a partial render behind.
        opnrs_core::fs::ensure_no_symlink_components(dir)?;
        for artifact in &output.artifacts {
            opnrs_core::fs::ensure_no_symlink_below(dir, &artifact.path)?;
        }
        for artifact in &output.artifacts {
            let target = dir.join(&artifact.path);
            atomic_write(&target, &artifact.content, artifact.mode)?;
        }
    }
    tracing::info!(
        config = %paths.config_path.display(),
        output_dir = output_dir.as_deref().unwrap_or("<none>"),
        artifacts = output.artifacts.len(),
        validators = output.validators.len(),
        reloads = output.reloads.len(),
        warnings = output.warnings.len(),
        "rendered configuration artifacts"
    );
    let summary = serde_json::json!({
        "artifacts": output.artifacts.iter().map(|a| serde_json::json!({
            "path": a.path,
            "mode": format!("{:o}", a.mode),
            "size": a.content.len(),
            "description": a.description,
        })).collect::<Vec<_>>(),
        "validators": output.validators.iter().map(|c| c.redacted()).collect::<Vec<_>>(),
        "reloads": output.reloads.iter().map(|c| c.redacted()).collect::<Vec<_>>(),
        "warnings": output.warnings,
    });
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(0)
}

fn cmd_apply(args: ApplyArgs) -> AnyResult<i32> {
    let paths = args.common.paths();
    let config = load_existing(&paths)?;
    let registry = registry();
    let mut opts = ApplyOptions::for_root(&args.common.root);
    if let Some(dir) = &args.backup_dir {
        opts = opts.with_backup_dir(dir);
    }
    if args.dry_run {
        opts = opts.dry_run();
    }
    tracing::info!(
        root = %args.common.root.display(),
        config = %paths.config_path.display(),
        backup_dir = %opts.backup_dir.display(),
        dry_run = args.dry_run,
        "applying configuration"
    );
    let executor = SystemExecutor::default();
    let report = apply(&registry, &config, &executor, &opts)?;
    // Keep the applied snapshot used by `serve` background tasks in sync with a
    // CLI apply. Without this, a subsequent `serve` would treat the freshly
    // applied configuration as unapplied and never activate features such as
    // the captive portal listener.
    if !args.dry_run && report.applied {
        let snapshot_path = args.common.root.join("var/db/opnrs/applied.toml");
        if let Some(parent) = snapshot_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let snapshot_toml = config.to_toml()?;
        atomic_write(&snapshot_path, snapshot_toml.as_bytes(), 0o600).map_err(|e| {
            boxed(format!(
                "cannot write applied configuration snapshot {}: {e}",
                snapshot_path.display()
            ))
        })?;
        tracing::info!(path = %snapshot_path.display(), "updated applied configuration snapshot");
    }
    tracing::info!(
        root = %args.common.root.display(),
        dry_run = report.dry_run,
        applied = report.applied,
        artifacts_written = report.artifacts_written,
        validators_run = report.validators_run,
        reloads_run = report.reloads_run,
        warnings = report.warnings.len(),
        rollback_performed = report.rollback_performed,
        "apply finished"
    );
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(0)
}

fn cmd_sandbox_check(args: ValidateArgs) -> AnyResult<i32> {
    let paths = args.common.paths();
    let spec = sandbox::spec(&paths);
    tracing::debug!(
        root = %paths.root.display(),
        supported = sandbox::is_supported(),
        unveil_entries = spec.unveil.len(),
        "preparing sandbox check report"
    );
    let info = serde_json::json!({
        "supported": sandbox::is_supported(),
        "promises": spec.promises,
        "unveil": spec.unveil.iter().map(|(p, m)| serde_json::json!({"path": p, "perms": m})).collect::<Vec<_>>(),
    });
    println!("{}", serde_json::to_string_pretty(&info)?);
    Ok(0)
}

#[allow(deprecated)]
fn load_tls(tls: &TlsConfig) -> AnyResult<tokio_rustls::TlsAcceptor> {
    let cert_path = tls
        .cert_path
        .as_deref()
        .ok_or_else(|| boxed("tls.cert_path is not configured"))?;
    let key_path = tls
        .key_path
        .as_deref()
        .ok_or_else(|| boxed("tls.key_path is not configured"))?;
    // rustls 0.23 with the `ring` provider (the default provider is deprecated in
    // favour of aws-lc-rs + post-quantum support; ring keeps OpenBSD builds simple).
    let _ = rustls::crypto::ring::default_provider().install_default();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cert_reader = std::io::BufReader::new(std::fs::File::open(cert_path)?);
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(boxed(format!("no certificates found in {cert_path}")));
    }
    let mut key_reader = std::io::BufReader::new(std::fs::File::open(key_path)?);
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| boxed(format!("no private key found in {key_path}")))?;
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = if let Some(ca_path) = tls.client_ca_path.as_deref() {
        if ca_path.is_empty() {
            return Err(boxed("tls.client_ca_path must not be empty"));
        }
        let mut ca_reader = std::io::BufReader::new(std::fs::File::open(ca_path)?);
        let ca_certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls_pemfile::certs(&mut ca_reader).collect::<Result<Vec<_>, _>>()?;
        if ca_certs.is_empty() {
            return Err(boxed(format!(
                "no client CA certificates found in {ca_path}"
            )));
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in ca_certs {
            roots.add(cert)?;
        }
        let verifier_builder =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        let verifier = if tls.require_client_cert {
            verifier_builder.build()?
        } else {
            verifier_builder.allow_unauthenticated().build()?
        };
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut cfg = builder.with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}

async fn serve_tls(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    acceptor: tokio_rustls::TlsAcceptor,
) -> AnyResult<()> {
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let tls = match acceptor.accept(stream).await {
                        Ok(t) => t,
                        Err(e) => {
                            tracing::debug!(%peer, error = %e, "TLS handshake failed");
                            return;
                        }
                    };
                    let io = hyper_util::rt::TokioIo::new(tls);
                    let service = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let app = app.clone();
                        async move {
                            use tower::ServiceExt;
                            let mut req = req.map(axum::body::Body::new);
                            req.extensions_mut()
                                .insert(axum::extract::ConnectInfo(peer));
                            let response = match app.oneshot(req).await {
                                Ok(r) => r,
                                Err(never) => match never {},
                            };
                            Ok::<_, std::convert::Infallible>(response)
                        }
                    });
                    if let Err(e) = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await
                    {
                        tracing::debug!(%peer, error = %e, "connection ended");
                    }
                });
            }
        }
    }
    Ok(())
}

async fn cmd_serve(args: ServeArgs) -> AnyResult<i32> {
    let paths = args.common.paths();
    let store = ConfigStore::new(&paths.config_path, &paths.history_dir);
    let mut recovered = false;
    let mut config = match store.load_or_recover() {
        Ok((config, recovery)) => {
            if recovery.is_some() {
                recovered = true;
                tracing::warn!(
                    config = %paths.config_path.display(),
                    "loaded recovered configuration"
                );
            } else {
                tracing::info!(config = %paths.config_path.display(), "loaded configuration");
            }
            config
        }
        Err(opnrs_core::Error::NotFound(_)) => {
            tracing::warn!(
                config = %paths.config_path.display(),
                "no configuration found; using defaults"
            );
            Config::default()
        }
        Err(e) => {
            return Err(boxed(format!(
                "cannot load configuration {}: {e} (run `opnrsd init` first)",
                paths.config_path.display()
            )));
        }
    };
    let existed = store.exists() || recovered;
    let registry = registry();
    let hasher = PasswordHasher::production();

    let users_before = config.users.len();
    let generated = ensure_admin(
        &mut config,
        &args.admin_user,
        args.admin_password.as_deref(),
        &hasher,
    )?;
    let admin_created = config.users.len() > users_before;
    if admin_created {
        let admin_user = config
            .users
            .last()
            .map(|user| user.username.clone())
            .unwrap_or_else(|| args.admin_user.clone());
        tracing::info!(
            admin_user = %admin_user,
            generated_password = generated.is_some(),
            "created initial administrator"
        );
    }
    // CLI-only overrides are kept in memory unless we are creating the config now.
    let mut overridden = false;
    if let Some(listen) = &args.listen {
        config.web.listen = listen.clone();
        overridden = true;
    }
    if let Some(cert) = &args.tls_cert {
        config.web.tls.cert_path = Some(cert.to_string_lossy().into_owned());
        overridden = true;
    }
    if let Some(key) = &args.tls_key {
        config.web.tls.key_path = Some(key.to_string_lossy().into_owned());
        overridden = true;
    }
    let report = registry.validate_config(&config);
    if !report.is_valid() {
        tracing::warn!(
            errors = report.error_count(),
            warnings = report.warning_count(),
            "configuration validation failed during serve startup"
        );
        print_report_errors(&report);
        return Ok(1);
    }
    if !existed || admin_created {
        store.save(&config, "initial configuration")?;
        tracing::info!(
            config = %paths.config_path.display(),
            created = !existed,
            "configuration saved"
        );
        overridden = false;
    }
    if overridden && existed {
        let listen = args.listen.as_deref().unwrap_or("<unchanged>");
        let tls_cert = args
            .tls_cert
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "<unchanged>".to_string());
        tracing::info!(
            listen = %listen,
            tls_cert = %tls_cert,
            tls_key_override = args.tls_key.is_some(),
            "using command-line overrides for listen/TLS; configuration file was not modified"
        );
    }
    write_generated_credentials(&paths, generated)?;

    let recovered_apply =
        match opnrs_apply::recover_interrupted_apply(&paths.root, &paths.backup_dir) {
            Ok(Some(recovery)) => {
                tracing::warn!(
                    journal = %recovery.journal_path.display(),
                    restored_files = recovery.restored_files,
                    "recovered files from an interrupted apply before starting serve"
                );
                recovery.restored_files > 0
            }
            Ok(None) => false,
            Err(e) => {
                tracing::error!(error = %e, "failed to recover interrupted apply journal");
                return Err(boxed(format!("failed to recover interrupted apply: {e}")));
            }
        };

    let config_dir = paths
        .config_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        root = %paths.root.display(),
        config = %paths.config_path.display(),
        config_dir = %config_dir.display(),
        "starting opnrsd"
    );

    let bind_addr = config.web.listen.clone();
    let tls = config.web.tls.clone();
    let session_web = config.web.clone();
    let _ = session_web;
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| boxed(format!("cannot bind {bind_addr}: {e}")))?;
    let local_addr = listener.local_addr()?;
    tracing::info!(
        bind = %bind_addr,
        address = %local_addr,
        "bound TCP listener"
    );

    let tls_acceptor = if tls.is_enabled() {
        let cert = tls.cert_path.clone().unwrap_or_default();
        tracing::info!(cert = %cert, "TLS enabled");
        if tls.client_ca_path.is_some() {
            if tls.require_client_cert {
                tracing::info!("TLS client certificate authentication required");
            } else {
                tracing::warn!("optional client certificates configured; clients without a certificate are still accepted");
            }
        }
        match load_tls(&tls) {
            Ok(acceptor) => Some(acceptor),
            Err(e) => {
                tracing::error!(
                    cert = %cert,
                    error = %e,
                    "failed to load TLS certificate or key"
                );
                return Err(e);
            }
        }
    } else {
        tracing::info!("TLS disabled");
        None
    };

    let executor: Arc<dyn opnrs_core::CommandExecutor> = if args.simulate {
        tracing::warn!(
            "SIMULATION MODE: OpenBSD commands are emulated; do not use on a real firewall"
        );
        Arc::new(opnrs_web::simulated::SimulatedExecutor::new())
    } else {
        Arc::new(SystemExecutor::default())
    };
    let state = AppState::new(
        config,
        paths.clone(),
        registry,
        executor,
        hasher,
        Arc::new(SystemClock),
    )?;
    state.set_simulated(args.simulate);
    if recovered_apply {
        state.mark_dirty();
        tracing::error!(
            "files were restored from an interrupted apply; running daemons may still hold the newer configuration. Review and re-apply the configuration before relying on them."
        );
    }
    // Apply the OpenBSD sandbox before any background task or portal listener
    // is spawned so startup work cannot run unrestricted during the window
    // between state creation and pledge/unveil.
    if args.simulate {
        tracing::info!("sandbox not applied in simulation mode");
    } else if args.no_sandbox {
        tracing::warn!("sandbox disabled by --no-sandbox");
    } else {
        sandbox::apply(&paths).map_err(|e| boxed(format!("sandbox setup failed: {e}")))?;
        tracing::info!(
            root = %paths.root.display(),
            supported = sandbox::is_supported(),
            "sandbox applied"
        );
    }
    let app = router(state.clone());

    // Background metric sampler for dashboard charts (every 5 seconds) and
    // status snapshot refresh. Enabled services come from a long-lived cache
    // because `rcctl ls on` can take many seconds on slow hosts.
    {
        tracing::info!(interval_secs = 5, "starting background status sampler");
        let sampler_state = state.clone();
        tokio::spawn(async move {
            loop {
                let started = std::time::Instant::now();
                let st = sampler_state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = opnrs_web::status::refresh_status_snapshot(&st);
                })
                .await;
                let wait = std::time::Duration::from_secs(5).saturating_sub(started.elapsed());
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
            }
        });
        let services_state = state.clone();
        tokio::spawn(async move {
            const SERVICES_CACHE_TTL_SECS: u64 = 300;
            loop {
                let st = services_state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = opnrs_web::status::refresh_services_cache_if_stale(
                        &st,
                        SERVICES_CACHE_TTL_SECS,
                    );
                })
                .await;
                tokio::time::sleep(std::time::Duration::from_secs(SERVICES_CACHE_TTL_SECS)).await;
            }
        });
    }

    // Schedule enforcement, multi-WAN health, captive portal session expiry
    // and automatic encrypted backups.
    {
        let schedule_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                let (day, minute) = opnrs_web::scheduler::current_schedule_time();
                if let Err(e) =
                    opnrs_web::scheduler::run_schedule_tick(&schedule_state, day, minute).await
                {
                    tracing::debug!(error = %e, "firewall schedule tick failed");
                }
            }
        });
        let multiwan_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                let st = multiwan_state.clone();
                let now = opnrs_auth::Clock::now_unix(&opnrs_auth::SystemClock);
                if let Err(e) = opnrs_web::multiwan_runtime::run_health_tick(&st, now).await {
                    tracing::debug!(error = %e, "multi-WAN health tick failed");
                }
            }
        });
        let portal_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                let _ = opnrs_web::ui::portal::expire_portal_sessions(&portal_state).await;
                let st = portal_state.clone();
                let result = tokio::task::spawn_blocking(move || {
                    opnrs_web::portal_bypass::refresh_bypass_table(&st)
                })
                .await;
                match result {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        tracing::debug!(error = %e, "captive portal bypass table refresh failed");
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "captive portal bypass refresh task failed");
                    }
                }
            }
        });
        let backup_state = state.clone();
        tokio::spawn(async move {
            let mut last_run: u64 = 0;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                let cfg = backup_state.applied_config();
                if cfg.backup.enabled {
                    let now = opnrs_auth::Clock::now_unix(&opnrs_auth::SystemClock);
                    let interval = cfg.backup.interval_secs as u64;
                    if last_run == 0 || now.saturating_sub(last_run) >= interval {
                        match opnrs_web::backup_runtime::run_auto_backup(backup_state.clone()).await
                        {
                            Ok(Some(name)) => {
                                tracing::info!(backup = %name, "automatic encrypted backup completed");
                                last_run = now;
                            }
                            Ok(None) => {}
                            Err(e) => {
                                tracing::warn!(error = %e, "automatic encrypted backup failed")
                            }
                        }
                    }
                }
            }
        });
    }

    // Persistent monitoring sampler, DDNS updates and HA config sync.
    {
        let monitor_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                let now = opnrs_auth::Clock::now_unix(&opnrs_auth::SystemClock);
                let _ = opnrs_web::monitor_runtime::monitoring_tick(&monitor_state, now).await;
                if let Err(e) =
                    opnrs_web::dns_leases_runtime::run_lease_dns_tick(&monitor_state).await
                {
                    tracing::debug!(error = %e, "DHCP lease DNS tick failed");
                }
            }
        });
        let ddns_state = state.clone();
        tokio::spawn(async move {
            let mut last_run: u64 = 0;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                let cfg = ddns_state.applied_config();
                if cfg.plugins.enabled.iter().any(|p| p == "ddns") && cfg.ddns.enabled {
                    let now = opnrs_auth::Clock::now_unix(&opnrs_auth::SystemClock);
                    let interval = cfg.ddns.update_interval_secs as u64;
                    if last_run == 0 || now.saturating_sub(last_run) >= interval {
                        last_run = now;
                        let _ = opnrs_web::ddns_runtime::update_all(&ddns_state, None).await;
                    }
                }
            }
        });
        let dns_feed_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                let synced =
                    opnrs_web::dns_feed_runtime::sync_due_subscriptions(&dns_feed_state).await;
                if synced > 0 {
                    tracing::info!(feeds = synced, "synchronized DNS blocklist subscriptions");
                }
            }
        });
        let webfilter_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                let synced = opnrs_web::webfilter_runtime::sync_due_sources(&webfilter_state).await;
                if synced > 0 {
                    tracing::info!(sources = synced, "synchronized web filter category sources");
                }
            }
        });
        let ha_state = state.clone();
        tokio::spawn(async move {
            let mut last_hash: Option<String> = None;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                let cfg = ha_state.applied_config();
                let active = cfg.plugins.enabled.iter().any(|p| p == "ha");
                if active
                    && cfg.ha.enabled
                    && cfg.ha.config_sync.enabled
                    && cfg.ha.config_sync.auto_push
                    && !ha_state.is_dirty()
                {
                    if let Ok(json) = serde_json::to_vec(&cfg) {
                        let hash = opnrs_core::crypto::sha256_hex(&json);
                        if last_hash.as_deref() != Some(hash.as_str()) {
                            let ok = opnrs_web::ha_runtime::push_config_to_peer(&ha_state)
                                .await
                                .is_ok();
                            if ok {
                                last_hash = Some(hash);
                            }
                        }
                    }
                }
            }
        });
    }

    // Periodic ACME certificate renewal (acme-client handles expiry checks and
    // returns success only when a certificate was updated).
    {
        let acme_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(6 * 3600)).await;
                let cfg = acme_state.applied_config();
                if !cfg.acme.enabled || !cfg.plugins.enabled.iter().any(|p| p == "acme") {
                    continue;
                }
                let conf = acme_state
                    .paths
                    .root
                    .join("etc/opnrs/acme-client.conf")
                    .to_string_lossy()
                    .into_owned();
                for handle in cfg.acme.validation_handles() {
                    let spec = opnrs_core::exec::CommandSpec::new("acme-client")
                        .args(["-f", &conf, &handle]);
                    let st = acme_state.clone();
                    let result =
                        tokio::task::spawn_blocking(move || st.executor.execute(&spec)).await;
                    match result {
                        Ok(Ok(out)) if out.success() => {
                            acme_state.audit_event(
                                "system",
                                "acme.renew",
                                &handle,
                                opnrs_core::AuditOutcome::Success,
                            );
                            tracing::info!(handle = %handle, "ACME certificate renewed");
                        }
                        Ok(Ok(out)) if out.status == 2 => {
                            tracing::debug!(handle = %handle, "ACME certificate up to date");
                        }
                        _ => {
                            tracing::warn!(handle = %handle, "ACME renewal attempt failed");
                        }
                    }
                }
            }
        });
    }

    // Captive portal plain-HTTP listener supervisor: binds only addresses
    // configured on the selected portal interfaces, never a wildcard address,
    // and releases listeners when the portal is disabled or the address set
    // changes.
    {
        let portal_state = state.clone();
        tokio::spawn(async move {
            let mut active: Option<(Vec<std::net::SocketAddr>, Vec<tokio::task::JoinHandle<()>>)> =
                None;
            loop {
                let cfg = portal_state.applied_config();
                let enabled = cfg.plugins.enabled.iter().any(|p| p == "captiveportal")
                    && cfg.captiveportal.enabled
                    && !cfg.captiveportal.interfaces.is_empty();
                let port = cfg.captiveportal.portal_port;
                let bind_addrs: Vec<std::net::SocketAddr> = if enabled {
                    if portal_state.is_simulated() {
                        // Simulation uses fake interface addresses; bind the
                        // demo portal on loopback so the UI demo works on a host.
                        vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))]
                    } else {
                        let mut ips = portal_bind_addresses(&cfg);
                        // Include live interface addresses so DHCP/SLAAC interfaces
                        // can serve the portal too.
                        for interface in &cfg.captiveportal.interfaces {
                            let spec =
                                opnrs_core::exec::CommandSpec::new("ifconfig").arg(interface);
                            let st = portal_state.clone();
                            if let Ok(Ok(out)) =
                                tokio::task::spawn_blocking(move || st.executor.execute(&spec))
                                    .await
                            {
                                if out.success() {
                                    for ip in portal_live_addresses(&out.stdout, interface) {
                                        if !ips.contains(&ip) {
                                            ips.push(ip);
                                        }
                                    }
                                }
                            }
                        }
                        ips.into_iter()
                            .map(|ip| std::net::SocketAddr::new(ip, port))
                            .collect()
                    }
                } else {
                    Vec::new()
                };
                let same = match &active {
                    Some((addrs, _)) => *addrs == bind_addrs,
                    None => bind_addrs.is_empty(),
                };
                if !same {
                    if let Some((_, handles)) = active.take() {
                        for handle in handles {
                            handle.abort();
                        }
                    }
                    if !bind_addrs.is_empty() {
                        let mut handles = Vec::new();
                        let mut bound = Vec::new();
                        for addr in &bind_addrs {
                            match tokio::net::TcpListener::bind(addr).await {
                                Ok(listener) => {
                                    let router = opnrs_web::ui::portal::portal_listener_router(
                                        portal_state.clone(),
                                    );
                                    let addr_log = *addr;
                                    handles.push(tokio::spawn(async move {
                                        if let Err(e) = axum::serve(
                                            listener,
                                            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                                        )
                                        .await
                                        {
                                            tracing::warn!(address = %addr_log, error = %e, "captive portal listener stopped");
                                        }
                                    }));
                                    bound.push(*addr);
                                }
                                Err(e) => {
                                    tracing::debug!(address = %addr, error = %e, "cannot bind captive portal HTTP listener");
                                }
                            }
                        }
                        if !bound.is_empty() {
                            tracing::info!(addresses = ?bound, "captive portal HTTP listener started");
                        }
                        active = if bound.is_empty() {
                            None
                        } else {
                            Some((bound, handles))
                        };
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        });
    }

    if let Some(acceptor) = tls_acceptor {
        tracing::info!(address = %local_addr, tls = true, "opnrsd listening (HTTPS)");
        serve_tls(listener, app, acceptor).await?;
    } else {
        tracing::info!(address = %local_addr, tls = false, "opnrsd listening (HTTP)");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    }
    tracing::info!("opnrsd stopped");
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_logging_applies_file_and_console_rules() {
        let defaults = LoggingArgs::default();
        let options = resolve_logging(&defaults, Some(Path::new("/tmp/root")));
        assert_eq!(
            options.file,
            Some(PathBuf::from("/tmp/root/var/log/opnrs/opnrsd.log"))
        );
        assert!(options.console);
        assert_eq!(options.filter, "info");
        assert_eq!(options.format, LogFormat::Text);
        assert_eq!(options.color, LogColor::Auto);

        let cli = resolve_logging(&defaults, None);
        assert_eq!(cli.file, None);
        assert!(cli.console);

        let explicit = LoggingArgs {
            log_file: Some(PathBuf::from("/tmp/custom.log")),
            no_log_console: true,
            log_level: "debug".to_string(),
            log_format: LogFormat::Json,
            log_color: LogColor::Never,
            ..LoggingArgs::default()
        };
        let options = resolve_logging(&explicit, Some(Path::new("/tmp/root")));
        assert_eq!(options.file, Some(PathBuf::from("/tmp/custom.log")));
        assert!(!options.console);
        assert_eq!(options.filter, "debug");
        assert_eq!(options.format, LogFormat::Json);
        assert_eq!(options.color, LogColor::Never);

        let disabled = LoggingArgs {
            log_file: Some(PathBuf::from("/tmp/custom.log")),
            no_log_file: true,
            ..LoggingArgs::default()
        };
        let options = resolve_logging(&disabled, Some(Path::new("/tmp/root")));
        assert_eq!(options.file, None);
        assert!(options.console);
    }
    #[test]
    fn resolve_runtime_settings_prefers_cli_then_config() {
        let both_cli = resolve_runtime_settings(Some(2), Some(9), Some(4), Some(12));
        assert_eq!(
            both_cli,
            RuntimeSettings {
                worker_threads: 2,
                blocking_threads: 9,
            }
        );

        let config_only = resolve_runtime_settings(None, None, Some(3), Some(7));
        assert_eq!(
            config_only,
            RuntimeSettings {
                worker_threads: 3,
                blocking_threads: 7,
            }
        );

        let cli_worker_config_blocking = resolve_runtime_settings(Some(1), None, Some(8), Some(12));
        assert_eq!(
            cli_worker_config_blocking,
            RuntimeSettings {
                worker_threads: 1,
                blocking_threads: 12,
            }
        );

        let defaults = resolve_runtime_settings(None, None, None, None);
        assert_eq!(defaults.worker_threads, default_worker_threads());
        assert_eq!(
            defaults.blocking_threads,
            derived_blocking_threads(defaults.worker_threads)
        );
    }

    #[test]
    fn resolve_runtime_settings_derives_bounded_blocking_pool() {
        for (workers, expected) in [(1, 4), (2, 8), (15, 60), (16, 64), (20, 64), (100, 64)] {
            let settings = resolve_runtime_settings(Some(workers), None, None, None);
            assert_eq!(settings.worker_threads, workers);
            assert_eq!(settings.blocking_threads, expected, "workers={workers}");
        }
        let config_derived = resolve_runtime_settings(None, None, Some(1), None);
        assert_eq!(config_derived.worker_threads, 1);
        assert_eq!(config_derived.blocking_threads, 4);
    }

    #[test]
    fn resolve_runtime_settings_ignores_invalid_config_values() {
        let settings = resolve_runtime_settings(None, None, Some(0), Some(1025));
        assert_eq!(settings.worker_threads, default_worker_threads());
        assert_eq!(
            settings.blocking_threads,
            derived_blocking_threads(settings.worker_threads)
        );
    }

    #[test]
    fn portal_bind_addresses_static_and_dhcp_interfaces() {
        let mut cfg = Config::default();
        cfg.network.interfaces.push(opnrs_net::Interface {
            name: "em0".into(),
            description: "LAN".into(),
            enabled: true,
            ipv4: opnrs_net::Ipv4Config::static_address("192.168.1.1".parse().unwrap(), 24),
            ipv6: opnrs_net::Ipv6Config::none(),
            mtu: None,
            rdomain: None,
            mpls: false,
        });
        cfg.network.interfaces.push(opnrs_net::Interface {
            name: "em1".into(),
            description: "DHCP LAN".into(),
            enabled: true,
            ipv4: opnrs_net::Ipv4Config::dhcp(),
            ipv6: opnrs_net::Ipv6Config::none(),
            mtu: None,
            rdomain: None,
            mpls: false,
        });
        cfg.captiveportal.interfaces = vec!["em0".into(), "em1".into()];
        let static_addrs = portal_bind_addresses(&cfg);
        assert_eq!(
            static_addrs,
            vec!["192.168.1.1".parse::<std::net::IpAddr>().unwrap()]
        );
        let live_output = "em1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.50.10 netmask 0xffffff00 broadcast 192.168.50.255\n\tinet6 fe80::1%em1 prefixlen 64 scopeid 0x2\n";
        assert_eq!(
            portal_live_addresses(live_output, "em1"),
            vec!["192.168.50.10".parse::<std::net::IpAddr>().unwrap()]
        );
        // Static interfaces still resolve from config without ifconfig output.
        let static_output = "em0: flags=8843<UP> mtu 1500\n\tinet 192.168.1.1 netmask 0xffffff00\n";
        assert_eq!(
            portal_live_addresses(static_output, "em0"),
            vec!["192.168.1.1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert!(portal_live_addresses(static_output, "em1").is_empty());
    }
}
