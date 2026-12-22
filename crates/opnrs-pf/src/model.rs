//! Data model for pf(4) configuration.
//!
//! Every type in this module is a plain data structure that serializes to and
//! from JSON/TOML. Missing fields fall back to sensible defaults (documented
//! per field) so partial configuration documents can be deserialized and then
//! checked with the validation API.
//!
//! Rendering never lives here; see [`crate::render`].

use opnrs_core::Id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Top-level firewall configuration: settings, filter rules, aliases and
/// time schedules. NAT lives separately in [`crate::NatConfig`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallConfig {
    /// Global `set` options.
    pub settings: PfSettings,
    /// Ordered filter rules.
    pub rules: Vec<FilterRule>,
    /// Named address/port/URL aliases.
    pub aliases: Vec<Alias>,
    /// Named time schedules referenced by filter rules.
    pub schedules: Vec<Schedule>,
    /// Traffic shaping limiter definitions and references (OpenBSD 8.0
    /// state/source limiters). Definitions are rendered only when enabled.
    #[serde(default)]
    pub traffic_shaping: TrafficShapingConfig,
}

/// Global pf settings rendered as `set ...` directives in `pf.conf`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PfSettings {
    /// Whether pf should be enabled by the apply layer. Defaults to `true`.
    pub enabled: bool,
    /// Interfaces that bypass pf filtration (`set skip on <if>`).
    /// Defaults to `["lo0"]`; empty is allowed.
    pub skip_interfaces: Vec<String>,
    /// Default action for blocked packets. Defaults to [`BlockPolicy::Drop`].
    pub block_policy: BlockPolicy,
    /// State tracking granularity. Defaults to [`StatePolicy::Floating`].
    pub state_policy: StatePolicy,
    /// State table optimization mode. Defaults to [`PfOptimization::Normal`].
    pub optimization: PfOptimization,
    /// SYN flood protection mode (`set syncookies`). Always rendered;
    /// defaults to [`Syncookies::Adaptive`].
    pub syncookies: Syncookies,
    /// Default state options (`set state-defaults`). Rendered only when at
    /// least one option is enabled.
    pub state_defaults: StateDefaults,
    /// Fragment reassembly settings (`set reassemble`) when set.
    pub reassemble: Option<Reassembly>,
    /// `set limit states N` when set. Must be at least 1.
    pub limit_states: Option<u32>,
    /// `set limit src-nodes N` when set. Must be at least 1.
    pub limit_src_nodes: Option<u32>,
    /// `set limit frags N` when set. Must be at least 1.
    pub limit_frags: Option<u32>,
    /// `set limit tables N` when set. Must be at least 1.
    pub limit_tables: Option<u32>,
    /// `set limit table-entries N` when set. Must be at least 1.
    pub limit_table_entries: Option<u32>,
    /// `set limit anchors N` when set. Must be at least 1.
    pub limit_anchors: Option<u32>,
    /// `set limit pktdelay-pkts N` when set. Must be at least 1.
    pub limit_pktdelay_pkts: Option<u32>,
    /// `set loginterface <if>` when set. Must be a valid interface name.
    pub log_interface: Option<String>,
    /// `set timeout <key> <value>` entries. Keys are restricted to the
    /// documented pf timeout names and values must be in `1..=86400`.
    pub timeouts: BTreeMap<String, u32>,
}

impl Default for PfSettings {
    fn default() -> Self {
        PfSettings {
            enabled: true,
            skip_interfaces: vec!["lo0".to_string()],
            block_policy: BlockPolicy::Drop,
            state_policy: StatePolicy::Floating,
            optimization: PfOptimization::Normal,
            syncookies: Syncookies::Adaptive,
            state_defaults: StateDefaults::default(),
            reassemble: None,
            limit_states: None,
            limit_src_nodes: None,
            limit_frags: None,
            limit_tables: None,
            limit_table_entries: None,
            limit_anchors: None,
            limit_pktdelay_pkts: None,
            log_interface: None,
            timeouts: BTreeMap::new(),
        }
    }
}

/// SYN flood protection mode (`set syncookies`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Syncookies {
    /// Never send syncookies.
    Never,
    /// Send syncookies when the state table is under pressure.
    #[default]
    Adaptive,
    /// Always use syncookies.
    Always,
}

impl Syncookies {
    /// pf keyword for this mode.
    pub fn render(self) -> &'static str {
        match self {
            Syncookies::Never => "never",
            Syncookies::Adaptive => "adaptive",
            Syncookies::Always => "always",
        }
    }

    /// Stable lowercase name used by the UI and API.
    pub fn as_str(self) -> &'static str {
        self.render()
    }
}

/// Flush behavior appended to a rule's `overload <table>` option.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverloadFlush {
    /// Keep entries in the overload table.
    #[default]
    None,
    /// Flush the overloaded source address from the table.
    Flush,
    /// Flush all entries from the overload table.
    Global,
}

impl OverloadFlush {
    /// pf suffix appended to `overload <table>`, or `""` when no flush is
    /// configured.
    pub fn render(self) -> &'static str {
        match self {
            OverloadFlush::None => "",
            OverloadFlush::Flush => "flush",
            OverloadFlush::Global => "flush global",
        }
    }

    /// Stable lowercase name used by the UI and API.
    pub fn as_str(self) -> &'static str {
        match self {
            OverloadFlush::None => "none",
            OverloadFlush::Flush => "flush",
            OverloadFlush::Global => "global",
        }
    }
}

/// Scope of the per-rule source tracking table (`source-track`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceTrack {
    /// Track source addresses per rule.
    #[default]
    Rule,
    /// Share source tracking across rules.
    Global,
}

impl SourceTrack {
    /// pf keyword for this tracking scope.
    pub fn render(self) -> &'static str {
        match self {
            SourceTrack::Rule => "rule",
            SourceTrack::Global => "global",
        }
    }

    /// Stable lowercase name used by the UI and API.
    pub fn as_str(self) -> &'static str {
        self.render()
    }
}

/// Default state options rendered by `set state-defaults`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct StateDefaults {
    /// Enable pflow accounting by default.
    pub pflow: bool,
    /// Disable state sync by default.
    pub no_sync: bool,
}

impl StateDefaults {
    /// pf option list in canonical order, or `""` when no defaults are set.
    pub fn as_str(&self) -> &'static str {
        match (self.pflow, self.no_sync) {
            (false, false) => "",
            (true, false) => "pflow",
            (false, true) => "no-sync",
            (true, true) => "pflow, no-sync",
        }
    }

    /// Comma-separated pf option list, or an empty string when no defaults
    /// are enabled.
    pub fn render(&self) -> String {
        self.as_str().to_string()
    }

    /// Whether no default state options are enabled.
    pub fn is_empty(&self) -> bool {
        !self.pflow && !self.no_sync
    }
}

/// Fragment reassembly settings rendered by `set reassemble`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct Reassembly {
    /// Enable fragment reassembly (`yes` or `no`).
    pub enabled: bool,
    /// Clear the don't-fragment bit (`no-df`).
    pub no_df: bool,
}

impl Default for Reassembly {
    fn default() -> Self {
        Reassembly {
            enabled: true,
            no_df: false,
        }
    }
}

impl Reassembly {
    /// pf keyword sequence for these reassembly settings.
    pub fn as_str(&self) -> &'static str {
        match (self.enabled, self.no_df) {
            (true, false) => "yes",
            (true, true) => "yes no-df",
            (false, false) => "no",
            (false, true) => "no no-df",
        }
    }

    /// pf keyword sequence for these reassembly settings.
    pub fn render(&self) -> String {
        self.as_str().to_string()
    }
}

/// What pf does with a packet matched by a `block` rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockPolicy {
    /// Silently drop the packet.
    #[default]
    Drop,
    /// Reply with TCP RST or ICMP unreachable.
    Return,
}

impl BlockPolicy {
    /// pf keyword for this policy.
    pub fn render(self) -> &'static str {
        match self {
            BlockPolicy::Drop => "drop",
            BlockPolicy::Return => "return",
        }
    }
}

/// How state entries are keyed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatePolicy {
    /// Share state entries across interfaces.
    #[default]
    Floating,
    /// Bind state entries to the interface they were created on.
    IfBound,
}

impl StatePolicy {
    /// pf keyword for this policy.
    pub fn render(self) -> &'static str {
        match self {
            StatePolicy::Floating => "floating",
            StatePolicy::IfBound => "if-bound",
        }
    }
}

/// State table optimization profile (`set optimization`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PfOptimization {
    /// Default profile.
    #[default]
    Normal,
    /// Fewer states, conservative timeouts.
    Conservative,
    /// Aggressive state eviction.
    Aggressive,
    /// Higher timeouts for high-latency links.
    HighLatency,
}

impl PfOptimization {
    /// pf keyword for this profile.
    pub fn render(self) -> &'static str {
        match self {
            PfOptimization::Normal => "normal",
            PfOptimization::Conservative => "conservative",
            PfOptimization::Aggressive => "aggressive",
            PfOptimization::HighLatency => "high-latency",
        }
    }
}

/// Day of week used by [`Schedule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    /// All weekdays starting with Monday.
    pub const ALL: [Weekday; 7] = [
        Weekday::Mon,
        Weekday::Tue,
        Weekday::Wed,
        Weekday::Thu,
        Weekday::Fri,
        Weekday::Sat,
        Weekday::Sun,
    ];

    /// Convert a zero-based index (Monday = 0) into a weekday.
    pub fn from_index(index: usize) -> Option<Self> {
        Self::ALL.get(index).copied()
    }

    /// Zero-based index with Monday = 0.
    pub fn index(self) -> usize {
        match self {
            Weekday::Mon => 0,
            Weekday::Tue => 1,
            Weekday::Wed => 2,
            Weekday::Thu => 3,
            Weekday::Fri => 4,
            Weekday::Sat => 5,
            Weekday::Sun => 6,
        }
    }

    /// Days since Monday as a `u32` (Monday = 0 .. Sunday = 6).
    pub fn num_days_from_monday(self) -> u32 {
        self.index() as u32
    }

    /// Lowercase three-letter English abbreviation.
    pub fn as_str(self) -> &'static str {
        match self {
            Weekday::Mon => "mon",
            Weekday::Tue => "tue",
            Weekday::Wed => "wed",
            Weekday::Thu => "thu",
            Weekday::Fri => "fri",
            Weekday::Sat => "sat",
            Weekday::Sun => "sun",
        }
    }
}

/// Kind of an [`Alias`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AliasKind {
    /// Host IPs or DNS names.
    #[default]
    Host,
    /// IPv4/IPv6 CIDR networks.
    Network,
    /// TCP/UDP port numbers or `start:end` ranges. Rendered inline in rules.
    Port,
    /// HTTP(S) URLs for external table updaters.
    Url,
    /// ISO 3166-1 alpha-2 country codes populated by the GeoIP plugin.
    GeoIp,
}

impl AliasKind {
    /// Human readable name used in validation messages.
    pub fn as_str(self) -> &'static str {
        match self {
            AliasKind::Host => "host",
            AliasKind::Network => "network",
            AliasKind::Port => "port",
            AliasKind::Url => "url",
            AliasKind::GeoIp => "geoip",
        }
    }
}

/// A named alias.
///
/// * `Host`/`Network`/`Url` aliases become `table <name> persist ...` entries in
///   the main `pf.conf`.
/// * `Port` aliases are expanded inline in rules as `{ 80, 443 }` and never
///   emitted as tables.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Alias {
    pub id: Id,
    /// Alias name (`[A-Za-z][A-Za-z0-9_]{0,30}`), unique case-insensitively.
    pub name: String,
    pub kind: AliasKind,
    /// Entries: IP/DNS for hosts, CIDR for networks, port/range for ports,
    /// HTTP(S) URLs for URL aliases.
    pub content: Vec<String>,
    pub description: String,
    /// Disabled aliases are not rendered and may not be referenced.
    pub enabled: bool,
}

impl Default for Alias {
    fn default() -> Self {
        Alias {
            id: Id::default(),
            name: String::new(),
            kind: AliasKind::Host,
            content: Vec::new(),
            description: String::new(),
            enabled: true,
        }
    }
}

/// Same-day time schedule. Active when the weekday matches and
/// `start_time <= time < end_time`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Schedule {
    pub id: Id,
    /// Schedule name (`[A-Za-z][A-Za-z0-9_]{0,31}`), unique.
    pub name: String,
    /// Active weekdays; must be non-empty and duplicate-free.
    pub days: Vec<Weekday>,
    /// Start time as `HH:MM` (inclusive).
    pub start_time: String,
    /// End time as `HH:MM` (exclusive), must be strictly after `start_time`.
    pub end_time: String,
    pub description: String,
}

impl Schedule {
    /// Parse a `HH:MM` time into minutes since midnight.
    pub(crate) fn parse_hhmm(value: &str) -> Option<u32> {
        let bytes = value.as_bytes();
        if bytes.len() != 5 || bytes[2] != b':' {
            return None;
        }
        if !bytes[..2].iter().all(u8::is_ascii_digit) || !bytes[3..].iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        let hour = u32::from(bytes[0] - b'0') * 10 + u32::from(bytes[1] - b'0');
        let minute = u32::from(bytes[3] - b'0') * 10 + u32::from(bytes[4] - b'0');
        if hour > 23 || minute > 59 {
            return None;
        }
        Some(hour * 60 + minute)
    }

    /// Whether the schedule is active on `day` at `minute_of_day` (0..1440).
    /// Invalid times or `minute_of_day >= 1440` yield `false`.
    pub fn is_active(&self, day: Weekday, minute_of_day: u32) -> bool {
        if minute_of_day >= 1440 {
            return false;
        }
        if !self.days.contains(&day) {
            return false;
        }
        let Some(start) = Self::parse_hhmm(&self.start_time) else {
            return false;
        };
        let Some(end) = Self::parse_hhmm(&self.end_time) else {
            return false;
        };
        start <= minute_of_day && minute_of_day < end
    }
}

/// Action of a filter rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Allow matching packets.
    #[default]
    Pass,
    /// Drop matching packets.
    Block,
    /// Reject matching packets (`block return`).
    Reject,
    /// Match packets without deciding pass/block (no state allowed).
    Match,
}

/// Direction of traffic a filter rule applies to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Incoming traffic (default).
    #[default]
    In,
    /// Outgoing traffic.
    Out,
    /// Both directions; omitted when rendering.
    Any,
}

/// Address family constraint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    /// IPv4 (`inet`).
    Inet,
    /// IPv6 (`inet6`).
    Inet6,
    /// Unspecified (default); both families.
    #[default]
    Any,
}

impl AddressFamily {
    /// pf keyword, or `""` for [`AddressFamily::Any`].
    pub fn render(self) -> &'static str {
        match self {
            AddressFamily::Inet => "inet",
            AddressFamily::Inet6 => "inet6",
            AddressFamily::Any => "",
        }
    }
}

/// Protocol constraint for rules and NAT.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// Any protocol (default).
    #[default]
    Any,
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// Both TCP and UDP (renders as `proto { tcp udp }`).
    TcpUdp,
    /// ICMP (IPv4).
    Icmp,
    /// ICMPv6.
    Icmp6,
    /// GRE.
    Gre,
    /// ESP.
    Esp,
    /// AH.
    Ah,
}

impl Protocol {
    /// Whether the protocol is TCP, UDP or both.
    pub fn is_tcp_or_udp(self) -> bool {
        matches!(self, Protocol::Tcp | Protocol::Udp | Protocol::TcpUdp)
    }

    /// pf protocol token(s), or `""` for [`Protocol::Any`].
    pub fn render(self) -> &'static str {
        match self {
            Protocol::Any => "",
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::TcpUdp => "{ tcp udp }",
            Protocol::Icmp => "icmp",
            Protocol::Icmp6 => "icmp6",
            Protocol::Gre => "gre",
            Protocol::Esp => "esp",
            Protocol::Ah => "ah",
        }
    }
}

/// State tracking mode of a filter rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateMode {
    /// `keep state` (default for `pass` rules).
    #[default]
    Keep,
    /// `modulate state`.
    Modulate,
    /// `synproxy state`.
    Synproxy,
    /// `no state` (stateless).
    None,
}

impl StateMode {
    /// pf state clause.
    pub fn render(self) -> &'static str {
        match self {
            StateMode::Keep => "keep state",
            StateMode::Modulate => "modulate state",
            StateMode::Synproxy => "synproxy state",
            StateMode::None => "no state",
        }
    }
}

/// Address part of an endpoint (also used by port forwards and outbound NAT).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum AddressSpec {
    /// Any address (`any`).
    #[default]
    Any,
    /// Single host IP literal.
    Host(String),
    /// IPv4/IPv6 CIDR network.
    Network(String),
    /// Reference to an address alias (rendered as `<NAME>`).
    Alias(String),
    /// Interface address (rendered as `(ifname)`).
    Interface(String),
}

/// Port part of an endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum PortSpec {
    /// Any port / no port constraint (default).
    #[default]
    Any,
    /// Single port (`1..=65535`).
    Port(u16),
    /// Inclusive port range (`start:end`).
    Range(u16, u16),
    /// Reference to a port alias, expanded inline when rendering.
    Alias(String),
}

/// One side (source or destination) of a rule: optional negation,
/// address and port.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Endpoint {
    /// Negate the address (`! <addr>`).
    pub negate: bool,
    /// Address matcher.
    pub address: AddressSpec,
    /// Port matcher.
    pub port: PortSpec,
}

impl Endpoint {
    /// Endpoint matching any address and any port.
    pub fn any() -> Self {
        Endpoint::default()
    }

    /// Endpoint with the given address and any port.
    pub fn address(address: AddressSpec) -> Self {
        Endpoint {
            negate: false,
            address,
            port: PortSpec::Any,
        }
    }

    /// Builder: set address negation. Negation renders before the address
    /// (`from ! 192.0.2.1 port 80`) and applies to the address only.
    pub fn negate(mut self, negate: bool) -> Self {
        self.negate = negate;
        self
    }

    /// Builder: set the port matcher.
    pub fn with_port(mut self, port: PortSpec) -> Self {
        self.port = port;
        self
    }
}

/// TCP flag letter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpFlag {
    Fin,
    Syn,
    Rst,
    Psh,
    Ack,
    Urg,
}

impl TcpFlag {
    /// Single-letter pf flag code.
    pub fn letter(self) -> &'static str {
        match self {
            TcpFlag::Fin => "F",
            TcpFlag::Syn => "S",
            TcpFlag::Rst => "R",
            TcpFlag::Psh => "P",
            TcpFlag::Ack => "A",
            TcpFlag::Urg => "U",
        }
    }
}

/// TCP flags matcher rendered as `flags <set>/<keep>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TcpFlags {
    /// Flags that must be set; must be non-empty.
    pub set: Vec<TcpFlag>,
    /// Flags kept (preserved) in the state entry.
    pub keep: Vec<TcpFlag>,
}

impl TcpFlags {
    /// Render as `S/SA` (without the `flags` keyword).
    pub fn render(&self) -> String {
        let set: String = self.set.iter().map(|f| f.letter()).collect();
        let keep: String = self.keep.iter().map(|f| f.letter()).collect();
        format!("{set}/{keep}")
    }
}

/// Rate limit for a state or source limiter, rendered as `rate count/seconds`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct RateSpec {
    /// Maximum creations per interval; must be at least 1.
    pub count: u32,
    /// Interval length in seconds; must be at least 1.
    pub seconds: u32,
}

/// A state limiter definition rendered into the main `pf.conf`:
/// `state limiter "name" id N limit L [rate C/S]`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StateLimiter {
    /// Limiter name (safe token: `[A-Za-z][A-Za-z0-9_-]{0,30}`), unique.
    pub name: String,
    /// Unique identifier between 1 and 255.
    pub id: u8,
    /// Maximum number of states; must be at least 1.
    pub limit: u32,
    /// Optional connection rate limit.
    pub rate: Option<RateSpec>,
    pub description: String,
}

/// A source limiter definition rendered into the main `pf.conf`:
/// `source limiter "name" id N entries E limit L [rate C/S]
/// [inet mask M] [inet6 mask M]`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceLimiter {
    /// Limiter name (safe token: `[A-Za-z][A-Za-z0-9_-]{0,30}`), unique.
    pub name: String,
    /// Unique identifier between 1 and 255.
    pub id: u8,
    /// Maximum number of source address entries; must be at least 1.
    pub entries: u32,
    /// Maximum number of states per entry; must be at least 1.
    pub limit: u32,
    /// Optional connection rate limit per entry.
    pub rate: Option<RateSpec>,
    /// Optional IPv4 source mask prefix length (`1..=32`).
    pub inet_mask: Option<u8>,
    /// Optional IPv6 source mask prefix length (`1..=128`).
    pub inet6_mask: Option<u8>,
    pub description: String,
}

/// Named traffic shaping class: a reusable priority/delay profile referenced
/// by filter rules. Classes use native packet priority (`set prio`) and delay
/// (`set delay`); bandwidth limits use native [`TrafficQueue`] definitions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShaperClass {
    pub name: String,
    /// Queueing priority 0..=7.
    pub priority: u8,
    /// Optional packet delay in milliseconds 0..=65535.
    pub delay_ms: Option<u32>,
    pub description: String,
}

/// A native OpenBSD pf bandwidth queue definition.
///
/// Root queues specify `on <interface>` and no parent. Child queues specify
/// `parent <name>` and inherit the interface from their ancestor; they must
/// not set a separate interface. All bandwidth fields are in kbit/s and are
/// rendered with the `K` suffix (`10000K`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficQueue {
    /// Queue name (`[A-Za-z][A-Za-z0-9_-]{0,30}`), unique.
    pub name: String,
    /// Egress interface for root queues; must be empty for child queues.
    pub interface: String,
    /// Parent queue name; `None` for root queues.
    pub parent: Option<String>,
    /// Guaranteed/base bandwidth in kbit/s; must be at least 1.
    pub bandwidth_kbit: u32,
    /// Optional minimum bandwidth in kbit/s.
    pub min_kbit: Option<u32>,
    /// Optional maximum bandwidth in kbit/s.
    pub max_kbit: Option<u32>,
    /// Optional burst size in kbit/s; requires `burst_ms`.
    pub burst_kbit: Option<u32>,
    /// Optional burst duration in milliseconds (1..=60000); requires
    /// `burst_kbit`.
    pub burst_ms: Option<u32>,
    /// Optional flow limit (`1..=65535`).
    pub flows: Option<u32>,
    /// Optional queue packet limit (`1..=1000000`).
    pub qlimit: Option<u32>,
    /// Mark this queue as the default queue for its interface. Each interface
    /// that has queues must have exactly one default queue.
    pub default: bool,
    pub description: String,
}

/// Scope of a shaping policy, used as UI/validation metadata. Rendering
/// always emits an egress queue plus `match ... set queue` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShapingScope {
    /// Aggregate policy for all sources (sources may be empty to match any).
    #[default]
    Overall,
    /// Policy for a group of users or addresses.
    Group,
    /// Policy for one user.
    User,
    /// Policy for one device.
    Device,
}

impl ShapingScope {
    /// Stable lowercase name used by the UI and API.
    pub fn as_str(self) -> &'static str {
        match self {
            ShapingScope::Overall => "overall",
            ShapingScope::Group => "group",
            ShapingScope::User => "user",
            ShapingScope::Device => "device",
        }
    }
}

/// A shaping policy rendered as a generated queue plus one or more egress
/// `match ... set queue` rules. `priority` and `delay_ms` are validated
/// metadata and are not rendered by this policy rule generator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShapingPolicy {
    /// Policy name (`[A-Za-z][A-Za-z0-9_-]{0,26}`), unique. The generated
    /// queue is named `pol_<name>`.
    pub name: String,
    /// Disabled policies are not rendered and their generated queue is not
    /// emitted.
    pub enabled: bool,
    /// Policy scope. Only `Overall` may have an empty `sources` list.
    pub scope: ShapingScope,
    /// Human-readable target label (group, user, device or address label);
    /// empty for `Overall`. Not rendered into pf.conf.
    pub target: String,
    /// IPv4/IPv6 addresses or CIDRs matched from the packet source. Empty
    /// means `from any` for `Overall` policies.
    pub sources: Vec<String>,
    /// Egress interface for the generated queue and match rules.
    pub interface: String,
    /// Optional parent queue name (explicit queue or another policy's
    /// generated queue).
    pub parent: Option<String>,
    /// Guaranteed/base bandwidth in kbit/s; must be at least 1.
    pub bandwidth_kbit: u32,
    /// Optional minimum bandwidth in kbit/s.
    pub min_kbit: Option<u32>,
    /// Optional maximum bandwidth in kbit/s.
    pub max_kbit: Option<u32>,
    /// Optional burst size in kbit/s; requires `burst_ms`.
    pub burst_kbit: Option<u32>,
    /// Optional burst duration in milliseconds (1..=60000); requires
    /// `burst_kbit`.
    pub burst_ms: Option<u32>,
    /// Optional queueing priority (`0..=7`); validated metadata, not rendered
    /// into generated policy rules.
    pub priority: Option<u8>,
    /// Optional packet delay in milliseconds (`0..=65535`); validated
    /// metadata, not rendered into generated policy rules.
    pub delay_ms: Option<u32>,
    pub description: String,
}

impl Default for ShapingPolicy {
    fn default() -> Self {
        ShapingPolicy {
            name: String::new(),
            enabled: true,
            scope: ShapingScope::Overall,
            target: String::new(),
            sources: Vec::new(),
            interface: String::new(),
            parent: None,
            bandwidth_kbit: 0,
            min_kbit: None,
            max_kbit: None,
            burst_kbit: None,
            burst_ms: None,
            priority: None,
            delay_ms: None,
            description: String::new(),
        }
    }
}

impl ShapingPolicy {
    /// Generated pf queue name for this policy (`pol_<name>`).
    pub fn queue_name(&self) -> String {
        format!("pol_{}", self.name)
    }

    /// Build the queue definition rendered for this policy.
    pub(crate) fn to_queue(&self) -> TrafficQueue {
        TrafficQueue {
            name: self.queue_name(),
            interface: self.interface.clone(),
            parent: self.parent.clone(),
            bandwidth_kbit: self.bandwidth_kbit,
            min_kbit: self.min_kbit,
            max_kbit: self.max_kbit,
            burst_kbit: self.burst_kbit,
            burst_ms: self.burst_ms,
            flows: None,
            qlimit: None,
            default: false,
            description: self.description.clone(),
        }
    }
}

/// Parse a shaping policy source (bare IPv4/IPv6 address or CIDR network) and
/// return its pf address family token. Returns `None` for invalid sources.
pub(crate) fn shaping_source_family(source: &str) -> Option<AddressFamily> {
    if source.contains('/') {
        source.parse::<ipnet::IpNet>().ok().map(|net| {
            if net.addr().is_ipv4() {
                AddressFamily::Inet
            } else {
                AddressFamily::Inet6
            }
        })
    } else {
        source.parse::<std::net::IpAddr>().ok().map(|addr| {
            if addr.is_ipv4() {
                AddressFamily::Inet
            } else {
                AddressFamily::Inet6
            }
        })
    }
}

/// Traffic shaping configuration using OpenBSD 8.0 state/source limiters,
/// native bandwidth queues and reusable priority/delay classes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficShapingConfig {
    /// When false, limiter, queue and policy definitions are not rendered into
    /// `pf.conf` and rule references are omitted.
    pub enabled: bool,
    /// State limiter definitions.
    pub state_limiters: Vec<StateLimiter>,
    /// Source limiter definitions.
    pub source_limiters: Vec<SourceLimiter>,
    /// Named priority/delay classes referenced by filter rules.
    pub classes: Vec<ShaperClass>,
    /// Explicit native bandwidth queue definitions.
    pub queues: Vec<TrafficQueue>,
    /// Shaping policies rendered as generated queues and match rules.
    pub policies: Vec<ShapingPolicy>,
}

/// A filter rule in the `opnrs-filter` anchor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FilterRule {
    pub id: Id,
    /// Disabled rules are not rendered and take no part in shadow analysis.
    pub enabled: bool,
    /// Action of the rule.
    pub action: Action,
    /// Traffic direction (default `in`).
    pub direction: Direction,
    /// Interface name (`on <interface>`), validated against the pf ifname
    /// grammar. May be empty only when `rdomain` is set.
    pub interface: String,
    /// Routing domain selector (`on rdomain <number>`). When set, `interface`
    /// must be empty. Rendered in place of `on <interface>`.
    #[serde(default)]
    pub rdomain: Option<u8>,
    /// Alternate routing table lookup for inbound packets (`rtable <number>`).
    /// Rendered as a filter option when set.
    #[serde(default)]
    pub rtable: Option<u8>,
    /// Address family constraint (default `Any`).
    pub family: AddressFamily,
    /// Protocol constraint (default `Any`).
    pub protocol: Protocol,
    /// Source endpoint.
    pub source: Endpoint,
    /// Destination endpoint.
    pub destination: Endpoint,
    /// ICMP type (only with `Icmp`/`Icmp6`, from the allowed pf list).
    pub icmp_type: Option<String>,
    /// TCP flags matcher (only with `Tcp`).
    pub tcp_flags: Option<TcpFlags>,
    /// State mode; `Block`/`Reject`/`Match` require [`StateMode::None`].
    pub state: StateMode,
    /// Emit `log`.
    pub log: bool,
    /// Emit `quick` (default `true`).
    pub quick: bool,
    /// Optional label (`label "<label>"`, max 63 chars, no quotes/control).
    pub label: String,
    /// Optional schedule name reference.
    pub schedule: Option<String>,
    /// Route gateway name resolved through the render context routes map
    /// (`route-to <target>`).
    #[serde(default)]
    pub gateway: Option<String>,
    /// Reply-to gateway name resolved through the render context routes map
    /// (`reply-to <target>`).
    #[serde(default)]
    pub reply_to: Option<String>,
    /// Emit `(pflow)` in the state options of a stateful pass rule.
    #[serde(default)]
    pub pflow: bool,
    /// Per-rule maximum states from a single source (`max-src-states N`).
    /// Requires a stateful pass rule; at least 1 when set.
    #[serde(default)]
    pub max_src_states: Option<u32>,
    /// Per-rule maximum source addresses tracked (`max-src-nodes N`).
    /// Requires a stateful pass rule; at least 1 when set.
    #[serde(default)]
    pub max_src_nodes: Option<u32>,
    /// Per-rule maximum connections from a single source (`max-src-conn N`).
    /// Requires a stateful pass rule; at least 1 when set.
    #[serde(default)]
    pub max_src_conn: Option<u32>,
    /// Per-rule connection rate limit (`max-src-conn-rate C/S`).
    /// Requires a stateful pass rule.
    #[serde(default)]
    pub max_src_conn_rate: Option<RateSpec>,
    /// Source tracking scope (`source-track rule|global`).
    /// Requires a stateful pass rule.
    #[serde(default)]
    pub source_track: Option<SourceTrack>,
    /// Overload table name (`overload <table>`). Requires a stateful pass
    /// rule with `max_src_conn` or `max_src_conn_rate`.
    #[serde(default)]
    pub overload_table: Option<String>,
    /// Flush behavior for `overload <table>`.
    #[serde(default)]
    pub overload_flush: OverloadFlush,
    /// Emit `no-sync` in the state options of a stateful pass rule.
    #[serde(default)]
    pub no_sync: bool,
    /// Packet delay in milliseconds (`set delay N`, 0..=65535).
    #[serde(default)]
    pub delay_ms: Option<u32>,
    /// Queueing priority (`set prio N`, 0..=7).
    #[serde(default)]
    pub prio: Option<u8>,
    /// Reference to a configured state limiter (`state limiter "name"`).
    #[serde(default)]
    pub state_limiter: Option<String>,
    /// Reference to a configured source limiter (`source limiter "name"`).
    #[serde(default)]
    pub source_limiter: Option<String>,
    /// Reference to a configured traffic shaping class (priority/delay).
    #[serde(default)]
    pub shaper_class: Option<String>,
    /// Reference to a configured native bandwidth queue (explicit queue or
    /// policy generated `pol_<name>` queue), rendered as `set queue <name>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<String>,
    pub description: String,
}

impl Default for FilterRule {
    fn default() -> Self {
        FilterRule {
            id: Id::default(),
            enabled: true,
            action: Action::Pass,
            direction: Direction::In,
            interface: String::new(),
            rdomain: None,
            rtable: None,
            family: AddressFamily::Any,
            protocol: Protocol::Any,
            source: Endpoint::default(),
            destination: Endpoint::default(),
            icmp_type: None,
            tcp_flags: None,
            state: StateMode::Keep,
            log: false,
            quick: true,
            label: String::new(),
            schedule: None,
            gateway: None,
            reply_to: None,
            pflow: false,
            max_src_states: None,
            max_src_nodes: None,
            max_src_conn: None,
            max_src_conn_rate: None,
            source_track: None,
            overload_table: None,
            overload_flush: OverloadFlush::None,
            no_sync: false,
            delay_ms: None,
            prio: None,
            state_limiter: None,
            source_limiter: None,
            shaper_class: None,
            queue: None,
            description: String::new(),
        }
    }
}

/// Address family helper used when validating endpoints against a rule's
/// family. Lives on the model so validation and analysis agree.
impl AddressSpec {
    /// Render the address portion of a rule endpoint. Alias references are
    /// rendered as `<NAME>` and interface addresses as `(ifname)`.
    pub(crate) fn render(&self) -> String {
        match self {
            AddressSpec::Any => "any".to_string(),
            AddressSpec::Host(ip) => ip.clone(),
            AddressSpec::Network(net) => net.clone(),
            AddressSpec::Alias(name) => format!("<{name}>"),
            AddressSpec::Interface(ifname) => format!("({ifname})"),
        }
    }
}

impl PortSpec {
    /// Render the port clause without the leading `port` keyword. Port
    /// aliases are expanded inline via the provided resolver.
    pub(crate) fn render(&self, alias_ports: &dyn Fn(&str) -> Option<String>) -> Option<String> {
        match self {
            PortSpec::Any => None,
            PortSpec::Port(p) => Some(p.to_string()),
            PortSpec::Range(a, b) => Some(format!("{a}:{b}")),
            PortSpec::Alias(name) => match alias_ports(name) {
                Some(list) => Some(format!("{{ {list} }}")),
                None => Some(format!("<{name}>")),
            },
        }
    }
}
