//! Web filtering core model, validation, evaluation engine, block pages and
//! Squid rule rendering.
//!
//! The evaluation engine is shared by the Squid configuration renderer and the
//! UI policy tester. Policies have an explicit subject (any, user, group,
//! network or device) and one or more matchers (categories, domains, URL path
//! prefixes and keywords). Among matching policies the highest specificity
//! wins; on equal specificity Allow beats Deny, then the lower numeric
//! priority wins, then the lexicographically smaller policy name.
//!
//! Squid rendering contract: [`render_squid_webfilter`] returns ACL, access and
//! `deny_info` lines only. The caller is responsible for defining
//! `acl allowed_networks src ...` before these rules, for emitting
//! `acl wf_authenticated proxy_auth REQUIRED` and the `auth_param` lines when
//! `uses_proxy_auth` is true, for writing the files returned by
//! [`render_category_files`] and [`render_block_pages`], and for appending the
//! default action rule using `default_action` after the policy rules.

use crate::dhcp::normalize_mac;
use crate::util::{valid_description, valid_dns_name, valid_safe_identifier, valid_url_http};
use ipnet::IpNet;
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;

fn default_true() -> bool {
    true
}

fn default_update_interval() -> u32 {
    86400
}

fn default_block_page_title() -> String {
    "Web Filter Blocked".to_string()
}

/// Action taken when a web filter policy matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FilterAction {
    #[default]
    Allow,
    Deny,
}

impl FilterAction {
    pub fn as_str(self) -> &'static str {
        match self {
            FilterAction::Allow => "allow",
            FilterAction::Deny => "deny",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(FilterAction::Allow),
            "deny" => Some(FilterAction::Deny),
            _ => None,
        }
    }
}

/// Subject a web filter policy applies to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum PolicySubject {
    #[default]
    Any,
    User(String),
    Group(String),
    Network(String),
    Device(String),
}

impl PolicySubject {
    pub fn kind_str(&self) -> &'static str {
        match self {
            PolicySubject::Any => "any",
            PolicySubject::User(_) => "user",
            PolicySubject::Group(_) => "group",
            PolicySubject::Network(_) => "network",
            PolicySubject::Device(_) => "device",
        }
    }
}

/// Complete web filtering configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebFilterConfig {
    pub enabled: bool,
    pub default_action: FilterAction,
    pub require_authentication: bool,
    pub policies: Vec<WebFilterPolicy>,
    pub categories: Vec<WebCategory>,
    pub sources: Vec<CategorySource>,
    pub block_pages: Vec<BlockPage>,
    pub log_matches: bool,
    pub description: String,
}

impl Default for WebFilterConfig {
    fn default() -> Self {
        WebFilterConfig {
            enabled: false,
            default_action: FilterAction::Allow,
            require_authentication: false,
            policies: Vec::new(),
            categories: Vec::new(),
            sources: Vec::new(),
            block_pages: Vec::new(),
            log_matches: true,
            description: String::new(),
        }
    }
}

/// A single filtering policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebFilterPolicy {
    pub name: String,
    pub enabled: bool,
    pub priority: u32,
    pub subject: PolicySubject,
    pub categories: Vec<String>,
    /// Domain entries; entries starting with `.` match the domain and all
    /// subdomains, bare entries match only the exact host.
    pub domains: Vec<String>,
    /// URL path prefixes starting with `/`.
    pub paths: Vec<String>,
    /// Case-insensitive URL substrings.
    pub keywords: Vec<String>,
    pub action: FilterAction,
    pub schedule: Option<String>,
    pub scan_antivirus: bool,
    pub block_page: Option<String>,
    pub log: bool,
    pub description: String,
}

impl Default for WebFilterPolicy {
    fn default() -> Self {
        WebFilterPolicy {
            name: String::new(),
            enabled: default_true(),
            priority: 0,
            subject: PolicySubject::Any,
            categories: Vec::new(),
            domains: Vec::new(),
            paths: Vec::new(),
            keywords: Vec::new(),
            action: FilterAction::Allow,
            schedule: None,
            scan_antivirus: false,
            block_page: None,
            log: default_true(),
            description: String::new(),
        }
    }
}

/// Local category with a list of normalized domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WebCategory {
    pub name: String,
    pub domains: Vec<String>,
    pub description: String,
}

/// Format of a remote category source document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CategorySourceFormat {
    #[default]
    DomainList,
    HostsFile,
}

/// Remote category source with its cached last known good domain list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CategorySource {
    pub name: String,
    pub enabled: bool,
    pub category: String,
    pub url: String,
    pub format: CategorySourceFormat,
    pub update_interval_secs: u32,
    pub sha256: Option<String>,
    pub domains: Vec<String>,
    pub last_updated_at: Option<u64>,
    pub last_status: Option<String>,
    pub last_count: u32,
    pub description: String,
}

impl Default for CategorySource {
    fn default() -> Self {
        CategorySource {
            name: String::new(),
            enabled: default_true(),
            category: String::new(),
            url: String::new(),
            format: CategorySourceFormat::DomainList,
            update_interval_secs: default_update_interval(),
            sha256: None,
            domains: Vec::new(),
            last_updated_at: None,
            last_status: None,
            last_count: 0,
            description: String::new(),
        }
    }
}

/// Custom block page served for denied policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BlockPage {
    pub name: String,
    pub title: String,
    pub body_html: String,
    pub redirect_url: Option<String>,
    pub description: String,
}

impl Default for BlockPage {
    fn default() -> Self {
        BlockPage {
            name: String::new(),
            title: default_block_page_title(),
            body_html: String::new(),
            redirect_url: None,
            description: String::new(),
        }
    }
}

/// Request passed to the policy evaluation engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRequest {
    pub user: Option<String>,
    pub groups: Vec<String>,
    pub ip: Option<IpAddr>,
    pub device: Option<String>,
    pub host: String,
    pub path: String,
}

impl FilterRequest {
    /// Build a request from a user, group list, client IP, device MAC and URL.
    ///
    /// The URL scheme is ignored, the host is lowercased and stripped of its
    /// port (bracketed IPv6 literals are unwrapped), and the path includes any
    /// query or fragment component. A missing path defaults to `/`.
    pub fn from_url(
        user: Option<&str>,
        groups: &[String],
        ip: Option<IpAddr>,
        device: Option<&str>,
        url: &str,
    ) -> FilterRequest {
        let (host, path) = split_url(url);
        FilterRequest {
            user: user.map(str::to_string),
            groups: groups.to_vec(),
            ip,
            device: device.map(str::to_string),
            host,
            path,
        }
    }
}

/// Decision returned by the evaluation engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterDecision {
    pub action: FilterAction,
    pub matched_policy: Option<String>,
    pub reason: String,
    pub block_page: Option<String>,
    pub scan_antivirus: bool,
    pub specificity: u32,
}

/// Compiled category lookup table mapping category names to normalized bare
/// domains.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebFilterCategories {
    pub categories: BTreeMap<String, Vec<String>>,
}

impl WebFilterCategories {
    /// Build the lookup table from configured categories and the cached
    /// domains of every enabled category source.
    pub fn from_config(config: &WebFilterConfig) -> Self {
        let mut compiled = WebFilterCategories::default();
        for category in &config.categories {
            compiled
                .categories
                .entry(category.name.clone())
                .or_default();
            compiled.add_domains(&category.name, category.domains.iter().cloned());
        }
        for source in config.sources.iter().filter(|source| source.enabled) {
            compiled
                .categories
                .entry(source.category.clone())
                .or_default();
            compiled.add_domains(&source.category, source.domains.iter().cloned());
        }
        compiled
    }

    pub fn add_domains(&mut self, category: &str, domains: impl IntoIterator<Item = String>) {
        let entry = self.categories.entry(category.to_string()).or_default();
        for raw in domains {
            if let Some(domain) = normalize_category_domain(&raw) {
                entry.push(domain);
            }
        }
        entry.sort();
        entry.dedup();
    }

    pub fn domain_count(&self, category: &str) -> usize {
        self.categories.get(category).map(Vec::len).unwrap_or(0)
    }

    pub fn category_names(&self) -> Vec<String> {
        self.categories.keys().cloned().collect()
    }

    /// Match a request host against a category. A category domain matches the
    /// exact host or any subdomain of it.
    pub fn matches_host(&self, category: &str, host: &str) -> bool {
        let Some(domains) = self.categories.get(category) else {
            return false;
        };
        let host = normalize_host(host);
        if host.is_empty() {
            return false;
        }
        domains.iter().any(|raw| {
            let Some(domain) = normalize_category_domain(raw) else {
                return false;
            };
            host == domain || host.ends_with(&format!(".{domain}"))
        })
    }
}

/// Values substituted into a block page template.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockContext {
    pub reason: String,
    pub url: String,
    pub user: String,
    pub category: String,
    pub policy: String,
}

/// Squid configuration lines generated for web filtering.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SquidWebFilterRules {
    pub acl_lines: Vec<String>,
    pub access_lines: Vec<String>,
    pub deny_info_lines: Vec<String>,
    /// Directory containing custom `ERR_*` block page templates when a deny
    /// policy serves a local block page.
    pub error_directory: Option<String>,
    pub uses_proxy_auth: bool,
    pub default_action: FilterAction,
}

/// Normalize a domain name to lowercase ASCII without a trailing dot.
///
/// Whitespace around the input is trimmed. The remaining value must be a
/// strict RFC 1123 DNS name: ASCII letters, digits and hyphens in labels of
/// 1..=63 characters, separated by dots, at most 253 characters total. ASCII
/// punycode labels such as `xn--mnchen-3ya` are accepted; non-ASCII (Unicode)
/// labels are rejected because callers must pass their punycode form. Control
/// characters, internal whitespace, empty labels, leading or trailing hyphens
/// and a leading dot are rejected.
pub fn normalize_domain(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let bare = lower.strip_suffix('.').unwrap_or(&lower);
    if bare.is_empty() || !valid_dns_name(bare) {
        return None;
    }
    Some(bare.to_string())
}

/// Normalize a policy domain, preserving a single optional leading `.` used
/// for suffix matching. Without the leading dot the result matches only the
/// exact host.
pub fn normalize_policy_domain(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('.') {
        let domain = normalize_domain(rest)?;
        Some(format!(".{domain}"))
    } else {
        normalize_domain(trimmed)
    }
}

fn normalize_category_domain(input: &str) -> Option<String> {
    let trimmed = input.trim();
    let bare = trimmed.strip_prefix('.').unwrap_or(trimmed);
    normalize_domain(bare)
}

/// Parse a remote category document into normalized, unique, sorted bare
/// domains. Invalid lines are skipped; callers enforce input size limits.
///
/// `DomainList` accepts one entry per line (the first whitespace token),
/// strips `#` comments, optional `*.` or leading `.` wildcards, and full
/// `http://`/`https://` URLs (using their host). `HostsFile` accepts lines
/// whose first token is an IP address and takes the second token as the
/// domain, ignoring comments, blank lines and lines that only contain an IP.
pub fn parse_category_domains(format: CategorySourceFormat, body: &str) -> Vec<String> {
    let mut domains: BTreeSet<String> = BTreeSet::new();
    for raw_line in body.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match format {
            CategorySourceFormat::DomainList => {
                let line = match line.find('#') {
                    Some(index) => &line[..index],
                    None => line,
                };
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let Some(token) = line.split_whitespace().next() else {
                    continue;
                };
                if let Some(domain) = parse_category_domain_token(token) {
                    domains.insert(domain);
                }
            }
            CategorySourceFormat::HostsFile => {
                let mut tokens = line.split_whitespace();
                let Some(first) = tokens.next() else {
                    continue;
                };
                if first.starts_with('#') || first.parse::<IpAddr>().is_err() {
                    continue;
                }
                let Some(second) = tokens.next() else {
                    continue;
                };
                if second.starts_with('#') {
                    continue;
                }
                if let Some(domain) = parse_category_domain_token(second) {
                    domains.insert(domain);
                }
            }
        }
    }
    domains.into_iter().collect()
}

fn parse_category_domain_token(token: &str) -> Option<String> {
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    let host = if let Some(rest) = token.strip_prefix("||") {
        let end = rest
            .find(['^', '$', '/', '*', '|', '?', '#'])
            .unwrap_or(rest.len());
        strip_host_port(&rest[..end])
    } else if let Some(index) = token.find("://") {
        let after = &token[index + 3..];
        let authority = after.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, host_port)| host_port)
            .unwrap_or(authority);
        strip_host_port(host_port)
    } else if let Some(rest) = token.strip_prefix("//") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, host_port)| host_port)
            .unwrap_or(authority);
        strip_host_port(host_port)
    } else {
        let without_path = token.split(['/', '?', '#']).next().unwrap_or(token);
        strip_host_port(without_path)
    };
    let mut host = host;
    while let Some(rest) = host.strip_prefix("*.") {
        host = rest;
    }
    let host = host.strip_prefix('.').unwrap_or(host);
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    normalize_domain(host)
}

fn strip_host_port(input: &str) -> &str {
    if let Some(after_bracket) = input.strip_prefix('[') {
        if let Some((inner, _tail)) = after_bracket.split_once(']') {
            return inner;
        }
        return input;
    }
    if let Some((host, port)) = input.rsplit_once(':') {
        if !host.contains(':') && (port.is_empty() || port.bytes().all(|b| b.is_ascii_digit())) {
            return host;
        }
    }
    input
}

/// Decide whether a newly parsed category list is sane compared with the
/// previous cached list.
///
/// The exact rule is: reject an empty new list; accept any non-empty list when
/// the previous count is 0; otherwise accept when `new_count >= max(previous_count
/// / 5, 1)` and `new_count <= max(previous_count * 20, 1000)`.
pub fn sanity_accept(previous_count: usize, new_count: usize) -> bool {
    if new_count == 0 {
        return false;
    }
    if previous_count == 0 {
        return true;
    }
    let minimum = std::cmp::max(previous_count / 5, 1);
    let maximum = std::cmp::max(previous_count.saturating_mul(20), 1000);
    new_count >= minimum && new_count <= maximum
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_request_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

/// Match a request host against a policy domain entry.
///
/// A domain starting with `.` matches the domain itself and all subdomains.
/// A bare domain matches only the exact host. Host matching is lowercase and
/// ignores a trailing dot.
pub fn skeleton_reason_matches_domain(host: &str, domain: &str) -> bool {
    let host = normalize_host(host);
    let trimmed = domain.trim();
    if host.is_empty() || trimmed.is_empty() {
        return false;
    }
    let suffix = trimmed.starts_with('.');
    let bare = trimmed.strip_prefix('.').unwrap_or(trimmed);
    let bare = bare.trim_end_matches('.').to_ascii_lowercase();
    if bare.is_empty() {
        return false;
    }
    if suffix {
        host == bare || host.ends_with(&format!(".{bare}"))
    } else {
        host == bare
    }
}

/// Evaluate a request against the web filter configuration.
///
/// The request host is lowercased and stripped of a trailing dot, and the path
/// is normalized to start with `/`. If `require_authentication` is set and the
/// request has no non-empty user, the result is Deny with reason
/// `authentication required` and specificity 0.
///
/// Disabled policies are skipped. A policy with a schedule is skipped when
/// `active_schedules` is `Some` and does not contain the schedule name; when
/// `active_schedules` is `None` scheduled policies are treated as active.
/// Subject matching is case-insensitive for users and groups, uses CIDR
/// containment for networks, and normalizes MAC addresses for devices.
///
/// A policy matches when its subject matches and at least one configured
/// matcher matches (matchers are ORed). The specificity of the best matched
/// criterion is 1000 + host length for exact domains, 800 + domain length for
/// suffix domains, 600 + prefix length for path prefixes, 400 + keyword length
/// for keywords and 200 + category name length for categories. A non-Any
/// subject adds 10. The winning policy has the highest specificity; ties are
/// resolved by Allow before Deny, lower numeric priority, then lexicographic
/// policy name. If no policy matches, `default_action` is returned with reason
/// `default action`.
pub fn evaluate_webfilter(
    config: &WebFilterConfig,
    request: &FilterRequest,
    categories: &WebFilterCategories,
    active_schedules: Option<&HashSet<String>>,
) -> FilterDecision {
    let host = normalize_host(&request.host);
    let path = normalize_request_path(&request.path);

    if config.require_authentication
        && request
            .user
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        return FilterDecision {
            action: FilterAction::Deny,
            matched_policy: None,
            reason: "authentication required".to_string(),
            block_page: None,
            scan_antivirus: false,
            specificity: 0,
        };
    }

    let url_lower = format!("{host}{path}").to_lowercase();
    let mut best: Option<(&WebFilterPolicy, u32)> = None;
    for policy in config.policies.iter().filter(|policy| policy.enabled) {
        if let Some(schedule) = policy.schedule.as_deref() {
            if let Some(active) = active_schedules {
                if !active.contains(schedule) {
                    continue;
                }
            }
        }
        if !subject_matches(&policy.subject, request) {
            continue;
        }
        let Some(mut specificity) =
            policy_match_specificity(policy, &host, &path, &url_lower, categories)
        else {
            continue;
        };
        if !matches!(policy.subject, PolicySubject::Any) {
            specificity = specificity.saturating_add(10);
        }
        let better = match best {
            None => true,
            Some((current, current_specificity)) => {
                candidate_beats(policy, specificity, current, current_specificity)
            }
        };
        if better {
            best = Some((policy, specificity));
        }
    }

    match best {
        Some((policy, specificity)) => {
            let action = policy.action;
            FilterDecision {
                action,
                matched_policy: Some(policy.name.clone()),
                reason: format!("matched policy {}", policy.name),
                block_page: if action == FilterAction::Deny {
                    policy.block_page.clone()
                } else {
                    None
                },
                scan_antivirus: policy.scan_antivirus,
                specificity,
            }
        }
        None => FilterDecision {
            action: config.default_action,
            matched_policy: None,
            reason: "default action".to_string(),
            block_page: None,
            scan_antivirus: false,
            specificity: 0,
        },
    }
}

fn subject_matches(subject: &PolicySubject, request: &FilterRequest) -> bool {
    match subject {
        PolicySubject::Any => true,
        PolicySubject::User(user) => {
            let user = user.trim();
            !user.is_empty()
                && request
                    .user
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .is_some_and(|value| value.eq_ignore_ascii_case(user))
        }
        PolicySubject::Group(group) => {
            let group = group.trim();
            !group.is_empty()
                && request
                    .groups
                    .iter()
                    .any(|value| value.trim().eq_ignore_ascii_case(group))
        }
        PolicySubject::Network(cidr) => {
            let Ok(net) = cidr.trim().parse::<IpNet>() else {
                return false;
            };
            request.ip.is_some_and(|ip| net.contains(&ip))
        }
        PolicySubject::Device(mac) => {
            let Some(expected) = normalize_mac(mac.trim()) else {
                return false;
            };
            let Some(actual) = request
                .device
                .as_deref()
                .and_then(|value| normalize_mac(value.trim()))
            else {
                return false;
            };
            expected == actual
        }
    }
}

fn update_best_score(best: &mut Option<u32>, score: u32) {
    match best {
        Some(current) if *current >= score => {}
        _ => *best = Some(score),
    }
}

fn policy_match_specificity(
    policy: &WebFilterPolicy,
    host: &str,
    path: &str,
    url_lower: &str,
    categories: &WebFilterCategories,
) -> Option<u32> {
    let mut best: Option<u32> = None;

    for category in &policy.categories {
        if categories.matches_host(category, host) {
            let score = 200u32.saturating_add(category.chars().count() as u32);
            update_best_score(&mut best, score);
        }
    }

    for raw in &policy.domains {
        let Some(domain) = normalize_policy_domain(raw) else {
            continue;
        };
        if !skeleton_reason_matches_domain(host, &domain) {
            continue;
        }
        let (suffix, bare) = match domain.strip_prefix('.') {
            Some(rest) => (true, rest),
            None => (false, domain.as_str()),
        };
        let score = if suffix {
            800u32.saturating_add(bare.chars().count() as u32)
        } else {
            1000u32.saturating_add(host.chars().count().max(1) as u32)
        };
        update_best_score(&mut best, score);
    }

    for raw in &policy.paths {
        if raw.is_empty() || !raw.starts_with('/') {
            continue;
        }
        if path.starts_with(raw.as_str()) {
            let score = 600u32.saturating_add(raw.chars().count() as u32);
            update_best_score(&mut best, score);
        }
    }

    for raw in &policy.keywords {
        if raw.is_empty() {
            continue;
        }
        let keyword = raw.to_lowercase();
        if url_lower.contains(&keyword) {
            let score = 400u32.saturating_add(raw.chars().count() as u32);
            update_best_score(&mut best, score);
        }
    }

    best
}

fn candidate_beats(
    candidate: &WebFilterPolicy,
    candidate_specificity: u32,
    current: &WebFilterPolicy,
    current_specificity: u32,
) -> bool {
    if candidate_specificity != current_specificity {
        return candidate_specificity > current_specificity;
    }
    let candidate_allow = candidate.action == FilterAction::Allow;
    let current_allow = current.action == FilterAction::Allow;
    if candidate_allow != current_allow {
        return candidate_allow;
    }
    if candidate.priority != current.priority {
        return candidate.priority < current.priority;
    }
    candidate.name < current.name
}

/// Default block page used when a policy does not reference a custom page.
pub fn default_block_page() -> BlockPage {
    BlockPage::default()
}

const DEFAULT_BLOCK_BODY: &str = r#"<h1>{{title}}</h1>
<p>Access to this website was blocked by your network policy.</p>
<table>
<tr><th>Reason</th><td>{{reason}}</td></tr>
<tr><th>Policy</th><td>{{policy}}</td></tr>
<tr><th>Category</th><td>{{category}}</td></tr>
<tr><th>User</th><td>{{user}}</td></tr>
<tr><th>URL</th><td>{{url}}</td></tr>
</table>
<p>Please go back and try again, or contact your network administrator if you believe this is a mistake.</p>"#;

const BLOCK_PAGE_STYLE: &str = r#"<style>
body{font-family:system-ui,sans-serif;background:#f1f5f9;color:#0f172a;margin:0;padding:2rem}
main{max-width:40rem;margin:0 auto;background:#fff;border-radius:.5rem;padding:2rem;box-shadow:0 1px 3px rgba(0,0,0,.15)}
h1{font-size:1.5rem;margin-top:0}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #e2e8f0;vertical-align:top}
th{width:8rem;color:#475569}
a{color:#2563eb}
</style>
"#;

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn substitute_placeholders(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("}}") {
            let key = &after[..end];
            if let Some((_, value)) = values.iter().find(|(name, _)| *name == key) {
                out.push_str(value);
            } else {
                out.push_str("{{");
                out.push_str(key);
                out.push_str("}}");
            }
            rest = &after[end + 2..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Render a complete HTML block page, escaping every substituted value.
///
/// Supported placeholders in `page.body_html` are `{{title}}`, `{{reason}}`,
/// `{{url}}`, `{{user}}`, `{{category}}`, `{{policy}}` and `{{support_url}}`.
/// The support URL is currently empty. When `body_html` is empty a built-in
/// page with policy, reason, category, user and retry wording is used. A
/// valid http(s) `redirect_url` adds a meta refresh and fallback link; unsafe
/// redirect URLs are never emitted.
pub fn render_block_page(page: &BlockPage, ctx: &BlockContext) -> String {
    let title_source = if page.title.trim().is_empty() {
        "Web Filter Blocked"
    } else {
        page.title.as_str()
    };
    let title = html_escape(title_source);
    let reason = html_escape(&ctx.reason);
    let url = html_escape(&ctx.url);
    let user = html_escape(&ctx.user);
    let category = html_escape(&ctx.category);
    let policy = html_escape(&ctx.policy);
    let support_url = String::new();
    let values: [(&str, &str); 7] = [
        ("title", title.as_str()),
        ("reason", reason.as_str()),
        ("url", url.as_str()),
        ("user", user.as_str()),
        ("category", category.as_str()),
        ("policy", policy.as_str()),
        ("support_url", support_url.as_str()),
    ];
    let template = if page.body_html.trim().is_empty() {
        DEFAULT_BLOCK_BODY
    } else {
        page.body_html.as_str()
    };
    let body = substitute_placeholders(template, &values);

    let mut head_extra = String::new();
    let mut fallback = String::new();
    if let Some(redirect) = page.redirect_url.as_deref() {
        if valid_url_http(redirect) {
            let escaped = html_escape(redirect);
            let _ = writeln!(
                head_extra,
                "<meta http-equiv=\"refresh\" content=\"0;url={escaped}\">"
            );
            let _ = writeln!(
                fallback,
                "<p class=\"redirect-fallback\"><a href=\"{escaped}\">Continue</a></p>"
            );
        }
    }

    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = writeln!(out, "<title>{title}</title>");
    out.push_str(&head_extra);
    out.push_str(BLOCK_PAGE_STYLE);
    out.push_str("</head>\n<body>\n<main class=\"block-page\">\n");
    out.push_str(&body);
    if !body.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&fallback);
    out.push_str("</main>\n</body>\n</html>\n");
    out
}

/// Sanitize a name for use in Squid ACL names and artifact file names.
///
/// ASCII alphanumeric characters are lowercased, runs of any other characters
/// collapse to a single `_`, leading and trailing `_` are trimmed, an empty
/// result becomes `x`, and a leading digit is prefixed with `x`. The result is
/// capped at 64 characters.
pub fn squid_safe_name(input: &str) -> String {
    let mut out = String::new();
    let mut pending_underscore = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            if pending_underscore && !out.is_empty() {
                out.push('_');
            }
            pending_underscore = false;
            out.push(ch.to_ascii_lowercase());
        } else {
            pending_underscore = true;
        }
    }
    if out.is_empty() {
        return "x".to_string();
    }
    if out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, 'x');
    }
    if out.len() > 64 {
        out.truncate(64);
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "x".to_string()
    } else {
        out
    }
}

/// Directory containing rendered Squid `ERR_*` block page templates.
pub const BLOCK_PAGES_DIRECTORY: &str = "/etc/opnrs/webfilter/block_pages";

/// Squid error-template name for a policy block page. Squid only loads custom
/// `deny_info` templates whose names start with `ERR_` from `error_directory`.
pub fn block_page_template_name(policy_name: &str) -> String {
    format!("ERR_OPNRS_{}.html", squid_safe_name(policy_name))
}

/// Relative artifact path for a policy block page.
pub fn block_page_file_path(policy_name: &str) -> String {
    format!(
        "etc/opnrs/webfilter/block_pages/{}",
        block_page_template_name(policy_name)
    )
}

/// Absolute path for a policy block page on the target system.
pub fn block_page_absolute_path(policy_name: &str) -> String {
    format!("/{}", block_page_file_path(policy_name))
}

/// Relative artifact path for a category domain file.
pub fn category_file_path(category: &str) -> String {
    format!(
        "etc/opnrs/webfilter/categories/{}.txt",
        squid_safe_name(category)
    )
}

/// Absolute path for a category domain file on the target system.
pub fn category_absolute_path(category: &str) -> String {
    format!("/{}", category_file_path(category))
}

fn category_names_for_config(config: &WebFilterConfig) -> BTreeSet<String> {
    let compiled = WebFilterCategories::from_config(config);
    let mut names: BTreeSet<String> = compiled.categories.keys().cloned().collect();
    for policy in &config.policies {
        for category in &policy.categories {
            if valid_safe_identifier(category, 64) {
                names.insert(category.clone());
            }
        }
    }
    names
}

/// Render the Squid `dstdomain` category files as `(relative_path, content)`
/// pairs sorted by path. Each line is a `.domain` entry so Squid matches the
/// domain and all subdomains.
pub fn render_category_files(config: &WebFilterConfig) -> Vec<(String, String)> {
    let compiled = WebFilterCategories::from_config(config);
    let names = category_names_for_config(config);
    let mut files = Vec::with_capacity(names.len());
    for name in names {
        let mut content = String::from("# Managed by opnrs - do not edit\n");
        if let Some(domains) = compiled.categories.get(&name) {
            let mut unique: BTreeSet<&str> = BTreeSet::new();
            for domain in domains {
                if !domain.is_empty() {
                    unique.insert(domain.as_str());
                }
            }
            for domain in unique {
                let _ = writeln!(content, ".{domain}");
            }
        }
        files.push((category_file_path(&name), content));
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    files
}

fn block_page_for_policy<'a>(
    config: &'a WebFilterConfig,
    policy: &WebFilterPolicy,
) -> Option<&'a BlockPage> {
    let name = policy.block_page.as_deref()?;
    config.block_pages.iter().find(|page| page.name == name)
}

/// Render the block page artifact for every enabled Deny policy as
/// `(relative_path, content)` pairs sorted by path.
pub fn render_block_pages(config: &WebFilterConfig) -> Vec<(String, String)> {
    let mut files = Vec::new();
    for policy in config
        .policies
        .iter()
        .filter(|policy| policy.enabled && policy.action == FilterAction::Deny)
    {
        let page = block_page_for_policy(config, policy)
            .cloned()
            .unwrap_or_else(default_block_page);
        let context = BlockContext {
            reason: format!("Blocked by policy {}", policy.name),
            url: String::new(),
            user: String::new(),
            category: policy.categories.first().cloned().unwrap_or_default(),
            policy: policy.name.clone(),
        };
        files.push((
            block_page_file_path(&policy.name),
            render_block_page(&page, &context),
        ));
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    files
}

fn static_rank(policy: &WebFilterPolicy) -> u8 {
    let mut rank = 0;
    for raw in &policy.domains {
        if let Some(domain) = normalize_policy_domain(raw) {
            let entry_rank = if domain.starts_with('.') { 4 } else { 5 };
            rank = rank.max(entry_rank);
        }
    }
    if policy
        .paths
        .iter()
        .any(|path| !path.is_empty() && path.starts_with('/'))
    {
        rank = rank.max(3);
    }
    if policy.keywords.iter().any(|keyword| !keyword.is_empty()) {
        rank = rank.max(2);
    }
    if policy
        .categories
        .iter()
        .any(|category| !category.is_empty())
    {
        rank = rank.max(1);
    }
    rank
}

fn action_order(action: FilterAction) -> u8 {
    match action {
        FilterAction::Allow => 0,
        FilterAction::Deny => 1,
    }
}

fn regex_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for ch in input.chars() {
        if matches!(
            ch,
            '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$' | '\\'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn squid_regex_arg(pattern: &str) -> String {
    let needs_quote = pattern.is_empty()
        || pattern
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '"' | '\'' | '#'));
    if !needs_quote {
        return pattern.to_string();
    }
    let mut out = String::with_capacity(pattern.len() + 2);
    out.push('"');
    for ch in pattern.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn render_subject_acl(
    policy: &WebFilterPolicy,
    index: usize,
    proxy_users: &[(String, Vec<String>)],
    rules: &mut SquidWebFilterRules,
) -> Option<String> {
    let acl_name = format!("wf_s_{index}");
    match &policy.subject {
        PolicySubject::Any => None,
        PolicySubject::User(user) => {
            rules.uses_proxy_auth = true;
            rules
                .acl_lines
                .push(format!("acl {acl_name} proxy_auth {}", user.trim()));
            Some(acl_name)
        }
        PolicySubject::Group(group) => {
            rules.uses_proxy_auth = true;
            let group = group.trim();
            let mut users: Vec<&str> = proxy_users
                .iter()
                .filter(|(_, groups)| {
                    groups
                        .iter()
                        .any(|value| value.trim().eq_ignore_ascii_case(group))
                })
                .map(|(user, _)| user.trim())
                .filter(|user| !user.is_empty())
                .collect();
            users.sort_unstable();
            users.dedup();
            if users.is_empty() {
                rules
                    .acl_lines
                    .push(format!("acl {acl_name} proxy_auth __opnrs_no_users__"));
            } else {
                rules
                    .acl_lines
                    .push(format!("acl {acl_name} proxy_auth {}", users.join(" ")));
            }
            Some(acl_name)
        }
        PolicySubject::Network(cidr) => {
            let value = cidr
                .trim()
                .parse::<IpNet>()
                .map(|net| net.trunc().to_string())
                .unwrap_or_else(|_| cidr.trim().to_string());
            rules.acl_lines.push(format!("acl {acl_name} src {value}"));
            Some(acl_name)
        }
        PolicySubject::Device(mac) => {
            // OpenBSD Squid 7.7 has no arp/eui64 ACL support. Render an ACL
            // that can never match rather than an invalid `arp` keyword;
            // validation rejects enabled device subjects with a clear error.
            let _ = normalize_mac(mac.trim());
            rules
                .acl_lines
                .push(format!("acl {acl_name} src 0.0.0.0/32"));
            Some(acl_name)
        }
    }
}

fn deny_info_target(config: &WebFilterConfig, policy: &WebFilterPolicy) -> String {
    if let Some(page) = block_page_for_policy(config, policy) {
        if let Some(redirect) = page.redirect_url.as_deref() {
            if valid_url_http(redirect) {
                return redirect.to_string();
            }
        }
    }
    block_page_template_name(&policy.name)
}

/// Render Squid ACL, access and `deny_info` lines for the enabled web filter.
///
/// Disabled configurations return empty rule lists while preserving
/// `default_action`. Policies are ordered for Squid first-match evaluation by
/// descending maximum matcher rank (exact domain 5, suffix domain 4, path 3,
/// keyword 2, category 1), then Allow before Deny, lower numeric priority and
/// lexicographic name. See the module documentation for the caller contract.
pub fn render_squid_webfilter(
    config: &WebFilterConfig,
    proxy_users: &[(String, Vec<String>)],
) -> SquidWebFilterRules {
    let mut rules = SquidWebFilterRules {
        default_action: config.default_action,
        ..SquidWebFilterRules::default()
    };
    if !config.enabled {
        return rules;
    }
    if config.require_authentication {
        rules.uses_proxy_auth = true;
    }

    let category_names = category_names_for_config(config);
    for name in &category_names {
        let safe = squid_safe_name(name);
        let path = category_absolute_path(name);
        rules
            .acl_lines
            .push(format!("acl wf_cat_{safe} dstdomain \"{path}\""));
    }

    let mut policies: Vec<&WebFilterPolicy> = config
        .policies
        .iter()
        .filter(|policy| policy.enabled)
        .collect();
    policies.sort_by(|left, right| {
        static_rank(right)
            .cmp(&static_rank(left))
            .then_with(|| action_order(left.action).cmp(&action_order(right.action)))
            .then_with(|| left.priority.cmp(&right.priority))
            .then_with(|| left.name.cmp(&right.name))
    });

    for (index, policy) in policies.iter().enumerate() {
        let subject_acl = render_subject_acl(policy, index, proxy_users, &mut rules);
        let mut alternatives: Vec<String> = Vec::new();
        let mut alternative_index = 0usize;

        for category in &policy.categories {
            let acl_name = format!("wf_m_{index}_{alternative_index}");
            alternative_index += 1;
            rules.acl_lines.push(format!(
                "acl {acl_name} dstdomain \"{}\"",
                category_absolute_path(category)
            ));
            alternatives.push(acl_name);
        }

        let domains: Vec<String> = policy
            .domains
            .iter()
            .filter_map(|domain| normalize_policy_domain(domain))
            .collect();
        if !domains.is_empty() {
            let acl_name = format!("wf_m_{index}_{alternative_index}");
            alternative_index += 1;
            rules
                .acl_lines
                .push(format!("acl {acl_name} dstdomain {}", domains.join(" ")));
            alternatives.push(acl_name);
        }

        for path in &policy.paths {
            if path.is_empty() || !path.starts_with('/') {
                continue;
            }
            let acl_name = format!("wf_m_{index}_{alternative_index}");
            alternative_index += 1;
            let pattern = format!("^{}", regex_escape(path));
            rules.acl_lines.push(format!(
                "acl {acl_name} urlpath_regex {}",
                squid_regex_arg(&pattern)
            ));
            alternatives.push(acl_name);
        }

        for keyword in &policy.keywords {
            if keyword.is_empty() {
                continue;
            }
            let acl_name = format!("wf_m_{index}_{alternative_index}");
            alternative_index += 1;
            let pattern = regex_escape(keyword);
            rules.acl_lines.push(format!(
                "acl {acl_name} url_regex -i {}",
                squid_regex_arg(&pattern)
            ));
            alternatives.push(acl_name);
        }

        let verb = match policy.action {
            FilterAction::Allow => "allow",
            FilterAction::Deny => "deny",
        };
        let target = if policy.action == FilterAction::Deny {
            Some(deny_info_target(config, policy))
        } else {
            None
        };

        for match_acl in &alternatives {
            let mut acls = vec!["allowed_networks".to_string()];
            if config.require_authentication {
                acls.push("wf_authenticated".to_string());
            }
            if let Some(subject_acl) = &subject_acl {
                acls.push(subject_acl.clone());
            }
            acls.push(match_acl.clone());
            rules
                .access_lines
                .push(format!("http_access {verb} {}", acls.join(" ")));
            if let Some(target) = &target {
                if !target.contains("://") {
                    rules.error_directory = Some(BLOCK_PAGES_DIRECTORY.to_string());
                }
                rules
                    .deny_info_lines
                    .push(format!("deny_info {target} {match_acl}"));
            }
        }
    }

    rules
}

fn split_url(url: &str) -> (String, String) {
    let trimmed = url.trim();
    let rest = if let Some(index) = trimmed.find("://") {
        &trimmed[index + 3..]
    } else if let Some(rest) = trimmed.strip_prefix("//") {
        rest
    } else {
        trimmed
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, host_port)| host_port)
        .unwrap_or(authority);
    let host = extract_host(host_port);
    let path = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('/') {
        tail.to_string()
    } else {
        format!("/{tail}")
    };
    (host, path)
}

fn extract_host(host_port: &str) -> String {
    if let Some(after_bracket) = host_port.strip_prefix('[') {
        if let Some((inner, _tail)) = after_bracket.split_once(']') {
            return inner.to_ascii_lowercase();
        }
        return host_port.to_ascii_lowercase();
    }
    let host = match host_port.rsplit_once(':') {
        Some((host, port))
            if !host.contains(':')
                && (port.is_empty() || port.bytes().all(|b| b.is_ascii_digit())) =>
        {
            host
        }
        _ => host_port,
    };
    host.to_ascii_lowercase()
}

fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_safe_html(value: &str) -> bool {
    if value.chars().count() > 8192
        || value
            .chars()
            .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
    {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    const FORBIDDEN: &[&str] = &[
        "<script",
        "</script",
        "<iframe",
        "<object",
        "<embed",
        "javascript:",
        "onerror=",
        "onload=",
        "onmouseover=",
    ];
    !FORBIDDEN.iter().any(|token| lower.contains(token))
}

fn valid_block_title(value: &str) -> bool {
    let length = value.chars().count();
    (1..=128).contains(&length) && !value.chars().any(|ch| ch.is_control())
}

fn valid_path_prefix(value: &str) -> bool {
    !value.is_empty()
        && value.starts_with('/')
        && value.chars().count() <= 512
        && !value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '#')
}

fn valid_keyword(value: &str) -> bool {
    let length = value.chars().count();
    (1..=128).contains(&length) && !value.chars().any(|ch| ch.is_control())
}

fn valid_last_status(value: &str) -> bool {
    value.chars().count() <= 256 && !value.chars().any(|ch| ch.is_control())
}

fn validate_subject(subject: &PolicySubject, path: &str, report: &mut ValidationReport) {
    match subject {
        PolicySubject::Any => {}
        PolicySubject::User(value) | PolicySubject::Group(value) => {
            if !valid_safe_identifier(value, 64) {
                report.error(
                    path,
                    "invalid_subject",
                    "user or group subject must be a safe identifier of at most 64 characters",
                );
            }
        }
        PolicySubject::Network(cidr) => {
            if cidr.trim().parse::<IpNet>().is_err() {
                report.error(
                    path,
                    "invalid_network",
                    format!("network subject must be a CIDR network: {cidr:?}"),
                );
            }
        }
        PolicySubject::Device(mac) => match normalize_mac(mac.trim()) {
            None => report.error(
                path,
                "invalid_device",
                format!("device subject must be a MAC address: {mac:?}"),
            ),
            Some(normalized) => {
                let first = u8::from_str_radix(&normalized[..2], 16).unwrap_or(0);
                if first & 1 == 1 {
                    report.error(
                        path,
                        "multicast_mac",
                        format!("{normalized} is a multicast MAC address"),
                    );
                } else {
                    report.error(
                        path,
                        "device_subject_unsupported",
                        "OpenBSD Squid has no MAC address ACL support; use a network (CIDR) subject or a captive portal bypass entry for device policy",
                    );
                }
            }
        },
    }
}

impl WebFilterConfig {
    /// Validate all web filter configuration sections, including disabled
    /// policies, categories, sources and block pages.
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if !valid_description(&self.description) {
            report.error(
                "description",
                "invalid_description",
                "description must be at most 128 characters without control characters",
            );
        }

        let mut seen_categories: HashSet<&str> = HashSet::new();
        for (index, category) in self.categories.iter().enumerate() {
            let base = format!("categories[{index}]");
            if !valid_safe_identifier(&category.name, 64) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "category name must be a safe identifier of at most 64 characters",
                );
            } else if !seen_categories.insert(category.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate category name: {:?}", category.name),
                );
            }
            for (domain_index, domain) in category.domains.iter().enumerate() {
                if normalize_policy_domain(domain).is_none() {
                    report.error(
                        format!("{base}.domains[{domain_index}]"),
                        "invalid_domain",
                        format!("invalid category domain: {domain:?}"),
                    );
                }
            }
            if !valid_description(&category.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
        }

        let mut seen_sources: HashSet<&str> = HashSet::new();
        for (index, source) in self.sources.iter().enumerate() {
            let base = format!("sources[{index}]");
            if !valid_safe_identifier(&source.name, 64) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "source name must be a safe identifier of at most 64 characters",
                );
            } else if !seen_sources.insert(source.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate source name: {:?}", source.name),
                );
            }
            if !valid_safe_identifier(&source.category, 64) {
                report.error(
                    format!("{base}.category"),
                    "invalid_category",
                    "source category must be a safe identifier of at most 64 characters",
                );
            }
            if !valid_url_http(&source.url) {
                report.error(
                    format!("{base}.url"),
                    "invalid_url",
                    "source URL must be an http:// or https:// URL with a valid host",
                );
            }
            if source.update_interval_secs < 60 {
                report.error(
                    format!("{base}.update_interval_secs"),
                    "invalid_interval",
                    "update interval must be at least 60 seconds",
                );
            }
            if let Some(sha256) = &source.sha256 {
                if !valid_sha256_hex(sha256) {
                    report.error(
                        format!("{base}.sha256"),
                        "invalid_sha256",
                        "sha256 must be exactly 64 hexadecimal characters",
                    );
                }
            }
            for (domain_index, domain) in source.domains.iter().enumerate() {
                if normalize_domain(domain).is_none() {
                    report.error(
                        format!("{base}.domains[{domain_index}]"),
                        "invalid_domain",
                        format!("invalid cached domain: {domain:?}"),
                    );
                }
            }
            if let Some(status) = &source.last_status {
                if !valid_last_status(status) {
                    report.error(
                        format!("{base}.last_status"),
                        "invalid_status",
                        "last status must be at most 256 characters without control characters",
                    );
                }
            }
            if !valid_description(&source.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
        }

        let mut seen_block_pages: HashSet<&str> = HashSet::new();
        let block_page_names: HashSet<&str> = self
            .block_pages
            .iter()
            .map(|page| page.name.as_str())
            .collect();
        for (index, page) in self.block_pages.iter().enumerate() {
            let base = format!("block_pages[{index}]");
            if !valid_safe_identifier(&page.name, 64) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "block page name must be a safe identifier of at most 64 characters",
                );
            } else if !seen_block_pages.insert(page.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate block page name: {:?}", page.name),
                );
            }
            if !valid_block_title(&page.title) {
                report.error(
                    format!("{base}.title"),
                    "invalid_title",
                    "block page title must be 1..=128 characters without control characters",
                );
            }
            if !valid_safe_html(&page.body_html) {
                report.error(
                    format!("{base}.body_html"),
                    "invalid_body_html",
                    "block page body must be at most 8192 characters without control characters or unsafe markup",
                );
            }
            if let Some(url) = &page.redirect_url {
                if !valid_url_http(url) {
                    report.error(
                        format!("{base}.redirect_url"),
                        "invalid_redirect_url",
                        "redirect URL must be an http:// or https:// URL",
                    );
                }
            }
            if !valid_description(&page.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
        }

        let declared_categories: HashSet<&str> = self
            .categories
            .iter()
            .map(|category| category.name.as_str())
            .chain(
                self.sources
                    .iter()
                    .filter(|source| source.enabled)
                    .map(|source| source.category.as_str()),
            )
            .collect();

        let mut seen_policies: HashSet<&str> = HashSet::new();
        for (index, policy) in self.policies.iter().enumerate() {
            let base = format!("policies[{index}]");
            if !valid_safe_identifier(&policy.name, 64) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    "policy name must be a safe identifier of at most 64 characters",
                );
            } else if !seen_policies.insert(policy.name.as_str()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate policy name: {:?}", policy.name),
                );
            }
            validate_subject(&policy.subject, &format!("{base}.subject"), &mut report);
            for (category_index, category) in policy.categories.iter().enumerate() {
                let path = format!("{base}.categories[{category_index}]");
                if !valid_safe_identifier(category, 64) {
                    report.error(
                        path,
                        "invalid_category",
                        format!("invalid category name: {category:?}"),
                    );
                } else if !declared_categories.contains(category.as_str()) {
                    report.error(
                        path,
                        "unknown_category",
                        format!(
                            "category is not declared in categories or an enabled source: {category:?}"
                        ),
                    );
                }
            }
            for (domain_index, domain) in policy.domains.iter().enumerate() {
                if normalize_policy_domain(domain).is_none() {
                    report.error(
                        format!("{base}.domains[{domain_index}]"),
                        "invalid_domain",
                        format!("invalid policy domain: {domain:?}"),
                    );
                }
            }
            for (path_index, prefix) in policy.paths.iter().enumerate() {
                if !valid_path_prefix(prefix) {
                    report.error(
                        format!("{base}.paths[{path_index}]"),
                        "invalid_path",
                        "path prefix must start with '/', be at most 512 characters, and contain no control characters, whitespace or '#'",
                    );
                }
            }
            for (keyword_index, keyword) in policy.keywords.iter().enumerate() {
                if !valid_keyword(keyword) {
                    report.error(
                        format!("{base}.keywords[{keyword_index}]"),
                        "invalid_keyword",
                        "keyword must be 1..=128 characters without control characters",
                    );
                }
            }
            if policy.categories.is_empty()
                && policy.domains.is_empty()
                && policy.paths.is_empty()
                && policy.keywords.is_empty()
            {
                report.error(
                    base.clone(),
                    "matcher_required",
                    "policy must configure at least one category, domain, path or keyword matcher",
                );
            }
            if let Some(schedule) = &policy.schedule {
                if !valid_safe_identifier(schedule, 64) {
                    report.error(
                        format!("{base}.schedule"),
                        "invalid_schedule",
                        "schedule must be a safe identifier of at most 64 characters",
                    );
                }
            }
            if let Some(block_page) = &policy.block_page {
                if !valid_safe_identifier(block_page, 64) {
                    report.error(
                        format!("{base}.block_page"),
                        "invalid_block_page",
                        "block page reference must be a safe identifier of at most 64 characters",
                    );
                } else if !block_page_names.contains(block_page.as_str()) {
                    report.error(
                        format!("{base}.block_page"),
                        "unknown_block_page",
                        format!("block page is not declared in block_pages: {block_page:?}"),
                    );
                }
            }
            if !valid_description(&policy.description) {
                report.error(
                    format!("{base}.description"),
                    "invalid_description",
                    "description must be at most 128 characters without control characters",
                );
            }
        }

        crate::util::log_validation("webfilter", &report);
        report
    }
}
