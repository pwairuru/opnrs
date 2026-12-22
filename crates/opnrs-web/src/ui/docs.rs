//! Per-page OpenBSD manual page navigation and local `mandoc` rendering.

use crate::auth::AuthActor;
use crate::error::{ok_json, ApiError};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Extension, Json, Router};
use opnrs_core::exec::{run_checked, CommandSpec};
use opnrs_plugins::ManPageRef;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;

/// Manual pages declared by a plugin, as shown in the per-page Docs drawer.
#[derive(Debug, Clone, Default)]
pub struct DocLink {
    pub label: String,
    pub source_kind: String,
    pub source_label: String,
    pub endpoint: String,
    pub href: String,
}

/// Ordered manual page names for each UI page. Matching uses the longest
/// prefix so that more specific pages win over a section base.
const PAGE_DOCS: &[(&str, &[&str])] = &[
    ("/interfaces/trunks", &["trunk", "ifconfig", "hostname.if"]),
    ("/interfaces/aggr", &["aggr", "ifconfig", "hostname.if"]),
    ("/interfaces/vlans", &["vlan", "ifconfig", "hostname.if"]),
    (
        "/interfaces/bridges",
        &["bridge", "ifconfig", "hostname.if"],
    ),
    ("/interfaces/assignments", &["ifconfig", "hostname.if"]),
    ("/interfaces/virtual_ips", &["ifconfig", "hostname.if"]),
    ("/interfaces/pppoe", &["pppoe", "ifconfig", "hostname.if"]),
    (
        "/interfaces/tunnels",
        &["gif", "gre", "vxlan", "ifconfig", "hostname.if"],
    ),
    (
        "/interfaces/mpls",
        &["mpe", "mpw", "mpip", "ldpd", "ifconfig"],
    ),
    ("/interfaces/rdomains", &["ifconfig", "route", "pf.conf"]),
    ("/interfaces/settings", &["hostname.if", "ifconfig"]),
    ("/interfaces/gateways", &["route"]),
    ("/interfaces/routes", &["route"]),
    ("/interfaces/wireless", &["ifconfig", "wlan"]),
    ("/interfaces/ha", &["carp", "pfsync", "ifconfig"]),
    ("/interfaces/multiwan", &["pf.conf", "route"]),
    ("/firewall/rules", &["pf.conf", "pf", "pfctl"]),
    ("/firewall/ddos", &["pf.conf", "pf", "pfctl"]),
    ("/firewall/aliases", &["pf.conf", "pf"]),
    ("/firewall/schedules", &["pf.conf", "pfctl"]),
    ("/firewall/settings", &["pf.conf", "pfctl"]),
    ("/firewall/shaper", &["pf.conf", "pfctl"]),
    ("/firewall/geoip", &["pf.conf", "pfctl"]),
    ("/firewall/nat", &["pf.conf", "pfctl"]),
    ("/services/dhcp", &["dhcpd", "dhcpd.conf"]),
    ("/services/dns", &["unbound", "unbound.conf"]),
    ("/services/rad", &["rad", "rad.conf"]),
    ("/services/ntp", &["ntpd", "ntpd.conf"]),
    (
        "/services/dhcpclient",
        &["dhcpleased", "dhcp6leased", "slaacd", "resolvd"],
    ),
    ("/services/dhcrelay", &["dhcrelay"]),
    ("/services/httpd", &["httpd", "httpd.conf"]),
    ("/services/unwind", &["unwind", "unwind.conf"]),
    ("/services/snmpd", &["snmpd", "snmpd.conf"]),
    ("/services/lldpd", &["lldpd"]),
    ("/services/smtpd", &["smtpd", "smtpd.conf"]),
    ("/services/proxies", &["ftp-proxy", "tftp-proxy"]),
    ("/services/squid", &["squid"]),
    ("/services/suricata", &["suricata"]),
    ("/services/relayd", &["relayd", "relayd.conf"]),
    (
        "/services/spamd",
        &["spamd", "spamd.conf", "spamd-setup", "spamlogd"],
    ),
    ("/services/radiusd", &["radiusd", "radiusd.conf"]),
    ("/services/tftpd", &["tftpd", "tftp"]),
    ("/services/ftpd", &["ftpd", "ftp"]),
    ("/services/rarpd", &["rarpd", "ethers"]),
    ("/services/webfilter", &["squid", "pf.conf"]),
    ("/services/antivirus", &["clamd", "c-icap"]),
    ("/services/bgplgd", &["bgplgd", "bgpd"]),
    ("/services/nsd", &["nsd", "nsd.conf"]),
    ("/services/inetd", &["inetd", "inetd.conf"]),
    ("/services/ifstated", &["ifstated", "ifstated.conf"]),
    ("/services/acme", &["acme-client", "acme-client.conf"]),
    ("/services/ddns", &["resolv.conf"]),
    ("/services/captiveportal", &["pf.conf", "pf"]),
    ("/services/pflow", &["pflow", "ifconfig"]),
    ("/vpn/wireguard", &["wg", "ifconfig"]),
    (
        "/vpn/ipsec",
        &[
            "iked",
            "iked.conf",
            "isakmpd",
            "isakmpd.conf",
            "sasyncd",
            "sasyncd.conf",
        ],
    ),
    ("/vpn/npppd", &["npppd", "npppd.conf"]),
    ("/vpn/openvpn", &["openvpn"]),
    ("/system/acme", &["acme-client", "acme-client.conf"]),
    ("/system/syslog", &["syslogd", "syslog.conf"]),
    ("/system/aaa", &["login.conf", "ldap.conf"]),
    ("/system/backup/auto", &["openssl", "cron"]),
    ("/status/monitoring", &["vmstat", "netstat"]),
    ("/routing/bgp", &["bgpd", "bgpd.conf"]),
    ("/routing/ospf", &["ospfd", "ospfd.conf", "ospf6d"]),
    ("/routing/rip", &["ripd", "ripd.conf", "route6d"]),
    ("/routing/eigrp", &["eigrpd", "eigrpd.conf"]),
    ("/routing/ldp", &["ldpd", "ldpd.conf"]),
    ("/routing/rtrd", &["rtrd", "rtrctl"]),
    ("/routing/dvmrpd", &["dvmrpd", "dvmrpd.conf"]),
    ("/routing/mrouted", &["mrouted", "mrouted.conf"]),
];

fn under_base(path: &str, base: &str) -> bool {
    path == base
        || path
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn mapped_names(path: &str) -> Option<&'static [&'static str]> {
    PAGE_DOCS
        .iter()
        .filter(|(base, _)| under_base(path, base))
        .max_by_key(|(base, _)| base.len())
        .map(|(_, names)| *names)
}

fn valid_https_url(href: &str) -> bool {
    let Some(rest) = href.strip_prefix("https://") else {
        return false;
    };
    !rest.is_empty()
        && !rest.starts_with('/')
        && !href.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Resolve the documentation links for one UI page.
pub fn for_path(state: &AppState, path: &str) -> Vec<DocLink> {
    let Some(plugin) = crate::plugin_gate::plugin_for_ui_path(path) else {
        return Vec::new();
    };
    let Some(registered) = state.registry.get(plugin) else {
        return Vec::new();
    };
    let info = registered.info();
    let mut selected: Vec<&ManPageRef> = Vec::new();
    if let Some(names) = mapped_names(path) {
        for wanted in names {
            for page in &info.manpages {
                if page.name.as_str() == *wanted {
                    selected.push(page);
                }
            }
        }
        if selected.is_empty() {
            selected = info.manpages.iter().collect();
        }
    } else {
        selected = info.manpages.iter().collect();
    }

    let mut seen: HashSet<(String, u8)> = HashSet::new();
    let mut links = Vec::new();
    for page in selected {
        if !seen.insert((page.name.clone(), page.section)) {
            continue;
        }
        if page.is_internal() {
            if !(1..=9).contains(&page.section) {
                continue;
            }
            links.push(DocLink {
                label: page.label(),
                source_kind: "internal".into(),
                source_label: "local".into(),
                endpoint: format!("/help/man/{plugin}/{}/{}", page.name, page.section),
                href: page.online_url().unwrap_or_default(),
            });
        } else {
            let Some(href) = page.online_url() else {
                continue;
            };
            if !valid_https_url(&href) {
                continue;
            }
            links.push(DocLink {
                label: page.label(),
                source_kind: "external".into(),
                source_label: "external".into(),
                endpoint: String::new(),
                href,
            });
        }
    }
    links
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/help/man/{plugin}/{name}/{section}", get(man_json))
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn simulated_page_html(page: &ManPageRef, plugin_name: &str, description: &str) -> String {
    let label = html_escape(&page.label());
    let page_name = html_escape(&page.name);
    let plugin = html_escape(plugin_name);
    let description = html_escape(description);
    format!(
        concat!(
            "<h1 class=\"Sh\" id=\"NAME\">NAME</h1>\n",
            "<p>{label} - {page_name} reference for the {plugin} plugin.</p>\n",
            "<p>Simulation mode: this is sample generated documentation for {label}. ",
            "Local manual pages are not read while simulation mode is active.</p>\n",
            "<h1 class=\"Sh\" id=\"SYNOPSIS\">SYNOPSIS</h1>\n",
            "<p><code class=\"Cm\">{plugin}</code> configuration reference for {label}.</p>\n",
            "<h2 class=\"Ss\" id=\"DESCRIPTION\">DESCRIPTION</h2>\n",
            "<p>{description}</p>\n",
            "<h1 class=\"Sh\" id=\"EXAMPLES\">EXAMPLES</h1>\n",
            "<p>No system commands are run in simulation mode.</p>"
        ),
        label = label,
        page_name = page_name,
        plugin = plugin,
        description = description,
    )
}

fn render_error() -> ApiError {
    ApiError::new(
        StatusCode::BAD_GATEWAY,
        "man_page_unavailable",
        "local manual page could not be rendered",
    )
}

fn locate_man_source(state: &AppState, page: &ManPageRef) -> Option<std::path::PathBuf> {
    let filename = format!("{}.{}", page.name, page.section);
    let man_dir = format!("man{}", page.section);
    let share = state.paths.root.join("usr/share/man").join(&man_dir);
    let local = state.paths.root.join("usr/local/man").join(&man_dir);
    let candidates = [
        share.join(&filename),
        local.join(&filename),
        share.join(format!("{filename}.gz")),
        local.join(format!("{filename}.gz")),
    ];
    candidates.into_iter().find(|path| path.is_file())
}

async fn man_json(
    State(state): State<Arc<AppState>>,
    Extension(_actor): Extension<AuthActor>,
    Path((plugin, name, section)): Path<(String, String, String)>,
) -> Result<Json<Value>, ApiError> {
    let parsed_section = section
        .parse::<u8>()
        .map_err(|_| ApiError::not_found("manual page not found"))?;
    let Some(registered) = state.registry.get(&plugin) else {
        return Err(ApiError::not_found("plugin not found"));
    };
    let info = registered.info();
    let Some(page) = info
        .manpages
        .iter()
        .find(|page| page.is_internal() && page.name == name && page.section == parsed_section)
        .cloned()
    else {
        return Err(ApiError::not_found("manual page not found"));
    };
    let label = page.label();
    let simulated = state.is_simulated();
    let (clean, sections) = if simulated {
        let html = simulated_page_html(&page, &info.name, &info.description);
        let sections = extract_sections(&html);
        (html, sections)
    } else {
        let Some(source_path) = locate_man_source(&state, &page) else {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "man_page_unavailable",
                format!("manual page {} is not installed on this system", label),
            ));
        };
        let path_arg = source_path.to_string_lossy().into_owned();
        let spec = CommandSpec::new("mandoc").args(["-T", "html", path_arg.as_str()]);
        let executor = state.executor.clone();
        let task_spec = spec.clone();
        let output =
            tokio::task::spawn_blocking(move || run_checked(executor.as_ref(), &task_spec))
                .await
                .map_err(|e| {
                    tracing::warn!(error = %e, "mandoc rendering task failed");
                    render_error()
                })?
                .map_err(|e| {
                    tracing::warn!(error_code = e.code(), "mandoc rendering failed");
                    render_error()
                })?;
        let clean = sanitize_man_html(&output.stdout);
        let sections = extract_sections(&clean);
        (clean, sections)
    };
    Ok(ok_json(json!({
        "plugin": plugin,
        "name": page.name,
        "section": page.section,
        "label": label,
        "source": "internal",
        "html": clean,
        "sections": sections,
        "external_url": page.online_url(),
        "simulated": simulated,
    })))
}

// ------------------------------------------------------------------ HTML sanitizer

const ALLOWED_TAGS: &[&str] = &[
    "a",
    "b",
    "blockquote",
    "br",
    "caption",
    "cite",
    "code",
    "col",
    "colgroup",
    "dd",
    "dfn",
    "div",
    "dl",
    "dt",
    "em",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "i",
    "kbd",
    "li",
    "ol",
    "p",
    "pre",
    "samp",
    "section",
    "small",
    "span",
    "strong",
    "sub",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "tt",
    "u",
    "ul",
    "var",
];

const DANGEROUS_TAGS: &[&str] = &[
    "script", "style", "iframe", "object", "embed", "svg", "math", "form", "button", "input",
    "select", "textarea", "noscript", "template", "link", "meta", "base", "img", "video", "audio",
    "canvas",
];

const VOID_DANGEROUS_TAGS: &[&str] = &["base", "embed", "img", "input", "link", "meta"];

fn is_allowed_tag(name: &str) -> bool {
    ALLOWED_TAGS.contains(&name)
}

fn is_dangerous_tag(name: &str) -> bool {
    DANGEROUS_TAGS.contains(&name)
}

fn is_void_dangerous_tag(name: &str) -> bool {
    VOID_DANGEROUS_TAGS.contains(&name)
}

struct ParsedStartTag {
    name: String,
    attrs: Vec<(String, String)>,
    self_closing: bool,
    end: usize,
    closed: bool,
}

fn is_html_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0x0c)
}

fn parse_start_tag(input: &str, start: usize) -> ParsedStartTag {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = start + 1;
    let name_start = i;
    while i < len && !is_html_space(bytes[i]) && bytes[i] != b'>' && bytes[i] != b'/' {
        i += 1;
    }
    let name = input[name_start..i].to_ascii_lowercase();
    let mut attrs = Vec::new();
    let mut self_closing = false;
    let mut closed = false;
    while i < len {
        while i < len && is_html_space(bytes[i]) {
            i += 1;
        }
        if i >= len {
            break;
        }
        if bytes[i] == b'>' {
            i += 1;
            closed = true;
            break;
        }
        if bytes[i] == b'/' {
            if i + 1 < len && bytes[i + 1] == b'>' {
                self_closing = true;
                i += 2;
                closed = true;
                break;
            }
            i += 1;
            continue;
        }
        let attr_start = i;
        while i < len
            && !is_html_space(bytes[i])
            && !matches!(bytes[i], b'=' | b'>' | b'/' | b'"' | b'\'' | b'<')
        {
            i += 1;
        }
        if i == attr_start {
            let ch_len = input[i..].chars().next().map(char::len_utf8).unwrap_or(1);
            i += ch_len;
            continue;
        }
        let attr_name = input[attr_start..i].to_ascii_lowercase();
        while i < len && is_html_space(bytes[i]) {
            i += 1;
        }
        let mut value = String::new();
        if i < len && bytes[i] == b'=' {
            i += 1;
            while i < len && is_html_space(bytes[i]) {
                i += 1;
            }
            if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let value_start = i;
                while i < len && bytes[i] != quote {
                    i += 1;
                }
                value = input[value_start..i].to_string();
                if i < len && bytes[i] == quote {
                    i += 1;
                }
            } else {
                let value_start = i;
                while i < len && !is_html_space(bytes[i]) && bytes[i] != b'>' {
                    if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'>' {
                        break;
                    }
                    i += 1;
                }
                value = input[value_start..i].to_string();
            }
        }
        attrs.push((attr_name, value));
    }
    ParsedStartTag {
        name,
        attrs,
        self_closing,
        end: i,
        closed,
    }
}

fn parse_end_tag(input: &str, start: usize) -> Option<(String, usize)> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = start + 2;
    if i >= len || !bytes[i].is_ascii_alphabetic() {
        return None;
    }
    let name_start = i;
    while i < len && !is_html_space(bytes[i]) && bytes[i] != b'>' && bytes[i] != b'/' {
        i += 1;
    }
    let name = input[name_start..i].to_ascii_lowercase();
    while i < len && bytes[i] != b'>' {
        i += 1;
    }
    if i < len {
        i += 1;
    }
    Some((name, i))
}

/// Find a closing tag and return `(start_of_closing_tag, index_after_it)`.
fn find_close_tag(input: &str, from: usize, name: &str) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let needle = name.as_bytes();
    let mut i = from;
    while i + 2 + needle.len() <= len {
        if bytes[i] == b'<' && bytes[i + 1] == b'/' {
            let tail_start = i + 2 + needle.len();
            let matches_name = bytes[i + 2..tail_start]
                .iter()
                .zip(needle)
                .all(|(a, b)| a.eq_ignore_ascii_case(b));
            if matches_name
                && (tail_start >= len
                    || matches!(
                        bytes[tail_start],
                        b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | 0x0c
                    ))
            {
                let mut close_end = tail_start;
                while close_end < len && bytes[close_end] != b'>' {
                    close_end += 1;
                }
                if close_end < len {
                    close_end += 1;
                }
                return Some((i, close_end));
            }
        }
        i += 1;
    }
    None
}

fn extract_html_body(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let body = b"body";
    let mut i = 0;
    while i + 1 + body.len() <= len {
        if bytes[i] == b'<' {
            let tail = i + 1 + body.len();
            let matches_name = bytes[i + 1..tail]
                .iter()
                .zip(body)
                .all(|(a, b)| a.eq_ignore_ascii_case(b));
            if matches_name
                && (tail >= len
                    || matches!(
                        bytes[tail],
                        b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | 0x0c
                    ))
            {
                if let Some(rel) = raw[tail..].find('>') {
                    let content_start = tail + rel + 1;
                    if let Some((close_start, _)) = find_close_tag(raw, content_start, "body") {
                        return &raw[content_start..close_start];
                    }
                    return &raw[content_start..];
                }
            }
        }
        i += 1;
    }
    raw
}

fn render_allowed_tag(out: &mut String, tag: &ParsedStartTag) {
    let mut rendered_attrs: Vec<(String, String)> = Vec::new();
    let mut seen_attrs: HashSet<String> = HashSet::new();
    let mut external_href = false;
    for (name, value) in &tag.attrs {
        if !seen_attrs.insert(name.clone()) {
            continue;
        }
        if name == "href" {
            if tag.name != "a" {
                continue;
            }
            let candidate = value.trim();
            if candidate.is_empty() || candidate.chars().any(char::is_control) {
                continue;
            }
            if candidate.starts_with('#') {
                rendered_attrs.push((name.clone(), candidate.to_string()));
            } else if candidate.starts_with("https://") && candidate.len() > "https://".len() {
                rendered_attrs.push((name.clone(), candidate.to_string()));
                external_href = true;
            }
            continue;
        }
        if matches!(name.as_str(), "colspan" | "rowspan" | "start") {
            let trimmed = value.trim();
            if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                rendered_attrs.push((name.clone(), trimmed.to_string()));
            }
            continue;
        }
        if matches!(name.as_str(), "id" | "class" | "title" | "lang" | "dir") {
            rendered_attrs.push((name.clone(), value.clone()));
        }
    }
    out.push('<');
    out.push_str(&tag.name);
    for (name, value) in rendered_attrs {
        out.push(' ');
        out.push_str(&name);
        out.push_str("=\"");
        out.push_str(&html_escape(&value));
        out.push('"');
    }
    if external_href {
        out.push_str(" target=\"_blank\" rel=\"noopener noreferrer\"");
    }
    if tag.self_closing {
        out.push_str(" />");
    } else {
        out.push('>');
    }
}

/// Sanitize `mandoc -T html` output into a safe HTML fragment.
pub fn sanitize_man_html(raw: &str) -> String {
    let body = extract_html_body(raw);
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(body.len());
    let mut i = 0;
    while i < len {
        if bytes[i] != b'<' {
            let next = body[i..].find('<').map(|p| i + p).unwrap_or(len);
            out.push_str(&body[i..next]);
            i = next;
            continue;
        }
        if body[i..].starts_with("<!--") {
            if let Some(rel) = body[i + 4..].find("-->") {
                i = i + 4 + rel + 3;
            } else {
                break;
            }
            continue;
        }
        if i + 1 >= len {
            out.push('<');
            i += 1;
            continue;
        }
        let next_byte = bytes[i + 1];
        if next_byte == b'!' {
            if body[i..]
                .get(..9)
                .is_some_and(|s| s.eq_ignore_ascii_case("<![cdata["))
            {
                if let Some(rel) = body[i + 9..].find("]]>") {
                    i = i + 9 + rel + 3;
                } else {
                    break;
                }
            } else if let Some(rel) = body[i + 2..].find('>') {
                i = i + 2 + rel + 1;
            } else {
                break;
            }
            continue;
        }
        if next_byte == b'?' {
            if let Some(rel) = body[i + 2..].find('>') {
                i = i + 2 + rel + 1;
            } else {
                break;
            }
            continue;
        }
        if next_byte == b'/' {
            if let Some((name, end)) = parse_end_tag(body, i) {
                if is_allowed_tag(&name) {
                    out.push_str("</");
                    out.push_str(&name);
                    out.push('>');
                }
                i = end;
                continue;
            }
            out.push('<');
            i += 1;
            continue;
        }
        if next_byte.is_ascii_alphabetic() {
            let tag = parse_start_tag(body, i);
            if !tag.closed {
                break;
            }
            if is_dangerous_tag(&tag.name) {
                if is_void_dangerous_tag(&tag.name) {
                    i = tag.end;
                } else if let Some((_, after)) = find_close_tag(body, tag.end, &tag.name) {
                    i = after;
                } else if tag.self_closing {
                    i = tag.end;
                } else {
                    break;
                }
                continue;
            }
            if is_allowed_tag(&tag.name) {
                render_allowed_tag(&mut out, &tag);
            }
            i = tag.end;
            continue;
        }
        out.push('<');
        i += 1;
    }
    out
}

fn strip_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    let len = bytes.len();
    while i < len {
        if bytes[i] == b'<' {
            if let Some(rel) = input[i..].find('>') {
                i += rel + 1;
                continue;
            }
            break;
        }
        let next = input[i..].find('<').map(|p| i + p).unwrap_or(len);
        out.push_str(&input[i..next]);
        i = next;
    }
    out
}

/// Extract `h1` and `h2` headings that have an `id` attribute.
pub fn extract_sections(html: &str) -> Vec<Value> {
    let mut sections = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if i + 1 < len && bytes[i + 1] == b'/' {
            if let Some((_, end)) = parse_end_tag(html, i) {
                i = end;
            } else {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && bytes[i + 1].is_ascii_alphabetic() {
            let tag = parse_start_tag(html, i);
            if !tag.closed {
                break;
            }
            if tag.name == "h1" || tag.name == "h2" {
                let id = tag
                    .attrs
                    .iter()
                    .find(|(attr, _)| attr == "id")
                    .map(|(_, value)| value.trim().to_string());
                if let Some(id) = id {
                    if !id.is_empty() && !seen.contains(&id) {
                        if let Some((close_start, after)) = find_close_tag(html, tag.end, &tag.name)
                        {
                            let label = strip_tags(&html[tag.end..close_start]).trim().to_string();
                            seen.insert(id.clone());
                            sections.push(json!({ "id": id, "label": label }));
                            i = after;
                            continue;
                        }
                    }
                }
            }
            i = tag.end.max(i + 1);
            continue;
        }
        i += 1;
    }
    sections
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizer_removes_scripts_and_unsafe_markup() {
        let raw = concat!(
            "<!DOCTYPE html><html><head><title>x</title></head><body>",
            "<!-- comment -->",
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "<a href=\"javascript:alert(1)\">bad</a>",
            "<a href=\"https://example.org/doc\" onclick=\"x\">good</a>",
            "<h1 class=\"Sh\" id=\"NAME\">NAME</h1>",
            "<p style=\"color:red\">trunk is ...</p>",
            "</body></html>",
        );
        let clean = sanitize_man_html(raw);
        assert!(!clean.contains("<script"));
        assert!(!clean.contains("onerror"));
        assert!(!clean.contains("javascript:"));
        assert!(!clean.contains("onclick"));
        assert!(!clean.contains("style="));
        assert!(!clean.contains("comment"));
        assert!(clean.contains("<h1 class=\"Sh\" id=\"NAME\">NAME</h1>"));
        assert!(clean.contains(
            "<a href=\"https://example.org/doc\" target=\"_blank\" rel=\"noopener noreferrer\">good</a>"
        ));
        let sections = extract_sections(&clean);
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0]["id"], "NAME");
        assert_eq!(sections[0]["label"], "NAME");
    }
}
