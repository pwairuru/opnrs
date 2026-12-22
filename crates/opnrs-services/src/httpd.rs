//! HTTP server (`httpd(8)`) configuration model and renderer.

use crate::util::{escape_quoted, valid_dns_name, valid_ifname, valid_usable_ip};
use opnrs_core::validation::ValidationReport;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::IpAddr;

fn default_root() -> String {
    "/htdocs".to_string()
}

fn valid_web_root(root: &str) -> bool {
    if root.is_empty() || root.len() > 128 || !root.starts_with('/') {
        return false;
    }
    if root.len() > 1 && root.ends_with('/') {
        return false;
    }
    if root.split('/').any(|part| part == "..") {
        return false;
    }
    root.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'+'))
}

fn valid_listen_address(address: &str) -> bool {
    address == "*"
        || address
            .parse::<IpAddr>()
            .map(valid_usable_ip)
            .unwrap_or(false)
        || valid_ifname(address)
}

fn valid_location_path(path: &str) -> bool {
    if path.len() < 2 || path.len() > 128 || !path.starts_with('/') {
        return false;
    }
    path.bytes().all(|b| {
        (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'\'' | b'\\' | b';' | b'{' | b'}')
    })
}

fn valid_redirect(url: &str) -> bool {
    (url.starts_with("http://") || url.starts_with("https://"))
        && url.len() <= 512
        && url
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'\'' | b'\\' | b'{' | b'}'))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HttpdLocation {
    pub path: String,
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub redirect: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpdServer {
    pub name: String,
    pub listen_address: String,
    pub listen_port: u16,
    #[serde(default = "default_root")]
    pub root: String,
    /// Optional document written to `<root>/index.html` under `/var/www`.
    #[serde(default)]
    pub index_content: String,
    #[serde(default)]
    pub locations: Vec<HttpdLocation>,
}

impl Default for HttpdServer {
    fn default() -> Self {
        HttpdServer {
            name: String::new(),
            listen_address: "127.0.0.1".into(),
            listen_port: 80,
            root: default_root(),
            index_content: String::new(),
            locations: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HttpdConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub prefork: Option<u8>,
    #[serde(default)]
    pub servers: Vec<HttpdServer>,
}

impl HttpdConfig {
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::new();

        if let Some(prefork) = self.prefork {
            if prefork == 0 || prefork > 32 {
                report.error(
                    "prefork",
                    "invalid_prefork",
                    "prefork must be between 1 and 32",
                );
            }
        }
        if self.enabled && self.servers.is_empty() {
            report.error(
                "servers",
                "servers_required",
                "at least one HTTP server is required when httpd is enabled",
            );
        }
        if self.servers.len() > 64 {
            report.error(
                "servers",
                "too_many_servers",
                "at most 64 servers are supported",
            );
        }

        let mut names = HashSet::new();
        let mut endpoints = HashSet::new();
        let mut doc_roots = HashSet::new();
        let mut artifact_paths = HashSet::new();

        for (i, server) in self.servers.iter().enumerate() {
            let base = format!("servers[{i}]");
            if !valid_dns_name(&server.name) {
                report.error(
                    format!("{base}.name"),
                    "invalid_name",
                    format!("server name must be a DNS hostname: {:?}", server.name),
                );
            }
            if !names.insert(server.name.to_ascii_lowercase()) {
                report.error(
                    format!("{base}.name"),
                    "duplicate_name",
                    format!("duplicate server name: {:?}", server.name),
                );
            }
            if !valid_listen_address(&server.listen_address) {
                report.error(
                    format!("{base}.listen_address"),
                    "invalid_listen_address",
                    format!(
                        "listen address must be '*', a unicast IP address or an interface name: {:?}",
                        server.listen_address
                    ),
                );
            }
            if server.listen_port == 0 {
                report.error(
                    format!("{base}.listen_port"),
                    "invalid_port",
                    "listen port must not be 0",
                );
            }
            if !endpoints.insert((
                server.listen_address.to_ascii_lowercase(),
                server.listen_port,
            )) {
                report.error(
                    format!("{base}.listen_port"),
                    "duplicate_listener",
                    format!(
                        "duplicate HTTP listener {}:{}",
                        server.listen_address, server.listen_port
                    ),
                );
            }
            if !valid_web_root(&server.root) {
                report.error(
                    format!("{base}.root"),
                    "invalid_root",
                    format!(
                        "document root must be an absolute path without '..': {:?}",
                        server.root
                    ),
                );
            }
            if !doc_roots.insert(server.root.clone()) {
                report.error(
                    format!("{base}.root"),
                    "duplicate_root",
                    format!("duplicate document root: {:?}", server.root),
                );
            }
            if !server.index_content.is_empty() {
                if !valid_web_root(&server.root) || server.root == "/" {
                    report.error(
                        format!("{base}.index_content"),
                        "invalid_index_root",
                        "index_content requires a document root other than '/'",
                    );
                }
                if server.index_content.len() > 64 * 1024 {
                    report.error(
                        format!("{base}.index_content"),
                        "index_too_large",
                        "index_content must be at most 65536 bytes",
                    );
                }
                if server.index_content.contains('\0') {
                    report.error(
                        format!("{base}.index_content"),
                        "invalid_index_content",
                        "index_content must not contain NUL bytes",
                    );
                }
                if valid_web_root(&server.root) {
                    let path = format!("var/www{}/index.html", server.root.trim_end_matches('/'));
                    if !artifact_paths.insert(path) {
                        report.error(
                            format!("{base}.index_content"),
                            "duplicate_index_artifact",
                            "only one server may generate index.html for a document root",
                        );
                    }
                }
            }

            let mut paths = HashSet::new();
            for (j, loc) in server.locations.iter().enumerate() {
                let lbase = format!("{base}.locations[{j}]");
                if !valid_location_path(&loc.path) {
                    report.error(
                        format!("{lbase}.path"),
                        "invalid_path",
                        format!("invalid location path: {:?}", loc.path),
                    );
                }
                if !paths.insert(loc.path.clone()) {
                    report.error(
                        format!("{lbase}.path"),
                        "duplicate_path",
                        format!("duplicate location path: {:?}", loc.path),
                    );
                }
                if let Some(root) = &loc.root {
                    if !valid_web_root(root) {
                        report.error(
                            format!("{lbase}.root"),
                            "invalid_root",
                            format!("invalid location root: {:?}", root),
                        );
                    }
                }
                if let Some(url) = &loc.redirect {
                    if !valid_redirect(url) {
                        report.error(
                            format!("{lbase}.redirect"),
                            "invalid_redirect",
                            "redirect must be an http:// or https:// URL without spaces or quotes",
                        );
                    }
                }
                if loc.root.is_none() && loc.redirect.is_none() {
                    report.error(
                        lbase.to_string(),
                        "empty_location",
                        "location must configure root or redirect",
                    );
                }
                if loc.root.is_some() && loc.redirect.is_some() {
                    report.error(
                        lbase.to_string(),
                        "conflicting_location",
                        "location cannot configure both root and redirect",
                    );
                }
            }
        }

        crate::util::log_validation("httpd", &report);
        report
    }

    pub fn render(&self) -> String {
        render_httpd_conf(self)
    }

    pub fn render_httpd_conf(&self) -> String {
        render_httpd_conf(self)
    }
}

/// Render an OpenBSD `httpd.conf(5)` file.
pub fn render_httpd_conf(config: &HttpdConfig) -> String {
    let mut out = String::from("# Managed by opnrs - do not edit\n");
    if let Some(prefork) = config.prefork {
        let _ = writeln!(out, "prefork {prefork}");
        out.push('\n');
    }
    for (idx, server) in config.servers.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let _ = writeln!(out, "server \"{}\" {{", escape_quoted(&server.name));
        let _ = writeln!(
            out,
            "    listen on {} port {}",
            server.listen_address, server.listen_port
        );
        let _ = writeln!(out, "    root \"{}\"", escape_quoted(&server.root));
        for loc in &server.locations {
            let _ = writeln!(out, "    location \"{}\" {{", escape_quoted(&loc.path));
            if let Some(root) = &loc.root {
                let _ = writeln!(out, "        root \"{}\"", escape_quoted(root));
            }
            if let Some(url) = &loc.redirect {
                let _ = writeln!(out, "        block return 302 \"{}\"", escape_quoted(url));
            }
            out.push_str("    }\n");
        }
        out.push_str("}\n");
    }
    let generated_docs = config
        .servers
        .iter()
        .filter(|s| !s.index_content.is_empty())
        .count();
    tracing::debug!(
        artifact = "httpd.conf",
        servers = config.servers.len(),
        generated_docs = generated_docs,
        bytes = out.len(),
        "rendered httpd configuration"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_server_locations() {
        let cfg = HttpdConfig {
            enabled: true,
            prefork: Some(2),
            servers: vec![HttpdServer {
                name: "www.example.test".into(),
                listen_address: "127.0.0.1".into(),
                listen_port: 18084,
                root: "/opnrs".into(),
                index_content: "hello\n".into(),
                locations: vec![HttpdLocation {
                    path: "/old/*".into(),
                    root: None,
                    redirect: Some("https://example.test/new".into()),
                }],
            }],
        };
        assert!(cfg.validate().is_valid());
        let rendered = render_httpd_conf(&cfg);
        assert!(rendered.contains("prefork 2\n"));
        assert!(rendered.contains("server \"www.example.test\" {\n"));
        assert!(rendered.contains("    listen on 127.0.0.1 port 18084\n"));
        assert!(rendered.contains("        block return 302 \"https://example.test/new\"\n"));
    }
}
