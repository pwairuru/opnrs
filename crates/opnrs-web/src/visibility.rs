//! Firewall visibility and system diagnostics helpers.
//!
//! Builds strictly validated, shell-free command specs and parses the native
//! output of `pfctl`, `tcpdump`, `arp`, `ndp`, `vmstat`, `uptime`, `ps` and
//! `df`. All user-supplied values are validated before they reach a command
//! argument vector. File reads for the system log viewer are restricted to a
//! small whitelist below the deployment root.

use opnrs_core::exec::CommandSpec;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Maximum number of lines returned by log/state queries.
pub const MAX_LINES: usize = 2000;

/// Validate an OpenBSD interface name (short, alphanumeric plus `_` or `.`).
pub fn valid_ifname(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'.')
}

/// Validate a pf table name (starts with a letter, letters/digits/underscore).
pub fn valid_table_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Validate a pf state id (hexadecimal, up to 32 chars).
pub fn valid_state_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 32 && id.chars().all(|c| c.is_ascii_hexdigit())
}

/// Validate a pf table entry: an IP address or CIDR network, or a MAC address.
pub fn valid_table_entry(entry: &str) -> bool {
    if entry.parse::<IpAddr>().is_ok() {
        return true;
    }
    if entry.parse::<ipnet::IpNet>().is_ok() {
        return true;
    }
    // MAC address (xx:xx:xx:xx:xx:xx)
    let parts: Vec<&str> = entry.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Validate a tcpdump BPF filter string and split it into argument tokens.
///
/// Only a conservative token alphabet is accepted and no token may start with
/// `-`, so a filter can never smuggle tcpdump options or shell syntax.
pub fn split_bpf_filter(filter: &str) -> Result<Vec<String>, String> {
    if filter.chars().any(|c| c.is_whitespace() && c != ' ') {
        return Err("filter must not contain tabs or newlines".into());
    }
    let mut out = Vec::new();
    for token in filter.split_whitespace() {
        if token.is_empty() {
            continue;
        }
        if token.len() > 64 {
            return Err("filter token is too long".into());
        }
        if token.starts_with('-') {
            return Err("filter tokens must not start with '-'".into());
        }
        if !token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '_' | '-'))
        {
            return Err(format!("invalid character in filter token `{token}`"));
        }
        out.push(token.to_string());
        if out.len() > 16 {
            return Err("filter has too many tokens".into());
        }
    }
    Ok(out)
}

/// `pfctl -s state` command.
pub fn pf_states_spec() -> CommandSpec {
    CommandSpec::new("pfctl").args(["-s", "state"])
}

/// `pfctl -k id -k <id>` kill command.
pub fn pf_kill_state_id_spec(id: &str) -> Result<CommandSpec, String> {
    if !valid_state_id(id) {
        return Err("invalid state id".into());
    }
    Ok(CommandSpec::new("pfctl").args(["-k", "id", "-k", id]))
}

/// `pfctl -k <address>` kill-all-states-from-host command.
pub fn pf_kill_state_address_spec(address: &str) -> Result<CommandSpec, String> {
    let ip: IpAddr = address
        .trim()
        .parse()
        .map_err(|_| "invalid IP address".to_string())?;
    Ok(CommandSpec::new("pfctl").args(["-k", &ip.to_string()]))
}

/// `pfctl -s Tables` command.
pub fn pf_tables_spec() -> CommandSpec {
    CommandSpec::new("pfctl").args(["-s", "Tables"])
}

/// `pfctl -t <name> -T show` command.
pub fn pf_table_show_spec(name: &str) -> Result<CommandSpec, String> {
    if !valid_table_name(name) {
        return Err("invalid table name".into());
    }
    Ok(CommandSpec::new("pfctl").args(["-t", name, "-T", "show"]))
}

/// `pfctl -t <name> -T flush` command.
pub fn pf_table_flush_spec(name: &str) -> Result<CommandSpec, String> {
    if !valid_table_name(name) {
        return Err("invalid table name".into());
    }
    Ok(CommandSpec::new("pfctl").args(["-t", name, "-T", "flush"]))
}

/// `pfctl -t <name> -T add|delete <entry>` command.
pub fn pf_table_modify_spec(action: &str, name: &str, entry: &str) -> Result<CommandSpec, String> {
    if !valid_table_name(name) {
        return Err("invalid table name".into());
    }
    if !valid_table_entry(entry) {
        return Err("invalid table entry (expected IP, CIDR or MAC address)".into());
    }
    if action != "add" && action != "delete" {
        return Err("invalid table action".into());
    }
    Ok(CommandSpec::new("pfctl").args(["-t", name, "-T", action, entry]))
}

/// `tcpdump -n -e -tttt -r <pflog> -c <limit>` command.
pub fn pflog_read_spec(root: &Path, limit: usize) -> CommandSpec {
    let limit = limit.clamp(1, MAX_LINES);
    let file = root.join("var/log/pflog");
    CommandSpec::new("tcpdump")
        .args([
            "-n",
            "-e",
            "-tttt",
            "-r",
            &file.to_string_lossy(),
            "-c",
            &limit.to_string(),
        ])
        .timeout(20)
}

/// Build a validated `tcpdump` packet capture command.
pub fn packet_capture_spec(
    interface: &str,
    count: u16,
    snaplen: Option<u16>,
    filter: &str,
) -> Result<CommandSpec, String> {
    if !valid_ifname(interface) {
        return Err("invalid interface name".into());
    }
    if count == 0 || count > 500 {
        return Err("count must be between 1 and 500".into());
    }
    let mut args = vec![
        "-n".to_string(),
        "-i".to_string(),
        interface.to_string(),
        "-c".to_string(),
        count.to_string(),
    ];
    if let Some(snap) = snaplen {
        if !(68..=65_535).contains(&snap) {
            return Err("snaplen must be between 68 and 262144".into());
        }
        args.push("-s".to_string());
        args.push(snap.to_string());
    }
    args.extend(split_bpf_filter(filter)?);
    // Bound capture wall-clock time inside the executor so the child and any
    // helper processes are killed even when the request future is dropped.
    Ok(CommandSpec::new("tcpdump").args(args).timeout(20))
}

/// `arp -an` command.
pub fn arp_spec() -> CommandSpec {
    CommandSpec::new("arp").args(["-an"])
}

/// `ndp -an` command.
pub fn ndp_spec() -> CommandSpec {
    CommandSpec::new("ndp").args(["-an"])
}

/// `vmstat` command.
pub fn vmstat_spec() -> CommandSpec {
    CommandSpec::new("vmstat")
}

/// `uptime` command.
pub fn uptime_spec() -> CommandSpec {
    CommandSpec::new("uptime")
}

/// `ps -axo pid,user,stat,time,command` command.
pub fn ps_spec() -> CommandSpec {
    CommandSpec::new("ps").args(["-axo", "pid,user,stat,time,command"])
}

/// Redact secret-bearing command-line arguments from `ps` output before it is
/// shown to viewers. Flags whose names mention passwords, secrets, tokens,
/// keys or credentials have their following value (or `=value` suffix)
/// replaced. Quoted values with spaces and additional bare value tokens after
/// a sensitive flag are redacted until the next option.
pub fn sanitize_ps_output(output: &str) -> String {
    fn flag_is_sensitive(flag: &str) -> bool {
        let normalized = flag.trim_start_matches('-').to_ascii_lowercase();
        const MARKERS: [&str; 14] = [
            "password",
            "passwd",
            "secret",
            "token",
            "apikey",
            "privatekey",
            "sshkey",
            "credential",
            "_key",
            "-key",
            "_pass",
            "-pass",
            "_pwd",
            "-pwd",
        ];
        MARKERS.iter().any(|marker| normalized.contains(marker))
            || matches!(normalized.as_str(), "pass" | "key" | "pwd")
    }

    fn tokenize(line: &str) -> Vec<String> {
        let mut tokens = Vec::new();
        let mut current = String::new();
        let mut quote: Option<char> = None;
        let mut escaped = false;
        for ch in line.chars() {
            if escaped {
                current.push(ch);
                escaped = false;
                continue;
            }
            if ch == '\\' && quote.is_some() {
                current.push(ch);
                escaped = true;
                continue;
            }
            if let Some(active) = quote {
                current.push(ch);
                if ch == active {
                    quote = None;
                }
                continue;
            }
            if ch == '"' || ch == '\'' {
                quote = Some(ch);
                current.push(ch);
                continue;
            }
            if ch.is_whitespace() {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            } else {
                current.push(ch);
            }
        }
        if !current.is_empty() {
            tokens.push(current);
        }
        tokens
    }

    let mut lines = Vec::new();
    for line in output.lines() {
        let tokens = tokenize(line);
        let mut rendered: Vec<String> = Vec::with_capacity(tokens.len());
        let mut redact_next_value = false;
        let mut redact_until_flag = false;
        for token in tokens {
            if redact_next_value {
                rendered.push("[redacted]".to_string());
                redact_next_value = false;
                redact_until_flag = true;
                continue;
            }
            if redact_until_flag {
                if token.starts_with('-') {
                    redact_until_flag = false;
                } else {
                    rendered.push("[redacted]".to_string());
                    continue;
                }
            }
            if let Some((flag, _value)) = token.split_once('=') {
                if flag.starts_with('-') && flag_is_sensitive(flag) {
                    rendered.push(format!("{flag}=[redacted]"));
                    continue;
                }
            }
            if token.starts_with('-') && flag_is_sensitive(&token) {
                rendered.push(token);
                redact_next_value = true;
            } else {
                rendered.push(token);
            }
        }
        lines.push(rendered.join(" "));
    }
    lines.join("\n")
}

/// `df -h` command.
pub fn df_spec() -> CommandSpec {
    CommandSpec::new("df").args(["-h"])
}

/// Split `ifconfig` output into (interface name, full interface block).
pub fn parse_ifconfig_blocks(text: &str) -> Vec<(String, String)> {
    let mut blocks: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) {
            if let Some((name, _)) = line.split_once(':') {
                if !name.is_empty() && !name.contains(' ') {
                    blocks.push((name.to_string(), line.to_string()));
                    continue;
                }
            }
        }
        if let Some((_, body)) = blocks.last_mut() {
            body.push('\n');
            body.push_str(line);
        }
    }
    blocks
}

/// Parse `pfctl -s Tables` output into names.
pub fn parse_table_names(output: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in output.lines() {
        let name = line
            .trim()
            .trim_start_matches("table <")
            .trim_end_matches('>');
        if valid_table_name(name) && !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    }
    out
}

/// Parse `pfctl -s state` output into non-empty entries.
pub fn parse_state_entries(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(MAX_LINES)
        .map(ToString::to_string)
        .collect()
}

/// Parse `pfctl -t NAME -T show` output into entries.
pub fn parse_table_entries(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(MAX_LINES)
        .map(ToString::to_string)
        .collect()
}

/// One structured firewall log entry parsed from tcpdump pflog output.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PflogEntry {
    pub raw: String,
    pub timestamp: Option<String>,
    pub rule: Option<String>,
    pub action: Option<String>,
    pub direction: Option<String>,
    pub interface: Option<String>,
}

/// Parse tcpdump text output read from `/var/log/pflog`.
pub fn parse_pflog(output: &str) -> Vec<PflogEntry> {
    let mut out = Vec::new();
    for line in output.lines() {
        let raw = line.trim();
        if raw.is_empty() || raw.starts_with("tcpdump:") || raw.starts_with("reading from") {
            continue;
        }
        let tokens: Vec<&str> = raw.split_whitespace().collect();
        let mut entry = PflogEntry {
            raw: raw.to_string(),
            timestamp: None,
            rule: None,
            action: None,
            direction: None,
            interface: None,
        };
        if let Some(first) = tokens.first() {
            if first.chars().next().is_some_and(|c| c.is_ascii_digit()) && first.contains('.') {
                entry.timestamp = Some((*first).to_string());
            }
        }
        for (i, tok) in tokens.iter().enumerate() {
            if *tok == "rule" && entry.rule.is_none() {
                entry.rule = tokens.get(i + 1).map(|s| s.to_string());
            }
            if matches!(*tok, "pass" | "block" | "match") && entry.action.is_none() {
                // Only treat it as action when it follows a rule token or slash marker.
                if entry.rule.is_some() {
                    entry.action = Some((*tok).to_string());
                }
            }
            if entry.action.is_some() && matches!(*tok, "in" | "out") && entry.direction.is_none() {
                entry.direction = Some((*tok).to_string());
            }
            if *tok == "on" && entry.interface.is_none() {
                entry.interface = tokens
                    .get(i + 1)
                    .map(|s| s.trim_end_matches(':').to_string());
            }
        }
        out.push(entry);
        if out.len() >= MAX_LINES {
            break;
        }
    }
    out
}

/// One neighbor table row from `arp -an` or `ndp -an`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NeighborEntry {
    pub address: String,
    pub link_layer: String,
    pub interface: String,
    pub expire: String,
    pub flags: String,
}

/// Parse `arp -an` / `ndp -an` output.
pub fn parse_neighbors(output: &str) -> Vec<NeighborEntry> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Host") || trimmed.starts_with("Neighbor") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        out.push(NeighborEntry {
            address: cols[0].to_string(),
            link_layer: cols[1].to_string(),
            interface: cols[2].to_string(),
            expire: cols.get(3).copied().unwrap_or("").to_string(),
            flags: cols.get(4..).map(|c| c.join(" ")).unwrap_or_default(),
        });
        if out.len() >= MAX_LINES {
            break;
        }
    }
    out
}

/// Allowed system log files for the log viewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSource {
    Messages,
    Authlog,
    Daemon,
    Opnrsd,
}

impl LogSource {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "" | "messages" => Some(LogSource::Messages),
            "authlog" => Some(LogSource::Authlog),
            "daemon" => Some(LogSource::Daemon),
            "opnrsd" => Some(LogSource::Opnrsd),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            LogSource::Messages => "messages",
            LogSource::Authlog => "authlog",
            LogSource::Daemon => "daemon",
            LogSource::Opnrsd => "opnrsd",
        }
    }

    pub fn relative_path(self) -> &'static str {
        match self {
            LogSource::Messages => "var/log/messages",
            LogSource::Authlog => "var/log/authlog",
            LogSource::Daemon => "var/log/daemon",
            LogSource::Opnrsd => "var/log/opnrs/opnrsd.log",
        }
    }
}

/// Result of a whitelisted system log file read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LogTail {
    pub source: String,
    pub path: String,
    pub exists: bool,
    pub lines: Vec<String>,
    pub total_lines: usize,
}

/// Maximum bytes read when tailing a log file. Larger logs only read the last
/// window instead of loading the entire file into memory.
const MAX_LOG_TAIL_BYTES: u64 = 1024 * 1024;

/// Read the tail of a whitelisted system log below `root`. Only a bounded byte
/// window at the end of the file is loaded; total line count is computed by
/// streaming without allocating the whole file.
pub fn read_log_tail(root: &Path, source: LogSource, limit: usize) -> LogTail {
    let limit = limit.clamp(1, MAX_LINES);
    let path: PathBuf = root.join(source.relative_path());
    let path_str = path.to_string_lossy().into_owned();
    let Ok(mut file) = std::fs::File::open(&path) else {
        return LogTail {
            source: source.as_str().to_string(),
            path: path_str,
            exists: false,
            lines: Vec::new(),
            total_lines: 0,
        };
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let window = len.min(MAX_LOG_TAIL_BYTES);
    let start = len.saturating_sub(window);
    let prev_is_newline = if start > 0 {
        let mut prev = [0u8; 1];
        std::fs::File::open(&path)
            .ok()
            .and_then(|mut f| {
                f.seek(SeekFrom::Start(start - 1)).ok()?;
                f.read_exact(&mut prev).ok()?;
                Some(prev[0] == b'\n')
            })
            .unwrap_or(false)
    } else {
        true
    };
    let _ = file.seek(SeekFrom::Start(start));
    let mut buf = Vec::with_capacity(window as usize);
    let _ = file.by_ref().take(window).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let mut all: Vec<&str> = text.lines().collect();
    if start > 0 && !all.is_empty() && !prev_is_newline {
        // The window began in the middle of a line; drop the partial line.
        all.remove(0);
    }
    let tail: Vec<String> = all
        .iter()
        .skip(all.len().saturating_sub(limit))
        .map(|l| l.to_string())
        .collect();
    let total = std::fs::File::open(&path)
        .map(|f| BufReader::new(f).lines().map_while(Result::ok).count())
        .unwrap_or(tail.len());
    LogTail {
        source: source.as_str().to_string(),
        path: path_str,
        exists: true,
        lines: tail,
        total_lines: total,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_names_and_entries() {
        assert!(valid_ifname("em0"));
        assert!(valid_ifname("vlan10"));
        assert!(valid_ifname("wg0"));
        for bad in ["", "-em0", "em 0", "em0;id", "averylonginterfacename"] {
            assert!(!valid_ifname(bad), "{bad}");
        }
        assert!(valid_table_name("LAN_NET"));
        assert!(!valid_table_name("1bad"));
        assert!(!valid_table_name("bad-name"));
        assert!(valid_state_id("4823e84500000018"));
        assert!(!valid_state_id("xyz"));
        assert!(valid_table_entry("192.168.1.5"));
        assert!(valid_table_entry("10.0.0.0/8"));
        assert!(valid_table_entry("2001:db8::1"));
        assert!(valid_table_entry("aa:bb:cc:dd:ee:ff"));
        assert!(!valid_table_entry("192.168.1.5;rm -rf /"));
        assert!(!valid_table_entry("-f"));
    }

    #[test]
    fn bpf_filter_rejects_option_injection() {
        assert_eq!(
            split_bpf_filter("tcp port 80 and host 192.168.1.5").unwrap(),
            vec!["tcp", "port", "80", "and", "host", "192.168.1.5"]
        );
        for bad in ["-w /tmp/x", "tcp;id", "$(id)", "tcp && ls", "a\tb"] {
            assert!(split_bpf_filter(bad).is_err(), "{bad}");
        }
        assert!(split_bpf_filter("").unwrap().is_empty());
    }

    #[test]
    fn capture_and_pf_commands_are_validated() {
        let spec = packet_capture_spec("em0", 5, Some(128), "tcp port 443").unwrap();
        assert_eq!(spec.program, "tcpdump");
        assert_eq!(
            spec.args,
            vec!["-n", "-i", "em0", "-c", "5", "-s", "128", "tcp", "port", "443"]
        );
        assert!(packet_capture_spec("-bad", 5, None, "").is_err());
        assert!(packet_capture_spec("em0", 0, None, "").is_err());
        assert!(packet_capture_spec("em0", 5, Some(10), "").is_err());
        assert_eq!(
            pf_kill_state_id_spec("4823e84500000018").unwrap().args,
            vec!["-k", "id", "-k", "4823e84500000018"]
        );
        assert_eq!(
            pf_table_modify_spec("add", "LAN", "192.168.1.9")
                .unwrap()
                .args,
            vec!["-t", "LAN", "-T", "add", "192.168.1.9"]
        );
        assert_eq!(
            pf_table_flush_spec("LAN").unwrap().args,
            vec!["-t", "LAN", "-T", "flush"]
        );
        assert!(pf_table_flush_spec("bad-name").is_err());
        assert!(pf_table_modify_spec("flush", "LAN", "1.2.3.4").is_err());
        assert!(pf_table_modify_spec("add", "bad-name", "1.2.3.4").is_err());
    }

    #[test]
    fn parses_pflog_states_tables_neighbors() {
        let log = "tcpdump: WARNING: snaplen raised\n1797418848.208069 rule 1.opnrs-filter.0/(match) pass in on em0: 1.2.3.4.5 > 6.7.8.9.22: S\n117.674014 rule 2.opnrs-filter.0/(match) block out on em1: 10.0.0.1.1 > 8.8.8.8.53: U\n";
        let entries = parse_pflog(log);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].timestamp.as_deref(), Some("1797418848.208069"));
        assert_eq!(entries[0].rule.as_deref(), Some("1.opnrs-filter.0/(match)"));
        assert_eq!(entries[0].action.as_deref(), Some("pass"));
        assert_eq!(entries[0].direction.as_deref(), Some("in"));
        assert_eq!(entries[0].interface.as_deref(), Some("em0"));
        assert_eq!(entries[1].action.as_deref(), Some("block"));
        assert_eq!(entries[1].interface.as_deref(), Some("em1"));

        assert_eq!(
            parse_table_names("LAN_NET\nBAD-NAME\nWAN_IP\n"),
            vec!["LAN_NET", "WAN_IP"]
        );
        assert_eq!(
            parse_state_entries("all tcp 1.2.3.4:1 -> 5.6.7.8:2 ESTABLISHED\n\n"),
            vec!["all tcp 1.2.3.4:1 -> 5.6.7.8:2 ESTABLISHED"]
        );
        assert_eq!(
            parse_table_entries("192.168.1.1\n10.0.0.0/8\n"),
            vec!["192.168.1.1", "10.0.0.0/8"]
        );

        let arp =
            "Host Ethernet Address Netif Expire Flags\n192.168.1.1 aa:bb:cc:dd:ee:ff em0 5m l\n";
        let rows = parse_neighbors(arp);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].address, "192.168.1.1");
        assert_eq!(rows[0].interface, "em0");
        let ndp = "Neighbor Linklayer Address Netif Expire S Flags\nfe80::1%em0 08:00:27:aa:bb:01 em0 permanent R\n";
        let rows = parse_neighbors(ndp);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].link_layer, "08:00:27:aa:bb:01");
    }

    #[test]
    fn sanitize_ps_output_redacts_secret_flags_quotes_and_bare_values() {
        let raw = concat!(
            "root 1 0 0:00 opnrsd --admin-password \"two words\" --listen 443\n",
            "root 2 0 0:00 daemon --passwd=abcval --pwd tokval --db-pass secval ",
            "--credential credval --privatekey keyval --mode safe\n"
        );
        let sanitized = sanitize_ps_output(raw);
        for secret in [
            "two words",
            "abcval",
            "tokval",
            "secval",
            "credval",
            "keyval",
        ] {
            assert!(!sanitized.contains(secret), "leaked {secret}: {sanitized}");
        }
        assert!(
            !sanitized.contains("--privatekey key"),
            "leaked private key: {sanitized}"
        );
        assert!(sanitized.contains("--listen 443"), "{sanitized}");
        assert!(sanitized.contains("--mode safe"), "{sanitized}");
        assert!(sanitized.contains("--passwd=[redacted]"), "{sanitized}");
    }

    #[test]
    fn reads_whitelisted_log_tail() {
        let dir = tempfile::tempdir().unwrap();
        let log_dir = dir.path().join("var/log/opnrs");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(log_dir.join("opnrsd.log"), "a\nb\nc\nd\n").unwrap();
        let tail = read_log_tail(dir.path(), LogSource::Opnrsd, 2);
        assert!(tail.exists);
        assert_eq!(tail.total_lines, 4);
        assert_eq!(tail.lines, vec!["c", "d"]);
        let missing = read_log_tail(dir.path(), LogSource::Messages, 10);
        assert!(!missing.exists);
        assert!(missing.lines.is_empty());
    }

    #[test]
    fn reads_log_tail_from_large_file_with_bounded_window() {
        let dir = tempfile::tempdir().unwrap();
        let log_dir = dir.path().join("var/log");
        std::fs::create_dir_all(&log_dir).unwrap();
        let path = log_dir.join("messages");
        // Write more than the window size without loading it all in memory.
        let mut file = std::fs::File::create(&path).unwrap();
        use std::io::Write;
        for i in 0..120_000 {
            writeln!(file, "line-{i:06}-{}", "x".repeat(6)).unwrap();
        }
        drop(file);
        assert!(std::fs::metadata(&path).unwrap().len() > MAX_LOG_TAIL_BYTES);
        let tail = read_log_tail(dir.path(), LogSource::Messages, 2);
        assert!(tail.exists);
        assert_eq!(tail.total_lines, 120_000);
        assert_eq!(tail.lines.len(), 2);
        assert_eq!(tail.lines[1], format!("line-{:06}-xxxxxx", 119_999));
        assert_eq!(tail.lines[0], format!("line-{:06}-xxxxxx", 119_998));
    }
}
