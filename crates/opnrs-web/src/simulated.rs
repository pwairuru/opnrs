//! Deterministic command executor used for local demos, UI/Playwright tests
//! and `opnrsd --simulate`. It never executes a real process and must never be
//! used on a production firewall.

use opnrs_core::exec::{CommandExecutor, CommandOutput, CommandSpec};
use opnrs_core::Result;
use std::sync::atomic::{AtomicU64, Ordering};

/// Returns realistic OpenBSD status output and succeeds for every config
/// test / reload command. Traffic counters and pf state counts advance on each
/// call so dashboard charts show live-looking data.
#[derive(Debug, Default)]
pub struct SimulatedExecutor {
    tick: AtomicU64,
}

impl SimulatedExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    fn next_tick(&self) -> u64 {
        self.tick.fetch_add(1, Ordering::SeqCst) + 1
    }
}

impl CommandExecutor for SimulatedExecutor {
    fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput> {
        spec.validate()?;
        let program = spec.program.as_str();
        let args: Vec<&str> = spec.args.iter().map(String::as_str).collect();
        let out = match (program, args.as_slice()) {
            ("uname", _) => CommandOutput::ok("OpenBSD 8.0\n"),
            ("ifconfig", _) => CommandOutput::ok(IFCONFIG),
            ("route", a) if a.contains(&"-inet6") => CommandOutput::ok(ROUTES6),
            ("route", a) if a.contains(&"-inet") => CommandOutput::ok(ROUTES4),
            ("rcctl", a) if a.first() == Some(&"ls") => CommandOutput::ok("pf\nsshd\nntpd\nunbound\n"),
            ("pfctl", a) if a.first() == Some(&"-s") && a.get(1) == Some(&"Tables") => {
                CommandOutput::ok("LAN_NET\nWAN_IP\n")
            }
            ("pfctl", a) if a.first() == Some(&"-s") && a.get(1) == Some(&"state") => {
                CommandOutput::ok("all tcp 192.168.1.10:52344 -> 93.184.216.34:443       ESTABLISHED:ESTABLISHED\nall udp 192.168.1.10:51820 -> 203.0.113.50:51820       MULTIPLE:MULTIPLE\nall icmp 192.168.1.10:1234 -> 1.1.1.1:1234             SINGLE:NO_TRAFFIC\n")
            }
            ("pfctl", a) if a.first() == Some(&"-t") => {
                if a.contains(&"-T") && a.get(3) == Some(&"show") {
                    let table = a.get(1).copied().unwrap_or("");
                    if table == "LAN_NET" {
                        CommandOutput::ok("192.168.1.0/24\n192.168.1.10\n")
                    } else if table == "WAN_IP" {
                        CommandOutput::ok("203.0.113.2\n")
                    } else {
                        CommandOutput::ok("")
                    }
                } else {
                    // add/delete/flush succeed without side effects in simulation.
                    CommandOutput::ok("")
                }
            }
            ("pfctl", a) if a.first() == Some(&"-k") => CommandOutput::ok(""),
            ("pfctl", a) if a.first() == Some(&"-s") => {
                let entries = 118 + (self.next_tick() * 7) % 41;
                CommandOutput::ok(format!(
                    "Status: Enabled for 3 days 04:05:06           Debug: Urgent\n\nState Table                          Total             Rate\n  current entries                    {entries:>5}\n  searches                           91234          12.4/s\n  inserts                             1024            0.0/s\n  removals                            1000            0.0/s\nCounters\n  state-limit                            0            0.0/s\n  src-limit                              0            0.0/s\n  synproxy                               0            0.0/s\n"
                ))
            }
            ("tcpdump", a) if a.contains(&"-r") => CommandOutput::ok(
                "1797418848.208069 rule 1.opnrs-filter.0/(match) pass in on em0: 192.168.1.10.52344 > 93.184.216.34.443: S\n1797418849.119001 rule 2.opnrs-filter.0/(match) block in on em1: 198.51.100.7.40000 > 203.0.113.2.23: S\n",
            ),
            ("tcpdump", _) => CommandOutput::ok(
                "12:00:00.000001 IP 192.168.1.10.52344 > 93.184.216.34.443: Flags [S], seq 1\n12:00:00.000200 IP 93.184.216.34.443 > 192.168.1.10.52344: Flags [S.], seq 2 ack 1\n",
            ),
            ("arp", _) => CommandOutput::ok("Host                                 Ethernet Address    Netif Expire    Flags\n192.168.1.1                          aa:bb:cc:dd:ee:01     em0 5m        \n192.168.1.10                         aa:bb:cc:dd:ee:10     em0 12m       \n"),
            ("ndp", _) => CommandOutput::ok("Neighbor                                Linklayer Address   Netif Expire    S Flags\nfe80::1%em0                             08:00:27:aa:bb:01     em0 permanent R l\n"),
            ("uptime", _) => CommandOutput::ok("11:10PM  up 3 days,  4:05, 1 user, load averages: 0.12, 0.18, 0.21\n"),
            ("vmstat", _) => CommandOutput::ok(" procs    memory       page                    disks    traps          cpu\n r   s   avm     fre  flt  re  pi  po  fr  sr wd0 cd0  int   sys   cs us sy id\n 0  12   120M    512M  100   0   0   0   0   0  10   0   50  1000  500  5 10 85\n"),
            ("ps", _) => CommandOutput::ok("  PID USER     STAT        TIME COMMAND\n    1 root     I        0:00.36 /sbin/init\n1000 root     S        0:00.10 /usr/local/sbin/opnrsd serve\n"),
            ("df", _) => CommandOutput::ok("Filesystem     Size    Used   Avail Capacity  Mounted on\n/dev/wd0a      986M    246M    690M    27%    /\n"),
            ("netstat", _) => {
                let n = self.next_tick();
                // Small non-linear jitter keeps simulated rates from being a flat line.
                let jitter = |phase: u64, step: u64| {
                    let m = n + phase;
                    ((m * m) % 7) * step
                };
                let em0_in = 10_000_000 + n * 420_000 + jitter(1, 45_000);
                let em0_out = 4_000_000 + n * 180_000 + jitter(2, 30_000);
                let em1_in = 8_000_000 + n * 900_000 + jitter(3, 80_000);
                let em1_out = 12_000_000 + n * 520_000 + jitter(4, 50_000);
                let wg0_in = 500_000 + n * 65_000 + jitter(5, 10_000);
                let wg0_out = 300_000 + n * 40_000 + jitter(6, 8_000);
                CommandOutput::ok(format!(
                    "Name    Mtu   Network     Address               Ibytes     Obytes\n\
lo0     32768 <Link>                                 0          0\n\
em0     1500  <Link>      08:00:27:aa:bb:01  {em0_in:>10} {em0_out:>10}\n\
em0     1500  192.168.1   192.168.1.1        {em0_in:>10} {em0_out:>10}\n\
em1     1500  <Link>      08:00:27:aa:bb:02  {em1_in:>10} {em1_out:>10}\n\
em1     1500  203.0.113   203.0.113.2        {em1_in:>10} {em1_out:>10}\n\
wg0     1420  <Link>      wg0               {wg0_in:>10} {wg0_out:>10}\n"
                ))
            }
            ("ping", _) => {
                let target = args.last().copied().unwrap_or("192.168.1.1");
                CommandOutput::ok(format!(
                    "PING {target} ({target}): 56 data bytes\n64 bytes from {target}: icmp_seq=0 ttl=64 time=0.412 ms\n64 bytes from {target}: icmp_seq=1 ttl=64 time=0.388 ms\n\n--- {target} ping statistics ---\n2 packets transmitted, 2 packets received, 0.0% packet loss\nround-trip min/avg/max = 0.388/0.400/0.412 ms\n"
                ))
            }
            ("traceroute", _) => {
                let target = args.last().copied().unwrap_or("example.com");
                CommandOutput::ok(format!(
                    "traceroute to {target} (93.184.216.34), 16 hops max, 40 byte packets\n 1  192.168.1.254  1.204 ms  1.118 ms  1.033 ms\n 2  203.0.113.1  4.912 ms  4.780 ms  4.655 ms\n 3  93.184.216.34  12.441 ms  12.310 ms  12.220 ms\n"
                ))
            }
            ("dig", _) => {
                let name = args.get(args.len().saturating_sub(2)).copied().unwrap_or("example.com");
                if name == "example.com" {
                    CommandOutput::ok("93.184.216.34\n2606:2800:220:1:248:1893:25c8:1946\n")
                } else {
                    CommandOutput::ok("192.0.2.10\n")
                }
            }
            // Config tests and reload commands succeed without side effects.
            _ => CommandOutput::ok(""),
        };
        Ok(out)
    }
}

const IFCONFIG: &str = "lo0: flags=2008049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 32768\n\tindex 1 priority 0 llprio 3\n\tgroups: lo\n\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\n\
em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tlladdr 08:00:27:aa:bb:01\n\tdescription: LAN\n\tindex 2 priority 0 llprio 3\n\tmedia: Ethernet autoselect (1000baseT full-duplex)\n\tstatus: active\n\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255\n\tinet6 fe80::a00:27ff:feaa:bb01%em0 prefixlen 64 scopeid 0x2\n\
em1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tlladdr 08:00:27:aa:bb:02\n\tdescription: WAN\n\tindex 3 priority 0 llprio 3\n\tmedia: Ethernet autoselect (1000baseT full-duplex)\n\tstatus: active\n\tinet 203.0.113.2 netmask 0xffffff00 broadcast 203.0.113.255\n\tinet6 2001:db8:100::2 prefixlen 64\n\
wg0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420\n\tindex 5 priority 0 llprio 3\n\tdescription: WireGuard road warrior\n\tstatus: active\n\tinet 10.200.0.1 netmask 0xffffff00\n";

const ROUTES4: &str = "Routing tables\n\nInternet:\nDestination        Gateway            Flags   Refs      Use   Mtu  Prio Iface\ndefault            203.0.113.1        UGS        5    91245      -     8 em1\n127.0.0.1          127.0.0.1          UHl        0        0  32768     1 lo0\n192.168.1.0/24     link#2             UC         2    15231      -     4 em0\n192.168.1.1        08:00:27:aa:bb:01  UHLc       1       12      -     3 em0\n203.0.113.0/24     link#3             UC         1    15231      -     4 em1\n203.0.113.2        08:00:27:aa:bb:02  UHLc       1       21      -     3 em1\n10.200.0.0/24      link#5             UC         1     1221      -     5 wg0\n10.200.0.2         08:00:27:cc:dd:01  UHLc       1     1221      -     4 wg0\n";

const ROUTES6: &str = "Routing tables\n\nInternet6:\nDestination                       Gateway                       Flags   Refs      Use   Mtu  Prio Iface\n::/0                              2001:db8:100::1               UGS        2       12      -     8 em1\n::1                               ::1                           UHl        0        0  32768     1 lo0\n2001:db8:100::/64                 link#3                        UC         1        0      -     4 em1\n";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outputs_cover_status_commands() {
        let exec = SimulatedExecutor::new();
        let out = exec.execute(&CommandSpec::new("uname").arg("-sr")).unwrap();
        assert_eq!(out.stdout.trim(), "OpenBSD 8.0");
        let out = exec
            .execute(&CommandSpec::new("ifconfig").arg("-a"))
            .unwrap();
        let ifaces = opnrs_net::parse_ifconfig(&out.stdout);
        assert_eq!(ifaces.len(), 4);
        assert_eq!(ifaces[1].name, "em0");
        assert_eq!(ifaces[1].status.as_deref(), Some("active"));
        let out = exec
            .execute(&CommandSpec::new("netstat").args(["-i", "-b", "-n"]))
            .unwrap();
        let first = crate::status::parse_netstat_bytes(&out.stdout);
        assert_eq!(first.len(), 4);
        assert_eq!(first[1].name, "em0");
        let n1 = first[1].in_bytes;
        let out2 = exec
            .execute(&CommandSpec::new("netstat").args(["-i", "-b", "-n"]))
            .unwrap();
        let second = crate::status::parse_netstat_bytes(&out2.stdout);
        assert!(second[1].in_bytes > n1, "traffic counters must advance");
        let out = exec
            .execute(&CommandSpec::new("route").args(["-n", "show", "-inet"]))
            .unwrap();
        assert_eq!(opnrs_net::parse_routes(&out.stdout).len(), 8);
        let out = exec
            .execute(&CommandSpec::new("route").args(["-n", "show", "-inet6"]))
            .unwrap();
        assert_eq!(opnrs_net::parse_routes(&out.stdout).len(), 3);
        let out = exec
            .execute(&CommandSpec::new("pfctl").args(["-s", "info"]))
            .unwrap();
        let info = crate::status::parse_pf_info(&out.stdout);
        assert!(info.enabled.unwrap());
        assert!(info.current_entries.is_some());
        assert_eq!(info.state_limit, Some(0));
        assert_eq!(info.src_limit, Some(0));
        assert_eq!(info.synproxy, Some(0));
        let flush = exec
            .execute(&CommandSpec::new("pfctl").args(["-t", "LAN_NET", "-T", "flush"]))
            .unwrap();
        assert!(flush.success());
    }

    #[test]
    fn validators_and_reloads_succeed() {
        let exec = SimulatedExecutor::new();
        for spec in [
            CommandSpec::new("pfctl").args(["-nf", "/etc/pf.conf"]),
            CommandSpec::new("pfctl").args(["-f", "/etc/pf.conf"]),
            CommandSpec::new("dhcpd").args(["-n", "-c", "/etc/opnrs/dhcpd.conf"]),
            CommandSpec::new("rcctl").args(["restart", "unbound"]),
            CommandSpec::new("sysctl").arg("net.inet.ip.forwarding=1"),
            CommandSpec::new("ifconfig").args(["wg0", "wgkey", "secret"]),
        ] {
            let out = exec.execute(&spec).unwrap();
            assert!(out.success(), "{} should succeed", spec.redacted());
        }
    }

    #[test]
    fn diagnostics_outputs() {
        let exec = SimulatedExecutor::new();
        let out = exec
            .execute(&CommandSpec::new("ping").args(["-c", "2", "192.168.1.1"]))
            .unwrap();
        assert!(out
            .stdout
            .contains("2 packets transmitted, 2 packets received"));
        let out = exec
            .execute(&CommandSpec::new("traceroute").args(["-n", "-m", "16", "example.com"]))
            .unwrap();
        assert!(out.stdout.contains("hops max"));
        let out = exec
            .execute(&CommandSpec::new("dig").args(["+short", "example.com", "A"]))
            .unwrap();
        assert!(out.stdout.contains("93.184.216.34"));
    }
}
