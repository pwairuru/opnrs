use opnrs_net::*;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn v4(s: &str) -> IpAddr {
    IpAddr::V4(s.parse::<Ipv4Addr>().unwrap())
}

fn v6(s: &str) -> IpAddr {
    IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
}

const IFCONFIG_FIXTURE: &str = "\
em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tlladdr 00:11:22:33:44:55
\tdescription: WAN
\tindex 1 priority 0 llprio 3
\tgroups: egress
\tmedia: Ethernet autoselect (1000baseT full-duplex)
\tstatus: active
\tinet 203.0.113.2 netmask 0xffffff00 broadcast 203.0.113.255
\tinet6 fe80::211:22ff:fe33:4455%em0 prefixlen 64 scopeid 0x1
\tinet6 2001:db8:1::2 prefixlen 64 autoconf pltime 604800 vltime 2592000
em1: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500
\tlladdr aa:bb:cc:dd:ee:ff
\tdescription: LAN
\tindex 2 priority 0 llprio 3
\tgroups: egress
\tmedia: Ethernet autoselect (none)
\tstatus: no carrier
\tinet 10.0.0.2 --> 10.0.0.1 netmask 0xffffffff
\tinet6 ::1 prefixlen 128
";

// ---------------------------------------------------------------------------
// parse_ifconfig
// ---------------------------------------------------------------------------

#[test]
fn parse_ifconfig_empty() {
    assert!(parse_ifconfig("").is_empty());
    assert!(parse_ifconfig("\n\n   \n").is_empty());
}

#[test]
fn parse_ifconfig_fixture_two_interfaces() {
    let out = parse_ifconfig(IFCONFIG_FIXTURE);
    assert_eq!(out.len(), 2);

    let em0 = &out[0];
    assert_eq!(em0.name, "em0");
    assert_eq!(
        em0.flags,
        vec!["UP", "BROADCAST", "RUNNING", "SIMPLEX", "MULTICAST"]
    );
    assert_eq!(em0.mtu, Some(1500));
    assert_eq!(em0.mac.as_deref(), Some("00:11:22:33:44:55"));
    assert_eq!(em0.description.as_deref(), Some("WAN"));
    assert_eq!(em0.status.as_deref(), Some("active"));
    assert_eq!(
        em0.media.as_deref(),
        Some("Ethernet autoselect (1000baseT full-duplex)")
    );
    assert_eq!(em0.groups, vec!["egress"]);
    assert_eq!(em0.addresses.len(), 3);
    assert_eq!(
        em0.addresses[0],
        InterfaceAddress {
            family: NetFamily::Inet,
            address: v4("203.0.113.2"),
            prefix_len: Some(24),
            scope_id: None,
        }
    );
    assert_eq!(
        em0.addresses[1],
        InterfaceAddress {
            family: NetFamily::Inet6,
            address: v6("fe80::211:22ff:fe33:4455"),
            prefix_len: Some(64),
            scope_id: Some("em0".into()),
        }
    );
    assert_eq!(
        em0.addresses[2],
        InterfaceAddress {
            family: NetFamily::Inet6,
            address: v6("2001:db8:1::2"),
            prefix_len: Some(64),
            scope_id: None,
        }
    );

    let em1 = &out[1];
    assert_eq!(em1.name, "em1");
    assert_eq!(em1.flags, vec!["BROADCAST", "SIMPLEX", "MULTICAST"]);
    assert_eq!(em1.description.as_deref(), Some("LAN"));
    assert_eq!(em1.status.as_deref(), Some("no carrier"));
    assert_eq!(em1.media.as_deref(), Some("Ethernet autoselect (none)"));
    assert_eq!(em1.mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert_eq!(em1.addresses.len(), 2);
    assert_eq!(
        em1.addresses[0],
        InterfaceAddress {
            family: NetFamily::Inet,
            address: v4("10.0.0.2"),
            prefix_len: Some(32),
            scope_id: None,
        }
    );
    assert_eq!(
        em1.addresses[1],
        InterfaceAddress {
            family: NetFamily::Inet6,
            address: v6("::1"),
            prefix_len: Some(128),
            scope_id: None,
        }
    );
}

#[test]
fn parse_ifconfig_point_to_point_skips_peer() {
    let out = parse_ifconfig(
        "pppoe0: flags=8851<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1492\n\
         \tinet 100.64.0.2 --> 100.64.0.1 netmask 0xffffffff\n",
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].name, "pppoe0");
    assert_eq!(out[0].mtu, Some(1492));
    assert_eq!(
        out[0].flags,
        vec!["UP", "POINTOPOINT", "RUNNING", "MULTICAST"]
    );
    assert_eq!(out[0].addresses.len(), 1);
    assert_eq!(out[0].addresses[0].address, v4("100.64.0.2"));
    assert_eq!(out[0].addresses[0].prefix_len, Some(32));
}

#[test]
fn parse_ifconfig_broadcast_before_netmask() {
    let out = parse_ifconfig(
        "em0: flags=8843<UP> mtu 1500\n\
         \tinet 192.168.1.1 broadcast 192.168.1.255 netmask 0xffffff00\n",
    );
    assert_eq!(out[0].addresses.len(), 1);
    assert_eq!(out[0].addresses[0].address, v4("192.168.1.1"));
    assert_eq!(out[0].addresses[0].prefix_len, Some(24));
}

#[test]
fn parse_ifconfig_netmask_edge_cases() {
    let out = parse_ifconfig(
        "em0: flags=8843<UP> mtu 1500\n\
         \tinet 10.0.0.1 netmask 0xffffff00\n\
         \tinet 172.16.0.1 netmask 255.255.0.0\n\
         \tinet 192.0.2.1 netmask 0x00000000\n\
         \tinet 198.51.100.1 netmask 0xffffffff\n\
         \tinet 203.0.113.1 netmask 0x80000000\n",
    );
    let prefixes: Vec<_> = out[0].addresses.iter().map(|a| a.prefix_len).collect();
    assert_eq!(
        prefixes,
        vec![Some(24), Some(16), Some(0), Some(32), Some(1)]
    );
}

#[test]
fn parse_ifconfig_multiple_ipv4_and_ipv6_aliases() {
    let out = parse_ifconfig(
        "em0: flags=8843<UP> mtu 1500\n\
         \tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255\n\
         \tinet 192.168.1.2 netmask 0xffffff00 broadcast 192.168.1.255\n\
         \tinet6 2001:db8::1 prefixlen 64\n\
         \tinet6 2001:db8::2 prefixlen 64\n",
    );
    assert_eq!(out[0].addresses.len(), 4);
    assert_eq!(out[0].addresses[1].address, v4("192.168.1.2"));
    assert_eq!(out[0].addresses[3].address, v6("2001:db8::2"));
}

#[test]
fn parse_ifconfig_ipv6_autoconf_and_scope_variants() {
    let out = parse_ifconfig(
        "em0: flags=8843<UP> mtu 1500\n\
         \tinet6 fe80::1%em0 prefixlen 64 scopeid 0x1\n\
         \tinet6 fe80::2%vlan10 prefixlen 64\n\
         \tinet6 2001:db8::5 prefixlen 56 autoconf pltime 604800 vltime 2592000\n",
    );
    assert_eq!(out[0].addresses[0].scope_id.as_deref(), Some("em0"));
    assert_eq!(out[0].addresses[1].scope_id.as_deref(), Some("vlan10"));
    assert_eq!(out[0].addresses[2].prefix_len, Some(56));
    assert_eq!(out[0].addresses[2].scope_id, None);
}

#[test]
fn parse_ifconfig_header_without_flags() {
    let out = parse_ifconfig("em2: mtu 9000\n");
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].name, "em2");
    assert!(out[0].flags.is_empty());
    assert_eq!(out[0].mtu, Some(9000));
    assert!(out[0].addresses.is_empty());
}

#[test]
fn parse_ifconfig_header_without_mtu() {
    let out = parse_ifconfig("enc0: flags=4100<UP>\n");
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].name, "enc0");
    assert_eq!(out[0].flags, vec!["UP"]);
    assert_eq!(out[0].mtu, None);
}

#[test]
fn parse_ifconfig_ifname_with_dot() {
    let out = parse_ifconfig("vlan0.10: flags=8843<UP> mtu 1500\n");
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].name, "vlan0.10");
    assert_eq!(out[0].mtu, Some(1500));
}

#[test]
fn parse_ifconfig_multiple_groups() {
    let out = parse_ifconfig(
        "em0: flags=8843<UP> mtu 1500\n\
         \tgroups: egress wan\n",
    );
    assert_eq!(out[0].groups, vec!["egress", "wan"]);
}

#[test]
fn parse_ifconfig_skips_malformed_addresses() {
    let out = parse_ifconfig(
        "em0: flags=8843<UP> mtu 1500\n\
         \tinet not-an-ip netmask 0xffffff00\n\
         \tinet6 zzz::1 prefixlen 64\n\
         \tinet 10.0.0.1 netmask 0xnothex\n\
         \tinet6 2001:db8::1 prefixlen notanumber\n\
         \tgarbage line here\n",
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].addresses.len(), 2);
    assert_eq!(out[0].addresses[0].address, v4("10.0.0.1"));
    assert_eq!(out[0].addresses[0].prefix_len, None);
    assert_eq!(out[0].addresses[1].address, v6("2001:db8::1"));
    assert_eq!(out[0].addresses[1].prefix_len, None);
}

#[test]
fn parse_ifconfig_indented_lines_before_header_ignored() {
    let out = parse_ifconfig(
        "\tinet 10.0.0.1 netmask 0xffffff00\n\
         \tdescription: orphan\n\
         em0: flags=8843<UP> mtu 1500\n",
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].addresses.len(), 0);
    assert_eq!(out[0].description, None);
}

#[test]
fn parse_ifconfig_crlf_and_trailing_whitespace() {
    let out = parse_ifconfig(
        "em0: flags=8843<UP,BROADCAST> mtu 1500  \r\n\
         \tdescription: LAN  \r\n\
         \tinet 10.0.0.1 netmask 0xffffff00 broadcast 10.0.0.255  \r\n",
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].name, "em0");
    assert_eq!(out[0].description.as_deref(), Some("LAN"));
    assert_eq!(out[0].addresses[0].prefix_len, Some(24));
}

#[test]
fn parse_ifconfig_lone_inet_lines_do_not_panic() {
    let out = parse_ifconfig(
        "em0: flags=8843<UP>\n\
         \tinet\n\
         \tinet6\n\
         \tinet -->\n\
         \tinet6 %x\n\
         \tinet 1.2.3.4/24\n\
         \tinet6 2001:db8::9/48\n",
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].addresses.len(), 2);
    assert_eq!(out[0].addresses[0].prefix_len, Some(24));
    assert_eq!(out[0].addresses[1].family, NetFamily::Inet6);
    assert_eq!(out[0].addresses[1].prefix_len, Some(48));
}

#[test]
fn parse_ifconfig_garbage_never_panics() {
    let inputs = [
        "::::::::",
        ":",
        "em0:",
        "em0: flags=\n",
        "em0: flags=0<>\n",
        "em0: flags=8843<UP,>\n\tinet \n\tinet6 \n",
        "em0: flags=8843<UP> mtu abc\n",
        "em0: flags=8843<UP> mtu -1\n",
        "em0: flags=8843<UP>\n\tdescription:\n",
        "em0: flags=8843<UP>\n\tmedia:\n",
        "em0: flags=8843<UP>\n\tstatus:\n",
        "em0: flags=8843<UP>\n\tinet 999.999.999.999 netmask 0xffffff00\n",
        "em0: flags=8843<UP>\n\tinet6 %%% prefixlen 999999999999\n",
        "  \t\n em0: flags=1<UP>\n",
        "em0: flags=1<UP>\n\tlladdr\n",
        "em0: flags=1<UP>\n\tgroups:\n",
    ];
    for input in inputs {
        let _ = parse_ifconfig(input);
    }
}

// ---------------------------------------------------------------------------
// parse_routes
// ---------------------------------------------------------------------------

const ROUTES_FIXTURE: &str = "\
Routing tables

Internet:
Destination        Gateway            Flags   Refs      Use   Mtu    Prio Iface
default            203.0.113.1        UGS        0    12345      -     8 em0
127.0.0.1          127.0.0.1          UHLS       0        0      -     8 lo0
203.0.113.0/24     link#1             UC         0        0      -     4 em0
192.168.1.0/24     00:11:22:33:44:55  UHLc       1      120   1492     3 vlan10
10.0.0.0/8         10.0.0.1           UG         2       99  1500     5

Internet6:
Destination        Gateway            Flags   Refs      Use   Mtu    Prio Iface
::/0               fe80::1%em0        UGS        0       42      -     8 em0
::1                ::1                UHLS       0        0      -     8 lo0
2001:db8::/32      link#2             UC         0        0      -     4 em0
2001:db8:1::/64    fe80::1%em0        U           1       10      -     4 em0
";

#[test]
fn parse_routes_empty() {
    assert!(parse_routes("").is_empty());
    assert!(parse_routes("Routing tables\n\n").is_empty());
}

#[test]
fn parse_routes_fixture_v4_and_v6() {
    let routes = parse_routes(ROUTES_FIXTURE);
    assert_eq!(routes.len(), 9);

    assert_eq!(
        routes[0],
        RouteEntry {
            family: NetFamily::Inet,
            destination: "default".into(),
            gateway: "203.0.113.1".into(),
            flags: "UGS".into(),
            refs: Some(0),
            use_count: Some(12345),
            mtu: None,
            priority: Some(8),
            interface: Some("em0".into()),
        }
    );
    assert_eq!(routes[1].destination, "127.0.0.1");
    assert_eq!(routes[1].interface.as_deref(), Some("lo0"));
    assert_eq!(routes[2].gateway, "link#1");
    assert_eq!(routes[2].flags, "UC");
    assert_eq!(
        routes[3],
        RouteEntry {
            family: NetFamily::Inet,
            destination: "192.168.1.0/24".into(),
            gateway: "00:11:22:33:44:55".into(),
            flags: "UHLc".into(),
            refs: Some(1),
            use_count: Some(120),
            mtu: Some(1492),
            priority: Some(3),
            interface: Some("vlan10".into()),
        }
    );
    assert_eq!(
        routes[4],
        RouteEntry {
            family: NetFamily::Inet,
            destination: "10.0.0.0/8".into(),
            gateway: "10.0.0.1".into(),
            flags: "UG".into(),
            refs: Some(2),
            use_count: Some(99),
            mtu: Some(1500),
            priority: Some(5),
            interface: None,
        }
    );

    assert_eq!(
        routes[5],
        RouteEntry {
            family: NetFamily::Inet6,
            destination: "::/0".into(),
            gateway: "fe80::1%em0".into(),
            flags: "UGS".into(),
            refs: Some(0),
            use_count: Some(42),
            mtu: None,
            priority: Some(8),
            interface: Some("em0".into()),
        }
    );
    assert_eq!(routes[6].family, NetFamily::Inet6);
    assert_eq!(routes[6].destination, "::1");
    assert_eq!(routes[7].destination, "2001:db8::/32");
    assert_eq!(routes[8].family, NetFamily::Inet6);
    assert_eq!(routes[8].destination, "2001:db8:1::/64");
    assert_eq!(routes[8].gateway, "fe80::1%em0");
    assert_eq!(routes[8].refs, Some(1));
    assert_eq!(routes[8].use_count, Some(10));
    assert_eq!(routes[8].mtu, None);
    assert_eq!(routes[8].priority, Some(4));
    assert_eq!(routes[8].interface.as_deref(), Some("em0"));
}

#[test]
fn parse_routes_data_before_header_defaults_to_inet() {
    let routes = parse_routes(
        "default 10.0.0.1 UGS 0 5 - 8 em0\n\
         Internet6:\n\
         ::1 ::1 UHLS 0 0 - 8 lo0\n",
    );
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].family, NetFamily::Inet);
    assert_eq!(routes[1].family, NetFamily::Inet6);
}

#[test]
fn parse_routes_short_line_optional_fields_none() {
    let routes = parse_routes("default 10.0.0.1 UGS\n");
    assert_eq!(routes.len(), 1);
    let r = &routes[0];
    assert_eq!(r.destination, "default");
    assert_eq!(r.gateway, "10.0.0.1");
    assert_eq!(r.flags, "UGS");
    assert_eq!(r.refs, None);
    assert_eq!(r.use_count, None);
    assert_eq!(r.mtu, None);
    assert_eq!(r.priority, None);
    assert_eq!(r.interface, None);
}

#[test]
fn parse_routes_invalid_numbers_become_none() {
    let routes = parse_routes("dest gw flags arefs buse cmtu dprio eiface\n");
    assert_eq!(routes.len(), 1);
    let r = &routes[0];
    assert_eq!(r.destination, "dest");
    assert_eq!(r.gateway, "gw");
    assert_eq!(r.flags, "flags");
    assert_eq!(r.refs, None);
    assert_eq!(r.use_count, None);
    assert_eq!(r.mtu, None);
    assert_eq!(r.priority, None);
    assert_eq!(r.interface.as_deref(), Some("eiface"));
}

#[test]
fn parse_routes_ignores_headers_and_short_lines() {
    let routes = parse_routes(
        "Routing tables\n\
         Destination Gateway Flags\n\
         foo bar\n\
         Internet:\n\
         Destination        Gateway            Flags   Refs      Use   Mtu    Prio Iface\n\
         10.0.0.0/8 10.0.0.1 UG 2 99 1500 5 em0\n",
    );
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].destination, "10.0.0.0/8");
}

#[test]
fn parse_routes_extra_columns_ignored() {
    let routes = parse_routes("default 10.0.0.1 UGS 0 5 - 8 em0 extra\n");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].interface.as_deref(), Some("em0"));
}

#[test]
fn parse_routes_garbage_never_panics() {
    let inputs = [
        "Internet:\nInternet6:\nInternet:\n",
        ":\n::\n:::\n",
        "a b c d e f g h i j k\n",
        "\t\t\n  default\t10.0.0.1\tUGS\n",
        "Internet6:\nDestination\n",
        "default 10.0.0.1 UGS - - - - -\n",
    ];
    for input in inputs {
        let _ = parse_routes(input);
    }
}

// ---------------------------------------------------------------------------
// parse_rcctl_ls
// ---------------------------------------------------------------------------

#[test]
fn parse_rcctl_ls_one_per_line() {
    let out = parse_rcctl_ls("sshd\npf\ndhcpd\nunbound\n");
    assert_eq!(out, vec!["sshd", "pf", "dhcpd", "unbound"]);
}

#[test]
fn parse_rcctl_ls_skips_comments_and_blanks_and_splits_tokens() {
    let out = parse_rcctl_ls("  # comment\n\n\tsshd\tpf \n  dhcpd  \n#another\n");
    assert_eq!(out, vec!["sshd", "pf", "dhcpd"]);
}

#[test]
fn parse_rcctl_ls_empty() {
    assert!(parse_rcctl_ls("").is_empty());
    assert!(parse_rcctl_ls("\n  \n# only comments\n").is_empty());
}

// ---------------------------------------------------------------------------
// parse_sysctl
// ---------------------------------------------------------------------------

#[test]
fn parse_sysctl_basic_sorted_output() {
    let map = parse_sysctl("kern.ostype=OpenBSD\nhw.ncpu=4\nkern.osrelease=7.6\n");
    let mut expected = BTreeMap::new();
    expected.insert("hw.ncpu".to_string(), "4".to_string());
    expected.insert("kern.osrelease".to_string(), "7.6".to_string());
    expected.insert("kern.ostype".to_string(), "OpenBSD".to_string());
    assert_eq!(map, expected);
    let keys: Vec<&str> = map.keys().map(String::as_str).collect();
    assert_eq!(keys, vec!["hw.ncpu", "kern.osrelease", "kern.ostype"]);
}

#[test]
fn parse_sysctl_trims_and_skips_invalid() {
    let map = parse_sysctl(
        "\n\
         no_equals_here\n\
         =no_key\n\
         \n\
         # comment = ignored\n\
         kern.securelevel = 1 \n\
         kern.hostname= fw1.example.org \n",
    );
    assert_eq!(map.len(), 2);
    assert_eq!(map.get("kern.securelevel").map(String::as_str), Some("1"));
    assert_eq!(
        map.get("kern.hostname").map(String::as_str),
        Some("fw1.example.org")
    );
}

#[test]
fn parse_sysctl_duplicate_last_wins() {
    let map = parse_sysctl("kern.x=first\nkern.x=second\nkern.x=third\n");
    assert_eq!(map.len(), 1);
    assert_eq!(map.get("kern.x").map(String::as_str), Some("third"));
}

#[test]
fn parse_sysctl_value_containing_equals_and_empty_value() {
    let map = parse_sysctl("kern.boottime=Mon Dec 15 10:00:00 2026\na=b=c\nempty=\n");
    assert_eq!(
        map.get("kern.boottime").map(String::as_str),
        Some("Mon Dec 15 10:00:00 2026")
    );
    assert_eq!(map.get("a").map(String::as_str), Some("b=c"));
    assert_eq!(map.get("empty").map(String::as_str), Some(""));
}

#[test]
fn parse_sysctl_empty_and_garbage() {
    assert!(parse_sysctl("").is_empty());
    assert!(parse_sysctl("===\n=\nnoequals\n").is_empty());
    let _ = parse_sysctl("=x\n\u{0}=y\n");
}

// ---------------------------------------------------------------------------
// Serde
// ---------------------------------------------------------------------------

#[test]
fn status_types_serde_roundtrip() {
    let st = InterfaceStatus {
        name: "em0".into(),
        flags: vec!["UP".into()],
        mtu: Some(1500),
        mac: Some("00:11:22:33:44:55".into()),
        description: Some("LAN".into()),
        status: Some("active".into()),
        media: None,
        groups: vec!["egress".into()],
        addresses: vec![InterfaceAddress {
            family: NetFamily::Inet,
            address: v4("192.168.1.1"),
            prefix_len: Some(24),
            scope_id: None,
        }],
    };
    let json = serde_json::to_string(&st).unwrap();
    let back: InterfaceStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(st, back);

    let route = RouteEntry {
        family: NetFamily::Inet6,
        destination: "::/0".into(),
        gateway: "fe80::1%em0".into(),
        flags: "UGS".into(),
        refs: Some(0),
        use_count: Some(7),
        mtu: None,
        priority: Some(8),
        interface: Some("em0".into()),
    };
    let json = serde_json::to_string(&route).unwrap();
    let back: RouteEntry = serde_json::from_str(&json).unwrap();
    assert_eq!(route, back);
}
