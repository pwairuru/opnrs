use opnrs_core::{Id, Severity};
use opnrs_net::*;
use std::net::{Ipv4Addr, Ipv6Addr};

const HDR: &str = "# Managed by opnrs - do not edit\n";

fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}

fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn radio(id_s: &str, interface: &str) -> WirelessRadio {
    WirelessRadio {
        id: id(id_s),
        interface: interface.to_string(),
        parent: "iwm0".to_string(),
        description: String::new(),
        enabled: true,
        ssid: "opnrs-test".to_string(),
        hidden: false,
        security: WirelessSecurity::Open,
        psk: None,
        channel: 6,
        band: WirelessBand::G,
        country: None,
        txpower: None,
        ipv4: Ipv4Config::none(),
        ipv6: Ipv6Config::none(),
    }
}

fn cfg_with(radio: WirelessRadio) -> WirelessConfig {
    WirelessConfig {
        enabled: true,
        radios: vec![radio],
    }
}

fn has_error(report: &opnrs_core::ValidationReport, code: &str) -> bool {
    report
        .errors()
        .any(|issue| issue.code == code && issue.severity == Severity::Error)
}

#[test]
fn defaults_deserialize_partial_toml() {
    let cfg: WirelessConfig = toml::from_str(
        r#"
[[radios]]
id = "ap0"
interface = "wlan0"
parent = "iwm0"
ssid = "lab"
"#,
    )
    .unwrap();
    assert!(!cfg.enabled);
    assert_eq!(cfg.radios.len(), 1);
    let r = &cfg.radios[0];
    assert!(r.enabled);
    assert!(!r.hidden);
    assert_eq!(r.security, WirelessSecurity::Open);
    assert_eq!(r.psk, None);
    assert_eq!(r.channel, 0);
    assert_eq!(r.band, WirelessBand::Auto);
    assert_eq!(r.country, None);
    assert_eq!(r.txpower, None);
    assert_eq!(r.ipv4, Ipv4Config::default());
    assert_eq!(r.ipv6, Ipv6Config::default());
    assert!(r.description.is_empty());
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());
    assert_eq!(WirelessConfig::default().radios.len(), 0);
}

#[test]
fn security_and_band_keywords() {
    assert!(!WirelessSecurity::Open.requires_psk());
    assert!(WirelessSecurity::Wpa1Wpa2.requires_psk());
    assert!(WirelessSecurity::Wpa2Psk.requires_psk());
    assert_eq!(WirelessSecurity::Open.wpaprotos(), None);
    assert_eq!(WirelessSecurity::Wpa1Wpa2.wpaprotos(), Some("wpa1,wpa2"));
    assert_eq!(WirelessSecurity::Wpa2Psk.wpaprotos(), Some("wpa2"));

    assert_eq!(WirelessBand::Auto.hostap_mode(), None);
    assert_eq!(WirelessBand::B.hostap_mode(), Some("11b"));
    assert_eq!(WirelessBand::G.hostap_mode(), Some("11g"));
    assert_eq!(WirelessBand::A.hostap_mode(), Some("11a"));
    assert_eq!(WirelessBand::N.hostap_mode(), Some("11n"));
    assert_eq!(WirelessBand::Ac.hostap_mode(), Some("11ac"));
}

#[test]
fn valid_radio_passes_and_disabled_radio_is_down_only() {
    let cfg = cfg_with(radio("ap0", "wlan0"));
    assert!(cfg.validate().is_valid(), "{:?}", cfg.validate().issues());

    let mut r = radio("ap0", "wlan0");
    r.enabled = false;
    r.description = "Guest".into();
    r.ssid = "secret".into();
    r.channel = 6;
    assert_eq!(render_radio_hostname(&r), format!("{HDR}down\n"));
    assert!(render_radio_commands(&r).is_empty());
}

#[test]
fn invalid_ssid_rejected() {
    for ssid in ["", "bad\nssid", "bad\x00ssid", "bad\tssid"] {
        let mut r = radio("ap0", "wlan0");
        r.ssid = ssid.to_string();
        let report = cfg_with(r).validate();
        assert!(has_error(&report, "invalid_ssid"), "ssid {ssid:?}");
    }
    let too_long = "a".repeat(33);
    let mut r = radio("ap0", "wlan0");
    r.ssid = too_long;
    assert!(has_error(&cfg_with(r).validate(), "invalid_ssid"));

    let mut r = radio("ap0", "wlan0");
    r.ssid = "a".repeat(32);
    assert!(cfg_with(r).validate().is_valid());
}

#[test]
fn psk_required_and_validated_for_secured_modes() {
    let mut r = radio("ap0", "wlan0");
    r.security = WirelessSecurity::Wpa2Psk;
    r.psk = None;
    assert!(has_error(&cfg_with(r).validate(), "psk_required"));

    for psk in [
        "short".to_string(),
        "bad\npassphrase".to_string(),
        "é".repeat(9),
    ] {
        let mut r = radio("ap0", "wlan0");
        r.security = WirelessSecurity::Wpa2Psk;
        r.psk = Some(psk.clone());
        let report = cfg_with(r).validate();
        assert!(has_error(&report, "invalid_psk"), "psk {psk:?}");
    }

    for psk in [
        "correcthorse".to_string(),
        "pass phrase with spaces".to_string(),
        "a".repeat(63),
        "0123456789abcdef".repeat(4),
        format!("0x{}", "0123456789abcdef".repeat(4)),
    ] {
        let mut r = radio("ap0", "wlan0");
        r.security = WirelessSecurity::Wpa1Wpa2;
        r.psk = Some(psk.clone());
        let report = cfg_with(r).validate();
        assert!(
            report.is_valid(),
            "psk {psk:?} errors: {:?}",
            report.issues()
        );
    }

    let mut r = radio("ap0", "wlan0");
    r.psk = Some("not allowed on open".into());
    assert!(has_error(&cfg_with(r).validate(), "psk_not_allowed"));
}

#[test]
fn channel_validation_by_band() {
    let cases = [
        (WirelessBand::Auto, 0, true),
        (WirelessBand::Auto, 6, true),
        (WirelessBand::Auto, 36, true),
        (WirelessBand::Auto, 200, false),
        (WirelessBand::B, 0, false),
        (WirelessBand::B, 14, true),
        (WirelessBand::B, 15, false),
        (WirelessBand::G, 6, true),
        (WirelessBand::G, 36, false),
        (WirelessBand::A, 6, false),
        (WirelessBand::A, 36, true),
        (WirelessBand::A, 165, true),
        (WirelessBand::A, 166, false),
        (WirelessBand::N, 11, true),
        (WirelessBand::N, 149, true),
        (WirelessBand::N, 0, false),
        (WirelessBand::Ac, 36, true),
        (WirelessBand::Ac, 14, false),
    ];
    for (band, channel, valid) in cases {
        let mut r = radio("ap0", "wlan0");
        r.band = band;
        r.channel = channel;
        let report = cfg_with(r).validate();
        assert_eq!(
            report.is_valid(),
            valid,
            "band {} channel {channel}: {:?}",
            band.as_str(),
            report.issues()
        );
        if !valid {
            assert!(has_error(&report, "invalid_channel"));
        }
    }
}

#[test]
fn duplicate_interface_and_invalid_names_rejected() {
    let mut a = radio("ap0", "wlan0");
    a.parent = "iwm0".into();
    let mut b = radio("ap1", "wlan0");
    b.parent = "iwm1".into();
    let cfg = WirelessConfig {
        enabled: true,
        radios: vec![a, b],
    };
    assert!(has_error(&cfg.validate(), "duplicate_device"));

    let mut r = radio("ap0", "ath0");
    assert!(has_error(
        &cfg_with(r.clone()).validate(),
        "invalid_wireless_interface"
    ));

    r = radio("ap0", "wlan0");
    r.parent = "IWM0".into();
    assert!(has_error(&cfg_with(r).validate(), "invalid_parent"));

    let mut r = radio("ap0", "wlan0");
    r.country = Some("us".into());
    assert!(has_error(&cfg_with(r).validate(), "invalid_country"));

    let mut r = radio("ap0", "wlan0");
    r.txpower = Some(21);
    assert!(has_error(&cfg_with(r).validate(), "invalid_txpower"));

    for bad in ["bad\"desc", "$(id)", "`id`", "guest; reboot", "guest | id"] {
        let mut r = radio("ap0", "wlan0");
        r.description = bad.into();
        assert!(
            has_error(&cfg_with(r).validate(), "invalid_description"),
            "description {bad:?}"
        );
    }
}

#[test]
fn ipv4_and_ipv6_validation() {
    let mut r = radio("ap0", "wlan0");
    r.ipv4 = Ipv4Config {
        mode: Ipv4Mode::Static,
        address: None,
        subnet_bits: Some(24),
    };
    assert!(has_error(&cfg_with(r).validate(), "ipv4_static_incomplete"));

    let mut r = radio("ap0", "wlan0");
    r.ipv4 = Ipv4Config::static_address(v4("192.168.1.1"), 33);
    assert!(has_error(&cfg_with(r).validate(), "ipv4_invalid_prefix"));

    let mut r = radio("ap0", "wlan0");
    r.ipv6 = Ipv6Config::dhcp6();
    assert!(has_error(&cfg_with(r).validate(), "ipv6_dhcp6_unsupported"));

    let mut r = radio("ap0", "wlan0");
    r.ipv6 = Ipv6Config::static_address(v6("2001:db8::1"), 0);
    assert!(has_error(&cfg_with(r).validate(), "ipv6_invalid_prefix"));
}

#[test]
fn render_open_hostname_with_addressing() {
    let mut r = radio("ap0", "wlan0");
    r.ssid = "OPNrs Guest".into();
    r.channel = 6;
    r.band = WirelessBand::G;
    r.country = Some("US".into());
    r.txpower = Some(20);
    r.ipv4 = Ipv4Config::static_address(v4("192.168.20.1"), 24);
    r.ipv6 = Ipv6Config::static_address(v6("2001:db8:20::1"), 64);
    let expected = format!(
        "{HDR}\
create wlandev iwm0\n\
nwid \"OPNrs Guest\"\n\
mediaopt hostap\n\
mode 11g\n\
channel 6\n\
country US\n\
txpower 20\n\
inet 192.168.20.1 255.255.255.0\n\
inet6 2001:db8:20::1/64\n\
up\n"
    );
    assert_eq!(render_radio_hostname(&r), expected);
    assert!(!render_radio_hostname(&r).contains("wpakey"));
    assert!(!render_radio_hostname(&r).contains("nwflag"));
}

#[test]
fn render_wpa2_hidden_hostname() {
    let mut r = radio("ap1", "wlan1");
    r.parent = "athn0".into();
    r.ssid = "office".into();
    r.hidden = true;
    r.security = WirelessSecurity::Wpa2Psk;
    r.psk = Some("supersecretpass".into());
    r.band = WirelessBand::Ac;
    r.channel = 36;
    let expected = format!(
        "{HDR}\
create wlandev athn0\n\
nwid office\n\
wpakey supersecretpass\n\
wpaprotos wpa2\n\
nwflag hidenwid\n\
mediaopt hostap\n\
mode 11ac\n\
channel 36\n\
up\n"
    );
    assert_eq!(render_radio_hostname(&r), expected);
}

#[test]
fn render_wpa1_wpa2_mixed_and_quote_special_values() {
    let mut r = radio("ap0", "wlan0");
    r.ssid = "Cafe \"Free\"".into();
    r.security = WirelessSecurity::Wpa1Wpa2;
    r.psk = Some("pa ss $word".into());
    r.band = WirelessBand::B;
    r.channel = 11;
    let rendered = render_radio_hostname(&r);
    assert!(rendered.contains("nwid 'Cafe \"Free\"'\n"), "{rendered}");
    assert!(rendered.contains("wpakey 'pa ss $word'\n"), "{rendered}");
    assert!(rendered.contains("wpaprotos wpa1,wpa2\n"), "{rendered}");
    assert!(rendered.contains("mode 11b\n"), "{rendered}");
    assert!(!rendered.contains("mode auto"));
}

#[test]
fn render_dhcp_and_autoconf_lines() {
    let mut r = radio("ap0", "wlan0");
    r.band = WirelessBand::Auto;
    r.channel = 0;
    r.ipv4 = Ipv4Config::dhcp();
    r.ipv6 = Ipv6Config::autoconf();
    let rendered = render_radio_hostname(&r);
    assert!(
        rendered.contains("dhcp\ninet6 autoconf\nup\n"),
        "{rendered}"
    );
    assert!(!rendered.contains("mode "));
    assert!(!rendered.contains("channel "));
}

#[test]
fn runtime_commands_open_not_sensitive() {
    let mut r = radio("ap0", "wlan0");
    r.ssid = "lab net".into();
    r.channel = 6;
    r.band = WirelessBand::G;
    r.country = Some("US".into());
    r.txpower = Some(15);
    r.description = "Guest".into();
    r.ipv4 = Ipv4Config::static_address(v4("10.0.10.1"), 24);
    r.ipv6 = Ipv6Config::static_address(v6("2001:db8:10::1"), 64);
    assert!(!r.has_secret());

    let commands = render_radio_commands(&r);
    assert_eq!(commands.len(), 6);
    assert_eq!(commands[0].program, "ifconfig");
    assert_eq!(commands[0].args, vec!["wlan0", "create", "wlandev", "iwm0"]);
    assert!(commands[0].allow_failure);
    assert!(!commands[0].sensitive);

    // Configuration command carries hostap, SSID, mode and channel.
    let cfg = &commands[1];
    assert_eq!(cfg.program, "ifconfig");
    assert!(!cfg.sensitive);
    assert_eq!(cfg.args[0], "wlan0");
    assert_eq!(
        cfg.args,
        vec![
            "wlan0", "mediaopt", "hostap", "nwid", "lab net", "mode", "11g", "channel", "6",
            "country", "US", "txpower", "15"
        ]
    );
    assert_eq!(commands[2].args, vec!["wlan0", "description", "Guest"]);
    assert_eq!(commands[3].args, vec!["wlan0", "inet", "10.0.10.1/24"]);
    assert_eq!(
        commands[4].args,
        vec!["wlan0", "inet6", "2001:db8:10::1/64"]
    );
    assert_eq!(commands[5].args, vec!["wlan0", "up"]);
    assert!(commands.iter().all(|c| !c.sensitive));
}

#[test]
fn runtime_commands_wpa2_are_sensitive() {
    let mut r = radio("ap0", "wlan0");
    r.ssid = "office".into();
    r.hidden = true;
    r.security = WirelessSecurity::Wpa2Psk;
    r.psk = Some("topsecretpsk".into());
    assert!(r.has_secret());

    let commands = render_radio_commands(&r);
    assert!(commands[0].allow_failure);
    let cfg = &commands[1];
    assert!(cfg.sensitive);
    assert!(cfg.args.contains(&"topsecretpsk".to_string()));
    assert!(cfg.args.contains(&"wpakey".to_string()));
    assert!(cfg.args.contains(&"wpaprotos".to_string()));
    assert!(cfg.args.contains(&"wpa2".to_string()));
    assert!(cfg.args.contains(&"nwflag".to_string()));
    assert!(cfg.args.contains(&"hidenwid".to_string()));
    assert_eq!(commands.last().unwrap().args, vec!["wlan0", "up"]);
    assert!(!cfg.redacted().contains("topsecretpsk"));

    // A config without a PSK is not sensitive.
    let open = radio("ap1", "wlan1");
    assert!(render_radio_commands(&open).iter().all(|c| !c.sensitive));
}

#[test]
fn wireless_debug_redacts_psk() {
    let mut r = radio("r1", "wlan0");
    r.psk = Some("SuperSecretWifiPSK".into());
    let debug = format!("{r:?}");
    assert!(!debug.contains("SuperSecretWifiPSK"), "{debug}");
    assert!(debug.contains("redacted"), "{debug}");
    let cfg = cfg_with(r);
    let debug = format!("{cfg:?}");
    assert!(!debug.contains("SuperSecretWifiPSK"), "{debug}");
}
