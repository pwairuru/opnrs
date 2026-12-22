use opnrs_services::antivirus::AntivirusConfig;
use opnrs_services::squid::{
    apr1_crypt, hash_proxy_password, preserve_squid_secrets, redact_squid, render_squid_anchor,
    render_squid_conf, render_squid_conf_full, render_squid_users, DelayPoolScope, ProxyUser,
    SquidConfig, SquidDelayPool, SslBumpConfig,
};
use opnrs_services::webfilter::{render_squid_webfilter, FilterAction, WebFilterConfig};

const ALICE_HASH: &str = "$apr1$opnrsali$G9thltGryV6G0etmSTG5a0";
const BOB_HASH: &str = "$apr1$opnrsbob$qS47l/ANsTel8uZ6I.O8d0";

fn sample_user(username: &str, password_hash: &str) -> ProxyUser {
    ProxyUser {
        username: username.to_string(),
        password_hash: password_hash.to_string(),
        groups: vec!["staff".to_string()],
        description: String::new(),
    }
}

fn base_config() -> SquidConfig {
    SquidConfig {
        enabled: true,
        allowed_networks: vec!["192.168.1.0/24".to_string()],
        transparent_interfaces: vec!["em0".to_string()],
        transparent_https_interfaces: vec!["em0".to_string()],
        proxy_users: vec![
            sample_user("alice", ALICE_HASH),
            sample_user("bob", BOB_HASH),
        ],
        auth_children: 4,
        ssl_bump: SslBumpConfig {
            enabled: true,
            ca_cert_path: Some("/etc/ssl/opnrs/ca.crt".to_string()),
            ca_key_path: Some("/etc/ssl/opnrs/ca.key".to_string()),
            no_bump_domains: vec!["bank.example.test".to_string()],
            description: "inspect TLS".to_string(),
        },
        ssl_bump_port: 3129,
        delay_pools: vec![
            SquidDelayPool {
                name: "aggregate".to_string(),
                enabled: true,
                per_user: false,
                max_kbit: 512,
                restore_kbit: 256,
                scope: DelayPoolScope::All,
                description: String::new(),
            },
            SquidDelayPool {
                name: "per-user".to_string(),
                enabled: true,
                per_user: true,
                max_kbit: 1024,
                restore_kbit: 1024,
                scope: DelayPoolScope::Authenticated,
                description: "per user cap".to_string(),
            },
            SquidDelayPool {
                name: "disabled-pool".to_string(),
                enabled: false,
                per_user: false,
                max_kbit: 1000,
                restore_kbit: 1000,
                scope: DelayPoolScope::All,
                description: String::new(),
            },
        ],
        ..SquidConfig::default()
    }
}

fn empty_webfilter(
    enabled: bool,
    default_action: FilterAction,
    require_authentication: bool,
) -> WebFilterConfig {
    WebFilterConfig {
        enabled,
        default_action,
        require_authentication,
        policies: Vec::new(),
        categories: Vec::new(),
        sources: Vec::new(),
        block_pages: Vec::new(),
        log_matches: false,
        description: String::new(),
    }
}

#[test]
fn apr1_crypt_matches_openssl_vectors() {
    assert_eq!(
        apr1_crypt("secret", "x0afERZl"),
        "$apr1$x0afERZl$mCfCf5HDD7T99D0kvD/gx."
    );
    assert_eq!(
        apr1_crypt("password", "abcdefgh"),
        "$apr1$abcdefgh$FBwExRW4dCc8aL.OvjpIE1"
    );
    assert_eq!(
        apr1_crypt("a".repeat(80).as_str(), "12345678"),
        "$apr1$12345678$fwOkHB4T7/RASuPjh2DMQ0"
    );
    assert_eq!(
        apr1_crypt("héllo", "./AZaz09"),
        "$apr1$./AZaz09$wHTL23WM61hp3en6JZUjL0"
    );
    assert_eq!(apr1_crypt("ProxyAlice-2026!", "opnrsali"), ALICE_HASH);
}

#[test]
fn proxy_password_hashing_uses_random_salted_apr1_md5_crypt() {
    let first = hash_proxy_password("secret");
    let second = hash_proxy_password("secret");
    assert!(first.starts_with("$apr1$"));
    assert_ne!(first, second);
    let parts: Vec<&str> = first.split('$').collect();
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[0], "");
    assert_eq!(parts[1], "apr1");
    assert_eq!(parts[2].len(), 8);
    assert!(parts[2]
        .bytes()
        .all(|b| b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz".contains(&b)));
    assert_eq!(parts[3].len(), 22);
    assert_eq!(apr1_crypt("secret", parts[2]), first);
}

#[test]
fn users_file_and_debug_redaction() {
    let cfg = base_config();
    let users = render_squid_users(&cfg);
    assert_eq!(
        users,
        format!(
            "alice:{}\nbob:{}\n",
            cfg.proxy_users[0].password_hash, cfg.proxy_users[1].password_hash
        )
    );
    assert!(!users.starts_with('#'));
    let alice_hash = &cfg.proxy_users[0].password_hash;
    let debug_cfg = format!("{cfg:?}");
    assert!(!debug_cfg.contains(alice_hash));
    assert!(debug_cfg.contains("<redacted>"));
    let debug_user = format!("{:?}", cfg.proxy_users[0]);
    assert!(!debug_user.contains(alice_hash));
    assert!(debug_user.contains("<redacted>"));
}

#[test]
fn redact_and_preserve_proxy_secrets() {
    let original = base_config();
    let mut incoming = original.clone();
    redact_squid(&mut incoming);
    for user in &incoming.proxy_users {
        assert_eq!(user.password_hash, "[redacted]");
    }
    assert!(!incoming.validate().is_valid());
    preserve_squid_secrets(&mut incoming, &original);
    assert_eq!(incoming.proxy_users, original.proxy_users);
    assert!(incoming.validate().is_valid());

    // A fresh user carrying the placeholder is cleared and rejected.
    let mut fresh = original.clone();
    redact_squid(&mut fresh);
    fresh.proxy_users.push(ProxyUser {
        username: "mallory".to_string(),
        password_hash: "[redacted]".to_string(),
        groups: Vec::new(),
        description: String::new(),
    });
    preserve_squid_secrets(&mut fresh, &original);
    assert!(fresh.proxy_users[2].password_hash.is_empty());
    let report = fresh.validate();
    assert!(
        report
            .errors()
            .any(|issue| issue.path == "proxy_users[2].password_hash"
                && issue.code == "invalid_password_hash"),
        "{:?}",
        report.issues()
    );

    // A newly entered hash is left untouched.
    let mut new_password = original.clone();
    redact_squid(&mut new_password);
    new_password.proxy_users[0].password_hash = apr1_crypt("new-secret", "abcdefgh");
    let expected = new_password.proxy_users[0].password_hash.clone();
    preserve_squid_secrets(&mut new_password, &original);
    assert_eq!(new_password.proxy_users[0].password_hash, expected);
}

#[test]
fn legacy_squid_json_uses_new_defaults() {
    let cfg: SquidConfig = serde_json::from_str(
        r#"{"enabled":true,"listen_port":3128,"allowed_networks":["192.168.1.0/24"]}"#,
    )
    .unwrap();
    assert_eq!(cfg.auth_realm, "OPNrs Proxy");
    assert_eq!(cfg.auth_children, 5);
    assert_eq!(cfg.ssl_bump_port, 3129);
    assert!(!cfg.ssl_bump.enabled);
    assert!(cfg.proxy_users.is_empty());
    assert!(cfg.transparent_https_interfaces.is_empty());
    assert!(cfg.delay_pools.is_empty());

    let pool: SquidDelayPool = serde_json::from_str(r#"{"name":"limit"}"#).unwrap();
    assert!(pool.enabled);
    assert_eq!(pool.scope, DelayPoolScope::All);
    assert_eq!(pool.max_kbit, 1000);
    assert_eq!(pool.restore_kbit, 1000);

    let av: AntivirusConfig = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
    assert_eq!(av.icap_port, 1344);
    assert_eq!(av.min_memory_mb, 1536);
    assert_eq!(av.max_file_size_mb, 20);
}

#[test]
fn extended_configuration_validates() {
    let cfg = base_config();
    let report = cfg.validate();
    assert!(report.is_valid(), "{:?}", report.issues());
    assert_eq!(report.warning_count(), 0);
}

#[test]
fn proxy_auth_validation_errors() {
    let mut cfg = base_config();
    cfg.proxy_users[1].username = "alice".to_string();
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "proxy_users[1].username" && i.code == "duplicate_username"));

    let mut cfg = base_config();
    cfg.proxy_users[0].username = "bad user".to_string();
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "proxy_users[0].username" && i.code == "invalid_username"));

    let mut cfg = base_config();
    cfg.proxy_users[0].password_hash = "plaintext".to_string();
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "proxy_users[0].password_hash" && i.code == "invalid_password_hash"));

    let mut cfg = base_config();
    cfg.proxy_users[0].groups = vec!["staff".to_string(), "staff".to_string()];
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "proxy_users[0].groups[1]" && i.code == "duplicate_group"));

    let mut cfg = base_config();
    cfg.proxy_users[0].groups = vec!["bad/group".to_string()];
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "proxy_users[0].groups[0]" && i.code == "invalid_group"));

    let mut cfg = base_config();
    cfg.auth_children = 0;
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "auth_children" && i.code == "invalid_auth_children"));
    cfg.auth_children = 65;
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "auth_children" && i.code == "invalid_auth_children"));

    let mut cfg = base_config();
    cfg.auth_realm = "bad\nrealm".to_string();
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "auth_realm" && i.code == "invalid_auth_realm"));
    cfg.auth_realm.clear();
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "auth_realm" && i.code == "invalid_auth_realm"));
}

#[test]
fn ssl_bump_validation_errors() {
    let mut cfg = base_config();
    cfg.ssl_bump.ca_cert_path = None;
    cfg.ssl_bump.ca_key_path = None;
    let report = cfg.validate();
    assert!(report
        .errors()
        .any(|i| i.path == "ssl_bump.ca_cert_path" && i.code == "ssl_bump_ca_cert_required"));
    assert!(report
        .errors()
        .any(|i| i.path == "ssl_bump.ca_key_path" && i.code == "ssl_bump_ca_key_required"));

    let mut cfg = base_config();
    cfg.ssl_bump.ca_cert_path = Some("relative/ca.crt".to_string());
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "ssl_bump.ca_cert_path" && i.code == "invalid_path"));

    let mut cfg = base_config();
    cfg.ssl_bump.no_bump_domains = vec!["bad domain".to_string()];
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "ssl_bump.no_bump_domains[0]" && i.code == "invalid_domain"));

    let mut cfg = base_config();
    cfg.ssl_bump.no_bump_domains = vec![
        ".bank.example.test".to_string(),
        "payments.example.test".to_string(),
    ];
    assert!(cfg.validate().is_valid());

    let mut cfg = base_config();
    cfg.ssl_bump_port = 0;
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "ssl_bump_port" && i.code == "invalid_port"));
    cfg.ssl_bump_port = cfg.listen_port;
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "ssl_bump_port" && i.code == "invalid_port"));

    let mut cfg = base_config();
    cfg.ssl_bump.enabled = false;
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "transparent_https_interfaces" && i.code == "ssl_bump_required"));

    let mut cfg = base_config();
    cfg.transparent_https_interfaces = vec!["em0".to_string(), "em0".to_string()];
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "transparent_https_interfaces[1]" && i.code == "duplicate_interface"));

    let mut cfg = base_config();
    cfg.transparent_https_interfaces = vec!["BAD IFACE".to_string()];
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "transparent_https_interfaces[0]" && i.code == "invalid_ifname"));
}

#[test]
fn delay_pool_validation_errors() {
    let mut cfg = base_config();
    cfg.delay_pools[1].name = "aggregate".to_string();
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "delay_pools[1].name" && i.code == "duplicate_name"));

    let mut cfg = base_config();
    cfg.delay_pools[0].name = "bad pool".to_string();
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "delay_pools[0].name" && i.code == "invalid_name"));

    let mut cfg = base_config();
    cfg.delay_pools[0].max_kbit = 0;
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "delay_pools[0].max_kbit" && i.code == "out_of_range"));

    let mut cfg = base_config();
    cfg.delay_pools[0].restore_kbit = 1024;
    assert!(cfg
        .validate()
        .errors()
        .any(|i| i.path == "delay_pools[0].restore_kbit" && i.code == "restore_exceeds_max"));

    let mut cfg = base_config();
    cfg.proxy_users.clear();
    let report = cfg.validate();
    assert!(report
        .errors()
        .any(|i| i.path == "delay_pools[1].per_user" && i.code == "proxy_users_required"));
    assert!(report
        .errors()
        .any(|i| i.path == "delay_pools[1].scope" && i.code == "proxy_users_required"));
}

#[test]
fn render_squid_extensions() {
    let cfg = base_config();
    let conf = render_squid_conf(&cfg);
    assert!(conf.contains("http_port 127.0.0.1:3128 intercept"));
    assert!(conf.contains(
        "http_port 127.0.0.1:3129 ssl-bump cert=/etc/ssl/opnrs/ca.crt key=/etc/ssl/opnrs/ca.key"
    ));
    assert!(conf.contains(
        "auth_param basic program /usr/local/libexec/squid/basic_ncsa_auth /etc/opnrs/squid_users"
    ));
    assert!(conf.contains("auth_param basic children 4"));
    assert!(conf.contains("auth_param basic realm \"OPNrs Proxy\""));
    assert!(conf.contains("auth_param basic credentialsttl 2 hours"));
    assert!(conf.contains("acl wf_authenticated proxy_auth REQUIRED"));
    assert!(conf.contains("acl ssl_no_bump dstdomain .bank.example.test"));
    assert!(conf.contains("ssl_bump splice ssl_no_bump"));
    assert!(conf.contains("ssl_bump bump all"));
    assert!(conf.contains("delay_pools 2"));
    assert!(!conf.contains("delay_class 3 "));
    assert!(!conf.contains("disabled-pool"));
    assert!(conf.contains("delay_class 1 1"));
    assert!(conf.contains("delay_parameters 1 64000/32000"));
    assert!(conf.contains("delay_access 1 allow all"));
    assert!(conf.contains("delay_class 2 4"));
    assert!(conf.contains("delay_parameters 2 -1/-1 -1/-1 -1/-1 128000/128000"));
    assert!(conf.contains("delay_access 2 allow wf_authenticated"));
    assert!(conf.contains("delay_access 2 deny all"));
    // No webfilter or antivirus was supplied.
    assert!(!conf.contains("icap_enable"));

    let anchor = render_squid_anchor(&cfg);
    assert!(anchor.contains(
        "pass in quick on em0 inet proto tcp from 192.168.1.0/24 to any port 80 rdr-to 127.0.0.1 port 3128"
    ));
    assert!(anchor.contains(
        "pass in quick on em0 inet proto tcp from 192.168.1.0/24 to any port 443 rdr-to 127.0.0.1 port 3129"
    ));

    // HTTPS-only transparent interception does not redirect port 80.
    let mut https_only = cfg.clone();
    https_only.transparent_interfaces.clear();
    let anchor = render_squid_anchor(&https_only);
    assert!(anchor.contains("to any port 443 rdr-to 127.0.0.1 port 3129"));
    assert!(!anchor.contains("to any port 80 "));
    assert!(!render_squid_conf(&https_only).contains("http_port 127.0.0.1:3128 intercept"));
}

#[test]
fn render_squid_conf_remains_compatible_without_webfilter() {
    let cfg = SquidConfig {
        enabled: true,
        allowed_networks: vec!["192.168.1.0/24".to_string()],
        blocked_domains: vec!["ads.example.test".to_string()],
        transparent_interfaces: vec!["em0".to_string()],
        ..SquidConfig::default()
    };
    let conf = render_squid_conf(&cfg);
    assert!(conf.contains("http_port 127.0.0.1:3128 intercept"));
    assert!(conf.contains("acl allowed_networks src 192.168.1.0/24"));
    assert!(conf.contains("acl blocked_domains dstdomain .ads.example.test"));
    assert!(conf.contains("http_access deny blocked_domains"));
    assert!(conf.contains("http_access allow allowed_networks"));
    assert!(conf.contains("http_access deny all"));
    assert!(!conf.contains("auth_param"));
    assert!(!conf.contains("ssl-bump"));
    assert!(!conf.contains("icap_"));
    assert!(!conf.contains("delay_pools"));

    let disabled = empty_webfilter(false, FilterAction::Deny, true);
    assert_eq!(render_squid_conf_full(&cfg, Some(&disabled), None), conf);
}

#[test]
fn webfilter_rules_and_proxy_auth_are_rendered() {
    let cfg = SquidConfig {
        enabled: true,
        allowed_networks: vec!["192.168.1.0/24".to_string()],
        transparent_interfaces: vec!["em0".to_string()],
        ..SquidConfig::default()
    };
    let wf = empty_webfilter(true, FilterAction::Deny, true);
    let rules = render_squid_webfilter(&wf, &[]);
    let conf = render_squid_conf_full(&cfg, Some(&wf), None);
    assert!(conf.contains(
        "auth_param basic program /usr/local/libexec/squid/basic_ncsa_auth /etc/opnrs/squid_users"
    ));
    assert!(conf.contains("acl wf_authenticated proxy_auth REQUIRED"));
    for line in rules
        .acl_lines
        .iter()
        .chain(rules.access_lines.iter())
        .chain(rules.deny_info_lines.iter())
    {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            assert!(conf.contains(trimmed), "missing webfilter line: {trimmed}");
        }
    }

    let start = conf
        .find("http_access deny CONNECT !SSL_ports\n")
        .expect("CONNECT deny rule");
    let start = start + "http_access deny CONNECT !SSL_ports\n".len();
    let end = conf[start..]
        .find("http_reply_access allow all")
        .map(|offset| start + offset)
        .expect("http_reply_access");
    let section = conf[start..end].trim_end();
    assert!(section.ends_with("http_access deny all"), "{section}");

    // Default deny must not append the legacy blanket allowed_networks allow.
    let final_block = conf[start..end].trim();
    assert!(
        !final_block.ends_with("http_access allow allowed_networks\nhttp_access deny all"),
        "{conf}"
    );

    // Default allow keeps the existing allowed_networks allow before deny all.
    let allow_wf = empty_webfilter(true, FilterAction::Allow, false);
    let allow_conf = render_squid_conf_full(&cfg, Some(&allow_wf), None);
    let start = allow_conf
        .find("http_access deny CONNECT !SSL_ports\n")
        .expect("CONNECT deny rule")
        + "http_access deny CONNECT !SSL_ports\n".len();
    let end = allow_conf[start..]
        .find("http_reply_access allow all")
        .map(|offset| start + offset)
        .expect("http_reply_access");
    let section = allow_conf[start..end].trim_end();
    assert!(
        section.contains("http_access allow allowed_networks"),
        "{section}"
    );
    assert!(section.ends_with("http_access deny all"), "{section}");
    assert!(!allow_conf.contains("auth_param basic program"));
}

#[test]
fn antivirus_icap_configuration_is_rendered() {
    let cfg = base_config();
    let av = AntivirusConfig {
        enabled: true,
        ..AntivirusConfig::default()
    };
    let conf = render_squid_conf_full(&cfg, None, Some(&av));
    assert!(conf.contains("icap_enable on"));
    assert!(conf.contains("icap_preview_enable on"));
    assert!(conf.contains("icap_preview_size 1024"));
    assert!(conf.contains(
        "icap_service av_req reqmod_precache bypass=off icap://127.0.0.1:1344/squidclamav"
    ));
    assert!(conf.contains("adaptation_access av_req allow all"));

    let fail_open = AntivirusConfig {
        enabled: true,
        fail_open: true,
        icap_host: "::1".parse().unwrap(),
        icap_port: 1345,
        icap_service: "avscan".to_string(),
        ..AntivirusConfig::default()
    };
    let conf = render_squid_conf_full(&cfg, None, Some(&fail_open));
    assert!(conf.contains("icap_service av_req reqmod_precache bypass=on icap://[::1]:1345/avscan"));

    let disabled = AntivirusConfig::default();
    assert!(!render_squid_conf_full(&cfg, None, Some(&disabled)).contains("icap_enable"));
}
