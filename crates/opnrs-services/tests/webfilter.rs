use opnrs_core::Severity;
use opnrs_services::webfilter::{
    block_page_absolute_path, block_page_file_path, category_absolute_path, category_file_path,
    default_block_page, evaluate_webfilter, normalize_domain, normalize_policy_domain,
    parse_category_domains, render_block_page, render_block_pages, render_category_files,
    render_squid_webfilter, sanity_accept, skeleton_reason_matches_domain, squid_safe_name,
    BlockContext, BlockPage, CategorySource, CategorySourceFormat, FilterAction, FilterRequest,
    PolicySubject, WebCategory, WebFilterCategories, WebFilterConfig, WebFilterPolicy,
};
use std::collections::HashSet;
use std::net::IpAddr;

fn base_config() -> WebFilterConfig {
    WebFilterConfig {
        enabled: true,
        ..Default::default()
    }
}

fn policy(name: &str) -> WebFilterPolicy {
    WebFilterPolicy {
        name: name.to_string(),
        ..Default::default()
    }
}

fn request(host: &str, path: &str) -> FilterRequest {
    FilterRequest {
        host: host.to_string(),
        path: path.to_string(),
        ..Default::default()
    }
}

fn codes(cfg: &WebFilterConfig) -> Vec<(String, String)> {
    cfg.validate()
        .issues()
        .iter()
        .filter(|issue| issue.severity == Severity::Error)
        .map(|issue| (issue.path.clone(), issue.code.clone()))
        .collect()
}

fn has(cfg: &WebFilterConfig, path: &str, code: &str) -> bool {
    codes(cfg)
        .iter()
        .any(|(issue_path, issue_code)| issue_path == path && issue_code == code)
}

#[test]
fn defaults_and_serde_roundtrip() {
    let cfg = WebFilterConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.default_action, FilterAction::Allow);
    assert!(!cfg.require_authentication);
    assert!(cfg.policies.is_empty());
    assert!(cfg.categories.is_empty());
    assert!(cfg.sources.is_empty());
    assert!(cfg.block_pages.is_empty());
    assert!(cfg.log_matches);
    assert_eq!(cfg.description, "");
    assert!(cfg.validate().is_valid());

    let policy = WebFilterPolicy::default();
    assert!(policy.enabled);
    assert_eq!(policy.priority, 0);
    assert_eq!(policy.subject, PolicySubject::Any);
    assert_eq!(policy.action, FilterAction::Allow);
    assert!(policy.log);
    assert!(!policy.scan_antivirus);
    assert_eq!(policy.schedule, None);
    assert_eq!(policy.block_page, None);

    let source = CategorySource::default();
    assert!(source.enabled);
    assert_eq!(source.format, CategorySourceFormat::DomainList);
    assert_eq!(source.update_interval_secs, 86400);
    assert_eq!(source.sha256, None);
    assert_eq!(source.last_count, 0);
    assert!(source.domains.is_empty());

    let page = BlockPage::default();
    assert_eq!(page.title, "Web Filter Blocked");
    assert_eq!(page.body_html, "");
    assert_eq!(page.redirect_url, None);
    assert_eq!(default_block_page(), page);

    let context = BlockContext::default();
    assert_eq!(context.reason, "");
    assert_eq!(context.url, "");
    assert_eq!(context.user, "");
    assert_eq!(context.category, "");
    assert_eq!(context.policy, "");

    assert_eq!(FilterAction::Allow.as_str(), "allow");
    assert_eq!(FilterAction::Deny.as_str(), "deny");
    assert_eq!(FilterAction::parse(" ALLOW "), Some(FilterAction::Allow));
    assert_eq!(FilterAction::parse("deny"), Some(FilterAction::Deny));
    assert_eq!(FilterAction::parse("block"), None);

    assert_eq!(PolicySubject::default(), PolicySubject::Any);
    assert_eq!(PolicySubject::Any.kind_str(), "any");
    assert_eq!(PolicySubject::User("a".into()).kind_str(), "user");
    assert_eq!(PolicySubject::Group("a".into()).kind_str(), "group");
    assert_eq!(
        PolicySubject::Network("10.0.0.0/8".into()).kind_str(),
        "network"
    );
    assert_eq!(
        PolicySubject::Device("aa:bb:cc:dd:ee:ff".into()).kind_str(),
        "device"
    );

    let parsed: WebFilterConfig = toml::from_str(
        r#"
enabled = true
default_action = "deny"

[[policies]]
name = "block_bad"
action = "deny"
domains = [".bad.example"]
"#,
    )
    .unwrap();
    assert!(parsed.enabled);
    assert_eq!(parsed.default_action, FilterAction::Deny);
    assert_eq!(parsed.policies.len(), 1);
    assert!(parsed.policies[0].enabled);
    assert!(parsed.policies[0].log);
    assert_eq!(parsed.policies[0].subject, PolicySubject::Any);
    assert_eq!(parsed.policies[0].action, FilterAction::Deny);
    assert!(parsed.log_matches);

    let subject_json = serde_json::to_value(PolicySubject::User("alice".into())).unwrap();
    assert_eq!(
        subject_json,
        serde_json::json!({"type": "user", "value": "alice"})
    );
    let any_json = serde_json::to_value(PolicySubject::Any).unwrap();
    assert_eq!(any_json, serde_json::json!({"type": "any"}));
    let any_back: PolicySubject = serde_json::from_value(any_json).unwrap();
    assert_eq!(any_back, PolicySubject::Any);
    let device_back: PolicySubject =
        serde_json::from_str(r#"{"type":"device","value":"aa:bb:cc:dd:ee:ff"}"#).unwrap();
    assert_eq!(
        device_back,
        PolicySubject::Device("aa:bb:cc:dd:ee:ff".into())
    );

    let mut full = base_config();
    full.policies.push(WebFilterPolicy {
        name: "all_fields".into(),
        categories: vec!["social".into()],
        subject: PolicySubject::Group("staff".into()),
        action: FilterAction::Deny,
        block_page: Some("custom".into()),
        ..Default::default()
    });
    full.categories.push(WebCategory {
        name: "social".into(),
        domains: vec!["example.com".into()],
        description: "social".into(),
    });
    full.block_pages.push(BlockPage {
        name: "custom".into(),
        title: "Blocked".into(),
        body_html: "<p>{{reason}}</p>".into(),
        redirect_url: Some("https://portal.example.test/".into()),
        description: "custom".into(),
    });
    let json = serde_json::to_string(&full).unwrap();
    let back: WebFilterConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(full, back);
}

#[test]
fn domain_normalization_and_policy_domains() {
    assert_eq!(
        normalize_domain(" Example.COM. ").as_deref(),
        Some("example.com")
    );
    assert_eq!(
        normalize_domain("xn--mnchen-3ya.de").as_deref(),
        Some("xn--mnchen-3ya.de")
    );
    assert_eq!(normalize_domain("münchen.de"), None);
    assert_eq!(normalize_domain(""), None);
    assert_eq!(normalize_domain("   "), None);
    assert_eq!(normalize_domain("."), None);
    assert_eq!(normalize_domain(".example.com"), None);
    assert_eq!(normalize_domain("example.com.."), None);
    assert_eq!(normalize_domain("a..b"), None);
    assert_eq!(normalize_domain("-bad.example.com"), None);
    assert_eq!(normalize_domain("bad-.example.com"), None);
    assert_eq!(normalize_domain("bad_domain.example.com"), None);
    assert_eq!(normalize_domain("bad domain.example.com"), None);
    assert_eq!(normalize_domain("bad\nexample.com"), None);
    assert_eq!(normalize_domain("exa\u{0000}mple.com"), None);
    let long_label = format!("{}.com", "a".repeat(64));
    assert_eq!(normalize_domain(&long_label), None);
    let max_label = format!("{}.com", "a".repeat(63));
    assert!(normalize_domain(&max_label).is_some());
    let long_name = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(long_name.len(), 253);
    assert!(normalize_domain(&long_name).is_some());

    assert_eq!(
        normalize_policy_domain(".Example.COM.").as_deref(),
        Some(".example.com")
    );
    assert_eq!(
        normalize_policy_domain(" Example.COM ").as_deref(),
        Some("example.com")
    );
    assert_eq!(normalize_policy_domain("..example.com"), None);
    assert_eq!(normalize_policy_domain("."), None);
    assert_eq!(normalize_policy_domain("*.example.com"), None);
    assert_eq!(normalize_policy_domain(""), None);
}

#[test]
fn skeleton_domain_matching() {
    assert!(skeleton_reason_matches_domain(
        "www.Example.com.",
        ".example.com"
    ));
    assert!(skeleton_reason_matches_domain(
        "example.com",
        ".example.com"
    ));
    assert!(!skeleton_reason_matches_domain(
        "badexample.com",
        ".example.com"
    ));
    assert!(!skeleton_reason_matches_domain(
        "example.com.evil",
        ".example.com"
    ));
    assert!(skeleton_reason_matches_domain(
        "Example.COM.",
        "example.com"
    ));
    assert!(!skeleton_reason_matches_domain(
        "www.example.com",
        "example.com"
    ));
    assert!(!skeleton_reason_matches_domain("", "example.com"));
    assert!(!skeleton_reason_matches_domain("example.com", ""));
    assert!(!skeleton_reason_matches_domain("example.com", "."));
}

#[test]
fn parse_category_domains_domain_list_and_hosts() {
    let body = r#"
# full line comment
Example.COM. # trailing comment
.sub.example.com
*.wild.example.org
https://user:pass@Url.Example.net:8443/path?x=1
http://192.0.2.1/
||adblock.example.com^
-bad.example.com
bad_domain.example.com
example.com
"#;
    assert_eq!(
        parse_category_domains(CategorySourceFormat::DomainList, body),
        vec![
            "adblock.example.com".to_string(),
            "example.com".to_string(),
            "sub.example.com".to_string(),
            "url.example.net".to_string(),
            "wild.example.org".to_string(),
        ]
    );

    let hosts = "\u{feff}# hosts comment\n0.0.0.0 Ads.Example.com # comment\n127.0.0.1 tracker.example.net\n:: malware.example.org\n0.0.0.0\n0.0.0.0 # only comment\n192.0.2.10 ignored.example.com\nnot-an-ip plain.example.com\n0.0.0.0 duplicate.example.com extra.example.com\n0.0.0.0 duplicate.example.com\n";
    assert_eq!(
        parse_category_domains(CategorySourceFormat::HostsFile, hosts),
        vec![
            "ads.example.com".to_string(),
            "duplicate.example.com".to_string(),
            "ignored.example.com".to_string(),
            "malware.example.org".to_string(),
            "tracker.example.net".to_string(),
        ]
    );
}

#[test]
fn sanity_accept_boundaries() {
    assert!(!sanity_accept(0, 0));
    assert!(sanity_accept(0, 1));
    assert!(sanity_accept(0, 100_000));
    assert!(!sanity_accept(100, 0));
    assert!(!sanity_accept(100, 19));
    assert!(sanity_accept(100, 20));
    assert!(sanity_accept(100, 2000));
    assert!(!sanity_accept(100, 2001));
    assert!(sanity_accept(4, 1));
    assert!(sanity_accept(4, 1000));
    assert!(!sanity_accept(4, 1001));
    assert!(!sanity_accept(1000, 199));
    assert!(sanity_accept(1000, 200));
    assert!(sanity_accept(1000, 20_000));
    assert!(!sanity_accept(1000, 20_001));
    assert!(!sanity_accept(usize::MAX, 1));
}

#[test]
fn categories_compilation_and_matching() {
    let mut config = base_config();
    config.categories = vec![
        WebCategory {
            name: "ads".into(),
            domains: vec![
                "Ads.Example.com".into(),
                ".Tracker.Example.net".into(),
                "invalid_domain".into(),
                "ads.example.com".into(),
            ],
            description: String::new(),
        },
        WebCategory {
            name: "empty".into(),
            domains: Vec::new(),
            description: String::new(),
        },
    ];
    config.sources = vec![
        CategorySource {
            name: "source".into(),
            enabled: true,
            category: "ads".into(),
            domains: vec!["Source.Example.org".into(), "tracker.example.net".into()],
            ..Default::default()
        },
        CategorySource {
            name: "disabled".into(),
            enabled: false,
            category: "games".into(),
            domains: vec!["game.example.com".into()],
            ..Default::default()
        },
    ];

    let mut compiled = WebFilterCategories::from_config(&config);
    assert_eq!(compiled.category_names(), vec!["ads", "empty"]);
    assert_eq!(compiled.domain_count("ads"), 3);
    assert_eq!(compiled.domain_count("empty"), 0);
    assert_eq!(compiled.domain_count("games"), 0);
    assert_eq!(compiled.domain_count("missing"), 0);
    assert_eq!(
        compiled.categories.get("ads").unwrap(),
        &vec![
            "ads.example.com".to_string(),
            "source.example.org".to_string(),
            "tracker.example.net".to_string(),
        ]
    );

    assert!(compiled.matches_host("ads", "ads.example.com"));
    assert!(compiled.matches_host("ads", "sub.ads.example.com"));
    assert!(compiled.matches_host("ads", "ADS.EXAMPLE.COM."));
    assert!(compiled.matches_host("ads", "tracker.example.net"));
    assert!(compiled.matches_host("ads", "deep.tracker.example.net"));
    assert!(compiled.matches_host("ads", "source.example.org"));
    assert!(!compiled.matches_host("ads", "badads.example.com"));
    assert!(!compiled.matches_host("ads", "example.net"));
    assert!(!compiled.matches_host("ads", ""));
    assert!(!compiled.matches_host("missing", "ads.example.com"));
    assert!(!compiled.matches_host("empty", "ads.example.com"));

    compiled.add_domains(
        "empty",
        [
            "New.Example.com".to_string(),
            "new.example.com".to_string(),
            "bad_domain".to_string(),
            ".Sub.Example.com".to_string(),
        ],
    );
    assert_eq!(compiled.domain_count("empty"), 2);
    assert_eq!(
        compiled.categories.get("empty").unwrap(),
        &vec!["new.example.com".to_string(), "sub.example.com".to_string()]
    );
    assert!(compiled.matches_host("empty", "sub.example.com"));
    assert_eq!(compiled.category_names(), vec!["ads", "empty"]);
}

#[test]
fn filter_request_from_url() {
    let groups = vec!["staff".to_string(), "admins".to_string()];
    let ip: IpAddr = "192.0.2.5".parse().unwrap();
    let req = FilterRequest::from_url(
        Some("alice"),
        &groups,
        Some(ip),
        Some("AA:BB:CC:DD:EE:FF"),
        "http://Example.COM:8080/Path/Page?q=1#frag",
    );
    assert_eq!(req.user.as_deref(), Some("alice"));
    assert_eq!(req.groups, groups);
    assert_eq!(req.ip, Some(ip));
    assert_eq!(req.device.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
    assert_eq!(req.host, "example.com");
    assert_eq!(req.path, "/Path/Page?q=1#frag");

    let no_path = FilterRequest::from_url(None, &[], None, None, "https://Example.COM:8443");
    assert_eq!(no_path.host, "example.com");
    assert_eq!(no_path.path, "/");
    assert_eq!(no_path.user, None);
    assert_eq!(no_path.device, None);
    assert_eq!(no_path.groups, Vec::<String>::new());

    let schemeless = FilterRequest::from_url(None, &[], None, None, "example.com/foo?x=1");
    assert_eq!(schemeless.host, "example.com");
    assert_eq!(schemeless.path, "/foo?x=1");

    let ipv6 = FilterRequest::from_url(None, &[], None, None, "http://[2001:DB8::1]:3128/a");
    assert_eq!(ipv6.host, "2001:db8::1");
    assert_eq!(ipv6.path, "/a");

    let userinfo = FilterRequest::from_url(None, &[], None, None, "http://user:pass@example.com/x");
    assert_eq!(userinfo.host, "example.com");
    assert_eq!(userinfo.path, "/x");

    let query_only = FilterRequest::from_url(None, &[], None, None, "http://example.com?x=1");
    assert_eq!(query_only.host, "example.com");
    assert_eq!(query_only.path, "/?x=1");

    let default_req = FilterRequest::default();
    assert_eq!(default_req.host, "");
    assert_eq!(default_req.path, "");
    assert_eq!(default_req.user, None);
    assert_eq!(default_req.ip, None);
}

#[test]
fn evaluate_requires_authentication() {
    let mut config = base_config();
    config.require_authentication = true;
    let mut deny = policy("deny_all");
    deny.domains = vec![".example.com".into()];
    deny.action = FilterAction::Deny;
    config.policies.push(deny);

    for user in [None, Some(""), Some("   ")] {
        let mut req = request("www.example.com", "/");
        req.user = user.map(str::to_string);
        let decision = evaluate_webfilter(
            &config,
            &req,
            &WebFilterCategories::from_config(&config),
            None,
        );
        assert_eq!(decision.action, FilterAction::Deny);
        assert_eq!(decision.matched_policy, None);
        assert_eq!(decision.reason, "authentication required");
        assert_eq!(decision.block_page, None);
        assert!(!decision.scan_antivirus);
        assert_eq!(decision.specificity, 0);
    }

    let mut req = request("www.example.com", "/");
    req.user = Some("alice".into());
    let decision = evaluate_webfilter(
        &config,
        &req,
        &WebFilterCategories::from_config(&config),
        None,
    );
    assert_eq!(decision.action, FilterAction::Deny);
    assert_eq!(decision.matched_policy.as_deref(), Some("deny_all"));
    assert_eq!(decision.reason, "matched policy deny_all");
}

#[test]
fn evaluate_default_action_disabled_policies_and_fields() {
    let mut config = base_config();
    config.default_action = FilterAction::Deny;
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(&config, &request("example.com", "/"), &compiled, None);
    assert_eq!(decision.action, FilterAction::Deny);
    assert_eq!(decision.matched_policy, None);
    assert_eq!(decision.reason, "default action");
    assert_eq!(decision.block_page, None);
    assert!(!decision.scan_antivirus);
    assert_eq!(decision.specificity, 0);

    config.default_action = FilterAction::Allow;
    let mut disabled = policy("disabled");
    disabled.enabled = false;
    disabled.domains = vec!["example.com".into()];
    disabled.action = FilterAction::Deny;
    disabled.block_page = Some("custom".into());
    config.policies.push(disabled);
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(&config, &request("example.com", "/"), &compiled, None);
    assert_eq!(decision.action, FilterAction::Allow);
    assert_eq!(decision.matched_policy, None);
    assert_eq!(decision.reason, "default action");

    let mut deny = policy("deny_example");
    deny.domains = vec!["example.com".into()];
    deny.action = FilterAction::Deny;
    deny.block_page = Some("custom".into());
    deny.scan_antivirus = true;
    config.policies.push(deny);
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(&config, &request("EXAMPLE.com.", "/"), &compiled, None);
    assert_eq!(decision.action, FilterAction::Deny);
    assert_eq!(decision.matched_policy.as_deref(), Some("deny_example"));
    assert_eq!(decision.reason, "matched policy deny_example");
    assert_eq!(decision.block_page.as_deref(), Some("custom"));
    assert!(decision.scan_antivirus);
    assert_eq!(decision.specificity, 1000 + "example.com".len() as u32);

    let mut allow = policy("allow_example");
    allow.domains = vec!["example.com".into()];
    allow.action = FilterAction::Allow;
    allow.block_page = Some("custom".into());
    allow.scan_antivirus = true;
    config.policies = vec![allow];
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(&config, &request("example.com", "/"), &compiled, None);
    assert_eq!(decision.action, FilterAction::Allow);
    assert_eq!(decision.matched_policy.as_deref(), Some("allow_example"));
    assert_eq!(decision.block_page, None);
    assert!(decision.scan_antivirus);
}

#[test]
fn evaluate_specificity_and_tie_breaking() {
    let mut config = base_config();
    let mut exact_allow = policy("exact_allow");
    exact_allow.domains = vec!["login.example.com".into()];
    exact_allow.action = FilterAction::Allow;
    let mut suffix_deny = policy("suffix_deny");
    suffix_deny.domains = vec![".example.com".into()];
    suffix_deny.action = FilterAction::Deny;
    suffix_deny.priority = 0;
    config.policies = vec![suffix_deny, exact_allow];
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(&config, &request("login.example.com", "/"), &compiled, None);
    assert_eq!(decision.action, FilterAction::Allow);
    assert_eq!(decision.matched_policy.as_deref(), Some("exact_allow"));
    assert_eq!(
        decision.specificity,
        1000 + "login.example.com".chars().count() as u32
    );

    let mut allow = policy("allow_policy");
    allow.domains = vec!["example.com".into()];
    allow.action = FilterAction::Allow;
    allow.priority = 100;
    let mut deny = policy("deny_policy");
    deny.domains = vec!["example.com".into()];
    deny.action = FilterAction::Deny;
    deny.priority = 0;
    config.policies = vec![deny, allow];
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(&config, &request("example.com", "/"), &compiled, None);
    assert_eq!(decision.action, FilterAction::Allow);
    assert_eq!(decision.matched_policy.as_deref(), Some("allow_policy"));

    let mut deny_high = policy("deny_high");
    deny_high.domains = vec!["example.com".into()];
    deny_high.action = FilterAction::Deny;
    deny_high.priority = 5;
    let mut deny_low = policy("deny_low");
    deny_low.domains = vec!["example.com".into()];
    deny_low.action = FilterAction::Deny;
    deny_low.priority = 2;
    config.policies = vec![deny_high, deny_low];
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(&config, &request("example.com", "/"), &compiled, None);
    assert_eq!(decision.matched_policy.as_deref(), Some("deny_low"));

    let mut beta = policy("beta");
    beta.domains = vec!["example.com".into()];
    beta.action = FilterAction::Deny;
    let mut alpha = policy("alpha");
    alpha.domains = vec!["example.com".into()];
    alpha.action = FilterAction::Deny;
    config.policies = vec![beta, alpha];
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(&config, &request("example.com", "/"), &compiled, None);
    assert_eq!(decision.matched_policy.as_deref(), Some("alpha"));

    let mut path = policy("path_policy");
    path.paths = vec!["/admin".into()];
    path.action = FilterAction::Deny;
    let mut keyword = policy("keyword_policy");
    keyword.keywords = vec!["admin".into()];
    keyword.action = FilterAction::Deny;
    let mut category = policy("category_policy");
    category.categories = vec!["ads".into()];
    category.action = FilterAction::Deny;
    config.categories = vec![WebCategory {
        name: "ads".into(),
        domains: vec!["www.example.com".into()],
        description: String::new(),
    }];
    config.policies = vec![category.clone(), keyword.clone(), path.clone()];
    let compiled = WebFilterCategories::from_config(&config);
    let req = request("www.example.com", "/admin/panel?x=1");
    let decision = evaluate_webfilter(&config, &req, &compiled, None);
    assert_eq!(decision.matched_policy.as_deref(), Some("path_policy"));
    assert_eq!(decision.specificity, 600 + "/admin".chars().count() as u32);

    config.policies = vec![category.clone(), keyword.clone()];
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(&config, &req, &compiled, None);
    assert_eq!(decision.matched_policy.as_deref(), Some("keyword_policy"));
    assert_eq!(decision.specificity, 400 + "admin".chars().count() as u32);

    config.policies = vec![category];
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(&config, &req, &compiled, None);
    assert_eq!(decision.matched_policy.as_deref(), Some("category_policy"));
    assert_eq!(decision.specificity, 200 + "ads".chars().count() as u32);

    config.policies = vec![keyword];
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(
        &config,
        &request("www.example.com", "/admin"),
        &compiled,
        None,
    );
    assert_eq!(decision.matched_policy.as_deref(), Some("keyword_policy"));
    assert_eq!(decision.specificity, 400 + "admin".chars().count() as u32);

    let mut best = policy("best_criterion");
    best.domains = vec![".example.com".into()];
    best.paths = vec!["/admin".into()];
    best.keywords = vec!["www".into()];
    best.action = FilterAction::Deny;
    config.policies = vec![best];
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(
        &config,
        &request("www.example.com", "/admin"),
        &compiled,
        None,
    );
    assert_eq!(decision.matched_policy.as_deref(), Some("best_criterion"));
    assert_eq!(
        decision.specificity,
        800 + "example.com".chars().count() as u32
    );
}

#[test]
fn evaluate_subject_matching_and_bonus() {
    let mut config = base_config();
    let mut user_policy = policy("user_policy");
    user_policy.subject = PolicySubject::User("Alice".into());
    user_policy.domains = vec!["example.com".into()];
    user_policy.action = FilterAction::Deny;
    let mut group_policy = policy("group_policy");
    group_policy.subject = PolicySubject::Group("Staff".into());
    group_policy.domains = vec!["example.com".into()];
    group_policy.action = FilterAction::Deny;
    let mut network_policy = policy("network_policy");
    network_policy.subject = PolicySubject::Network("192.0.2.0/24".into());
    network_policy.domains = vec!["example.com".into()];
    network_policy.action = FilterAction::Deny;
    let mut device_policy = policy("device_policy");
    device_policy.subject = PolicySubject::Device("AA:BB:CC:DD:EE:FF".into());
    device_policy.domains = vec!["example.com".into()];
    device_policy.action = FilterAction::Deny;
    config.policies = vec![user_policy, group_policy, network_policy, device_policy];
    let compiled = WebFilterCategories::from_config(&config);

    let mut req = request("example.com", "/");
    req.user = Some("alice".into());
    let decision = evaluate_webfilter(&config, &req, &compiled, None);
    assert_eq!(decision.matched_policy.as_deref(), Some("user_policy"));
    assert_eq!(
        decision.specificity,
        1000 + "example.com".chars().count() as u32 + 10
    );

    let mut req = request("example.com", "/");
    req.user = Some("bob".into());
    req.groups = vec!["students".into(), "STAFF".into()];
    let decision = evaluate_webfilter(&config, &req, &compiled, None);
    assert_eq!(decision.matched_policy.as_deref(), Some("group_policy"));

    let mut req = request("example.com", "/");
    req.groups = vec!["student".into()];
    req.ip = Some("198.51.100.7".parse().unwrap());
    let decision = evaluate_webfilter(&config, &req, &compiled, None);
    assert_eq!(decision.action, FilterAction::Allow);
    assert_eq!(decision.matched_policy, None);

    let mut req = request("example.com", "/");
    req.ip = Some("192.0.2.55".parse().unwrap());
    let decision = evaluate_webfilter(&config, &req, &compiled, None);
    assert_eq!(decision.matched_policy.as_deref(), Some("network_policy"));

    let mut req = request("example.com", "/");
    req.device = Some("aa-bb-cc-dd-ee-ff".into());
    let decision = evaluate_webfilter(&config, &req, &compiled, None);
    assert_eq!(decision.matched_policy.as_deref(), Some("device_policy"));

    let mut req = request("example.com", "/");
    req.device = Some("aa:bb:cc:dd:ee:00".into());
    let decision = evaluate_webfilter(&config, &req, &compiled, None);
    assert_eq!(decision.matched_policy, None);

    let mut any_allow = policy("any_allow");
    any_allow.domains = vec!["example.com".into()];
    any_allow.action = FilterAction::Allow;
    let mut user_deny = policy("user_deny");
    user_deny.subject = PolicySubject::User("alice".into());
    user_deny.domains = vec!["example.com".into()];
    user_deny.action = FilterAction::Deny;
    config.policies = vec![any_allow, user_deny];
    let compiled = WebFilterCategories::from_config(&config);
    let mut req = request("example.com", "/");
    req.user = Some("alice".into());
    let decision = evaluate_webfilter(&config, &req, &compiled, None);
    assert_eq!(decision.action, FilterAction::Deny);
    assert_eq!(decision.matched_policy.as_deref(), Some("user_deny"));
    let mut req = request("example.com", "/");
    req.user = Some("bob".into());
    let decision = evaluate_webfilter(&config, &req, &compiled, None);
    assert_eq!(decision.action, FilterAction::Allow);
    assert_eq!(decision.matched_policy.as_deref(), Some("any_allow"));
}

#[test]
fn evaluate_schedules_categories_and_normalization() {
    let mut config = base_config();
    config.categories = vec![WebCategory {
        name: "ads".into(),
        domains: vec!["ads.example.com".into()],
        description: String::new(),
    }];
    let mut scheduled = policy("scheduled");
    scheduled.domains = vec![".bad.example".into()];
    scheduled.action = FilterAction::Deny;
    scheduled.schedule = Some("work".into());
    let mut category = policy("category");
    category.categories = vec!["ads".into()];
    category.action = FilterAction::Deny;
    config.policies = vec![scheduled, category];
    let compiled = WebFilterCategories::from_config(&config);

    let bad = request("sub.bad.example", "/");
    let decision = evaluate_webfilter(&config, &bad, &compiled, None);
    assert_eq!(decision.matched_policy.as_deref(), Some("scheduled"));
    assert_eq!(decision.action, FilterAction::Deny);

    let active: HashSet<String> = ["work".to_string()].into_iter().collect();
    let decision = evaluate_webfilter(&config, &bad, &compiled, Some(&active));
    assert_eq!(decision.matched_policy.as_deref(), Some("scheduled"));

    let inactive: HashSet<String> = ["home".to_string()].into_iter().collect();
    let decision = evaluate_webfilter(&config, &bad, &compiled, Some(&inactive));
    assert_eq!(decision.action, FilterAction::Allow);
    assert_eq!(decision.matched_policy, None);
    assert_eq!(decision.reason, "default action");

    let ads = request("ADS.EXAMPLE.COM.", "");
    let decision = evaluate_webfilter(&config, &ads, &compiled, Some(&inactive));
    assert_eq!(decision.matched_policy.as_deref(), Some("category"));
    assert_eq!(decision.specificity, 200 + "ads".chars().count() as u32);

    let good = request("good.example", "");
    let decision = evaluate_webfilter(&config, &good, &compiled, Some(&inactive));
    assert_eq!(decision.action, FilterAction::Allow);
    assert_eq!(decision.matched_policy, None);

    let mut path_policy = policy("path_policy");
    path_policy.paths = vec!["/admin".into()];
    path_policy.action = FilterAction::Deny;
    config.policies = vec![path_policy];
    let compiled = WebFilterCategories::from_config(&config);
    let decision = evaluate_webfilter(&config, &request("example.com", "admin"), &compiled, None);
    assert_eq!(decision.matched_policy.as_deref(), Some("path_policy"));
    let decision = evaluate_webfilter(&config, &request("example.com", "/other"), &compiled, None);
    assert_eq!(decision.matched_policy, None);
}

#[test]
fn block_page_rendering_escapes_and_redirects() {
    let page = default_block_page();
    let ctx = BlockContext {
        reason: "Blocked by policy <b>".into(),
        url: "http://evil.example/?a=1&b=2".into(),
        user: "<script>alert(1)</script>".into(),
        category: "Adult & Co".into(),
        policy: "p'1\"".into(),
    };
    let html = render_block_page(&page, &ctx);
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("<meta charset=\"utf-8\">"));
    assert!(html.contains("<title>Web Filter Blocked</title>"));
    assert!(html.contains("Blocked by policy &lt;b&gt;"));
    assert!(html.contains("http://evil.example/?a=1&amp;b=2"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>"));
    assert!(html.contains("Adult &amp; Co"));
    assert!(html.contains("p&#39;1&quot;"));
    assert!(html.contains("Please go back and try again"));
    assert!(!html.contains("{{"));

    let custom = BlockPage {
        name: "custom".into(),
        title: "Title <x>".into(),
        body_html: "<p>{{title}}|{{reason}}|{{url}}|{{user}}|{{category}}|{{policy}}|support={{support_url}}|{{unknown}}</p>".into(),
        redirect_url: Some("https://portal.example.test/blocked?a=1&b=2".into()),
        description: String::new(),
    };
    let html = render_block_page(&custom, &ctx);
    assert!(html.contains("<title>Title &lt;x&gt;</title>"));
    assert!(html.contains(
        "<p>Title &lt;x&gt;|Blocked by policy &lt;b&gt;|http://evil.example/?a=1&amp;b=2|&lt;script&gt;alert(1)&lt;/script&gt;|Adult &amp; Co|p&#39;1&quot;|support=|{{unknown}}</p>"
    ));
    assert!(html.contains(
        "<meta http-equiv=\"refresh\" content=\"0;url=https://portal.example.test/blocked?a=1&amp;b=2\">"
    ));
    assert!(
        html.contains("<a href=\"https://portal.example.test/blocked?a=1&amp;b=2\">Continue</a>")
    );

    let empty_title = BlockPage {
        name: "empty".into(),
        title: String::new(),
        body_html: String::new(),
        redirect_url: None,
        description: String::new(),
    };
    let html = render_block_page(&empty_title, &ctx);
    assert!(html.contains("<title>Web Filter Blocked</title>"));

    let unsafe_redirect = BlockPage {
        name: "unsafe".into(),
        title: "Blocked".into(),
        body_html: String::new(),
        redirect_url: Some("javascript:alert(1)".into()),
        description: String::new(),
    };
    let html = render_block_page(&unsafe_redirect, &ctx);
    assert!(!html.contains("http-equiv=\"refresh\""));
    assert!(!html.contains("javascript:"));
    assert!(!html.contains("redirect-fallback"));

    let injection_ctx = BlockContext {
        reason: "r".into(),
        url: "u".into(),
        user: "{{policy}}".into(),
        category: "c".into(),
        policy: "P".into(),
    };
    let template = BlockPage {
        name: "tpl".into(),
        title: "T".into(),
        body_html: "<p>{{user}}|{{policy}}</p>".into(),
        redirect_url: None,
        description: String::new(),
    };
    let html = render_block_page(&template, &injection_ctx);
    assert!(html.contains("<p>{{policy}}|P</p>"));
}

#[test]
fn safe_names_and_file_paths() {
    assert_eq!(squid_safe_name("Adult"), "adult");
    assert_eq!(squid_safe_name("My Policy!"), "my_policy");
    assert_eq!(squid_safe_name("a--b"), "a_b");
    assert_eq!(squid_safe_name("A_B"), "a_b");
    assert_eq!(squid_safe_name("123"), "x123");
    assert_eq!(squid_safe_name(""), "x");
    assert_eq!(squid_safe_name("---"), "x");
    assert_eq!(squid_safe_name("café"), "caf");
    assert_eq!(squid_safe_name("!!Hello??World!!"), "hello_world");
    assert_eq!(squid_safe_name("a.b"), "a_b");
    let long = "A".repeat(100);
    let safe = squid_safe_name(&long);
    assert_eq!(safe.len(), 64);
    assert!(safe.chars().all(|c| c == 'a'));

    assert_eq!(
        block_page_file_path("My Policy!"),
        "etc/opnrs/webfilter/block_pages/ERR_OPNRS_my_policy.html"
    );
    assert_eq!(
        block_page_absolute_path("My Policy!"),
        "/etc/opnrs/webfilter/block_pages/ERR_OPNRS_my_policy.html"
    );
    assert_eq!(
        category_file_path("Adult/Content"),
        "etc/opnrs/webfilter/categories/adult_content.txt"
    );
    assert_eq!(
        category_absolute_path("Adult/Content"),
        "/etc/opnrs/webfilter/categories/adult_content.txt"
    );
    assert!(!category_file_path("..").contains(".."));
    assert!(!block_page_file_path("..").contains(".."));
}

#[test]
fn category_files_rendering() {
    let mut config = base_config();
    config.categories = vec![
        WebCategory {
            name: "ads".into(),
            domains: vec![
                "Ads.Example.com".into(),
                ".Tracker.example.net".into(),
                "ads.example.com".into(),
                "bad_domain".into(),
            ],
            description: String::new(),
        },
        WebCategory {
            name: "empty".into(),
            domains: Vec::new(),
            description: String::new(),
        },
    ];
    config.sources = vec![
        CategorySource {
            name: "source".into(),
            enabled: true,
            category: "ads".into(),
            domains: vec!["source.example.org".into()],
            ..Default::default()
        },
        CategorySource {
            name: "disabled".into(),
            enabled: false,
            category: "games".into(),
            domains: vec!["game.example.com".into()],
            ..Default::default()
        },
        CategorySource {
            name: "malware_feed".into(),
            enabled: true,
            category: "malware".into(),
            domains: vec!["mal.example.com".into()],
            ..Default::default()
        },
    ];
    let mut policy_ref = policy("custom_policy");
    policy_ref.categories = vec!["custom".into()];
    config.policies.push(policy_ref);

    let files = render_category_files(&config);
    let paths: Vec<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "etc/opnrs/webfilter/categories/ads.txt",
            "etc/opnrs/webfilter/categories/custom.txt",
            "etc/opnrs/webfilter/categories/empty.txt",
            "etc/opnrs/webfilter/categories/malware.txt",
        ]
    );
    let content = |path: &str| {
        files
            .iter()
            .find(|(file_path, _)| file_path == path)
            .map(|(_, content)| content.as_str())
            .unwrap()
    };
    assert_eq!(
        content("etc/opnrs/webfilter/categories/ads.txt"),
        "# Managed by opnrs - do not edit\n.ads.example.com\n.source.example.org\n.tracker.example.net\n"
    );
    assert_eq!(
        content("etc/opnrs/webfilter/categories/custom.txt"),
        "# Managed by opnrs - do not edit\n"
    );
    assert_eq!(
        content("etc/opnrs/webfilter/categories/empty.txt"),
        "# Managed by opnrs - do not edit\n"
    );
    assert_eq!(
        content("etc/opnrs/webfilter/categories/malware.txt"),
        "# Managed by opnrs - do not edit\n.mal.example.com\n"
    );
}

#[test]
fn block_pages_rendering() {
    let mut config = base_config();
    config.block_pages = vec![
        BlockPage {
            name: "custom".into(),
            title: "Blocked <Custom>".into(),
            body_html: "<p>{{policy}} blocked {{url}}</p>".into(),
            redirect_url: Some("https://portal.example.test/".into()),
            description: String::new(),
        },
        BlockPage {
            name: "blank".into(),
            title: String::new(),
            body_html: String::new(),
            redirect_url: None,
            description: String::new(),
        },
    ];

    let mut deny_a = policy("deny_a");
    deny_a.categories = vec!["ads".into()];
    deny_a.domains = vec!["a.example".into()];
    deny_a.action = FilterAction::Deny;
    deny_a.block_page = Some("custom".into());
    let mut deny_b = policy("deny_b");
    deny_b.categories = vec!["ads & more".into()];
    deny_b.domains = vec!["b.example".into()];
    deny_b.action = FilterAction::Deny;
    let mut deny_c = policy("deny_c");
    deny_c.domains = vec!["c.example".into()];
    deny_c.action = FilterAction::Deny;
    deny_c.block_page = Some("missing".into());
    let mut allow = policy("allow_a");
    allow.domains = vec!["allow.example".into()];
    allow.action = FilterAction::Allow;
    allow.block_page = Some("custom".into());
    let mut disabled = policy("disabled_deny");
    disabled.enabled = false;
    disabled.domains = vec!["disabled.example".into()];
    disabled.action = FilterAction::Deny;
    config.policies = vec![deny_a, deny_b, deny_c, allow, disabled];

    let files = render_block_pages(&config);
    let paths: Vec<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "etc/opnrs/webfilter/block_pages/ERR_OPNRS_deny_a.html",
            "etc/opnrs/webfilter/block_pages/ERR_OPNRS_deny_b.html",
            "etc/opnrs/webfilter/block_pages/ERR_OPNRS_deny_c.html",
        ]
    );
    let content = |path: &str| {
        files
            .iter()
            .find(|(file_path, _)| file_path == path)
            .map(|(_, content)| content.as_str())
            .unwrap()
    };
    let deny_a_html = content("etc/opnrs/webfilter/block_pages/ERR_OPNRS_deny_a.html");
    assert!(deny_a_html.contains("<title>Blocked &lt;Custom&gt;</title>"));
    assert!(deny_a_html.contains("<p>deny_a blocked </p>"));
    assert!(deny_a_html
        .contains("<meta http-equiv=\"refresh\" content=\"0;url=https://portal.example.test/\">"));

    let deny_b_html = content("etc/opnrs/webfilter/block_pages/ERR_OPNRS_deny_b.html");
    assert!(deny_b_html.contains("<title>Web Filter Blocked</title>"));
    assert!(deny_b_html.contains("Blocked by policy deny_b"));
    assert!(deny_b_html.contains("ads &amp; more"));
    assert!(deny_b_html.contains("Please go back and try again"));

    let deny_c_html = content("etc/opnrs/webfilter/block_pages/ERR_OPNRS_deny_c.html");
    assert!(deny_c_html.contains("<title>Web Filter Blocked</title>"));
    assert!(deny_c_html.contains("Blocked by policy deny_c"));
}

#[test]
fn squid_webfilter_disabled() {
    let mut config = base_config();
    config.enabled = false;
    config.default_action = FilterAction::Deny;
    config.require_authentication = true;
    let mut p = policy("deny");
    p.domains = vec![".bad.example".into()];
    p.action = FilterAction::Deny;
    config.policies.push(p);
    config.categories.push(WebCategory {
        name: "ads".into(),
        domains: vec!["ads.example.com".into()],
        description: String::new(),
    });
    let rules = render_squid_webfilter(&config, &[("alice".into(), vec!["staff".into()])]);
    assert!(rules.acl_lines.is_empty());
    assert!(rules.access_lines.is_empty());
    assert!(rules.deny_info_lines.is_empty());
    assert!(!rules.uses_proxy_auth);
    assert_eq!(rules.default_action, FilterAction::Deny);
}

#[test]
fn squid_webfilter_rendering_order_subjects_and_matchers() {
    let mut config = base_config();
    config.categories = vec![
        WebCategory {
            name: "ads".into(),
            domains: vec!["ads.example.com".into()],
            description: String::new(),
        },
        WebCategory {
            name: "adult".into(),
            domains: vec!["adult.example.com".into()],
            description: String::new(),
        },
        WebCategory {
            name: "unused".into(),
            domains: vec!["unused.example.com".into()],
            description: String::new(),
        },
    ];
    config.block_pages = vec![
        BlockPage {
            name: "custom".into(),
            title: "Blocked".into(),
            body_html: String::new(),
            redirect_url: Some("https://portal.example.test/blocked".into()),
            description: String::new(),
        },
        BlockPage {
            name: "plain".into(),
            title: "Blocked".into(),
            body_html: String::new(),
            redirect_url: None,
            description: String::new(),
        },
    ];

    let mut cat_allow = policy("cat_allow");
    cat_allow.categories = vec!["ads".into()];
    cat_allow.action = FilterAction::Allow;
    let mut kw_deny = policy("kw_deny");
    kw_deny.keywords = vec!["malware".into()];
    kw_deny.action = FilterAction::Deny;
    kw_deny.block_page = Some("plain".into());
    let mut path_deny = policy("path_deny");
    path_deny.paths = vec!["/admin".into()];
    path_deny.action = FilterAction::Deny;
    path_deny.priority = 5;
    path_deny.block_page = Some("custom".into());
    let mut suffix_deny = policy("suffix_deny");
    suffix_deny.domains = vec![".bad.example".into()];
    suffix_deny.action = FilterAction::Deny;
    suffix_deny.priority = 1;
    let mut exact_allow = policy("exact_allow");
    exact_allow.domains = vec!["good.example".into()];
    exact_allow.action = FilterAction::Allow;
    exact_allow.priority = 10;
    let mut group_deny = policy("group_deny");
    group_deny.subject = PolicySubject::Group("staff".into());
    group_deny.domains = vec![".groupbad.example".into()];
    group_deny.action = FilterAction::Deny;
    group_deny.block_page = Some("plain".into());
    let mut user_allow = policy("user_allow");
    user_allow.subject = PolicySubject::User("alice".into());
    user_allow.domains = vec!["user.example".into()];
    user_allow.action = FilterAction::Allow;
    let mut net_deny = policy("net_deny");
    net_deny.subject = PolicySubject::Network("192.0.2.0/24".into());
    net_deny.domains = vec![".netbad.example".into()];
    net_deny.action = FilterAction::Deny;
    net_deny.block_page = Some("plain".into());
    let mut device_allow = policy("device_allow");
    device_allow.subject = PolicySubject::Device("AA:BB:CC:DD:EE:FF".into());
    device_allow.domains = vec!["dev.example".into()];
    device_allow.action = FilterAction::Allow;
    let mut group_empty_deny = policy("group_empty_deny");
    group_empty_deny.subject = PolicySubject::Group("nobody".into());
    group_empty_deny.domains = vec![".nobody.example".into()];
    group_empty_deny.action = FilterAction::Deny;
    let mut disabled_deny = policy("disabled_deny");
    disabled_deny.enabled = false;
    disabled_deny.domains = vec!["disabled.example".into()];
    disabled_deny.action = FilterAction::Deny;

    config.policies = vec![
        cat_allow,
        kw_deny,
        path_deny,
        suffix_deny,
        exact_allow,
        group_deny,
        user_allow,
        net_deny,
        device_allow,
        group_empty_deny,
        disabled_deny,
    ];
    let proxy_users = vec![
        ("bob".to_string(), vec!["Staff".to_string()]),
        (
            "alice".to_string(),
            vec!["staff".to_string(), "admins".to_string()],
        ),
        ("carol".to_string(), vec!["other".to_string()]),
    ];
    let rules = render_squid_webfilter(&config, &proxy_users);
    assert!(rules.uses_proxy_auth);
    assert_eq!(rules.default_action, FilterAction::Allow);

    for expected in [
        "acl wf_cat_ads dstdomain \"/etc/opnrs/webfilter/categories/ads.txt\"",
        "acl wf_cat_adult dstdomain \"/etc/opnrs/webfilter/categories/adult.txt\"",
        "acl wf_cat_unused dstdomain \"/etc/opnrs/webfilter/categories/unused.txt\"",
        "acl wf_s_0 src 0.0.0.0/32",
        "acl wf_s_1 proxy_auth alice",
        "acl wf_s_3 proxy_auth alice bob",
        "acl wf_s_4 proxy_auth __opnrs_no_users__",
        "acl wf_s_5 src 192.0.2.0/24",
        "acl wf_m_0_0 dstdomain dev.example",
        "acl wf_m_1_0 dstdomain user.example",
        "acl wf_m_2_0 dstdomain good.example",
        "acl wf_m_3_0 dstdomain .groupbad.example",
        "acl wf_m_4_0 dstdomain .nobody.example",
        "acl wf_m_5_0 dstdomain .netbad.example",
        "acl wf_m_6_0 dstdomain .bad.example",
        "acl wf_m_7_0 urlpath_regex ^/admin",
        "acl wf_m_8_0 url_regex -i malware",
        "acl wf_m_9_0 dstdomain \"/etc/opnrs/webfilter/categories/ads.txt\"",
    ] {
        assert!(
            rules.acl_lines.iter().any(|line| line == expected),
            "missing ACL line: {expected}\nactual: {:#?}",
            rules.acl_lines
        );
    }
    assert!(!rules
        .acl_lines
        .iter()
        .any(|line| line.starts_with("acl wf_s_2 ")));
    assert!(!rules
        .acl_lines
        .iter()
        .any(|line| line.starts_with("acl wf_s_6 ")));
    assert!(!rules
        .acl_lines
        .iter()
        .any(|line| line.starts_with("acl wf_s_7 ")));
    assert!(!rules
        .acl_lines
        .iter()
        .any(|line| line.starts_with("acl wf_s_8 ")));
    assert!(!rules
        .acl_lines
        .iter()
        .any(|line| line.starts_with("acl wf_s_9 ")));
    assert!(!rules.acl_lines.iter().any(|line| line.contains("disabled")));

    assert_eq!(
        rules.access_lines,
        vec![
            "http_access allow allowed_networks wf_s_0 wf_m_0_0",
            "http_access allow allowed_networks wf_s_1 wf_m_1_0",
            "http_access allow allowed_networks wf_m_2_0",
            "http_access deny allowed_networks wf_s_3 wf_m_3_0",
            "http_access deny allowed_networks wf_s_4 wf_m_4_0",
            "http_access deny allowed_networks wf_s_5 wf_m_5_0",
            "http_access deny allowed_networks wf_m_6_0",
            "http_access deny allowed_networks wf_m_7_0",
            "http_access deny allowed_networks wf_m_8_0",
            "http_access allow allowed_networks wf_m_9_0",
        ]
    );
    assert_eq!(
        rules.deny_info_lines,
        vec![
            "deny_info ERR_OPNRS_group_deny.html wf_m_3_0",
            "deny_info ERR_OPNRS_group_empty_deny.html wf_m_4_0",
            "deny_info ERR_OPNRS_net_deny.html wf_m_5_0",
            "deny_info ERR_OPNRS_suffix_deny.html wf_m_6_0",
            "deny_info https://portal.example.test/blocked wf_m_7_0",
            "deny_info ERR_OPNRS_kw_deny.html wf_m_8_0",
        ]
    );
    assert_eq!(
        rules.error_directory.as_deref(),
        Some("/etc/opnrs/webfilter/block_pages")
    );
}

#[test]
fn squid_webfilter_require_auth_alternatives_and_regex_escaping() {
    let mut config = base_config();
    config.require_authentication = true;
    config.categories = vec![WebCategory {
        name: "ads".into(),
        domains: vec!["ads.example.com".into()],
        description: String::new(),
    }];
    let mut multi = policy("multi");
    multi.categories = vec!["ads".into()];
    multi.domains = vec![".Bad.Example".into(), "Exact.Example".into()];
    multi.paths = vec!["/x.y".into(), "/a+b?c(d)".into()];
    multi.keywords = vec!["Bad Word".into(), "a.b*c".into()];
    multi.action = FilterAction::Deny;
    config.policies.push(multi);

    let rules = render_squid_webfilter(&config, &[]);
    assert!(rules.uses_proxy_auth);
    let expected_acls = vec![
        "acl wf_cat_ads dstdomain \"/etc/opnrs/webfilter/categories/ads.txt\"",
        "acl wf_m_0_0 dstdomain \"/etc/opnrs/webfilter/categories/ads.txt\"",
        "acl wf_m_0_1 dstdomain .bad.example exact.example",
        "acl wf_m_0_2 urlpath_regex ^/x\\.y",
        "acl wf_m_0_3 urlpath_regex ^/a\\+b\\?c\\(d\\)",
        "acl wf_m_0_4 url_regex -i \"Bad Word\"",
        "acl wf_m_0_5 url_regex -i a\\.b\\*c",
    ];
    assert_eq!(rules.acl_lines, expected_acls);
    assert_eq!(
        rules.access_lines,
        vec![
            "http_access deny allowed_networks wf_authenticated wf_m_0_0",
            "http_access deny allowed_networks wf_authenticated wf_m_0_1",
            "http_access deny allowed_networks wf_authenticated wf_m_0_2",
            "http_access deny allowed_networks wf_authenticated wf_m_0_3",
            "http_access deny allowed_networks wf_authenticated wf_m_0_4",
            "http_access deny allowed_networks wf_authenticated wf_m_0_5",
        ]
    );
    assert_eq!(
        rules.deny_info_lines,
        vec![
            "deny_info ERR_OPNRS_multi.html wf_m_0_0",
            "deny_info ERR_OPNRS_multi.html wf_m_0_1",
            "deny_info ERR_OPNRS_multi.html wf_m_0_2",
            "deny_info ERR_OPNRS_multi.html wf_m_0_3",
            "deny_info ERR_OPNRS_multi.html wf_m_0_4",
            "deny_info ERR_OPNRS_multi.html wf_m_0_5",
        ]
    );

    let mut simple = base_config();
    let mut deny = policy("deny");
    deny.domains = vec![".bad.example".into()];
    deny.action = FilterAction::Deny;
    simple.policies.push(deny);
    let rules = render_squid_webfilter(&simple, &[]);
    assert!(!rules.uses_proxy_auth);
    assert_eq!(
        rules.access_lines,
        vec!["http_access deny allowed_networks wf_m_0_0"]
    );
}

fn valid_config() -> WebFilterConfig {
    let mut block_social = policy("block_social");
    block_social.priority = 10;
    block_social.subject = PolicySubject::Group("staff".into());
    block_social.categories = vec!["social".into()];
    block_social.domains = vec![".bad.example".into(), "exact.example".into()];
    block_social.paths = vec!["/admin".into()];
    block_social.keywords = vec!["malware".into()];
    block_social.action = FilterAction::Deny;
    block_social.schedule = Some("work_hours".into());
    block_social.scan_antivirus = true;
    block_social.block_page = Some("custom".into());
    block_social.description = "block social".into();

    let mut allow_net = policy("allow_net");
    allow_net.subject = PolicySubject::Network("192.0.2.0/24".into());
    allow_net.domains = vec!["example.com".into()];
    allow_net.action = FilterAction::Allow;

    let mut allow_device = policy("allow_device");
    allow_device.subject = PolicySubject::Network("198.51.100.0/24".into());
    allow_device.domains = vec!["device.example".into()];
    allow_device.action = FilterAction::Allow;

    let mut allow_user = policy("allow_user");
    allow_user.subject = PolicySubject::User("alice".into());
    allow_user.domains = vec!["user.example".into()];
    allow_user.action = FilterAction::Allow;

    let mut allow_feed = policy("allow_feed");
    allow_feed.categories = vec!["news".into()];
    allow_feed.action = FilterAction::Allow;

    WebFilterConfig {
        enabled: true,
        default_action: FilterAction::Deny,
        require_authentication: true,
        policies: vec![
            block_social,
            allow_net,
            allow_device,
            allow_user,
            allow_feed,
        ],
        categories: vec![WebCategory {
            name: "social".into(),
            domains: vec!["facebook.com".into(), ".twitter.com".into()],
            description: "social networks".into(),
        }],
        sources: vec![CategorySource {
            name: "feed1".into(),
            enabled: true,
            category: "news".into(),
            url: "https://lists.example.test/domains.txt".into(),
            format: CategorySourceFormat::HostsFile,
            update_interval_secs: 3600,
            sha256: Some("A".repeat(64)),
            domains: vec!["feed.example.com".into()],
            last_updated_at: Some(123),
            last_status: Some("ok".into()),
            last_count: 1,
            description: "news feed".into(),
        }],
        block_pages: vec![BlockPage {
            name: "custom".into(),
            title: "Blocked".into(),
            body_html: "<p>{{reason}}</p>".into(),
            redirect_url: Some("https://portal.example.test/blocked".into()),
            description: "custom page".into(),
        }],
        log_matches: true,
        description: "web filter".into(),
    }
}

#[test]
fn validation_accepts_valid_config() {
    let cfg = valid_config();
    let report = cfg.validate();
    assert!(
        report.is_valid(),
        "unexpected validation issues: {:#?}",
        report.issues()
    );
    assert_eq!(report.error_count(), 0);
    assert_eq!(report.warning_count(), 0);

    let mut uppercase_sha = cfg.clone();
    uppercase_sha.sources[0].sha256 = Some("ABCDEF".repeat(10) + "ABCD");
    assert!(uppercase_sha.validate().is_valid());

    let mut empty_body_page = cfg.clone();
    empty_body_page.block_pages[0].body_html = String::new();
    assert!(empty_body_page.validate().is_valid());
}

#[test]
fn validation_errors_cover_all_sections() {
    let mut cfg = valid_config();
    cfg.description = "x".repeat(129);
    assert!(has(&cfg, "description", "invalid_description"));

    let mut cfg = valid_config();
    cfg.categories[0].name = "bad name".into();
    assert!(has(&cfg, "categories[0].name", "invalid_name"));
    let mut cfg = valid_config();
    cfg.categories.push(WebCategory {
        name: "social".into(),
        domains: Vec::new(),
        description: String::new(),
    });
    assert!(has(&cfg, "categories[1].name", "duplicate_name"));
    let mut cfg = valid_config();
    cfg.categories[0].domains.push("bad_domain".into());
    assert!(has(&cfg, "categories[0].domains[2]", "invalid_domain"));
    let mut cfg = valid_config();
    cfg.categories[0].description = "bad\ndescription".into();
    assert!(has(
        &cfg,
        "categories[0].description",
        "invalid_description"
    ));

    let mut cfg = valid_config();
    cfg.sources[0].name = "-bad".into();
    assert!(has(&cfg, "sources[0].name", "invalid_name"));
    let mut cfg = valid_config();
    cfg.sources.push(CategorySource {
        name: "feed1".into(),
        ..Default::default()
    });
    assert!(has(&cfg, "sources[1].name", "duplicate_name"));
    let mut cfg = valid_config();
    cfg.sources[0].category = "bad category".into();
    assert!(has(&cfg, "sources[0].category", "invalid_category"));
    let mut cfg = valid_config();
    cfg.sources[0].url = "ftp://lists.example.test/domains.txt".into();
    assert!(has(&cfg, "sources[0].url", "invalid_url"));
    let mut cfg = valid_config();
    cfg.sources[0].update_interval_secs = 59;
    assert!(has(
        &cfg,
        "sources[0].update_interval_secs",
        "invalid_interval"
    ));
    let mut cfg = valid_config();
    cfg.sources[0].sha256 = Some("abc".into());
    assert!(has(&cfg, "sources[0].sha256", "invalid_sha256"));
    let mut cfg = valid_config();
    cfg.sources[0].domains.push("bad_domain".into());
    assert!(has(&cfg, "sources[0].domains[1]", "invalid_domain"));
    let mut cfg = valid_config();
    cfg.sources[0].last_status = Some("bad\nstatus".into());
    assert!(has(&cfg, "sources[0].last_status", "invalid_status"));
    let mut cfg = valid_config();
    cfg.sources[0].last_status = Some("s".repeat(257));
    assert!(has(&cfg, "sources[0].last_status", "invalid_status"));
    let mut cfg = valid_config();
    cfg.sources[0].description = "x".repeat(129);
    assert!(has(&cfg, "sources[0].description", "invalid_description"));

    let mut cfg = valid_config();
    cfg.block_pages[0].name = "bad name".into();
    assert!(has(&cfg, "block_pages[0].name", "invalid_name"));
    let mut cfg = valid_config();
    cfg.block_pages.push(BlockPage {
        name: "custom".into(),
        ..Default::default()
    });
    assert!(has(&cfg, "block_pages[1].name", "duplicate_name"));
    let mut cfg = valid_config();
    cfg.block_pages[0].title = String::new();
    assert!(has(&cfg, "block_pages[0].title", "invalid_title"));
    let mut cfg = valid_config();
    cfg.block_pages[0].title = "bad\ntitle".into();
    assert!(has(&cfg, "block_pages[0].title", "invalid_title"));
    let mut cfg = valid_config();
    cfg.block_pages[0].body_html = "<script>alert(1)</script>".into();
    assert!(has(&cfg, "block_pages[0].body_html", "invalid_body_html"));
    let mut cfg = valid_config();
    cfg.block_pages[0].body_html = "<p>javascript:alert(1)</p>".into();
    assert!(has(&cfg, "block_pages[0].body_html", "invalid_body_html"));
    let mut cfg = valid_config();
    cfg.block_pages[0].body_html = "x".repeat(8193);
    assert!(has(&cfg, "block_pages[0].body_html", "invalid_body_html"));
    let mut cfg = valid_config();
    cfg.block_pages[0].redirect_url = Some("javascript:alert(1)".into());
    assert!(has(
        &cfg,
        "block_pages[0].redirect_url",
        "invalid_redirect_url"
    ));
    let mut cfg = valid_config();
    cfg.block_pages[0].description = "x".repeat(129);
    assert!(has(
        &cfg,
        "block_pages[0].description",
        "invalid_description"
    ));

    let mut cfg = valid_config();
    cfg.policies[0].name = "bad name".into();
    assert!(has(&cfg, "policies[0].name", "invalid_name"));
    let mut cfg = valid_config();
    cfg.policies.push(policy("block_social"));
    assert!(has(&cfg, "policies[5].name", "duplicate_name"));
    let mut cfg = valid_config();
    cfg.policies[0].subject = PolicySubject::User("bad user".into());
    assert!(has(&cfg, "policies[0].subject", "invalid_subject"));
    let mut cfg = valid_config();
    cfg.policies[0].subject = PolicySubject::Group(String::new());
    assert!(has(&cfg, "policies[0].subject", "invalid_subject"));
    let mut cfg = valid_config();
    cfg.policies[0].subject = PolicySubject::Network("not-a-cidr".into());
    assert!(has(&cfg, "policies[0].subject", "invalid_network"));
    let mut cfg = valid_config();
    cfg.policies[0].subject = PolicySubject::Device("not-a-mac".into());
    assert!(has(&cfg, "policies[0].subject", "invalid_device"));
    let mut cfg = valid_config();
    cfg.policies[0].subject = PolicySubject::Device("01:00:5e:00:00:01".into());
    assert!(has(&cfg, "policies[0].subject", "multicast_mac"));
    let mut cfg = valid_config();
    cfg.policies[0].subject = PolicySubject::Device("aa:bb:cc:dd:ee:ff".into());
    assert!(has(
        &cfg,
        "policies[0].subject",
        "device_subject_unsupported"
    ));
    let mut cfg = valid_config();
    cfg.policies[0].domains.push("..bad.example".into());
    assert!(has(&cfg, "policies[0].domains[2]", "invalid_domain"));
    let mut cfg = valid_config();
    cfg.policies[0].paths = vec!["admin".into()];
    assert!(has(&cfg, "policies[0].paths[0]", "invalid_path"));
    let mut cfg = valid_config();
    cfg.policies[0].paths = vec!["/bad path".into()];
    assert!(has(&cfg, "policies[0].paths[0]", "invalid_path"));
    let mut cfg = valid_config();
    cfg.policies[0].paths = vec!["/bad#fragment".into()];
    assert!(has(&cfg, "policies[0].paths[0]", "invalid_path"));
    let mut cfg = valid_config();
    cfg.policies[0].paths = vec![format!("/{}", "a".repeat(512))];
    assert!(has(&cfg, "policies[0].paths[0]", "invalid_path"));
    let mut cfg = valid_config();
    cfg.policies[0].keywords = vec![String::new()];
    assert!(has(&cfg, "policies[0].keywords[0]", "invalid_keyword"));
    let mut cfg = valid_config();
    cfg.policies[0].keywords = vec!["x".repeat(129)];
    assert!(has(&cfg, "policies[0].keywords[0]", "invalid_keyword"));
    let mut cfg = valid_config();
    cfg.policies[0].keywords = vec!["bad\nkeyword".into()];
    assert!(has(&cfg, "policies[0].keywords[0]", "invalid_keyword"));
    let mut cfg = valid_config();
    cfg.policies[0].categories = vec!["missing".into()];
    assert!(has(&cfg, "policies[0].categories[0]", "unknown_category"));
    let mut cfg = valid_config();
    cfg.policies[0].categories = vec!["bad name".into()];
    assert!(has(&cfg, "policies[0].categories[0]", "invalid_category"));
    let mut cfg = valid_config();
    cfg.policies[0].block_page = Some("missing".into());
    assert!(has(&cfg, "policies[0].block_page", "unknown_block_page"));
    let mut cfg = valid_config();
    cfg.policies[0].block_page = Some("bad name".into());
    assert!(has(&cfg, "policies[0].block_page", "invalid_block_page"));
    let mut cfg = valid_config();
    cfg.policies[0].schedule = Some("bad schedule".into());
    assert!(has(&cfg, "policies[0].schedule", "invalid_schedule"));
    let mut cfg = valid_config();
    cfg.policies[0].description = "bad\ndescription".into();
    assert!(has(&cfg, "policies[0].description", "invalid_description"));

    let mut cfg = valid_config();
    cfg.policies.push(policy("no_matchers"));
    assert!(has(&cfg, "policies[5]", "matcher_required"));
    let mut cfg = valid_config();
    cfg.policies.push(WebFilterPolicy {
        name: "disabled_no_matchers".into(),
        enabled: false,
        ..Default::default()
    });
    assert!(has(&cfg, "policies[5]", "matcher_required"));

    let mut cfg = valid_config();
    cfg.categories.clear();
    cfg.sources[0].enabled = false;
    cfg.policies[0].categories = vec!["news".into()];
    cfg.policies[4].categories = vec!["news".into()];
    assert!(has(&cfg, "policies[0].categories[0]", "unknown_category"));
    assert!(has(&cfg, "policies[4].categories[0]", "unknown_category"));
}
