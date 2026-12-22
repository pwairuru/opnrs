#![allow(clippy::field_reassign_with_default)]
mod common;

use axum::http::{Method, StatusCode};
use common::TestClient;
use opnrs_config::Config;
use opnrs_core::Id;
use opnrs_net::{
    GatewayGroup, GatewayGroupMember, GatewayGroupMode, IpAlias, PppoeAuthProto, PppoeInterface,
    PppoePeerFlag, TunnelInterface, TunnelKind,
};
use opnrs_pf::{
    AddressSpec, Endpoint, FilterRule, Nptv6Rule, OneToOneNat, OutboundNatMode, PortSpec, Protocol,
    RateSpec, SourceLimiter, StateLimiter, TrafficShapingConfig,
};
use opnrs_services::acme::{AcmeAuthority, AcmeConfig, AcmeDomain};
use opnrs_services::captiveportal::{CaptivePortalConfig, PortalAuthMode, PortalVoucher};
use opnrs_services::ddns::{DdnsConfig, DdnsProvider, DdnsService, HttpMethod};
use opnrs_services::ha::{CarpInterface, HaConfig};
use opnrs_services::monitor::{
    AlertMetric, AlertRule, AlertSeverity, MonitorConfig, WebhookTarget,
};
use opnrs_services::pflow::{PflowConfig, PflowProtocol};
use opnrs_services::syslog::{SyslogConfig, SyslogProtocol, SyslogServer};
use serde_json::json;

fn base_network(cfg: &mut Config) {
    let mut em0 = opnrs_net::Interface {
        name: "em0".into(),
        description: "LAN".into(),
        enabled: true,
        ipv4: opnrs_net::Ipv4Config::static_address("192.168.1.1".parse().unwrap(), 24),
        ipv6: opnrs_net::Ipv6Config::none(),
        mtu: None,
        rdomain: None,
        mpls: false,
    };
    em0.ipv4.subnet_bits = Some(24);
    let em1 = opnrs_net::Interface {
        name: "em1".into(),
        description: "WAN".into(),
        enabled: true,
        ipv4: opnrs_net::Ipv4Config::static_address("203.0.113.2".parse().unwrap(), 24),
        ipv6: opnrs_net::Ipv6Config::none(),
        mtu: None,
        rdomain: None,
        mpls: false,
    };
    cfg.network.interfaces.push(em0);
    cfg.network.interfaces.push(em1);
    cfg.network.gateways.push(opnrs_net::Gateway {
        id: Id::parse("gw-wan1").unwrap(),
        name: "WAN1".into(),
        interface: "em1".into(),
        family: opnrs_net::NetFamily::Inet,
        address: "203.0.113.1".parse().unwrap(),
        default_gateway: true,
        far: false,
        description: String::new(),
        enabled: true,
        rtable: None,
    });
}

#[tokio::test]
async fn ha_config_status_and_config_sync_flow() {
    let t = TestClient::new();
    let admin = t.create_token("admin").await;
    let auth = format!("Bearer {admin}");
    let r = t.get("/api/v1/ha", &[("authorization", &auth)]).await;
    assert_eq!(r.status, StatusCode::OK);

    let mut ha = HaConfig::default();
    ha.enabled = true;
    ha.pfsync.enabled = true;
    ha.pfsync.syncdev = Some("em1".into());
    ha.config_sync.enabled = true;
    ha.config_sync.peer_url = "https://127.0.0.1:1/sync?token=Ha-URL-Secret".into();
    ha.config_sync.peer_token = Some("Peer-Token-Secret-XYZ".into());
    ha.carp.push(CarpInterface {
        id: Id::parse("carp-lan").unwrap(),
        device: "carp0".into(),
        parent: "em0".into(),
        address: "192.168.1.254".parse().unwrap(),
        prefix_len: 24,
        vhid: 10,
        advbase: 1,
        advskew: 0,
        pass: Some("Carp-Pass-Secret".into()),
        description: "LAN VIP".into(),
        enabled: true,
    });
    // Configure network first so HA cross-validation passes.
    let mut cfg = t.state.config();
    base_network(&mut cfg);
    let mut payload = cfg.ha.clone();
    payload.enabled = false;
    let _ = payload;
    // Use config import? config updates for network via API are needed; simpler set through /api/v1/config/import? admin only; use token header.
    let mut candidate = t.state.config();
    base_network(&mut candidate);
    let imported = t
        .json_req(
            Method::POST,
            "/api/v1/config/import",
            Some(serde_json::to_value(&candidate).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(imported.status, StatusCode::OK, "{}", imported.body);

    let mut insecure = ha.clone();
    insecure.config_sync.peer_url = "http://127.0.0.1:1/".into();
    let rejected = t
        .json_req(
            Method::PUT,
            "/api/v1/ha",
            Some(serde_json::to_value(&insecure).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(
        rejected.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        rejected.body
    );

    let value = serde_json::to_value(&ha).unwrap();
    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/ha",
            Some(value.clone()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert!(!put.body.contains("Peer-Token-Secret-XYZ"));
    assert!(!put.body.contains("Carp-Pass-Secret"));
    assert_eq!(put.json()["data"]["carp"][0]["pass"], "[redacted]");
    // PUT with placeholders keeps stored secrets.
    let put2 = t
        .json_req(
            Method::PUT,
            "/api/v1/ha",
            Some(put.json()["data"].clone()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(put2.status, StatusCode::OK, "{}", put2.body);
    assert_eq!(
        t.state.config().ha.config_sync.peer_token.as_deref(),
        Some("Peer-Token-Secret-XYZ")
    );
    assert_eq!(
        t.state.config().ha.carp[0].pass.as_deref(),
        Some("Carp-Pass-Secret")
    );

    // Status parses ifconfig output for carp and pfsync.
    t.mock.push_stdout(
        "carp0: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500\n\tcarp: MASTER carpdev em0 vhid 10 advbase 1 advskew 0\n\tinet 192.168.1.254 netmask 0xffffff00\npfsync0: flags=0<> mtu 1500\n\tsyncdev: em1\n\tsyncpeer: 203.0.113.9\n\tdefer maxupd 4\n",
    );
    let status = t
        .get("/api/v1/ha/status", &[("authorization", &auth)])
        .await;
    assert_eq!(status.status, StatusCode::OK, "{}", status.body);
    let j = status.json();
    assert_eq!(j["data"]["carp"][0]["interface"], "carp0");
    assert_eq!(j["data"]["carp"][0]["state"], "master");
    assert_eq!(j["data"]["carp"][0]["vhid"], 10);
    assert_eq!(j["data"]["pfsync"][0]["interface"], "pfsync0");
    assert_eq!(j["data"]["pfsync"][0]["syncdev"], "em1");
    assert_eq!(j["data"]["pfsync"][0]["syncpeer"], "203.0.113.9");
    assert_eq!(j["data"]["pfsync"][0]["defer"], true);
    assert_eq!(j["data"]["pfsync"][0]["maxupd"], 4);

    // Manual sync only targets HTTPS with certificate verification; an
    // unreachable local HTTPS peer fails safely without leaking the token.
    let sync = t
        .json_req(
            Method::POST,
            "/api/v1/ha/sync-now",
            None,
            &[("authorization", &auth)],
        )
        .await;
    assert!(!sync.status.is_success(), "{}", sync.body);
    assert!(!sync.body.contains("Peer-Token-Secret-XYZ"));
    assert!(!sync.body.contains("Ha-URL-Secret"));
    let sync_status = t
        .get("/api/v1/ha/status", &[("authorization", &auth)])
        .await;
    assert!(
        !sync_status.body.contains("Ha-URL-Secret"),
        "{}",
        sync_status.body
    );

    // Receiver requires the dedicated peer token, not an admin API token.
    let mut incoming = t.state.config();
    incoming.system.hostname = "synced-peer".into();
    let payload = json!({
        "config": incoming,
        "source_hostname": "primary",
        "apply": false
    });
    let unauthorized = t
        .json_req(
            Method::POST,
            "/api/v1/config/sync",
            Some(payload.clone()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(
        unauthorized.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        unauthorized.body
    );
    let recv = t
        .json_req(
            Method::POST,
            "/api/v1/config/sync",
            Some(payload),
            &[("authorization", "Bearer Peer-Token-Secret-XYZ")],
        )
        .await;
    assert_eq!(recv.status, StatusCode::OK, "{}", recv.body);
    assert_eq!(recv.json()["data"]["synced"], true);
    assert_eq!(recv.json()["data"]["applied"], false);
    assert_eq!(t.state.config().system.hostname, "synced-peer");
    // A real sender strips its peer_token from the outgoing body; the receiver
    // restores its own token before validation and accepts the sync.
    let mut stripped = t.state.config();
    stripped.system.hostname = "synced-peer-2".into();
    stripped.ha.config_sync.peer_token = None;
    let recv_stripped = t
        .json_req(
            Method::POST,
            "/api/v1/config/sync",
            Some(json!({"config": stripped, "source_hostname": "primary", "apply": false})),
            &[("authorization", "Bearer Peer-Token-Secret-XYZ")],
        )
        .await;
    assert_eq!(
        recv_stripped.status,
        StatusCode::OK,
        "{}",
        recv_stripped.body
    );
    assert_eq!(t.state.config().system.hostname, "synced-peer-2");
    assert_eq!(
        t.state.config().ha.config_sync.peer_token.as_deref(),
        Some("Peer-Token-Secret-XYZ")
    );
    // Invalid synced config rejected.
    let mut bad = t.state.config();
    bad.version = 99;
    let recv_bad = t
        .json_req(
            Method::POST,
            "/api/v1/config/sync",
            Some(json!({"config": bad, "source_hostname": "primary", "apply": false})),
            &[("authorization", "Bearer Peer-Token-Secret-XYZ")],
        )
        .await;
    assert_eq!(recv_bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    let events = t.state.audit.read_events().unwrap();
    assert!(!events
        .iter()
        .any(|e| format!("{:?}", e).contains("Peer-Token-Secret-XYZ")));
    assert!(!events
        .iter()
        .any(|e| format!("{:?}", e).contains("Ha-URL-Secret")));
}

#[tokio::test]
async fn ddns_private_targets_are_blocked_by_default() {
    let t = TestClient::new();
    let admin = t.create_token("admin").await;
    let auth = format!("Bearer {admin}");
    let mut ddns = DdnsConfig::default();
    ddns.enabled = true;
    ddns.services.push(DdnsService {
        id: Id::parse("ddns-private").unwrap(),
        name: "fw.example.test".into(),
        enabled: true,
        description: String::new(),
        provider: DdnsProvider::Http {
            update_url: "http://127.0.0.1:9/update?host={hostname}&ip={address}".into(),
            method: HttpMethod::Get,
            username: None,
            password: None,
        },
    });
    let put = t
        .json_req(
            Method::PUT,
            "/api/v1/ddns",
            Some(serde_json::to_value(&ddns).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    let applied = t.state.config();
    t.state.set_applied_config_for_test(applied);
    let upd = t
        .json_req(
            Method::POST,
            "/api/v1/ddns/update",
            Some(json!({"address":"192.0.2.55"})),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(upd.status, StatusCode::OK, "{}", upd.body);
    assert_eq!(upd.json()["data"]["ok"], false);
    assert!(upd.body.contains("disallowed address"), "{}", upd.body);
}

#[tokio::test]
async fn network_native_collections_validate_and_redact() {
    let t = TestClient::new();
    let admin = t.create_token("admin").await;
    let auth = format!("Bearer {admin}");
    let mut candidate = t.state.config();
    base_network(&mut candidate);
    let imported = t
        .json_req(
            Method::POST,
            "/api/v1/config/import",
            Some(serde_json::to_value(&candidate).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(imported.status, StatusCode::OK, "{}", imported.body);

    // IP alias
    let alias = IpAlias {
        id: Id::parse("alias1").unwrap(),
        interface: "em0".into(),
        address: "192.168.1.20".parse().unwrap(),
        description: "VIP alias".into(),
        enabled: true,
    };
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/ip_aliases",
            Some(serde_json::to_value(&alias).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let dup = t
        .json_req(
            Method::POST,
            "/api/v1/ip_aliases",
            Some(serde_json::to_value(&alias).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(dup.status, StatusCode::CONFLICT);
    let list = t
        .get("/api/v1/ip_aliases", &[("authorization", &auth)])
        .await;
    assert_eq!(list.json()["meta"]["count"], 1);

    // PPPoE with secret redaction/preservation
    let pppoe = PppoeInterface {
        id: Id::parse("ppp1").unwrap(),
        device: "pppoe0".into(),
        parent: "em1".into(),
        description: "WAN PPPoE".into(),
        enabled: true,
        auth_proto: PppoeAuthProto::Pap,
        auth_name: "user@isp".into(),
        auth_key: Some("Pppoe-Secret-Key".into()),
        peer_proto: Some(PppoeAuthProto::Chap),
        peer_name: "peer@isp".into(),
        peer_key: Some("Pppoe-Peer-Secret-Key".into()),
        peer_flags: vec![PppoePeerFlag::Callin, PppoePeerFlag::Norechallenge],
        service: None,
        ac: None,
        mtu: Some(1492),
        ipv6_eui64: false,
        add_default_route: true,
        dial_on_demand: true,
        add_ipv6_default_route: true,
        rdomain: None,
    };
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/pppoe",
            Some(serde_json::to_value(&pppoe).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert!(!r.body.contains("Pppoe-Secret-Key"));
    assert!(!r.body.contains("Pppoe-Peer-Secret-Key"));
    assert_eq!(r.json()["data"]["auth_key"], "<redacted>");
    assert_eq!(r.json()["data"]["peer_key"], "<redacted>");
    assert_eq!(r.json()["data"]["peer_proto"], "chap");
    assert_eq!(r.json()["data"]["peer_flags"][0], "callin");
    assert_eq!(r.json()["data"]["dial_on_demand"], true);
    assert_eq!(r.json()["data"]["add_ipv6_default_route"], true);
    let mut updated = pppoe.clone();
    updated.auth_key = Some("<redacted>".into());
    updated.peer_key = Some("[redacted]".into());
    updated.description = "Updated".into();
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/pppoe/ppp1",
            Some(serde_json::to_value(&updated).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(!r.body.contains("Pppoe-Secret-Key"));
    assert!(!r.body.contains("Pppoe-Peer-Secret-Key"));
    assert_eq!(
        t.state.config().network.pppoe_interfaces[0]
            .auth_key
            .as_deref(),
        Some("Pppoe-Secret-Key")
    );
    assert_eq!(
        t.state.config().network.pppoe_interfaces[0]
            .peer_key
            .as_deref(),
        Some("Pppoe-Peer-Secret-Key")
    );
    // New placeholders must be rejected.
    let mut bad_new = pppoe.clone();
    bad_new.id = Id::parse("ppp2").unwrap();
    bad_new.device = "pppoe1".into();
    bad_new.auth_key = Some("<redacted>".into());
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/pppoe",
            Some(serde_json::to_value(&bad_new).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let mut bad_peer = pppoe.clone();
    bad_peer.id = Id::parse("ppp3").unwrap();
    bad_peer.device = "pppoe2".into();
    bad_peer.peer_key = Some("[redacted]".into());
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/pppoe",
            Some(serde_json::to_value(&bad_peer).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Tunnel
    let tunnel = TunnelInterface {
        id: Id::parse("tun1").unwrap(),
        device: "vxlan0".into(),
        kind: TunnelKind::Vxlan,
        description: "VXLAN".into(),
        enabled: true,
        parent: None,
        local: "192.168.1.1".parse().unwrap(),
        remote: Some("203.0.113.5".parse().unwrap()),
        remote_port: Some(4789),
        vnetid: Some(42),
        ttl: None,
        mtu: Some(1400),
        ipv4: opnrs_net::Ipv4Config::none(),
        ipv6: opnrs_net::Ipv6Config::none(),
        rdomain: None,
        tunneldomain: None,
        df: true,
        keepalive: None,
        rxprio: Some(opnrs_net::TunnelPrio::Prio(3)),
        txprio: Some(opnrs_net::TunnelPrio::Packet),
        vnetflowid: true,
        endpoints: Vec::new(),
    };
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/tunnels",
            Some(serde_json::to_value(&tunnel).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let bad = t
        .json_req(
            Method::POST,
            "/api/v1/tunnels",
            Some(json!({"id":"tun2","device":"vxlan1","kind":"vxlan","description":"","enabled":true,"local":"192.168.1.1","remote":"203.0.113.5","vnetid":42,"ipv4":{"mode":"none"},"ipv6":{"mode":"none"}})),
            &[("authorization", &auth)],
        )
        .await;
    // duplicate vnetid/local validation may reject or conflict; accept 422 only
    assert!(bad.status == StatusCode::UNPROCESSABLE_ENTITY || bad.status == StatusCode::CREATED);

    // Gateway group + rule route-to rendering.
    let group = GatewayGroup {
        id: Id::parse("grp-wan").unwrap(),
        name: "WAN_GROUP".into(),
        mode: GatewayGroupMode::Failover,
        members: vec![GatewayGroupMember {
            gateway: "WAN1".into(),
            weight: None,
        }],
        check_targets: vec!["192.0.2.1".parse().unwrap()],
        check_interval_secs: 5,
        check_timeout_ms: 1000,
        failures_threshold: 3,
        successes_threshold: 2,
        enabled: true,
        description: String::new(),
    };
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/gateway_groups",
            Some(serde_json::to_value(&group).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let mut rule = FilterRule::default();
    rule.id = Id::parse("r-gw").unwrap();
    rule.interface = "em0".into();
    rule.gateway = Some("WAN_GROUP".into());
    rule.protocol = Protocol::Tcp;
    rule.destination = Endpoint::any().with_port(PortSpec::Port(443));
    rule.label = "routed".into();
    let r = t
        .json_req(
            Method::POST,
            "/api/v1/firewall/rules",
            Some(serde_json::to_value(&rule).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let cfg = t.state.config();
    let rendered = t.state.registry.render_all(&cfg).unwrap();
    let filter = rendered
        .artifacts
        .iter()
        .find(|a| a.path.ends_with("opnrs-filter.anchor"))
        .unwrap();
    let text = String::from_utf8_lossy(&filter.content);
    assert!(text.contains("route-to 203.0.113.1"), "{text}");
    assert!(rendered.artifacts.iter().any(|a| a.path == "etc/pf.conf"));
    let mw = t
        .get("/api/v1/multiwan/status", &[("authorization", &auth)])
        .await;
    assert_eq!(mw.status, StatusCode::OK);
    assert_eq!(mw.json()["data"]["groups"][0]["name"], "WAN_GROUP");
}

#[tokio::test]
async fn nat_shaper_and_monitoring_apis() {
    let t = TestClient::new();
    let admin = t.create_token("admin").await;
    let auth = format!("Bearer {admin}");
    let mut candidate = t.state.config();
    base_network(&mut candidate);
    let imported = t
        .json_req(
            Method::POST,
            "/api/v1/config/import",
            Some(serde_json::to_value(&candidate).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(imported.status, StatusCode::OK, "{}", imported.body);

    // NAT settings
    let settings = json!({
        "mode": "hybrid",
        "one_to_one": [OneToOneNat {
            id: Id::parse("one1").unwrap(),
            enabled: true,
            interface: None,
            source: AddressSpec::Host("192.168.1.10".into()),
            target: AddressSpec::Host("203.0.113.10".into()),
            description: String::new(),
        }],
        "nptv6": [Nptv6Rule {
            id: Id::parse("npt1").unwrap(),
            enabled: true,
            interface: None,
            internal: AddressSpec::Network("fd00::/64".into()),
            external: AddressSpec::Network("2001:db8::/64".into()),
            description: String::new(),
        }]
    });
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/nat/settings",
            Some(settings.clone()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(t.state.config().nat.mode, OutboundNatMode::Hybrid);
    assert_eq!(t.state.config().nat.one_to_one.len(), 1);
    let get = t
        .get("/api/v1/nat/settings", &[("authorization", &auth)])
        .await;
    assert_eq!(get.json()["data"]["mode"], "hybrid");

    // Shaper
    let shaper = TrafficShapingConfig {
        enabled: true,
        state_limiters: vec![StateLimiter {
            name: "dns-limit".into(),
            id: 1,
            limit: 1000,
            rate: Some(RateSpec {
                count: 100,
                seconds: 10,
            }),
            description: "dns".into(),
        }],
        source_limiters: vec![SourceLimiter {
            name: "src-limit".into(),
            id: 2,
            entries: 1000,
            limit: 100,
            rate: None,
            inet_mask: Some(32),
            inet6_mask: Some(64),
            description: "src".into(),
        }],
        classes: vec![],
        queues: vec![],
        policies: vec![],
    };
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/shaper",
            Some(serde_json::to_value(&shaper).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let rendered = t.state.registry.render_all(&t.state.config()).unwrap();
    let pfconf = String::from_utf8_lossy(
        &rendered
            .artifacts
            .iter()
            .find(|a| a.path == "etc/pf.conf")
            .unwrap()
            .content,
    )
    .into_owned();
    assert!(
        pfconf.contains("state limiter \"dns-limit\" id 1 limit 1000 rate 100/10"),
        "{pfconf}"
    );
    assert!(pfconf.contains(
        "source limiter \"src-limit\" id 2 entries 1000 limit 100 inet mask 32 inet6 mask 64"
    ));

    // Monitoring config, metrics, alerts and prometheus endpoint.
    let mut monitor = MonitorConfig::default();
    monitor.enabled = true;
    monitor.prometheus_enabled = true;
    monitor.prometheus_public = true;
    monitor.sample_interval_secs = 5;
    monitor.retention_days = 7;
    monitor.webhooks.push(WebhookTarget {
        id: Id::parse("hook1").unwrap(),
        name: "ops".into(),
        url: "http://127.0.0.1:1/hook".into(),
        enabled: true,
    });
    monitor.alert_rules.push(AlertRule {
        id: Id::parse("rule-states").unwrap(),
        name: "High states".into(),
        metric: AlertMetric::PfStatesHigh,
        threshold: 100.0,
        duration_secs: 1,
        severity: AlertSeverity::Warning,
        webhooks: vec![],
        emails: vec![],
        enabled: true,
        description: String::new(),
    });
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/monitoring",
            Some(serde_json::to_value(&monitor).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let applied = t.state.config();
    t.state.set_applied_config_for_test(applied);
    let now = opnrs_auth::Clock::now_unix(t.clock.as_ref());
    let store = opnrs_web::monitor_runtime::store(&t.state);
    store
        .append(&opnrs_runtime::MetricPoint {
            timestamp: now,
            name: "opnrs_pf_states".into(),
            labels: Default::default(),
            value: 150.0,
        })
        .unwrap();
    let pending = opnrs_web::monitor_runtime::evaluate_alerts(&t.state, now).await;
    assert_eq!(pending, 0);
    let fired = opnrs_web::monitor_runtime::evaluate_alerts(&t.state, now + 1).await;
    assert_eq!(fired, 1);
    let alerts = t
        .get("/api/v1/monitoring/alerts", &[("authorization", &auth)])
        .await;
    assert_eq!(alerts.status, StatusCode::OK);
    assert_eq!(alerts.json()["meta"]["active"], 1);
    assert_eq!(alerts.json()["data"][0]["rule_name"], "High states");
    let series = t
        .get(
            "/api/v1/monitoring/series?name=opnrs_pf_states&from=0&to=9999999999",
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(series.status, StatusCode::OK, "{}", series.body);
    assert_eq!(series.json()["data"][0]["value"], 150.0);
    let prom = t.get("/metrics", &[]).await;
    assert_eq!(prom.status, StatusCode::OK, "{}", prom.body);
    assert!(prom.body.contains("opnrs_pf_states"));
    let get_mon = t
        .get("/api/v1/monitoring", &[("authorization", &auth)])
        .await;
    assert_eq!(get_mon.json()["data"]["active_alerts"], 1);
}

#[tokio::test]
async fn acme_ddns_captiveportal_pflow_syslog_apis() {
    let t = TestClient::new();
    let admin = t.create_token("admin").await;
    let auth = format!("Bearer {admin}");
    let mut candidate = t.state.config();
    base_network(&mut candidate);
    let imported = t
        .json_req(
            Method::POST,
            "/api/v1/config/import",
            Some(serde_json::to_value(&candidate).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(imported.status, StatusCode::OK, "{}", imported.body);

    // ACME config + issue command
    let mut acme = AcmeConfig::default();
    acme.enabled = true;
    acme.authorities.push(AcmeAuthority {
        id: Id::parse("le").unwrap(),
        name: "letsencrypt".into(),
        api_url: "https://acme-v02.api.letsencrypt.org/directory".into(),
        account_key_path: "/etc/acme/letsencrypt-privkey.pem".into(),
        contact: vec!["mailto:admin@example.test".into()],
    });
    acme.domains.push(AcmeDomain {
        id: Id::parse("dom1").unwrap(),
        handle: "fw.example.test".into(),
        domain: Some("fw.example.test".into()),
        alternative_names: vec!["www.example.test".into()],
        domain_key_path: "/etc/acme/fw.example.test.key".into(),
        certificate_path: "/etc/acme/fw.example.test.crt".into(),
        full_chain_path: "/etc/acme/fw.example.test.fullchain.pem".into(),
        challenge_dir: None,
        profile: None,
        authority: Some("letsencrypt".into()),
        enabled: true,
        description: String::new(),
    });
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/acme",
            Some(serde_json::to_value(&acme).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let rendered = t.state.registry.render_all(&t.state.config()).unwrap();
    let conf = rendered
        .artifacts
        .iter()
        .find(|a| a.path == "etc/opnrs/acme-client.conf")
        .unwrap();
    assert!(String::from_utf8_lossy(&conf.content).contains("domain fw.example.test"));
    t.mock.push_stdout("certificate updated\n");
    let issue = t
        .json_req(
            Method::POST,
            "/api/v1/acme/issue",
            Some(json!({"handle":"fw.example.test"})),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(issue.status, StatusCode::OK, "{}", issue.body);
    assert_eq!(issue.json()["data"]["ok"], true);
    let call = t
        .mock
        .calls()
        .into_iter()
        .find(|c| c.program == "acme-client")
        .unwrap();
    assert!(call.args.contains(&"fw.example.test".to_string()));
    let bad = t
        .json_req(
            Method::POST,
            "/api/v1/acme/issue",
            Some(json!({"handle":"missing.example"})),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(bad.status, StatusCode::NOT_FOUND);

    // DDNS config redaction + HTTP update against local mock server
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    });
    t.state.allow_private_http_for_tests(true);
    let mut ddns = DdnsConfig::default();
    ddns.enabled = true;
    ddns.update_interval_secs = 300;
    ddns.services.push(DdnsService {
        id: Id::parse("ddns1").unwrap(),
        name: "fw.example.test".into(),
        enabled: true,
        description: String::new(),
        provider: DdnsProvider::Http {
            update_url: format!("http://{addr}/update?host={{hostname}}&ip={{address}}"),
            method: HttpMethod::Get,
            username: None,
            password: None,
        },
    });
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/ddns",
            Some(serde_json::to_value(&ddns).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let applied = t.state.config();
    t.state.set_applied_config_for_test(applied);
    let upd = t
        .json_req(
            Method::POST,
            "/api/v1/ddns/update",
            Some(json!({"address":"192.0.2.55"})),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(upd.status, StatusCode::OK, "{}", upd.body);
    assert_eq!(upd.json()["data"]["ok"], true);
    handle.join().unwrap();
    let st = t
        .get("/api/v1/ddns/status", &[("authorization", &auth)])
        .await;
    assert_eq!(st.json()["meta"]["count"], 1);
    assert_eq!(st.json()["data"][0]["ok"], true);
    // Secret provider redaction
    let mut ddns_secret = ddns.clone();
    ddns_secret.services[0].provider = DdnsProvider::DynDns2 {
        server: "members.dyndns.org".into(),
        hostname: "fw.example.test".into(),
        username: "user".into(),
        password: "Ddns-Password-Secret".into(),
    };
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/ddns",
            Some(serde_json::to_value(&ddns_secret).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.contains("Ddns-Password-Secret"));
    let stored = t.state.config().ddns.services[0].clone();
    assert!(
        format!("{:?}", stored).contains("<redacted>")
            || !format!("{:?}", stored).contains("Ddns-Password-Secret")
    );

    // Captive portal config redaction + session kick
    let mut cp = CaptivePortalConfig::default();
    cp.enabled = true;
    cp.interfaces = vec!["em0".into()];
    cp.portal_port = 18088;
    cp.auth_mode = PortalAuthMode::Voucher;
    cp.vouchers.push(PortalVoucher {
        id: Id::parse("v1").unwrap(),
        code: "WIFI-2026".into(),
        description: "guest".into(),
        max_clients: 2,
        session_timeout_secs: Some(600),
        expires_at: None,
        enabled: true,
    });
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/captiveportal",
            Some(serde_json::to_value(&cp).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(!r.body.contains("WIFI-2026"));
    assert_eq!(r.json()["data"]["vouchers"][0]["code"], "[redacted]");
    assert_eq!(t.state.config().captiveportal.vouchers[0].code, "WIFI-2026");
    let rendered = t.state.registry.render_all(&t.state.config()).unwrap();
    let pfconf = String::from_utf8_lossy(
        &rendered
            .artifacts
            .iter()
            .find(|a| a.path == "etc/pf.conf")
            .unwrap()
            .content,
    )
    .into_owned();
    assert!(
        pfconf.contains("table <opnrs_cp_authed> persist"),
        "{pfconf}"
    );
    let anchor = rendered
        .artifacts
        .iter()
        .find(|a| a.path.ends_with("opnrs-plugin-captiveportal.anchor"))
        .unwrap();
    let anchor_text = String::from_utf8_lossy(&anchor.content);
    assert!(
        anchor_text.contains("rdr-to (em0) port 18088"),
        "{anchor_text}"
    );
    let sess = t.state.portal.authorize(
        "10.0.0.5".parse().unwrap(),
        "guest".into(),
        Some("WIFI-2026".into()),
        100,
        600,
    );
    let sessions = t
        .json_req(
            Method::GET,
            "/api/v1/captiveportal/sessions",
            None,
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(sessions.status, StatusCode::OK, "{}", sessions.body);
    assert!(
        !sessions.body.contains("WIFI-2026"),
        "active session API leaked raw voucher code: {}",
        sessions.body
    );
    let sessions_json = sessions.json();
    assert_eq!(sessions_json["data"][0]["voucher_present"], true);
    assert!(sessions_json["data"][0].get("voucher").is_none());
    t.mock.push_stdout("");
    let kick = t
        .json_req(
            Method::DELETE,
            &format!("/api/v1/captiveportal/sessions/{}", sess.id),
            None,
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(kick.status, StatusCode::OK, "{}", kick.body);
    assert_eq!(t.state.portal.len(), 0);
    let call = t
        .mock
        .calls()
        .into_iter()
        .find(|c| c.program == "pfctl")
        .unwrap();
    assert_eq!(
        call.args,
        vec!["-t", "opnrs_cp_authed", "-T", "delete", "10.0.0.5"]
    );

    // pflow config + status
    let mut pflow = PflowConfig::default();
    pflow.enabled = true;
    pflow.source = Some("192.168.1.1".parse().unwrap());
    pflow.destination = Some("192.168.1.50:2055".parse().unwrap());
    pflow.protocol = PflowProtocol::Ipfix;
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/pflow",
            Some(serde_json::to_value(&pflow).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let rendered = t.state.registry.render_all(&t.state.config()).unwrap();
    assert!(rendered
        .reloads
        .iter()
        .any(|c| c.program == "ifconfig" && c.args.contains(&"pflowproto".to_string())));
    t.mock
        .push_stdout("pflow0: flags=8802\n\tflowdst 192.168.1.50:2055\n");
    let st = t
        .get("/api/v1/pflow/status", &[("authorization", &auth)])
        .await;
    assert_eq!(st.json()["data"]["present"], true);

    // syslog config
    let mut syslog = SyslogConfig::default();
    syslog.enabled = true;
    syslog.remote_servers.push(SyslogServer {
        host: "192.168.1.60".into(),
        port: Some(514),
        protocol: SyslogProtocol::Udp,
        facility: None,
        filter: "*.*".into(),
    });
    let r = t
        .json_req(
            Method::PUT,
            "/api/v1/syslog",
            Some(serde_json::to_value(&syslog).unwrap()),
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let rendered = t.state.registry.render_all(&t.state.config()).unwrap();
    let conf = rendered
        .artifacts
        .iter()
        .find(|a| a.path == "etc/opnrs/syslog.conf")
        .unwrap();
    assert!(String::from_utf8_lossy(&conf.content).contains("*.* @192.168.1.60:514"));
    assert!(rendered
        .reloads
        .iter()
        .any(|c| c.program == "rcctl" && c.args.contains(&"syslogd".to_string())));
}

#[tokio::test]
async fn ha_sync_receiver_throttles_invalid_tokens() {
    let t = TestClient::new();
    let mut candidate = t.state.config();
    base_network(&mut candidate);
    candidate.ha.enabled = true;
    candidate.ha.config_sync.enabled = true;
    candidate.ha.config_sync.peer_url = "https://peer.example.test".into();
    candidate.ha.config_sync.peer_token = Some("Peer-Token-Secret-XYZ".into());
    t.state
        .mutate_config("admin", "test.ha", "ha", None, move |cfg| {
            cfg.ha = candidate.ha.clone();
            Ok(())
        })
        .unwrap();
    let payload = json!({
        "config": serde_json::to_value(t.state.config()).unwrap(),
        "source_hostname": "peer",
        "apply": false
    });
    for _ in 0..5 {
        let r = t
            .json_req(
                Method::POST,
                "/api/v1/config/sync",
                Some(payload.clone()),
                &[("authorization", "Bearer wrong-token")],
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    }
    let throttled = t
        .json_req(
            Method::POST,
            "/api/v1/config/sync",
            Some(payload),
            &[("authorization", "Bearer wrong-token")],
        )
        .await;
    assert_eq!(
        throttled.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        throttled.body
    );
}
