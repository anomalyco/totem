//! End-to-end integration tests for `wrath-adapter-discovery`:
//! real UDP mDNS + SSDP sockets, mock feeds, declarative built-in & third-party catalog
//! matching, coalescing, goodbye/byebye/TTL expiry, and ExternalUntrusted provenance.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use wrath_adapter_discovery::{
    encode_mdns_response, schemas, CatalogRule, DiscoveryAdapter, DiscoveryAdapterConfig,
    DiscoveryCatalog, DiscoveryFoundPayload, DiscoveryLostPayload, DiscoveryTransport, LostReason,
    MdnsServiceRecord, MockDiscoveryListener, UdpMdnsListener, UdpSsdpListener,
};
use wrath_core::{
    Adapter, BusAction, DeliveryClass, Event, EventBus, Grant, GrantEffect, GrantTarget, Origin,
    PathGlob, PrincipalId, Route, RouteFilter, SchemaPattern, SubscriberClass, Supervisor,
};

async fn recv_event(sub: &wrath_core::Subscription, timeout: Duration) -> Event {
    let delivery = tokio::time::timeout(timeout, sub.recv())
        .await
        .expect("timed out waiting for discovery event")
        .expect("subscription closed");
    if let Some(ack) = delivery.ack {
        ack.ack();
    }
    delivery.event
}

#[tokio::test]
async fn real_udp_mdns_and_ssdp_emit_found_and_lost_with_catalog_matches() {
    let bus = EventBus::new("discovery-udp-test");
    let sup = Supervisor::new(Arc::clone(&bus));

    let config = DiscoveryAdapterConfig::default();
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mdns_listener = Arc::new(
        UdpMdnsListener::bind_unicast_with_search(
            "lan-mdns",
            SocketAddr::from(([127, 0, 0, 1], 0)),
            sender.local_addr().unwrap(),
            config.catalog.mdns_browse_services(),
            Duration::from_secs(60),
            Duration::from_secs(1200),
        )
        .await
        .unwrap(),
    );
    let ssdp_listener = Arc::new(
        UdpSsdpListener::bind_unicast("lan-ssdp", SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap(),
    );

    let mdns_addr = mdns_listener.local_addr();
    let ssdp_addr = ssdp_listener.local_addr();

    let adapter = Arc::new(DiscoveryAdapter::new(config, vec![mdns_listener, ssdp_listener]));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::new("/adapters/discovery/**").unwrap()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    bus.grants()
        .add_grant(
            Grant::new(
                observer.clone(),
                BusAction::Receive,
                GrantTarget::ExactPath(wrath_core::Path::new("/adapters/discovery").unwrap()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
        )
        .unwrap();

    let sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(wrath_core::Path::new("/adapters/discovery").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 64 },
    ));

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();
    let mut buf = [0; 2048];
    let (len, from) = tokio::time::timeout(Duration::from_secs(2), sender.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, mdns_addr);
    assert!(len <= 1472, "browse should fit in one standard IPv4 datagram");
    for service in ["_sonos._tcp", "_airplay._tcp", "_companion-link._tcp"] {
        let query = wrath_adapter_discovery::encode_mdns_ptr_query(&[service], true);
        let question = &query[12..];
        assert!(buf[..len].windows(question.len()).any(|q| q == question), "{service}");
    }

    // 1. Send real RFC 6762/6763 binary mDNS announcements.
    let services = [
        (
            "_sonos._tcp.local",
            "Den._sonos._tcp.local",
            "den.local",
            1400,
            "wrath-adapter-sonos",
        ),
        (
            "_hap._tcp.local",
            "Porch-Lock._hap._tcp.local",
            "porch-lock.local",
            51826,
            "wrath-adapter-homekit",
        ),
        (
            "_matter._tcp.local",
            "ABC123-00000001._matter._tcp.local",
            "matter-node.local",
            5540,
            "wrath-adapter-matter",
        ),
        (
            "_esphomelib._tcp.local",
            "garage-relay._esphomelib._tcp.local",
            "garage-relay.local",
            6053,
            "wrath-adapter-esphome",
        ),
        (
            "_hue._tcp.local",
            "Philips Hue Bridge._hue._tcp.local",
            "hue-bridge.local",
            443,
            "wrath-adapter-hue",
        ),
    ];

    for (svc_type, instance, host, port, expected_adapter) in services {
        let rec = MdnsServiceRecord {
            service_type: svc_type.to_string(),
            instance_name: instance.to_string(),
            host: Some(host.to_string()),
            port: Some(port),
            addresses: vec!["192.168.1.99".to_string()],
            txt: BTreeMap::from([("version".to_string(), "1".to_string())]),
            ttl_secs: 120,
        };
        let wire = encode_mdns_response(&rec);
        sender.send_to(&wire, mdns_addr).await.unwrap();

        let ev = recv_event(&sub, Duration::from_secs(2)).await;
        assert_eq!(ev.schema, schemas::discovery_found());
        assert_eq!(ev.provenance().origin, Origin::ExternalUntrusted);
        assert!(ev.provenance().tainted_by_external);
        // Untrusted LAN instance names must NEVER be interpolated into Wrath Paths!
        assert_eq!(ev.path.as_str(), "/adapters/discovery");

        let found: DiscoveryFoundPayload = serde_json::from_value(ev.payload).unwrap();
        assert_eq!(found.transport, DiscoveryTransport::Mdns);
        assert_eq!(found.port, Some(port));
        assert!(
            found
                .matched_adapters
                .iter()
                .any(|m| m.adapter_id == expected_adapter),
            "expected catalog match '{expected_adapter}', got {:?}",
            found.matched_adapters
        );
    }

    assert_eq!(
        sup.status(&adapter.manifest().principal),
        Some(wrath_core::AdapterStatus::Running),
        "discovery adapter must be running"
    );

    // A responder can omit A/AAAA. Once an address arrives it takes precedence
    // over the sender, including on a later service-only refresh.
    for (port, addresses, expected) in [
        (8000, vec![], "127.0.0.1"),
        (8001, vec!["192.0.2.1".to_string()], "192.0.2.1"),
        (8002, vec![], "192.0.2.1"),
    ] {
        let wire = encode_mdns_response(&MdnsServiceRecord {
            service_type: "_test._tcp.local".into(),
            instance_name: "device._test._tcp.local".into(),
            host: Some("device.local".into()),
            port: Some(port),
            addresses,
            txt: BTreeMap::from([("version".into(), "1".into())]),
            ttl_secs: 120,
        });
        sender.send_to(&wire, mdns_addr).await.unwrap();
        let ev = recv_event(&sub, Duration::from_secs(2)).await;
        let found: DiscoveryFoundPayload = serde_json::from_value(ev.payload).unwrap();
        assert_eq!(found.port, Some(port));
        assert_eq!(found.addresses, [expected]);
    }

    // 2. Send RFC 6762 goodbye packet (TTL = 0) for _hap._tcp -> discovery.lost@1!
    let goodbye = encode_mdns_response(&MdnsServiceRecord {
        service_type: "_hap._tcp.local".to_string(),
        instance_name: "Porch-Lock._hap._tcp.local".to_string(),
        host: Some("porch-lock.local".to_string()),
        port: Some(51826),
        addresses: vec!["192.168.1.99".to_string()],
        txt: BTreeMap::new(),
        ttl_secs: 0,
    });
    sender.send_to(&goodbye, mdns_addr).await.unwrap();

    let lost_ev = recv_event(&sub, Duration::from_secs(2)).await;
    assert_eq!(lost_ev.schema, schemas::discovery_lost());
    let lost: DiscoveryLostPayload = serde_json::from_value(lost_ev.payload).unwrap();
    assert_eq!(lost.reason, LostReason::Goodbye);
    assert_eq!(lost.matched_adapters[0].adapter_id, "wrath-adapter-homekit");

    // 3. Send real SSDP NOTIFY ssdp:alive + ssdp:byebye over UDP!
    let ssdp_alive = concat!(
        "NOTIFY * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "CACHE-CONTROL: max-age=180\r\n",
        "LOCATION: http://192.168.1.80:80/description.xml\r\n",
        "NT: upnp:rootdevice\r\n",
        "NTS: ssdp:alive\r\n",
        "SERVER: Linux/3.14.0 UPnP/1.0 IpBridge/1.26.0\r\n",
        "USN: uuid:hue-bridge-001::upnp:rootdevice\r\n\r\n"
    );
    sender.send_to(ssdp_alive.as_bytes(), ssdp_addr).await.unwrap();

    let ssdp_ev = recv_event(&sub, Duration::from_secs(2)).await;
    assert_eq!(ssdp_ev.schema, schemas::discovery_found());
    let ssdp_found: DiscoveryFoundPayload = serde_json::from_value(ssdp_ev.payload).unwrap();
    assert_eq!(ssdp_found.transport, DiscoveryTransport::Ssdp);
    assert_eq!(
        ssdp_found.location.as_deref(),
        Some("http://192.168.1.80:80/description.xml")
    );
    assert!(ssdp_found
        .matched_adapters
        .iter()
        .any(|m| m.adapter_id == "wrath-adapter-hue"));

    let ssdp_bye = concat!(
        "NOTIFY * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "NT: upnp:rootdevice\r\n",
        "NTS: ssdp:byebye\r\n",
        "USN: uuid:hue-bridge-001::upnp:rootdevice\r\n\r\n"
    );
    sender.send_to(ssdp_bye.as_bytes(), ssdp_addr).await.unwrap();

    let ssdp_lost_ev = recv_event(&sub, Duration::from_secs(2)).await;
    assert_eq!(ssdp_lost_ev.schema, schemas::discovery_lost());
    let ssdp_lost: DiscoveryLostPayload = serde_json::from_value(ssdp_lost_ev.payload).unwrap();
    assert_eq!(ssdp_lost.reason, LostReason::Byebye);
    assert_eq!(ssdp_lost.fingerprint, ssdp_found.fingerprint);

    sup.shutdown_all();
}

#[tokio::test]
async fn third_party_catalog_matching_coalescing_and_ttl_expiry() {
    let bus = EventBus::new("discovery-mock-test");
    let sup = Supervisor::new(Arc::clone(&bus));

    let mock_listener = MockDiscoveryListener::new("eth0");

    // Register a third-party adapter rule declaratively (solving HA Marketplace's #1 gap).
    let mut catalog = DiscoveryCatalog::default_builtin();
    catalog.add_rule(CatalogRule {
        adapter_id: "community/wrath-adapter-solar-inverter".to_string(),
        rule_name: "mdns-solar-inverter".to_string(),
        display_name: "Community Solar Inverter".to_string(),
        third_party: true,
        transport: DiscoveryTransport::Mdns,
        service_type: Some("_solarinv._tcp".to_string()),
        instance_prefix: Some("inverter-".to_string()),
        properties_equals: BTreeMap::from([("api".to_string(), "v2".to_string())]),
        properties_contains: BTreeMap::new(),
    });

    let cfg = DiscoveryAdapterConfig {
        catalog,
        expiry_sweep_interval: Duration::from_millis(50),
        ..DiscoveryAdapterConfig::default()
    };

    let adapter = Arc::new(DiscoveryAdapter::new(cfg, vec![Arc::clone(&mock_listener) as Arc<dyn wrath_adapter_discovery::DiscoveryListener>]));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants()
        .add_grant(
            Grant::new(
                observer.clone(),
                BusAction::Receive,
                GrantTarget::ExactPath(wrath_core::Path::new("/adapters/discovery").unwrap()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
        )
        .unwrap();

    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(wrath_core::Path::new("/adapters/discovery").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 32 },
    ));

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let wire = encode_mdns_response(&MdnsServiceRecord {
        service_type: "_solarinv._tcp.local".to_string(),
        instance_name: "inverter-roof._solarinv._tcp.local".to_string(),
        host: Some("inverter-roof.local".to_string()),
        port: Some(8080),
        addresses: vec!["192.168.1.200".to_string()],
        txt: BTreeMap::from([("api".to_string(), "v2".to_string())]),
        ttl_secs: 1,
    });

    // Push the exact same packet twice: second identical packet must be coalesced!
    mock_listener.push_mdns_bytes(&wire).unwrap();
    mock_listener.push_mdns_bytes(&wire).unwrap();

    let ev1 = recv_event(&sub, Duration::from_secs(2)).await;
    assert_eq!(ev1.schema, schemas::discovery_found());
    let found: DiscoveryFoundPayload = serde_json::from_value(ev1.payload).unwrap();
    assert_eq!(found.matched_adapters.len(), 1);
    assert_eq!(
        found.matched_adapters[0].adapter_id,
        "community/wrath-adapter-solar-inverter"
    );
    assert!(found.matched_adapters[0].third_party);

    // An additional address is news, but a later partial answer is not a removal.
    let mut dual = found.addresses.clone();
    dual.push(std::net::Ipv6Addr::LOCALHOST.to_string());
    let announce = |addresses, port, ttl_secs| wrath_adapter_discovery::DiscoveryObservation::from_mdns_record(
        "eth0",
        MdnsServiceRecord {
            service_type: found.service_type.clone(),
            instance_name: found.instance_name.clone(),
            host: found.host.clone(),
            port,
            addresses,
            txt: found.properties.clone(),
            ttl_secs,
        },
    );
    mock_listener.push(announce(dual.clone(), found.port, 1));
    let added = recv_event(&sub, Duration::from_secs(2)).await;
    assert_eq!(added.payload["addresses"], serde_json::json!(dual));
    mock_listener.push(announce(found.addresses.clone(), found.port, 1));
    mock_listener.push(announce(dual.clone(), Some(8081), 1));
    let changed = recv_event(&sub, Duration::from_secs(2)).await;
    assert_eq!(changed.payload["port"], 8081, "partial answer must be silent");
    assert_eq!(changed.payload["addresses"], serde_json::json!(dual));

    // Ensure no duplicate discovery.found@1 arrived from the identical re-announcement.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(sub.try_recv().is_none(), "duplicate announcement should be coalesced");

    // Only the IPv6 address is renewed. The old IPv4 lease must expire independently.
    let renewed = vec![std::net::Ipv6Addr::LOCALHOST.to_string()];
    for _ in 0..2 {
        mock_listener.push(announce(renewed.clone(), Some(8081), 2));
    }
    let pruned = recv_event(&sub, Duration::from_secs(2)).await;
    assert_eq!(pruned.schema, schemas::discovery_found());
    assert_eq!(pruned.payload["addresses"], serde_json::json!(renewed));
    assert_eq!(adapter.active_candidates()[0].addresses, renewed);

    // The remaining lease expiring removes the whole candidate.
    let ev_lost = recv_event(&sub, Duration::from_secs(3)).await;
    assert_eq!(ev_lost.schema, schemas::discovery_lost());
    let lost: DiscoveryLostPayload = serde_json::from_value(ev_lost.payload).unwrap();
    assert_eq!(lost.fingerprint, found.fingerprint);
    assert_eq!(lost.reason, LostReason::TtlExpired);
    assert!(adapter.active_candidates().is_empty());

    sup.shutdown_all();
}

#[tokio::test]
async fn enforces_global_and_per_source_ip_caps_and_clamps_ttl() {
    let bus = EventBus::new("discovery-caps-test");
    let sup = Supervisor::new(Arc::clone(&bus));
    let mock_listener = MockDiscoveryListener::new("eth0");

    let cfg = DiscoveryAdapterConfig {
        max_active_candidates: 3,
        max_candidates_per_source_ip: 2,
        max_ttl_secs: 3600,
        ..DiscoveryAdapterConfig::default()
    };
    let adapter = Arc::new(DiscoveryAdapter::new(
        cfg,
        vec![Arc::clone(&mock_listener) as Arc<dyn wrath_adapter_discovery::DiscoveryListener>],
    ));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants()
        .add_grant(
            Grant::new(
                observer.clone(),
                BusAction::Receive,
                GrantTarget::ExactPath(wrath_core::Path::new("/adapters/discovery").unwrap()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
        )
        .unwrap();

    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(wrath_core::Path::new("/adapters/discovery").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 32 },
    ));

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Push 3 distinct candidates from the SAME source IP (192.168.1.10) with huge TTL=999999.
    // Per-IP cap = 2, so the 3rd must be dropped and TTL must be clamped to 3600!
    for i in 1..=3 {
        let wire = encode_mdns_response(&MdnsServiceRecord {
            service_type: "_hap._tcp.local".to_string(),
            instance_name: format!("spam-{i}._hap._tcp.local"),
            host: Some(format!("spam-{i}.local")),
            port: Some(51826),
            addresses: vec!["192.168.1.10".to_string()],
            txt: BTreeMap::new(),
            ttl_secs: 999_999,
        });
        mock_listener.push_mdns_bytes(&wire).unwrap();
    }

    let e1 = recv_event(&sub, Duration::from_secs(2)).await;
    let p1: DiscoveryFoundPayload = serde_json::from_value(e1.payload).unwrap();
    assert_eq!(p1.ttl_secs, 3600, "excessive TTL must be clamped to max_ttl_secs");

    let _e2 = recv_event(&sub, Duration::from_secs(2)).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(adapter.active_candidates().len(), 2);

    // Another host (192.168.1.20) can still register 1 entry up to the global cap (3),
    // and its 2nd entry is rejected by the global cap!
    for i in 1..=2 {
        let wire = encode_mdns_response(&MdnsServiceRecord {
            service_type: "_hue._tcp.local".to_string(),
            instance_name: format!("bridge-{i}._hue._tcp.local"),
            host: Some(format!("bridge-{i}.local")),
            port: Some(443),
            addresses: vec!["192.168.1.20".to_string()],
            txt: BTreeMap::new(),
            ttl_secs: 120,
        });
        mock_listener.push_mdns_bytes(&wire).unwrap();
    }

    let _e3 = recv_event(&sub, Duration::from_secs(2)).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(adapter.active_candidates().len(), 3);
    assert!(sub.try_recv().is_none(), "4th candidate must be dropped by global cap");

    sup.shutdown_all();
}

#[tokio::test]
async fn unmatched_lan_noise_does_not_starve_a_hue_bridge() {
    let bus = EventBus::new("discovery-evict-test");
    let sup = Supervisor::new(Arc::clone(&bus));
    let mock_listener = MockDiscoveryListener::new("eth0");

    let cfg = DiscoveryAdapterConfig {
        max_active_candidates: 3,
        max_candidates_per_source_ip: 10,
        ..DiscoveryAdapterConfig::default()
    };
    let adapter = Arc::new(DiscoveryAdapter::new(
        cfg,
        vec![Arc::clone(&mock_listener) as Arc<dyn wrath_adapter_discovery::DiscoveryListener>],
    ));

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Fill the entire active cap with unmatched chatter from distinct devices.
    for i in 1..=3 {
        let wire = encode_mdns_response(&MdnsServiceRecord {
            service_type: "_unknown-noise._tcp.local".to_string(),
            instance_name: format!("noisy-box-{i}._unknown-noise._tcp.local"),
            host: Some(format!("noisy-box-{i}.local")),
            port: Some(9000 + i),
            addresses: vec![format!("192.168.1.{}", 10 + i)],
            txt: BTreeMap::new(),
            ttl_secs: 4500,
        });
        mock_listener.push_mdns_bytes(&wire).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(adapter.active_candidates().len(), 3);

    // Now a recognized Philips Hue bridge arrives: it must evict the oldest unmatched entry.
    let hue_wire = encode_mdns_response(&MdnsServiceRecord {
        service_type: "_hue._tcp.local".to_string(),
        instance_name: "Philips Hue Bridge._hue._tcp.local".to_string(),
        host: Some("hue-bridge.local".to_string()),
        port: Some(443),
        addresses: vec!["192.168.1.50".to_string()],
        txt: BTreeMap::from([("bridgeid".to_string(), "001788FFFE100491".to_string())]),
        ttl_secs: 4500,
    });
    mock_listener.push_mdns_bytes(&hue_wire).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let active = adapter.active_candidates();
    assert_eq!(active.len(), 3, "global cap must still be respected");
    assert!(
        active
            .iter()
            .any(|c| c.matched_adapters.iter().any(|m| m.adapter_id == "wrath-adapter-hue")),
        "recognized Hue bridge must not be starved by unmatched noise: {active:?}"
    );

    // Subsequent unmatched noise must never evict the Hue bridge.
    let more_noise = encode_mdns_response(&MdnsServiceRecord {
        service_type: "_more-noise._tcp.local".to_string(),
        instance_name: "chatter-4._more-noise._tcp.local".to_string(),
        host: Some("chatter-4.local".to_string()),
        port: Some(9999),
        addresses: vec!["192.168.1.99".to_string()],
        txt: BTreeMap::new(),
        ttl_secs: 4500,
    });
    mock_listener.push_mdns_bytes(&more_noise).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(
        adapter
            .active_candidates()
            .iter()
            .any(|c| c.matched_adapters.iter().any(|m| m.adapter_id == "wrath-adapter-hue")),
        "unmatched noise must never evict a recognized Hue bridge"
    );

    sup.shutdown_all();
}

#[tokio::test]
async fn large_mdns_packet_over_4kb_is_received_and_parsed_without_truncation() {
    let listener = UdpMdnsListener::bind_unicast("lan-large", SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr();

    // Build a >5 KB valid mDNS response with many TXT entries (like a large Apple/Thread response).
    let mut txt = BTreeMap::new();
    for i in 0..40 {
        txt.insert(format!("prop_{i:02}"), "v".repeat(120));
    }
    let rec = MdnsServiceRecord {
        service_type: "_hue._tcp.local".to_string(),
        instance_name: "Big-Response-Hue._hue._tcp.local".to_string(),
        host: Some("hue-large.local".to_string()),
        port: Some(443),
        addresses: vec!["192.168.1.55".to_string()],
        txt,
        ttl_secs: 4500,
    };
    let wire = encode_mdns_response(&rec);
    assert!(
        wire.len() > 4096,
        "test packet must exceed 4 KB, got {} bytes",
        wire.len()
    );

    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender.send_to(&wire, addr).await.unwrap();

    let obs = tokio::time::timeout(
        Duration::from_secs(2),
        wrath_adapter_discovery::DiscoveryListener::next_observation(&listener),
    )
    .await
    .expect("large mDNS packet (>4KB) must not be truncated/dropped by UDP recv buffer")
    .expect("observation");

    match obs {
        wrath_adapter_discovery::DiscoveryObservation::Announce(cand) => {
            assert_eq!(cand.service_type, "_hue._tcp.local");
            assert_eq!(cand.addresses, vec!["192.168.1.55".to_string()]);
            assert_eq!(cand.properties.len(), 40);
        }
        other => panic!("expected Announce, got {other:?}"),
    }
}

#[tokio::test]
async fn short_srv_refresh_preserves_existing_candidate_deadline() {
    let bus = EventBus::new("discovery-ttl-preserve-test");
    let sup = Supervisor::new(Arc::clone(&bus));
    let mock_listener = MockDiscoveryListener::new("eth0");

    let cfg = DiscoveryAdapterConfig {
        expiry_sweep_interval: Duration::from_millis(50),
        ..DiscoveryAdapterConfig::default()
    };
    let adapter = Arc::new(DiscoveryAdapter::new(
        cfg,
        vec![Arc::clone(&mock_listener) as Arc<dyn wrath_adapter_discovery::DiscoveryListener>],
    ));

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();
    for ttl_secs in [3600, 1] {
        let wire = encode_mdns_response(&MdnsServiceRecord {
            service_type: "_test._tcp.local".to_string(),
            instance_name: "device._test._tcp.local".to_string(),
            host: Some("device.local".to_string()),
            port: Some(443),
            addresses: vec!["192.0.2.1".to_string()],
            txt: BTreeMap::new(),
            ttl_secs,
        });
        mock_listener.push_mdns_bytes(&wire).unwrap();
        // Wait for this specific refresh even when the payload is coalesced.
        let current = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(found) = adapter
                    .active_candidates()
                    .pop()
                    .filter(|c| c.ttl_secs == ttl_secs)
                {
                    break found;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            (current.expires_at - current.first_seen).num_seconds(),
            3600
        );
    }

    sup.shutdown_all();
}

#[tokio::test]
async fn active_mdns_search_queries_responder_and_receives_hue_bridge() {
    let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let responder_addr = responder.local_addr().unwrap();

    let listener = UdpMdnsListener::bind_unicast_with_search(
        "lan-active",
        SocketAddr::from(([127, 0, 0, 1], 0)),
        responder_addr,
        vec!["_hue._tcp.local".to_string()],
        Duration::from_secs(60),
        Duration::from_secs(1200),
    )
    .await
    .unwrap();

    let mut qbuf = vec![0u8; 2048];
    let (qlen, from) = tokio::time::timeout(Duration::from_secs(2), responder.recv_from(&mut qbuf))
        .await
        .expect("active listener must send initial mDNS PTR query")
        .unwrap();
    assert!(qlen > 12);
    // QR=0 query with 1 question
    assert_eq!(qbuf[2] & 0x80, 0);
    assert_eq!(u16::from_be_bytes([qbuf[4], qbuf[5]]), 1);

    // Responder answers the query with a Hue bridge announcement.
    let reply = encode_mdns_response(&MdnsServiceRecord {
        service_type: "_hue._tcp.local".to_string(),
        instance_name: "Hue Bridge._hue._tcp.local".to_string(),
        host: Some("hue.local".to_string()),
        port: Some(443),
        addresses: vec!["192.168.1.60".to_string()],
        txt: BTreeMap::new(),
        ttl_secs: 4500,
    });
    responder.send_to(&reply, from).await.unwrap();

    let obs = tokio::time::timeout(
        Duration::from_secs(2),
        wrath_adapter_discovery::DiscoveryListener::next_observation(&listener),
    )
    .await
    .expect("listener must receive unicast response to its active query")
    .expect("observation");
    match obs {
        wrath_adapter_discovery::DiscoveryObservation::Announce(cand) => {
            assert_eq!(cand.service_type, "_hue._tcp.local");
            assert_eq!(cand.addresses, vec!["192.168.1.60".to_string()]);
        }
        other => panic!("expected Announce, got {other:?}"),
    }
}

#[tokio::test]
async fn short_ssdp_leases_survive_the_next_announcement_unless_capped() {
    for (max_ttl_secs, expected) in [(3600, 300), (2, 2)] {
        let bus = EventBus::new("discovery-short-lease");
        let sup = Supervisor::new(bus);
        let listener = MockDiscoveryListener::new("lan");
        let adapter = Arc::new(DiscoveryAdapter::new(
            DiscoveryAdapterConfig { max_ttl_secs, ..Default::default() },
            vec![listener.clone()],
        ));
        sup.start_root_adapter(adapter.clone()).unwrap();
        listener.push_ssdp_bytes(
            b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:bridge\r\nCACHE-CONTROL: max-age=100\r\n\r\n",
            None,
        ).unwrap();
        let found = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(found) = adapter.active_candidates().pop() {
                    break found;
                }
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        assert_eq!((found.expires_at - found.last_seen).num_seconds(), expected);
        sup.shutdown_all();
    }
}
