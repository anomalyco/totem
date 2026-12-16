//! End-to-end tests for the Matter Controller Sidecar Adapter over the real
//! `wrath-adapter-sdk::TestHarness`, a real local `127.0.0.1:0` WebSocket mock, and
//! `wrath-core`'s grant/physical-safety invariants.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use wrath_adapter_matter::{
    build_matter_adapter, build_matter_adapter_with_transport, lock, MatterConfig,
    MatterDiagnostics, MatterMockServer, MatterNode, ServerInfoMessage, TungsteniteTransport,
    WsConnection, WsTransport, DOOR_LOCK_TIMED_REQUEST_TIMEOUT_MS,
};
use wrath_adapter_sdk::schemas;
use wrath_adapter_sdk::wrath_core::{
    Adapter, BusAction, CoreError, Event, EventKind, Grant, GrantConstraints, GrantEffect,
    GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, SafetyClass, SchemaPattern,
    SubscriberClass,
};
use wrath_adapter_sdk::{SdkError, SdkResult, TestHarness};

const WAIT: Duration = Duration::from_secs(4);

fn config_for(server: &MatterMockServer) -> MatterConfig {
    MatterConfig::new(server.url(), "/matter")
        .with_egress_cidrs(["127.0.0.1/32"])
        .with_request_timeout(Duration::from_secs(2))
        .with_connect_timeout(Duration::from_secs(2))
        .with_sync_timeout(Duration::from_secs(2))
        .with_reconnect(Duration::from_millis(20), Duration::from_millis(200))
}

/// Pins the Adapter's own Critical `lock@1` Emit/Receive grants to the mounted Thing.
///
/// `wrath-core` deliberately refuses to emit a newly mounted Critical Thing under a
/// non-pinned path-glob grant, so an operator pins the owning Adapter before lock state
/// may flow. The Adapter fails closed (no fact) until that pin happens.
fn pin_lock_grants(harness: &TestHarness, principal: &PrincipalId, path: &str) {
    harness
        .pin_path(
            principal,
            BusAction::Emit,
            path,
            SchemaPattern::Exact(lock()),
        )
        .unwrap();
    harness
        .pin_path(
            principal,
            BusAction::Receive,
            path,
            SchemaPattern::Exact(lock()),
        )
        .unwrap();
    // The root test observer also needs a Thing-pinned Receive grant to observe Critical facts.
    harness
        .pin_path(
            &PrincipalId::root(),
            BusAction::Receive,
            path,
            SchemaPattern::Exact(lock()),
        )
        .unwrap();
}

async fn wait_for_path(harness: &TestHarness, path: &str) {
    let target = Path::new(path).unwrap();
    let deadline = tokio::time::Instant::now() + WAIT;
    while harness.bus().paths().resolve(&target).is_none() {
        if tokio::time::Instant::now() >= deadline {
            panic!("path '{path}' was not mounted within {WAIT:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_thing_id_change(
    harness: &TestHarness,
    path: &str,
    previous: wrath_adapter_sdk::wrath_core::ThingId,
) -> wrath_adapter_sdk::wrath_core::ThingId {
    let target = Path::new(path).unwrap();
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if let Some(current) = harness.bus().paths().resolve(&target) {
            if current != previous {
                return current;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("ThingId at '{path}' did not change within {WAIT:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn discovery_projects_all_seven_clusters() {
    let nodes = vec![
        MatterNode::new(1)
            .with_attribute("1/6/0", json!(true))
            .with_attribute("1/8/0", json!(254))
            .with_attribute("1/768/7", json!(250)),
        MatterNode::new(2).with_attribute("1/257/0", json!(1)),
        MatterNode::new(3)
            .with_attribute("1/513/0", json!(2150))
            .with_attribute("1/513/17", json!(2400))
            .with_attribute("1/513/18", json!(2000))
            .with_attribute("1/513/28", json!(4)),
        MatterNode::new(4).with_attribute("1/1026/0", json!(2234)),
        MatterNode::new(5).with_attribute("1/1030/0", json!(1)),
    ];
    let server = MatterMockServer::spawn(nodes).await.unwrap();
    let harness = TestHarness::new();
    let app = build_matter_adapter(config_for(&server)).unwrap();
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.unwrap();

    let switch_fact = harness
        .next_fact_matching("/matter/node/1/ep/1", schemas::switch(), WAIT)
        .await
        .unwrap();
    assert_eq!(switch_fact.payload, json!({ "on": true }));

    let brightness_fact = harness
        .next_fact_matching("/matter/node/1/ep/1", schemas::brightness(), WAIT)
        .await
        .unwrap();
    assert_eq!(brightness_fact.payload["level"], 1.0);

    let color_fact = harness
        .next_fact_matching("/matter/node/1/ep/1", schemas::color_temp(), WAIT)
        .await
        .unwrap();
    assert_eq!(color_fact.payload["kelvin"], 4000);
    assert_eq!(color_fact.payload["mireds"], 250);

    let thermostat_fact = harness
        .next_fact_matching("/matter/node/3/ep/1", schemas::thermostat(), WAIT)
        .await
        .unwrap();
    assert_eq!(thermostat_fact.payload["current_celsius"], 21.5);
    assert_eq!(thermostat_fact.payload["target_celsius"], 20.0);
    assert_eq!(thermostat_fact.payload["mode"], "heat");

    let temperature_fact = harness
        .next_fact_matching("/matter/node/4/ep/1", schemas::temperature(), WAIT)
        .await
        .unwrap();
    assert_eq!(temperature_fact.payload["celsius"], 22.34);

    let occupancy_fact = harness
        .next_fact_matching("/matter/node/5/ep/1", schemas::occupancy(), WAIT)
        .await
        .unwrap();
    assert_eq!(occupancy_fact.payload["occupied"], true);

    // The DoorLock endpoint is mounted for lock@1 only: no Standard bypass schema exists.
    let door_path = "/matter/node/2/ep/1";
    wait_for_path(&harness, door_path).await;
    let door_record = harness
        .bus()
        .paths()
        .get(
            harness
                .bus()
                .paths()
                .resolve(&Path::new(door_path).unwrap())
                .unwrap(),
        )
        .unwrap();
    assert!(door_record.schemas_accepted.contains(&lock()));
    assert!(door_record.schemas_emitted.contains(&lock()));
    assert!(!door_record.schemas_accepted.contains(&schemas::switch()));
    assert!(!door_record
        .schemas_accepted
        .contains(&schemas::brightness()));

    // A Critical lock starts fail-closed until the owning Adapter is pinned.
    pin_lock_grants(&harness, &adapter_principal, door_path);
    server.push_attribute(2, "1/257/0", json!(1));
    let lock_fact = harness
        .next_fact_matching(door_path, lock(), WAIT)
        .await
        .unwrap();
    assert_eq!(lock_fact.payload["locked"], true);
    assert_eq!(lock_fact.payload["state"], "locked");

    let descriptor = harness.bus().schemas().get(&lock()).unwrap();
    assert_eq!(descriptor.safety, SafetyClass::Critical);
    assert_eq!(server.start_listening_count(), 1);
}

#[tokio::test]
async fn live_attribute_pushes_emit_normalized_facts() {
    let node = MatterNode::new(10)
        .with_attribute("1/6/0", json!(false))
        .with_attribute("2/8/0", json!(0))
        .with_attribute("3/768/7", json!(200))
        .with_attribute("4/257/0", json!(1))
        .with_attribute("5/513/0", json!(2000))
        .with_attribute("6/1026/0", json!(2000))
        .with_attribute("7/1030/0", json!(0));
    let server = MatterMockServer::spawn(vec![node]).await.unwrap();
    let harness = TestHarness::new();
    let app = build_matter_adapter(config_for(&server)).unwrap();
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.unwrap();

    // Consume every non-Critical initial projection first.
    for (endpoint, schema) in [
        (1u16, schemas::switch()),
        (2, schemas::brightness()),
        (3, schemas::color_temp()),
        (5, schemas::thermostat()),
        (6, schemas::temperature()),
        (7, schemas::occupancy()),
    ] {
        harness
            .next_fact_matching(format!("/matter/node/10/ep/{endpoint}"), schema, WAIT)
            .await
            .unwrap();
    }

    // Pin the Adapter's Critical lock grants, project the initial locked state, then
    // treat subsequent pushes as live updates.
    let lock_path = "/matter/node/10/ep/4";
    wait_for_path(&harness, lock_path).await;
    pin_lock_grants(&harness, &adapter_principal, lock_path);
    server.push_attribute(10, "4/257/0", json!(1));
    harness
        .next_fact_matching(lock_path, lock(), WAIT)
        .await
        .unwrap();
    harness.drain_events();

    let cases: Vec<(&str, u16, &str, Value, Value)> = vec![
        ("1/6/0", 1, "switch", json!(true), json!({ "on": true })),
        (
            "2/8/0",
            2,
            "brightness",
            json!(127),
            json!({ "level": 0.5 }),
        ),
        (
            "3/768/7",
            3,
            "color_temp",
            json!(250),
            json!({ "kelvin": 4000, "mireds": 250 }),
        ),
        (
            "4/257/0",
            4,
            "lock",
            json!(2),
            json!({ "locked": false, "state": "unlocked" }),
        ),
        (
            "5/513/0",
            5,
            "thermostat",
            json!(2200),
            json!({ "current_celsius": 22.0 }),
        ),
        (
            "6/1026/0",
            6,
            "temperature",
            json!(2500),
            json!({ "celsius": 25.0 }),
        ),
        (
            "7/1030/0",
            7,
            "occupancy",
            json!(1),
            json!({ "occupied": true }),
        ),
    ];

    for (raw_path, endpoint, schema_name, pushed, expected) in cases {
        let schema = match schema_name {
            "switch" => schemas::switch(),
            "brightness" => schemas::brightness(),
            "color_temp" => schemas::color_temp(),
            "lock" => lock(),
            "thermostat" => schemas::thermostat(),
            "temperature" => schemas::temperature(),
            "occupancy" => schemas::occupancy(),
            other => panic!("unknown test schema {other}"),
        };
        server.push_attribute(10, raw_path, pushed);
        // A protected device (the lock) may already have reported the state it was mounted
        // with: its integration owns it. Wait for the pushed state.
        let wanted = expected.as_object().unwrap();
        let fact = loop {
            let fact = harness
                .next_fact_matching(format!("/matter/node/10/ep/{endpoint}"), schema.clone(), WAIT)
                .await
                .unwrap();
            if schema_name != "lock" || wanted.iter().all(|(key, value)| fact.payload.get(key) == Some(value)) {
                break fact;
            }
        };
        for (key, value) in expected.as_object().unwrap() {
            assert_eq!(
                fact.payload.get(key),
                Some(value),
                "unexpected {schema_name} payload: {}",
                fact.payload
            );
        }
    }
}

#[tokio::test]
async fn outbound_requests_send_exact_device_commands_and_return_responses() {
    let node = MatterNode::new(1)
        .with_attribute("1/6/0", json!(false))
        .with_attribute("1/8/0", json!(0))
        .with_attribute("1/768/7", json!(370))
        .with_attribute("1/513/0", json!(2100))
        .with_attribute("1/513/18", json!(2000));
    let server = MatterMockServer::spawn(vec![node]).await.unwrap();
    let harness = TestHarness::new();
    let app = build_matter_adapter(config_for(&server)).unwrap();
    harness.mount_app(app).await.unwrap();
    harness
        .next_fact_matching("/matter/node/1/ep/1", schemas::switch(), WAIT)
        .await
        .unwrap();

    let response = harness
        .request(
            "/matter/node/1/ep/1",
            schemas::switch(),
            json!({ "on": true }),
        )
        .await
        .unwrap();
    assert_eq!(response.schema, schemas::switch());
    assert_eq!(response.payload, json!({ "on": true }));
    let commands = server.commands();
    let command = commands.last().unwrap();
    assert_eq!(command.node_id, 1);
    assert_eq!(command.endpoint_id, 1);
    assert_eq!(command.cluster_id, 0x0006);
    assert_eq!(command.command_name, "On");
    assert_eq!(command.payload, json!({}));
    assert_eq!(command.timed_request_timeout_ms, None);

    let response = harness
        .request(
            "/matter/node/1/ep/1",
            schemas::brightness(),
            json!({ "level": 0.5 }),
        )
        .await
        .unwrap();
    assert_eq!(response.payload["level"], 0.5);
    let command = server.commands().pop().unwrap();
    assert_eq!(command.cluster_id, 0x0008);
    assert_eq!(command.command_name, "MoveToLevelWithOnOff");
    assert_eq!(
        command.payload,
        json!({ "level": 127, "transitionTime": 0 })
    );

    let response = harness
        .request(
            "/matter/node/1/ep/1",
            schemas::color_temp(),
            json!({ "kelvin": 5000 }),
        )
        .await
        .unwrap();
    assert_eq!(response.payload["kelvin"], 5000);
    assert_eq!(response.payload["mireds"], 200);
    let command = server.commands().pop().unwrap();
    assert_eq!(command.cluster_id, 0x0300);
    assert_eq!(command.command_name, "MoveToColorTemperature");
    assert_eq!(
        command.payload,
        json!({ "colorTemperatureMireds": 200, "transitionTime": 0 })
    );

    // Thermostat actuation must travel as real `write_attribute` frames, never as the
    // non-existent SetSystemMode / SetOccupiedHeatingSetpoint device commands.
    let response = harness
        .request(
            "/matter/node/1/ep/1",
            schemas::thermostat(),
            json!({ "mode": "heat", "target_celsius": 22.5 }),
        )
        .await
        .unwrap();
    assert_eq!(response.payload["mode"], "heat");
    assert_eq!(response.payload["target_celsius"], 22.5);
    assert_eq!(response.payload["current_celsius"], 21.0);

    let writes = server.writes();
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0].node_id, 1);
    assert_eq!(writes[0].attribute_path, "1/513/28");
    assert_eq!(writes[0].value, json!(4));
    assert_eq!(writes[1].attribute_path, "1/513/18");
    assert_eq!(writes[1].value, json!(2250));

    // In `cool` mode a setpoint write targets OccupiedCoolingSetpoint (attribute 17).
    let response = harness
        .request(
            "/matter/node/1/ep/1",
            schemas::thermostat(),
            json!({ "mode": "cool", "target_celsius": 20.0 }),
        )
        .await
        .unwrap();
    assert_eq!(response.payload["mode"], "cool");
    let writes = server.writes();
    assert_eq!(writes.len(), 4);
    assert_eq!(writes[2].attribute_path, "1/513/28");
    assert_eq!(writes[2].value, json!(3));
    assert_eq!(writes[3].attribute_path, "1/513/17");
    assert_eq!(writes[3].value, json!(2000));

    // No Thermostat frame ever leaves as a device_command.
    assert!(
        server
            .commands()
            .iter()
            .all(|command| command.cluster_id != 0x0201),
        "thermostat must not use device_command"
    );

    // Forged sensor fields in a Request are never echoed into the Response.
    let response = harness
        .request(
            "/matter/node/1/ep/1",
            schemas::thermostat(),
            json!({
                "mode": "heat",
                "current_celsius": 99.0,
                "hvac_action": "cooling"
            }),
        )
        .await
        .unwrap();
    assert_eq!(response.payload["current_celsius"], 21.0);
    assert!(response.payload.get("hvac_action").is_none());
}

#[tokio::test]
async fn lock_requests_validate_payloads_use_timed_interactions_and_never_echo_optimism() {
    let server =
        MatterMockServer::spawn(vec![MatterNode::new(2).with_attribute("1/257/0", json!(1))])
            .await
            .unwrap();
    let harness = TestHarness::new();
    let app = build_matter_adapter(config_for(&server)).unwrap();
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.unwrap();

    let lock_path = "/matter/node/2/ep/1";
    wait_for_path(&harness, lock_path).await;
    pin_lock_grants(&harness, &adapter_principal, lock_path);
    harness
        .pin_path(
            &PrincipalId::root(),
            BusAction::Request,
            lock_path,
            SchemaPattern::Exact(lock()),
        )
        .unwrap();
    harness.drain_events();

    // Contradictory payloads are rejected before any command is written.
    let response = harness
        .request(
            lock_path,
            lock(),
            json!({ "locked": false, "state": "locked" }),
        )
        .await
        .unwrap();
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], "contradictory_lock_state");
    assert_eq!(server.command_count(), 0);

    // A valid unlock is sent as a Matter timed interaction.
    let response = harness
        .request(lock_path, lock(), json!({ "locked": false }))
        .await
        .unwrap();
    assert_eq!(response.payload["locked"], false);
    assert_eq!(response.payload["state"], "unlocked");

    let command = server.commands().pop().unwrap();
    assert_eq!(command.cluster_id, 0x0101);
    assert_eq!(command.command_name, "UnlockDoor");
    assert_eq!(
        command.timed_request_timeout_ms,
        Some(DOOR_LOCK_TIMED_REQUEST_TIMEOUT_MS)
    );

    // The authoritative unlocked Fact comes from `attribute_updated`: no Fact may be
    // emitted causally *by the Request* (that would be the optimistic `locked: true` echo).
    let deadline = tokio::time::Instant::now() + WAIT;
    let mut saw_push_fact = false;
    while tokio::time::Instant::now() < deadline {
        match harness
            .next_event_matching(lock_path, lock(), Duration::from_millis(200))
            .await
        {
            Ok(event) if event.kind == EventKind::Fact => {
                assert_ne!(
                    event.causality.caused_by, response.causality.caused_by,
                    "handler must not emit an optimistic lock Fact caused by the Request"
                );
                assert_eq!(event.payload["locked"], false);
                assert_eq!(event.payload["state"], "unlocked");
                saw_push_fact = true;
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    assert!(
        saw_push_fact,
        "expected the authoritative lock fact from the push"
    );
}

#[tokio::test]
async fn critical_door_lock_blocks_tainted_llm_asks_humans_and_rejects_standard_schemas() {
    let server =
        MatterMockServer::spawn(vec![MatterNode::new(2).with_attribute("1/257/0", json!(1))])
            .await
            .unwrap();
    let harness = TestHarness::new();

    // Register the human and the external LLM Agent BEFORE the Critical Thing is mounted,
    // so the human's path-glob Allow downgrades to Ask for the newly mounted lock.
    let human = harness
        .register_principal(
            "/principals/resident",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .unwrap();
    harness
        .allow(
            &human,
            BusAction::Request,
            "/matter/**",
            SchemaPattern::Exact(lock()),
        )
        .unwrap();

    let llm = harness
        .register_principal(
            "/agents/home-llm",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .unwrap();
    harness
        .grant(
            Grant::new(
                llm.clone(),
                BusAction::Request,
                GrantTarget::PathGlob(PathGlob::new("/matter/**").unwrap()),
                SchemaPattern::Exact(lock()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_constraints(GrantConstraints {
                deny_tainted_llm: true,
                ..Default::default()
            }),
        )
        .unwrap();

    let app = build_matter_adapter(config_for(&server)).unwrap();
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.unwrap();

    let lock_path = "/matter/node/2/ep/1";
    wait_for_path(&harness, lock_path).await;
    pin_lock_grants(&harness, &adapter_principal, lock_path);
    harness
        .pin_path(
            &human,
            BusAction::Receive,
            lock_path,
            SchemaPattern::Exact(lock()),
        )
        .unwrap();
    server.push_attribute(2, "1/257/0", json!(1));
    harness
        .next_fact_matching(lock_path, lock(), WAIT)
        .await
        .unwrap();
    harness.drain_events();

    // 1. Tainted LLM-derived unlock is denied by wrath-core before any device_command.
    let parsed_path = Path::new(lock_path).unwrap();
    let thing_id = harness.bus().paths().resolve(&parsed_path).unwrap();
    let mut tainted = Event::request(
        thing_id,
        parsed_path,
        lock(),
        json!({ "locked": false }),
        2_000,
        llm,
        Origin::LlmDerived,
    );
    tainted.inherit_taint(&wrath_core::Provenance::from_origin(wrath_core::Origin::ExternalUntrusted));
    let outcome = harness.bus().request(tainted).await;
    assert!(
        matches!(outcome, Err(CoreError::Denied(_)))
            || matches!(outcome, Ok(ref event) if matches!(event.kind, EventKind::Rejection { .. })),
        "tainted LLM lock@1 request must be denied by wrath-core"
    );
    assert_eq!(server.command_count(), 0);

    // 2. Human denial of the Ask leaves the lock untouched.
    let ask = harness
        .assert_ask_required(&human, lock_path, lock(), json!({ "locked": false }))
        .await;
    let denied = ask.deny("resident declined the unlock").await.unwrap();
    assert!(matches!(denied.kind, EventKind::Rejection { .. }));
    assert_eq!(server.command_count(), 0);

    // 3. Human approval releases the Ask and sends UnlockDoor exactly once.
    let ask = harness
        .assert_ask_required(&human, lock_path, lock(), json!({ "locked": false }))
        .await;
    let response = ask.approve().await.unwrap();
    assert_eq!(response.schema, lock());
    assert_eq!(response.payload["locked"], false);
    assert_eq!(response.payload["state"], "unlocked");
    assert_eq!(server.command_count(), 1);
    let command = server.commands().pop().unwrap();
    assert_eq!(command.cluster_id, 0x0101);
    assert_eq!(command.command_name, "UnlockDoor");
    assert_eq!(
        command.timed_request_timeout_ms,
        Some(DOOR_LOCK_TIMED_REQUEST_TIMEOUT_MS)
    );

    // 4. No Standard schema can actuate the DoorLock endpoint.
    let bypass = harness
        .request(lock_path, schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(bypass.schema, schemas::adapter_error());
    assert_eq!(bypass.payload["code"], "door_lock_requires_lock_schema");
    assert_eq!(server.command_count(), 1);
}

#[tokio::test]
async fn combined_door_lock_and_onoff_endpoint_advertises_only_lock_schema() {
    let node = MatterNode::new(6)
        .with_attribute("1/257/0", json!(1))
        .with_attribute("1/6/0", json!(false))
        .with_attribute("1/8/0", json!(0));
    let server = MatterMockServer::spawn(vec![node]).await.unwrap();
    let harness = TestHarness::new();
    let app = build_matter_adapter(config_for(&server)).unwrap();
    harness.mount_app(app).await.unwrap();

    let path = "/matter/node/6/ep/1";
    wait_for_path(&harness, path).await;
    let record = harness
        .bus()
        .paths()
        .get(
            harness
                .bus()
                .paths()
                .resolve(&Path::new(path).unwrap())
                .unwrap(),
        )
        .unwrap();

    assert!(record.schemas_accepted.contains(&lock()));
    assert_eq!(
        record.schemas_accepted,
        vec![lock()],
        "a DoorLock endpoint must accept lock@1 only"
    );
    assert!(!record.schemas_accepted.contains(&schemas::switch()));
    assert!(!record.schemas_accepted.contains(&schemas::brightness()));

    let response = harness
        .request(path, schemas::brightness(), json!({ "level": 0.5 }))
        .await
        .unwrap();
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], "door_lock_requires_lock_schema");
    assert_eq!(server.command_count(), 0);
}

#[tokio::test]
async fn endpoint_caps_bound_mounted_things_and_adapter_still_syncs() {
    let mut node = MatterNode::new(1);
    for endpoint in 1..=20u16 {
        node = node.with_attribute(format!("{endpoint}/6/0"), json!(false));
    }
    let server = MatterMockServer::spawn(vec![node]).await.unwrap();
    let harness = TestHarness::new();
    let config = config_for(&server).with_max_endpoints_per_node(4);
    let app = build_matter_adapter(config).unwrap();
    harness.mount_app(app).await.unwrap();

    // Endpoint 1 is lexicographically first and therefore always inside the cap.
    let first = "/matter/node/1/ep/1";
    wait_for_path(&harness, first).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mounted = harness
        .bus()
        .paths()
        .match_glob(&PathGlob::new("/matter/node/1/ep/*").unwrap());
    assert_eq!(
        mounted.len(),
        4,
        "expected the endpoint cap to bound mounted Things, got {mounted:?}"
    );

    // The adapter is still Synced and serves the endpoints it did mount.
    let response = harness
        .request(first, schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(response.schema, schemas::switch());
    assert_eq!(response.payload, json!({ "on": true }));
    assert_eq!(server.command_count(), 1);
}

#[tokio::test]
async fn attribute_cache_stays_bounded_under_an_unprojected_flood() {
    let node = MatterNode::new(1).with_attribute("1/6/0", json!(true));
    let server = MatterMockServer::spawn(vec![node]).await.unwrap();
    let diagnostics = Arc::new(MatterDiagnostics::new());
    let harness = TestHarness::new();
    let config = config_for(&server).with_diagnostics(Arc::clone(&diagnostics));
    let app = build_matter_adapter(config).unwrap();
    harness.mount_app(app).await.unwrap();

    let path = "/matter/node/1/ep/1";
    harness
        .next_fact_matching(path, schemas::switch(), WAIT)
        .await
        .unwrap();

    let payload = "x".repeat(1024);
    for index in 0..2_000u32 {
        let cluster = 5_000 + (index % 1_000);
        let attribute = index;
        server.push_attribute(
            1,
            format!("1/{cluster}/{attribute}"),
            Value::String(payload.clone()),
        );
    }
    // Projected attributes with non-scalar values are dropped too.
    server.push_attribute(1, "1/6/0", Value::String("not a boolean".to_string()));
    server.push_attribute(1, "1/8/0", json!({ "nested": [1, 2, 3] }));

    let deadline = tokio::time::Instant::now() + WAIT;
    while diagnostics.dropped_attributes() < 2_002 {
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "adapter did not process the attribute flood (dropped={})",
                diagnostics.dropped_attributes()
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert!(
        diagnostics.cached_attributes() <= 10,
        "bounded cache grew to {} entries",
        diagnostics.cached_attributes()
    );
    assert_eq!(
        diagnostics.cached_attributes(),
        1,
        "only the projected OnOff attribute may remain cached"
    );
}

#[tokio::test]
async fn unavailable_nodes_emit_no_cached_facts_and_refuse_actuation() {
    let mut node = MatterNode::new(3).with_attribute("1/6/0", json!(true));
    node.available = false;
    let server = MatterMockServer::spawn(vec![node]).await.unwrap();
    let harness = TestHarness::new();
    let app = build_matter_adapter(config_for(&server)).unwrap();
    harness.mount_app(app).await.unwrap();

    let path = "/matter/node/3/ep/1";
    wait_for_path(&harness, path).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let no_fact = harness
        .next_fact_matching(path, schemas::switch(), Duration::from_millis(300))
        .await;
    assert!(
        matches!(no_fact, Err(SdkError::Timeout(_))),
        "unavailable node must not emit cached facts, got {no_fact:?}"
    );

    let response = harness
        .request(path, schemas::switch(), json!({ "on": false }))
        .await
        .unwrap();
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], "node_unavailable");
    assert_eq!(server.command_count(), 0);
}

#[tokio::test]
async fn node_removed_replaces_identity_and_stops_actuation() {
    let server = MatterMockServer::spawn(vec![
        MatterNode::new(4).with_attribute("1/6/0", json!(false))
    ])
    .await
    .unwrap();
    let harness = TestHarness::new();
    let app = build_matter_adapter(config_for(&server)).unwrap();
    harness.mount_app(app).await.unwrap();

    let path = "/matter/node/4/ep/1";
    harness
        .next_fact_matching(path, schemas::switch(), WAIT)
        .await
        .unwrap();
    let old_id = harness
        .bus()
        .paths()
        .resolve(&Path::new(path).unwrap())
        .unwrap();

    server.push_node_removed(4);
    let _new_id = wait_for_thing_id_change(&harness, path, old_id).await;

    let response = harness
        .request(path, schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], "unknown_endpoint");
    assert_eq!(server.command_count(), 0);
}

#[tokio::test]
async fn fabric_change_replaces_thing_ids_so_pinned_grants_never_transfer() {
    let server =
        MatterMockServer::spawn(vec![MatterNode::new(5).with_attribute("1/257/0", json!(1))])
            .await
            .unwrap();
    let harness = TestHarness::new();

    // A human with a path-glob Allow issued before the lock is mounted: for the newly
    // mounted Critical Thing this downgrades to Ask.
    let human = harness
        .register_principal(
            "/principals/resident",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .unwrap();
    harness
        .allow(
            &human,
            BusAction::Request,
            "/matter/**",
            SchemaPattern::Exact(lock()),
        )
        .unwrap();

    let app = build_matter_adapter(config_for(&server)).unwrap();
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.unwrap();

    let path = "/matter/node/5/ep/1";
    wait_for_path(&harness, path).await;
    pin_lock_grants(&harness, &adapter_principal, path);
    harness
        .pin_path(
            &human,
            BusAction::Receive,
            path,
            SchemaPattern::Exact(lock()),
        )
        .unwrap();

    let old_id = harness
        .bus()
        .paths()
        .resolve(&Path::new(path).unwrap())
        .unwrap();

    // A Thing-pinned Allow bypasses the Ask for this identity.
    harness
        .pin_path(
            &human,
            BusAction::Request,
            path,
            SchemaPattern::Exact(lock()),
        )
        .unwrap();
    let response = harness
        .request_as(&human, path, lock(), json!({ "locked": false }), 2_000)
        .await
        .unwrap();
    assert_eq!(response.schema, lock());

    // The sidecar reconnects presenting a different fabric.
    server.set_fabric_id(9);
    server.disconnect_all();
    assert!(
        server.wait_for_start_listening(2, WAIT).await,
        "adapter did not resync after the fabric change"
    );

    let new_id = wait_for_thing_id_change(&harness, path, old_id).await;
    assert_ne!(old_id, new_id, "fabric change must mint a fresh ThingId");

    // The old Thing-pinned Allow cannot follow the new identity: the pre-existing
    // path-glob Allow downgrades to an Ask again.
    let ask = harness
        .assert_ask_required(&human, path, lock(), json!({ "locked": false }))
        .await;
    ask.deny("new fabric identity not approved").await.unwrap();
}

#[tokio::test]
async fn adapter_can_be_restarted_on_the_same_app_instance() {
    let server = MatterMockServer::spawn(vec![
        MatterNode::new(1).with_attribute("1/6/0", json!(false))
    ])
    .await
    .unwrap();
    let harness = TestHarness::new();
    let app = build_matter_adapter(config_for(&server)).unwrap();
    let principal = app.manifest().principal.clone();
    harness.mount_app(Arc::clone(&app)).await.unwrap();

    harness
        .next_fact_matching("/matter/node/1/ep/1", schemas::switch(), WAIT)
        .await
        .unwrap();

    assert!(harness.supervisor().stop_adapter(&principal));
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Restarting the exact same Arc<AdapterApp> must cleanly publish a new command channel.
    harness.mount_app(Arc::clone(&app)).await.unwrap();
    assert!(
        server.wait_for_start_listening(2, WAIT).await,
        "adapter did not resync after restart"
    );
    // Wait for the resync projection and for the freshly published link to report Synced.
    harness
        .next_fact_matching("/matter/node/1/ep/1", schemas::switch(), WAIT)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let response = harness
        .request(
            "/matter/node/1/ep/1",
            schemas::switch(),
            json!({ "on": true }),
        )
        .await
        .unwrap();
    assert_eq!(
        response.schema,
        schemas::switch(),
        "restart failed to serve requests: {}",
        response.payload
    );
    assert_eq!(response.payload, json!({ "on": true }));
    assert_eq!(server.commands().last().unwrap().command_name, "On");
}

#[tokio::test]
async fn pending_replies_are_pruned_after_many_timeouts() {
    let server = MatterMockServer::spawn(vec![
        MatterNode::new(1).with_attribute("1/6/0", json!(false))
    ])
    .await
    .unwrap();
    let harness = TestHarness::new();
    let config = config_for(&server).with_request_timeout(Duration::from_millis(50));
    let app = build_matter_adapter(config).unwrap();
    harness.mount_app(app).await.unwrap();
    harness
        .next_fact_matching("/matter/node/1/ep/1", schemas::switch(), WAIT)
        .await
        .unwrap();

    // The sidecar stops replying entirely: every command times out. Spread the flood
    // across several principals so wrath-core's per-principal concurrency limit does not
    // mask the adapter-level pending-map behaviour under test.
    server.set_ignore_commands(true);
    let mut principals = Vec::new();
    for index in 0..5 {
        let principal = harness
            .register_principal(
                format!("/principals/flood-{index}"),
                PrincipalKind::Human,
                SubscriberClass::Standard,
            )
            .unwrap();
        harness
            .allow(
                &principal,
                BusAction::Request,
                "/matter/**",
                SchemaPattern::Exact(schemas::switch()),
            )
            .unwrap();
        principals.push(principal);
    }

    let mut requests = Vec::new();
    for principal in &principals {
        for index in 0..60u32 {
            requests.push(harness.request_as(
                principal,
                "/matter/node/1/ep/1",
                schemas::switch(),
                json!({ "on": index % 2 == 0 }),
                2_000,
            ));
        }
    }
    let responses = futures_util::future::join_all(requests).await;
    assert_eq!(responses.len(), 300);
    if let Some(Err(err)) = responses.iter().find(|response| response.is_err()) {
        panic!("a command Request failed unexpectedly: {err}");
    }

    // Replies resume, and the sweeper has reclaimed every timed-out pending slot.
    server.set_ignore_commands(false);
    tokio::time::sleep(Duration::from_millis(600)).await;

    let response = harness
        .request(
            "/matter/node/1/ep/1",
            schemas::switch(),
            json!({ "on": true }),
        )
        .await
        .unwrap();
    assert_eq!(
        response.schema,
        schemas::switch(),
        "a timed-out flood must never wedge the pending map: {}",
        response.payload
    );
    assert_eq!(response.payload, json!({ "on": true }));
}

/// Transport double whose socket stops draining outbound frames after sync.
struct StallingTransport {
    nodes: Vec<MatterNode>,
    sent: Arc<StdMutex<Vec<Value>>>,
    attempts: Arc<std::sync::atomic::AtomicUsize>,
    gate: Arc<tokio::sync::Notify>,
}

impl StallingTransport {
    fn new(nodes: Vec<MatterNode>) -> Self {
        Self {
            nodes,
            sent: Arc::new(StdMutex::new(Vec::new())),
            attempts: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            gate: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn release(&self) {
        self.gate.notify_waiters();
    }

    fn sent(&self) -> Vec<Value> {
        self.sent.lock().unwrap().clone()
    }

    fn attempts(&self) -> usize {
        self.attempts.load(std::sync::atomic::Ordering::SeqCst)
    }
}

struct StallingConnection {
    nodes: Vec<MatterNode>,
    inbound: VecDeque<String>,
    sent: Arc<StdMutex<Vec<Value>>>,
    attempts: Arc<std::sync::atomic::AtomicUsize>,
    gate: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl WsTransport for StallingTransport {
    async fn connect(&self, _url: &str) -> SdkResult<Box<dyn WsConnection>> {
        let server_info = ServerInfoMessage {
            fabric_id: 1,
            compressed_fabric_id: 1,
            schema_version: 11,
            min_supported_schema_version: 11,
            sdk_version: "stalling".to_string(),
            wifi_credentials_set: false,
            thread_credentials_set: false,
        };
        let mut inbound = VecDeque::new();
        inbound.push_back(serde_json::to_string(&server_info).unwrap());
        Ok(Box::new(StallingConnection {
            nodes: self.nodes.clone(),
            inbound,
            sent: Arc::clone(&self.sent),
            attempts: Arc::clone(&self.attempts),
            gate: Arc::clone(&self.gate),
        }))
    }
}

#[async_trait]
impl WsConnection for StallingConnection {
    async fn send_text(&mut self, text: String) -> SdkResult<()> {
        let frame: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        match frame.get("command").and_then(Value::as_str) {
            Some("start_listening") => {
                let message_id = frame
                    .get("message_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let snapshot = serde_json::to_value(&self.nodes)?;
                self.inbound
                    .push_back(json!({ "message_id": message_id, "result": snapshot }).to_string());
                Ok(())
            }
            Some("device_command") => {
                // The socket stops draining: the runner's deadline must cancel this send
                // before the frame is ever handed to the (stalled) wire.
                self.attempts
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.gate.notified().await;
                self.sent.lock().unwrap().push(frame);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn recv_text(&mut self) -> SdkResult<Option<String>> {
        if let Some(frame) = self.inbound.pop_front() {
            return Ok(Some(frame));
        }
        std::future::pending().await
    }

    async fn close(&mut self) -> SdkResult<()> {
        Ok(())
    }
}

#[tokio::test]
async fn stalled_socket_times_out_a_lock_without_sending_unlock() {
    let transport = Arc::new(StallingTransport::new(vec![
        MatterNode::new(2).with_attribute("1/257/0", json!(1))
    ]));
    let config = MatterConfig::new("ws://127.0.0.1:5580/ws", "/matter")
        .with_egress_cidrs(["127.0.0.1/32"])
        .with_request_timeout(Duration::from_millis(120))
        .with_connect_timeout(Duration::from_millis(300))
        .with_sync_timeout(Duration::from_secs(1))
        .with_reconnect(Duration::from_millis(20), Duration::from_millis(60));

    let harness = TestHarness::new();
    let app = build_matter_adapter_with_transport(config, transport.clone()).unwrap();
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.unwrap();

    let path = "/matter/node/2/ep/1";
    wait_for_path(&harness, path).await;
    pin_lock_grants(&harness, &adapter_principal, path);
    harness
        .pin_path(
            &PrincipalId::root(),
            BusAction::Request,
            path,
            SchemaPattern::Exact(lock()),
        )
        .unwrap();

    let response = harness
        .request(path, lock(), json!({ "locked": false }))
        .await
        .unwrap();
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], "timeout");

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        transport.attempts() >= 1,
        "the runner never attempted to send the stalled command"
    );
    assert!(
        transport
            .sent()
            .iter()
            .all(|frame| frame["args"]["command_name"] != json!("UnlockDoor")),
        "a command that timed out must never be actuated after the socket unstalls"
    );

    transport.release();
    harness.shutdown();
}

#[tokio::test]
async fn reconnect_resyncs_and_keeps_serving_pushes_and_commands() {
    let server = MatterMockServer::spawn(vec![
        MatterNode::new(1).with_attribute("1/6/0", json!(false))
    ])
    .await
    .unwrap();
    let harness = TestHarness::new();
    let app = build_matter_adapter(config_for(&server)).unwrap();
    harness.mount_app(app).await.unwrap();

    harness
        .next_fact_matching("/matter/node/1/ep/1", schemas::switch(), WAIT)
        .await
        .unwrap();
    assert_eq!(server.start_listening_count(), 1);
    harness.drain_events();

    server.disconnect_all();
    assert!(
        server.wait_for_start_listening(2, WAIT).await,
        "adapter did not resynchronize after a forced disconnect"
    );
    assert!(server.connection_count() >= 2);

    // Drain the resync projection (the mock still reports the pre-disconnect state)
    // before injecting the post-reconnect live push.
    harness
        .next_fact_matching("/matter/node/1/ep/1", schemas::switch(), WAIT)
        .await
        .unwrap();
    harness.drain_events();

    server.push_attribute(1, "1/6/0", json!(true));
    let fact = harness
        .next_fact_matching("/matter/node/1/ep/1", schemas::switch(), WAIT)
        .await
        .unwrap();
    assert_eq!(fact.payload, json!({ "on": true }));

    let response = harness
        .request(
            "/matter/node/1/ep/1",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .unwrap();
    assert_eq!(response.payload, json!({ "on": false }));
    let command = server.commands().pop().unwrap();
    assert_eq!(command.command_name, "Off");
}

#[tokio::test]
async fn transport_blocks_cloud_metadata_and_public_ip_egress() {
    let transport = TungsteniteTransport::with_cidrs(["127.0.0.1/32"]);

    for blocked in [
        "ws://169.254.169.254:5580/ws",
        "ws://100.100.100.200:5580/ws",
        "ws://[::ffff:169.254.169.254]:5580/ws",
        "ws://[fd00:ec2::254]:5580/ws",
        "ws://192.0.2.10:5580/ws",
        "ws://metadata.google.internal:5580/ws",
    ] {
        match transport.connect(blocked).await {
            Err(SdkError::EgressDenied(_)) => {}
            Err(other) => panic!("expected egress denial for {blocked}, got {other}"),
            Ok(_) => panic!("expected egress denial for {blocked}, but the connection succeeded"),
        }
    }

    match transport.connect("http://127.0.0.1:5580/ws").await {
        Err(SdkError::InvalidUrl(_)) => {}
        Err(other) => panic!("expected invalid URL error, got {other}"),
        Ok(_) => panic!("http scheme must be rejected"),
    }

    // An IPv6 loopback literal parses cleanly and is then evaluated against the policy.
    match transport.connect("ws://[::1]:5580/ws").await {
        Err(SdkError::EgressDenied(_)) => {}
        Err(other) => panic!("expected egress denial for IPv6 loopback, got {other}"),
        Ok(_) => panic!("IPv6 loopback must be outside 127.0.0.1/32"),
    }
}

/// Every switch state still queued for `path`, oldest first.
async fn queued_switch_states(harness: &TestHarness, path: &str) -> Vec<Value> {
    let mut states = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(path, schemas::switch(), Duration::ZERO)
        .await
    {
        states.push(fact.payload["on"].clone());
    }
    states
}

/// The sidecar answers an On command, reports the light on, and right after that reports it
/// off (someone pressed its button). The off report is the newer word; whichever task gets
/// there first, the light must end up published as off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_push_after_a_command_is_never_overwritten_by_its_confirmation() {
    const PATH: &str = "/matter/node/1/ep/1";
    let node = MatterNode::new(1).with_attribute("1/6/0", json!(false));
    let server = MatterMockServer::spawn(vec![node]).await.unwrap();
    let harness = TestHarness::new();
    let app = build_matter_adapter(config_for(&server)).unwrap();
    harness.mount_app(app).await.unwrap();
    harness
        .next_fact_matching(PATH, schemas::switch(), WAIT)
        .await
        .unwrap();

    for round in 0..100 {
        harness.drain_events();
        server.push_after_next_command("1/6/0", json!(false));
        let response = harness
            .request(PATH, schemas::switch(), json!({ "on": true }))
            .await
            .unwrap();
        assert_eq!(response.payload, json!({ "on": true }), "round {round}");

        // The button's off is published at some point; nothing older may follow it.
        let mut states = Vec::new();
        loop {
            let fact = harness
                .next_fact_matching(PATH, schemas::switch(), WAIT)
                .await
                .unwrap_or_else(|_| panic!("round {round}: the button press was never published: {states:?}"));
            states.push(fact.payload["on"].clone());
            if fact.payload["on"] == json!(false) {
                break;
            }
        }
        states.extend(queued_switch_states(&harness, PATH).await);
        assert_eq!(
            states.last(),
            Some(&json!(false)),
            "round {round}: the light was turned off at the device, yet it was published as {states:?}"
        );
    }
}
