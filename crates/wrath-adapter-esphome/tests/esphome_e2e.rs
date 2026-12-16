//! End-to-end integration tests for `wrath-adapter-esphome`.
//!
//! Every test runs the real Adapter on `wrath-adapter-sdk`'s `TestHarness` (a real
//! hardened `wrath-core` EventBus + Supervisor) against an in-memory mock ESPHome
//! node over `tokio::io::duplex`, in plaintext and in
//! `Noise_NNpsk0_25519_ChaChaPoly_SHA256` mode.
//!
//! Covered:
//! 1. Framing and malformed-frame behaviour (also unit-tested in `src/framing.rs`).
//! 2. Full plaintext session: hello, connect, device info, all seven entity kinds,
//!    state pushes, and actuation for switch, light, climate, cover and button.
//! 3. Full encrypted session with a real Noise handshake.
//! 4. `cover@1` (`SafetyClass::Critical`): tainted LLM requests are blocked before
//!    any command is sent, and a glob-granted human approval executes the command.
//! 5. Reconnect and resync after the node drops the connection.
//! 6. `TcpEsphomeConnector` SSRF / cloud-metadata egress rejection.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use wrath_adapter_esphome::mock::{
    MockDiscoveryGate, MockEntitySpec, MockEsphomeNode, MockNodeConfig, RecordedCommand,
};
use wrath_adapter_esphome::proto::{self, CoverCommand, LightCommand, SwitchCommand};
use wrath_adapter_esphome::DuplexEsphomeConnector;
use wrath_adapter_esphome::{
    build_esphome_adapter, node_info, EsphomeConfig, EsphomeConnector, NoisePsk,
    TcpEsphomeConnector,
};
use wrath_adapter_sdk::http::EgressPolicy;
use wrath_adapter_sdk::schemas;
use wrath_adapter_sdk::wrath_core::{
    Adapter, BusAction, CoreError, Event, EventKind, Grant, GrantConstraints, GrantEffect,
    GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, SchemaPattern,
    SubscriberClass,
};
use wrath_adapter_sdk::{SdkError, TestHarness};

const NODE_NAME: &str = "attic-node";
const LIGHT_PATH: &str = "/esphome/light/living-room-lamp";
const SWITCH_PATH: &str = "/esphome/switch/coffee-maker";
const TEMPERATURE_PATH: &str = "/esphome/sensor/attic-temperature";
const HUMIDITY_PATH: &str = "/esphome/sensor/attic-humidity";
const OUTSIDE_PATH: &str = "/esphome/sensor/outside-temperature";
const MOTION_PATH: &str = "/esphome/binary_sensor/hall-motion";
const CLIMATE_PATH: &str = "/esphome/climate/thermostat";
const COVER_PATH: &str = "/esphome/cover/garage-door";
const BUTTON_PATH: &str = "/esphome/button/restart";

fn config() -> EsphomeConfig {
    EsphomeConfig::default()
        .with_request_timeout(Duration::from_secs(2))
        .with_discovery_timeout(Duration::from_secs(3))
        .with_keepalive_interval(Duration::from_millis(100))
        .with_backoff(Duration::from_millis(20), Duration::from_millis(100))
}

fn node_config() -> MockNodeConfig {
    MockNodeConfig::new(NODE_NAME)
        .with_entity(MockEntitySpec::light(
            1,
            "living-room-lamp",
            "Living Room Lamp",
        ))
        .with_entity(MockEntitySpec::switch(2, "coffee-maker", "Coffee Maker"))
        .with_entity(MockEntitySpec::sensor(
            3,
            "attic-temperature",
            "Attic Temperature",
            "°C",
            "temperature",
        ))
        .with_entity(MockEntitySpec::sensor(
            4,
            "attic-humidity",
            "Attic Humidity",
            "%",
            "humidity",
        ))
        .with_entity(MockEntitySpec::sensor(
            9,
            "outside-temperature",
            "Outside Temperature",
            "°F",
            "temperature",
        ))
        .with_entity(MockEntitySpec::binary_sensor(
            5,
            "hall-motion",
            "Hall Motion",
            "motion",
        ))
        .with_entity(MockEntitySpec::climate(6, "thermostat", "Thermostat"))
        .with_entity(MockEntitySpec::cover(
            7,
            "garage-door",
            "Garage Door",
            "garage",
        ))
        .with_entity(MockEntitySpec::button(8, "restart", "Restart"))
}

async fn wait_for(mut predicate: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        if predicate() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    predicate()
}

fn payload_f64(event: &Event, key: &str) -> f64 {
    event.payload[key]
        .as_f64()
        .unwrap_or_else(|| panic!("missing numeric '{key}' in {:?}", event.payload))
}

fn last_switch_command(node: &MockEsphomeNode) -> SwitchCommand {
    node.commands()
        .iter()
        .rev()
        .find_map(|command| match command {
            RecordedCommand::Switch(command) => Some(*command),
            _ => None,
        })
        .expect("a SwitchCommandRequest reached the mock node")
}

fn last_light_command(node: &MockEsphomeNode) -> LightCommand {
    node.commands()
        .iter()
        .rev()
        .find_map(|command| match command {
            RecordedCommand::Light(command) => Some(*command),
            _ => None,
        })
        .expect("a LightCommandRequest reached the mock node")
}

fn last_cover_command(node: &MockEsphomeNode) -> CoverCommand {
    node.commands()
        .iter()
        .rev()
        .find_map(|command| match command {
            RecordedCommand::Cover(command) => Some(*command),
            _ => None,
        })
        .expect("a CoverCommandRequest reached the mock node")
}

/// Mounts the Adapter, waits for the retained node metadata Fact, and waits for the
/// node to observe `SubscribeStatesRequest` (i.e. discovery finished).
async fn mount_connected_adapter(
    harness: &TestHarness,
    connector: DuplexEsphomeConnector,
    node: &MockEsphomeNode,
) -> Arc<wrath_adapter_sdk::AdapterApp> {
    let app = build_esphome_adapter(config(), connector).expect("adapter builds");
    harness
        .mount_app(Arc::clone(&app))
        .await
        .expect("adapter mounts");

    let info = harness
        .next_fact_matching("/esphome/node", node_info(), Duration::from_secs(4))
        .await
        .expect("node info fact");
    assert_eq!(info.payload["name"], NODE_NAME);
    assert_eq!(info.payload["esphome_version"], "2026.11.0-mock");
    assert_eq!(info.payload["model"], "mock-esp32");

    assert!(
        wait_for(|| node.subscribe_count() >= 1).await,
        "adapter never subscribed to state pushes"
    );
    app
}

#[tokio::test(start_paused = true)]
async fn rediscovery_replaces_sensor_schemas_and_normalizes_kelvin() {
    let config = MockNodeConfig::new(NODE_NAME)
        .with_entity(MockEntitySpec::sensor(1, "probe", "Probe", "%", "humidity"))
        .with_entity(MockEntitySpec::sensor(
            1,
            "probe",
            "Probe",
            "K",
            "temperature",
        ));
    let harness = TestHarness::new();
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(4096);
    let node = MockEsphomeNode::start(server_rx, config);
    let _app = mount_connected_adapter(&harness, connector, &node).await;
    let path = "/esphome/sensor/probe";
    let paths = harness.bus().paths();
    let thing = paths.resolve(&Path::new(path).unwrap()).unwrap();
    let record = paths.get(thing).unwrap();
    assert!(record.schemas_emitted.contains(&schemas::temperature()));
    assert!(!record.schemas_emitted.contains(&schemas::humidity()));
    assert!(node.push_sensor(1, 295.15));
    let fact = harness
        .next_fact_matching(path, schemas::temperature(), Duration::from_secs(2))
        .await
        .unwrap();
    assert!((payload_f64(&fact, "celsius") - 22.0).abs() < 0.001);
    harness.shutdown();
}

#[tokio::test(start_paused = true)]
async fn electrical_sensors_publish_standard_and_original_readings() {
    let cases = [
        (1, "load", "kW", "power", 1.5, schemas::power(), "watts", 1500.0),
        (2, "export", "W", "", -12.5, schemas::power(), "watts", -12.5),
        (3, "meter", "Wh", "", 2500.0, schemas::energy(), "kwh", 2.5),
        (4, "total", "kWh", "energy", 8.25, schemas::energy(), "kwh", 8.25),
        (5, "draw", "", "power", 25.0, schemas::power(), "watts", 25.0),
        (6, "usage", "", "energy", 0.5, schemas::energy(), "kwh", 0.5),
        (7, "small", "mW", "power", 1.25, schemas::power(), "watts", 0.001),
        (8, "large", "MW", "power", 2.0, schemas::power(), "watts", 2e6),
        (9, "bulk", "MWh", "energy", 1.5, schemas::energy(), "kwh", 1500.0),
        (10, "heat", "GJ", "energy", 1.0, schemas::energy(), "kwh", 277.777_778),
    ];
    let mut config = MockNodeConfig::new(NODE_NAME);
    for &(key, id, unit, class, ..) in &cases {
        config = config.with_entity(MockEntitySpec::sensor(key, id, id, unit, class));
    }
    let harness = TestHarness::new();
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(4096);
    let node = MockEsphomeNode::start(server_rx, config);
    let _app = mount_connected_adapter(&harness, connector, &node).await;
    let timeout = Duration::from_secs(2);
    let sensor = wrath_adapter_esphome::sensor();
    for (key, id, unit, class, value, schema, field, expected) in cases {
        let path = format!("/esphome/sensor/{id}");
        let paths = harness.bus().paths();
        let thing = paths.resolve(&Path::new(&path).unwrap()).unwrap();
        let record = paths.get(thing).unwrap();
        assert!(record.schemas_emitted.contains(&schema), "{path}");
        assert!(record.schemas_emitted.contains(&sensor));
        assert!(record.schemas_accepted.is_empty());
        if schema == schemas::energy() {
            assert!(node.push_sensor(key, -1.0));
            let raw = harness.next_fact_matching(&path, sensor.clone(), timeout).await.unwrap();
            assert_eq!(raw.payload["value"], -1.0);
            assert!(harness.bus().retained_event(thing, &schema).is_none());
        }
        assert!(node.push_sensor(key, value));
        let fact = harness.next_fact_matching(&path, schema, timeout).await.unwrap();
        assert_eq!(payload_f64(&fact, field), expected);
        let raw = harness.next_fact_matching(&path, sensor.clone(), timeout).await.unwrap();
        assert_eq!(payload_f64(&raw, "value"), f64::from(value));
        assert_eq!(raw.payload["unit"].as_str().unwrap_or_default(), unit);
        assert_eq!(raw.payload["device_class"].as_str().unwrap_or_default(), class);
    }
    harness.shutdown();
}

#[tokio::test]
async fn plaintext_end_to_end_discovery_push_and_actuation() {
    let harness = TestHarness::new();
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(server_rx, node_config());
    let app = mount_connected_adapter(&harness, connector, &node).await;
    let adapter_principal = app.manifest().principal.clone();

    assert_eq!(node.hello_count(), 1);
    assert_eq!(node.connection_count(), 1);

    // cover@1 is SafetyClass::Critical, so path-glob grants downgrade to Ask for
    // newly mounted Things. Pin the Adapter's own Emit/Receive on the resolved
    // cover Thing before it emits state, otherwise the Fact needs approval.
    pin_cover_grants(&harness, &adapter_principal, COVER_PATH);

    // ---- state pushes become normalized Facts -----------------------------

    assert!(node.push_sensor(3, 21.5));
    let temperature = harness
        .next_fact_matching(
            TEMPERATURE_PATH,
            schemas::temperature(),
            Duration::from_secs(2),
        )
        .await
        .expect("temperature fact");
    assert_eq!(temperature.payload["celsius"], 21.5);
    assert_eq!(temperature.payload["unit"], "°C");
    let raw = harness
        .next_fact_matching(
            TEMPERATURE_PATH,
            wrath_adapter_esphome::sensor(),
            Duration::from_secs(2),
        )
        .await
        .expect("generic sensor fact");
    assert_eq!(raw.payload["value"], 21.5);

    assert!(node.push_sensor(4, 44.0));
    let humidity = harness
        .next_fact_matching(HUMIDITY_PATH, schemas::humidity(), Duration::from_secs(2))
        .await
        .expect("humidity fact");
    assert_eq!(humidity.payload["percent"], 44.0);

    // Fahrenheit readings are normalized to Celsius while the generic sensor keeps
    // the raw reported value and unit.
    assert!(node.push_sensor(9, 68.0));
    let fahrenheit = harness
        .next_fact_matching(OUTSIDE_PATH, schemas::temperature(), Duration::from_secs(2))
        .await
        .expect("fahrenheit temperature fact");
    assert_eq!(fahrenheit.payload["celsius"], 20.0);
    assert_eq!(fahrenheit.payload["unit"], "°F");
    let raw_fahrenheit = harness
        .next_fact_matching(
            OUTSIDE_PATH,
            wrath_adapter_esphome::sensor(),
            Duration::from_secs(2),
        )
        .await
        .expect("fahrenheit sensor fact");
    assert_eq!(raw_fahrenheit.payload["value"], 68.0);

    assert!(node.push_binary_sensor(5, true));
    let occupancy = harness
        .next_fact_matching(MOTION_PATH, schemas::occupancy(), Duration::from_secs(2))
        .await
        .expect("occupancy fact");
    assert_eq!(occupancy.payload["occupied"], true);
    let binary = harness
        .next_fact_matching(
            MOTION_PATH,
            wrath_adapter_esphome::binary_sensor(),
            Duration::from_secs(2),
        )
        .await
        .expect("generic binary sensor fact");
    assert_eq!(binary.payload["active"], true);
    assert_eq!(binary.payload["device_class"], "motion");

    assert!(node.push_switch(2, true));
    let switch_fact = harness
        .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(2))
        .await
        .expect("switch fact");
    assert_eq!(switch_fact.payload["on"], true);

    assert!(node.push_light(1, true, 0.5, Some(250.0)));
    let light_switch = harness
        .next_fact_matching(LIGHT_PATH, schemas::switch(), Duration::from_secs(2))
        .await
        .expect("light switch fact");
    assert_eq!(light_switch.payload["on"], true);
    let brightness = harness
        .next_fact_matching(LIGHT_PATH, schemas::brightness(), Duration::from_secs(2))
        .await
        .expect("light brightness fact");
    assert_eq!(payload_f64(&brightness, "level"), 0.5);
    let color_temp = harness
        .next_fact_matching(LIGHT_PATH, schemas::color_temp(), Duration::from_secs(2))
        .await
        .expect("light color temperature fact");
    assert_eq!(color_temp.payload["kelvin"], 4000);

    assert!(node.push_cover(7, 0.75, proto::cover_operation::IDLE));
    let cover = harness
        .next_fact_matching(COVER_PATH, schemas::cover(), Duration::from_secs(2))
        .await
        .expect("cover fact");
    assert_eq!(payload_f64(&cover, "position"), 0.75);
    assert_eq!(cover.payload["state"], "open");

    assert!(node.push_climate(6, proto::climate_mode::HEAT, 19.5, 21.0));
    let climate = harness
        .next_fact_matching(CLIMATE_PATH, schemas::thermostat(), Duration::from_secs(2))
        .await
        .expect("thermostat fact");
    assert_eq!(climate.payload["mode"], "heat");
    assert_eq!(payload_f64(&climate, "target_celsius"), 21.0);
    assert_eq!(payload_f64(&climate, "current_celsius"), 19.5);

    // ---- Requests become exact ESPHome command frames ----------------------

    let response = harness
        .request(SWITCH_PATH, schemas::switch(), json!({ "on": true }))
        .await
        .expect("switch request");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(response.payload, json!({ "on": true }));
    let command = last_switch_command(&node);
    assert_eq!(command.key, 2);
    assert!(command.state);

    let response = harness
        .request(LIGHT_PATH, schemas::brightness(), json!({ "level": 0.25 }))
        .await
        .expect("brightness request");
    assert_eq!(response.payload["level"], 0.25);
    let command = last_light_command(&node);
    assert_eq!(command.key, 1);
    assert_eq!(command.brightness, Some(0.25));
    assert_eq!(command.state, Some(true));

    let response = harness
        .request(LIGHT_PATH, schemas::switch(), json!({ "on": false }))
        .await
        .expect("light switch request");
    assert_eq!(response.payload, json!({ "on": false }));
    let command = last_light_command(&node);
    assert_eq!(command.state, Some(false));
    assert_eq!(command.brightness, Some(0.0));

    let response = harness
        .request(
            LIGHT_PATH,
            schemas::color_temp(),
            json!({ "kelvin": 4000, "mireds": 250 }),
        )
        .await
        .expect("color temperature request");
    assert_eq!(response.payload["kelvin"], 4000);
    let command = last_light_command(&node);
    assert_eq!(command.color_temperature_mireds, Some(250.0));

    let response = harness
        .request(
            CLIMATE_PATH,
            schemas::thermostat(),
            json!({ "mode": "heat", "target_celsius": 22.5 }),
        )
        .await
        .expect("thermostat request");
    assert_eq!(response.payload["mode"], "heat");
    assert_eq!(response.payload["target_celsius"], 22.5);
    let climate_command = node
        .commands()
        .iter()
        .rev()
        .find_map(|command| match command {
            RecordedCommand::Climate(command) => Some(*command),
            _ => None,
        })
        .expect("climate command");
    assert_eq!(climate_command.key, 6);
    assert_eq!(climate_command.mode, Some(proto::climate_mode::HEAT));
    assert_eq!(climate_command.target_temperature, Some(22.5));

    let response = harness
        .request(COVER_PATH, schemas::cover(), json!({ "position": 0.25 }))
        .await
        .expect("cover request");
    assert_eq!(response.payload["position"], 0.25);
    let cover_command = last_cover_command(&node);
    assert_eq!(cover_command.key, 7);
    assert_eq!(cover_command.position, Some(0.25));
    assert!(!cover_command.stop);

    let response = harness
        .request(
            BUTTON_PATH,
            wrath_adapter_esphome::button_press(),
            json!({ "pressed": true }),
        )
        .await
        .expect("button request");
    assert_eq!(response.payload["pressed"], true);
    let button_command = node
        .commands()
        .iter()
        .rev()
        .find_map(|command| match command {
            RecordedCommand::Button(command) => Some(*command),
            _ => None,
        })
        .expect("button command");
    assert_eq!(button_command.key, 8);

    harness.shutdown();
}

fn pin_cover_grants(harness: &TestHarness, adapter: &PrincipalId, cover_path: &str) {
    for (principal, action) in [
        (adapter, BusAction::Emit),
        (adapter, BusAction::Receive),
        (&PrincipalId::root(), BusAction::Request),
        (&PrincipalId::root(), BusAction::Receive),
    ] {
        harness
            .pin_path(
                principal,
                action,
                cover_path,
                SchemaPattern::Exact(schemas::cover()),
            )
            .expect("pin Critical cover grant");
    }
}

#[tokio::test]
async fn noise_end_to_end_handshake_and_actuation() {
    let harness = TestHarness::new();
    let psk = NoisePsk::generate().expect("psk");
    let (connector, server_rx) =
        DuplexEsphomeConnector::noise(64 * 1024, psk.clone(), Some(NODE_NAME.to_string()));
    let node = MockEsphomeNode::start(server_rx, node_config().with_noise_psk(psk));
    mount_connected_adapter(&harness, connector, &node).await;
    assert_eq!(node.connection_count(), 1);

    assert!(node.push_switch(2, true));
    let fact = harness
        .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(2))
        .await
        .expect("encrypted switch fact");
    assert_eq!(fact.payload["on"], true);

    let response = harness
        .request(SWITCH_PATH, schemas::switch(), json!({ "on": false }))
        .await
        .expect("encrypted switch request");
    assert_eq!(response.payload, json!({ "on": false }));
    let command = last_switch_command(&node);
    assert_eq!(command.key, 2);
    assert!(!command.state);

    harness.shutdown();
}

#[tokio::test]
async fn critical_cover_blocks_tainted_llm_and_requires_approval() {
    let harness = TestHarness::new();

    // Human operator may request cover@1 through a path glob -> Ask for Critical.
    let human = harness
        .register_principal(
            "/principals/homeowner",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .expect("human principal");
    harness
        .allow(
            &human,
            BusAction::Request,
            "/esphome/**",
            SchemaPattern::Exact(schemas::cover()),
        )
        .expect("human cover request grant");

    // Tainted LLM agent is granted path-glob access with deny_tainted_llm.
    let llm = harness
        .register_principal(
            "/agents/home-llm",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .expect("llm principal");
    harness
        .grant(
            Grant::new(
                llm.clone(),
                BusAction::Request,
                GrantTarget::PathGlob(PathGlob::new("/esphome/**").expect("glob")),
                SchemaPattern::Exact(schemas::cover()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_constraints(GrantConstraints {
                deny_tainted_llm: true,
                ..Default::default()
            }),
        )
        .expect("llm cover grant");

    // Mount the Adapter AFTER the grants exist so the cover Thing is "newly mounted"
    // with respect to the human's path-glob grant (which then downgrades to Ask).
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(server_rx, node_config());
    let app = mount_connected_adapter(&harness, connector, &node).await;
    let adapter_principal = app.manifest().principal.clone();

    // Pin adapter Emit/Receive and approver/root Receive on the Critical Thing;
    // the human's Request stays unpinned so the glob grant downgrades to Ask.
    for (principal, action) in [
        (&adapter_principal, BusAction::Emit),
        (&adapter_principal, BusAction::Receive),
        (&human, BusAction::Receive),
        (&PrincipalId::root(), BusAction::Receive),
    ] {
        harness
            .pin_path(
                principal,
                action,
                COVER_PATH,
                SchemaPattern::Exact(schemas::cover()),
            )
            .expect("pin Critical cover grant");
    }

    let cover_path = Path::new(COVER_PATH).expect("cover path");
    let cover_thing = harness
        .bus()
        .paths()
        .resolve(&cover_path)
        .expect("cover Thing mounted");

    // A tainted LLM Agent is blocked by wrath-core before any command is sent.
    let mut tainted = Event::request(
        cover_thing,
        cover_path.clone(),
        schemas::cover(),
        json!({ "action": "open" }),
        2_000,
        llm,
        Origin::LlmDerived,
    );
    tainted.inherit_taint(&wrath_core::Provenance::from_origin(wrath_core::Origin::ExternalUntrusted));
    let outcome = harness.bus().request(tainted).await;
    assert!(
        matches!(outcome, Err(CoreError::Denied(_)))
            || matches!(
                outcome,
                Ok(ref event) if matches!(event.kind, EventKind::Rejection { .. })
            ),
        "tainted LLM cover request must be denied by deny_tainted_llm"
    );
    assert_eq!(
        node.command_count(),
        0,
        "a blocked LLM request must never reach the mock node"
    );

    // A human request through the path glob triggers Ask; approval actuates.
    let ask = harness
        .assert_ask_required(
            &human,
            COVER_PATH,
            schemas::cover(),
            json!({ "action": "open" }),
        )
        .await;
    let response = ask.approve().await.expect("approved cover request");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(response.payload["state"], "open");
    assert_eq!(response.payload["position"], 1.0);

    assert_eq!(node.command_count(), 1);
    let command = last_cover_command(&node);
    assert_eq!(command.key, 7);
    assert_eq!(command.position, Some(1.0));
    assert!(!command.stop);

    harness.shutdown();
}

#[tokio::test]
async fn reconnect_resyncs_discovery_and_resumes_push_and_commands() {
    let harness = TestHarness::new();
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(server_rx, node_config());
    mount_connected_adapter(&harness, connector, &node).await;
    assert_eq!(node.connection_count(), 1);

    assert!(node.push_switch(2, true));
    harness
        .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(2))
        .await
        .expect("first switch fact");

    node.drop_connection();

    assert!(
        wait_for(|| node.connection_count() >= 2).await,
        "adapter did not reconnect"
    );
    assert!(
        wait_for(|| node.subscribe_count() >= 2).await,
        "adapter did not re-subscribe after reconnect"
    );
    assert!(
        node.hello_count() >= 2,
        "reconnect must re-run the hello handshake"
    );

    // State pushes resume on the new session.
    assert!(node.push_switch(2, false));
    let fact = harness
        .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(3))
        .await
        .expect("post-reconnect switch fact");
    assert_eq!(fact.payload["on"], false);

    // Commands work on the new session.
    let response = harness
        .request(SWITCH_PATH, schemas::switch(), json!({ "on": true }))
        .await
        .expect("post-reconnect switch request");
    assert_eq!(response.payload, json!({ "on": true }));
    assert!(last_switch_command(&node).state);

    harness.shutdown();
}

#[tokio::test]
async fn tcp_connector_rejects_cloud_metadata_and_out_of_policy_addresses() {
    let local = EgressPolicy::local_only(["127.0.0.0/8", "192.168.0.0/16"]);

    // Cloud metadata IPv4 is blocked even if a matching link-local CIDR is allowed.
    let metadata = TcpEsphomeConnector::new("169.254.169.254", local.clone());
    match metadata.connect().await {
        Err(SdkError::EgressDenied(_)) => {}
        Err(other) => panic!("metadata IPv4 must be egress-denied, got error {other}"),
        Ok(_) => panic!("metadata IPv4 unexpectedly connected"),
    }

    let link_local = EgressPolicy::local_only(["169.254.0.0/16"]);
    match TcpEsphomeConnector::new("169.254.169.254", link_local)
        .connect()
        .await
    {
        Err(SdkError::EgressDenied(_)) => {}
        Err(other) => panic!("metadata must stay blocked with link-local egress: {other}"),
        Ok(_) => panic!("metadata unexpectedly connected with link-local egress"),
    }

    // Public address (RFC 5737 TEST-NET-1) is outside LocalOnly CIDRs.
    match TcpEsphomeConnector::new("192.0.2.10", local.clone())
        .connect()
        .await
    {
        Err(SdkError::EgressDenied(_)) => {}
        Err(other) => panic!("public IP must be egress-denied, got error {other}"),
        Ok(_) => panic!("public IP unexpectedly connected"),
    }

    // Cloud metadata IPv6.
    let v6 = EgressPolicy::local_only(["fd00::/8"]);
    match TcpEsphomeConnector::new("fd00:ec2::254", v6)
        .connect()
        .await
    {
        Err(SdkError::EgressDenied(_)) => {}
        Err(other) => panic!("metadata IPv6 must be egress-denied, got error {other}"),
        Ok(_) => panic!("metadata IPv6 unexpectedly connected"),
    }

    // Synchronous validation used before connecting.
    let connector = TcpEsphomeConnector::new("192.0.2.20", local);
    assert!(connector
        .validate_egress("192.0.2.20", &["192.0.2.20".parse().expect("ip")])
        .is_err());
    assert!(connector
        .validate_egress("127.0.0.1", &["127.0.0.1".parse().expect("ip")],)
        .is_ok());
    assert_eq!(connector.port(), 6053);
}

// ---------------------------------------------------------------------------
// Regression tests for the Fable 5.2 hardening pass
// ---------------------------------------------------------------------------

/// ESPHome 2026.1 (API 1.10) dropped `ConnectRequest`/`ConnectResponse`: the node
/// never answers type 3, so the Adapter must go straight to `DeviceInfoRequest`.
#[tokio::test]
async fn modern_api_skips_connect_response_and_still_operates() {
    let harness = TestHarness::new();
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(
        server_rx,
        node_config().with_legacy_connect(false), // ignores type 3, sends no type 4
    );

    let app = build_esphome_adapter(config(), connector).expect("adapter builds");
    harness.mount_app(app).await.expect("adapter mounts");

    assert!(
        wait_for(|| node.subscribe_count() >= 1).await,
        "adapter never subscribed against a 2026.1+ node"
    );
    assert_eq!(
        node.connect_request_count(),
        0,
        "API 1.10 nodes must not receive ConnectRequest"
    );

    // The session is fully live: pushes and commands both work.
    assert!(node.push_switch(2, true));
    let fact = harness
        .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(2))
        .await
        .expect("switch fact after a connect-less handshake");
    assert_eq!(fact.payload["on"], true);

    let response = harness
        .request(SWITCH_PATH, schemas::switch(), json!({ "on": false }))
        .await
        .expect("switch request");
    assert_eq!(response.payload, json!({ "on": false }));
    assert!(!last_switch_command(&node).state);

    harness.shutdown();
}

/// Legacy nodes (API < 1.10) still get the connect exchange.
#[tokio::test]
async fn legacy_api_still_performs_the_connect_exchange() {
    let harness = TestHarness::new();
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(server_rx, node_config().with_api_version(1, 9));

    let app = build_esphome_adapter(config(), connector).expect("adapter builds");
    harness.mount_app(app).await.expect("adapter mounts");

    assert!(
        wait_for(|| node.subscribe_count() >= 1).await,
        "adapter never subscribed against a legacy node"
    );
    assert_eq!(
        node.connect_request_count(),
        1,
        "API 1.9 nodes still receive exactly one ConnectRequest"
    );

    harness.shutdown();
}

#[tokio::test]
async fn lifetime_mount_budget_survives_sdk_restarts() {
    let harness = TestHarness::new();
    let (connector, mut streams) = DuplexEsphomeConnector::plaintext(4096);
    let cfg = config().with_max_entities(2).with_backoff(Duration::from_secs(5), Duration::from_secs(5));
    let app = build_esphome_adapter(cfg, connector).unwrap();
    let supervisor = harness.supervisor();
    for (name, allowed) in [("one", true), ("two", true), ("one", true), ("three", false)] {
        harness.mount_app(app.clone()).await.unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let node = MockEsphomeNode::start(rx, MockNodeConfig::new(NODE_NAME)
            .with_entity(MockEntitySpec::switch(1, name, name)));
        tokio::time::timeout(Duration::from_secs(2), async {
            tx.send(streams.recv().await.unwrap()).unwrap();
            while node.connection_count() == 0 || (node.subscribe_count() == 0 && node.is_connected()) {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        assert_eq!(node.subscribe_count() == 1, allowed, "{name}");
        let path = Path::new(format!("/esphome/switch/{name}")).unwrap();
        assert_eq!(harness.bus().paths().resolve(&path).is_some(), allowed);
        assert!(supervisor.stop_adapter(&app.manifest().principal));
    }
}

/// A node that advertises more entities than `max_entities` is disconnected and
/// can never mount more Things than the cap.
#[tokio::test(start_paused = true)]
async fn discovery_aborts_when_a_node_exceeds_the_entity_cap() {
    let harness = TestHarness::new();
    let mut node_cfg = MockNodeConfig::new(NODE_NAME);
    for key in 1..=5u32 {
        node_cfg = node_cfg.with_entity(MockEntitySpec::switch(
            key,
            &format!("switch-{key}"),
            &format!("Switch {key}"),
        ));
    }

    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(server_rx, node_cfg);

    let app =
        build_esphome_adapter(config().with_max_entities(4), connector).expect("adapter builds");
    harness.mount_app(app).await.expect("adapter mounts");

    assert!(
        wait_for(|| node.frame_count(proto::msg::LIST_ENTITIES_REQUEST) >= 2).await,
        "adapter did not retry discovery after reaching the cap"
    );

    assert_eq!(
        node.subscribe_count(),
        0,
        "a node over the entity cap must never reach SubscribeStatesRequest"
    );
    let switch_glob = PathGlob::new("/esphome/switch/**").expect("glob");
    let mounted = harness.bus().paths().match_glob(&switch_glob).len();
    assert!(
        mounted <= 4,
        "at most max_entities Things may be mounted, mounted {mounted}"
    );
    assert!(mounted > 0, "the allowed entities should still mount");

    harness.shutdown();
}

/// A Request that fires while the node is still mid-discovery must not queue a
/// command that would actuate the device once discovery finishes.
#[tokio::test(start_paused = true)]
async fn request_during_stalled_discovery_never_reaches_the_node() {
    let harness = TestHarness::new();
    let gate = MockDiscoveryGate::new();
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(
        server_rx,
        node_config()
            .with_entity(MockEntitySpec::select(10, "mode", "Mode", &["low"]))
            .with_discovery_gate(Arc::clone(&gate)),
    );

    let app = build_esphome_adapter(
        config().with_request_timeout(Duration::from_millis(300)),
        connector,
    )
    .expect("adapter builds");
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.expect("adapter mounts");

    // Wait until every entity frame is out but ListEntitiesDoneResponse is not.
    tokio::time::timeout(Duration::from_secs(2), gate.wait_until_stalled())
        .await
        .expect("discovery reached the gate");
    let select_path = "/esphome/select/mode";
    for path in [COVER_PATH, select_path] {
        let path = Path::new(path).expect("entity path");
        assert!(
            wait_for(|| harness.bus().paths().resolve(&path).is_some()).await,
            "{path} must be mounted while discovery is stalled"
        );
    }
    pin_cover_grants(&harness, &adapter_principal, COVER_PATH);

    // The command channel is not published yet, so this must fail with a
    // correlated adapter.error@1 instead of arming a delayed actuation.
    let response = harness
        .request(COVER_PATH, schemas::cover(), json!({ "position": 0.25 }))
        .await
        .expect("a correlated response, not a bus error");
    assert!(
        matches!(response.kind, EventKind::Response { .. }),
        "expected an error response, got {:?}",
        response.kind
    );
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["ok"], false);
    assert_eq!(response.payload["code"], "disconnected");

    // A partially discovered option list must not be used for validation.
    let invalid_option = || {
        harness.request(
            select_path,
            wrath_adapter_esphome::select(),
            json!({ "option": "high" }),
        )
    };
    let offline = invalid_option().await.expect("offline response");
    assert_eq!(offline.payload["code"], "disconnected");

    // Release discovery and let the session go live; the stale command must not
    // appear on the wire before or after.
    gate.release();
    assert!(
        wait_for(|| node.subscribe_count() >= 1).await,
        "adapter never finished discovery after the gate released"
    );
    let live = invalid_option().await.expect("live response");
    assert_eq!(live.payload["code"], "invalid_option");
    assert!(node.push_frame(proto::msg::PING_REQUEST, Vec::new()));
    assert!(wait_for(|| node.frame_count(proto::msg::PING_RESPONSE) > 0).await);

    assert_eq!(
        node.frame_count(proto::msg::COVER_COMMAND_REQUEST),
        0,
        "no CoverCommandRequest may reach the node for a request that already failed"
    );
    assert_eq!(node.command_count(), 0);

    harness.shutdown();
}

/// proto3 omits zero-valued scalars: a closed, idle cover and a switched-off
/// thermostat arrive with only their key and must still produce state.
#[tokio::test]
async fn proto3_default_states_are_emitted() {
    let harness = TestHarness::new();
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(server_rx, node_config());
    let app = mount_connected_adapter(&harness, connector, &node).await;
    let adapter_principal = app.manifest().principal.clone();
    pin_cover_grants(&harness, &adapter_principal, COVER_PATH);

    // CoverStateResponse with field 1 (key = 7) only.
    assert!(node.push_frame(
        proto::msg::COVER_STATE_RESPONSE,
        vec![0x0d, 0x07, 0x00, 0x00, 0x00],
    ));
    let cover = harness
        .next_fact_matching(COVER_PATH, schemas::cover(), Duration::from_secs(2))
        .await
        .expect("cover fact from a key-only frame");
    assert_eq!(payload_f64(&cover, "position"), 0.0);
    assert_eq!(cover.payload["state"], "closed");
    assert_eq!(cover.payload["action"], "idle");

    // ClimateStateResponse with field 1 (key = 6) only.
    assert!(node.push_frame(
        proto::msg::CLIMATE_STATE_RESPONSE,
        vec![0x0d, 0x06, 0x00, 0x00, 0x00],
    ));
    let climate = harness
        .next_fact_matching(CLIMATE_PATH, schemas::thermostat(), Duration::from_secs(2))
        .await
        .expect("thermostat fact from a key-only frame");
    assert_eq!(climate.payload["mode"], "off");
    assert_eq!(climate.payload["hvac_action"], "off");
    assert!(climate.payload.get("current_celsius").is_none());
    assert!(climate.payload.get("target_celsius").is_none());

    harness.shutdown();
}

/// Command confirmations must not echo requester-supplied readings back as if
/// the device had reported them, and cover state must follow the position.
#[tokio::test]
async fn request_confirmations_do_not_echo_measured_fields() {
    let harness = TestHarness::new();
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(server_rx, node_config());
    let app = mount_connected_adapter(&harness, connector, &node).await;
    let adapter_principal = app.manifest().principal.clone();
    pin_cover_grants(&harness, &adapter_principal, COVER_PATH);

    let response = harness
        .request(
            CLIMATE_PATH,
            schemas::thermostat(),
            json!({
                "mode": "heat",
                "target_celsius": 21.5,
                "current_celsius": 999.0,
                "hvac_action": "heating"
            }),
        )
        .await
        .expect("thermostat request");
    assert_eq!(response.payload["mode"], "heat");
    assert_eq!(response.payload["target_celsius"], 21.5);
    assert!(
        response.payload.get("current_celsius").is_none(),
        "measured temperature must never be echoed from a Request: {:?}",
        response.payload
    );
    assert!(
        response.payload.get("hvac_action").is_none(),
        "hvac action must never be echoed from a Request: {:?}",
        response.payload
    );

    let response = harness
        .request(
            COVER_PATH,
            schemas::cover(),
            json!({ "position": 0.0, "state": "open" }),
        )
        .await
        .expect("cover request");
    assert_eq!(payload_f64(&response, "position"), 0.0);
    assert_eq!(
        response.payload["state"], "closed",
        "cover state must be derived from the commanded position"
    );
    assert!(response.payload.get("action").is_none());

    harness.shutdown();
}

/// A switch and a cover that share a numeric key must not cross-emit.
#[tokio::test]
async fn identical_keys_across_kinds_do_not_cross_emit() {
    let harness = TestHarness::new();
    let node_cfg = MockNodeConfig::new(NODE_NAME)
        .with_entity(MockEntitySpec::switch(42, "boiler-pump", "Boiler Pump"))
        .with_entity(MockEntitySpec::cover(
            42,
            "garage-gate",
            "Garage Gate",
            "garage",
        ));
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(server_rx, node_cfg);

    let app = mount_connected_adapter(&harness, connector, &node).await;
    let adapter_principal = app.manifest().principal.clone();
    pin_cover_grants(&harness, &adapter_principal, "/esphome/cover/garage-gate");

    assert!(node.push_cover(42, 0.5, proto::cover_operation::IDLE));
    let cover = harness
        .next_fact_matching(
            "/esphome/cover/garage-gate",
            schemas::cover(),
            Duration::from_secs(2),
        )
        .await
        .expect("cover fact");
    assert_eq!(payload_f64(&cover, "position"), 0.5);
    assert!(
        harness
            .next_fact_matching(
                "/esphome/switch/boiler-pump",
                schemas::switch(),
                Duration::from_millis(300),
            )
            .await
            .is_err(),
        "a cover state frame must not emit switch@1 for the same key"
    );

    harness.drain_events();
    assert!(node.push_switch(42, true));
    let switch_fact = harness
        .next_fact_matching(
            "/esphome/switch/boiler-pump",
            schemas::switch(),
            Duration::from_secs(2),
        )
        .await
        .expect("switch fact");
    assert_eq!(switch_fact.payload["on"], true);
    assert!(
        harness
            .next_fact_matching(
                "/esphome/cover/garage-gate",
                schemas::cover(),
                Duration::from_millis(300),
            )
            .await
            .is_err(),
        "a switch state frame must not emit cover@1 for the same key"
    );

    harness.shutdown();
}

/// Node names are truncated on a character boundary, never mid-codepoint.
#[tokio::test]
async fn long_node_names_are_truncated_to_160_chars() {
    let harness = TestHarness::new();
    let long_name: String = "é".repeat(200);
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let _node = MockEsphomeNode::start(server_rx, MockNodeConfig::new(long_name));

    let app = build_esphome_adapter(config(), connector).expect("adapter builds");
    harness.mount_app(app).await.expect("adapter mounts");

    let info = harness
        .next_fact_matching("/esphome/node", node_info(), Duration::from_secs(4))
        .await
        .expect("node info fact");
    let name = info.payload["name"].as_str().expect("name string");
    assert_eq!(name.chars().count(), 160);
    assert!(name.chars().all(|ch| ch == 'é'), "no split codepoints");

    harness.shutdown();
}

// ---------------------------------------------------------------------------------------------
// The last word is the device's newest.
// ---------------------------------------------------------------------------------------------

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

/// The node refuses a switch command: it answers with a push saying the switch is still off.
/// The person who asked is told the device did not do it, and what is published is the
/// device's word, never the value that was asked for.
#[tokio::test]
async fn a_command_the_device_refuses_is_corrected_and_the_request_says_so() {
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(server_rx, node_config().with_refused_commands(true));
    let harness = TestHarness::new();
    let _app = mount_connected_adapter(&harness, connector, &node).await;
    harness.drain_events();

    let response = harness
        .request(SWITCH_PATH, schemas::switch(), json!({ "on": true }))
        .await
        .expect("the request is answered");
    assert_eq!(
        response.schema.as_str(),
        "adapter.error@1",
        "the device refused, yet the request was answered {}",
        response.payload
    );
    assert!(
        wait_for(|| last_switch_command(&node).state).await,
        "the command reached the node"
    );

    let states = queued_switch_states(&harness, SWITCH_PATH).await;
    assert_eq!(
        states,
        vec![json!(false)],
        "only the device's own word may be published, yet the switch was published as {states:?}"
    );
}

/// Two switch commands race to the node, which applies them in the order it receives them and
/// pushes its state after each. Whatever order the confirmations are handled in, the switch
/// must end up published as the node's last word.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(server_rx, node_config());
    let harness = TestHarness::new();
    let _app = mount_connected_adapter(&harness, connector, &node).await;

    for round in 0..200 {
        harness.drain_events();
        let before = node.command_count();
        let (first, second) = tokio::join!(
            harness.request(
                SWITCH_PATH,
                schemas::switch(),
                json!({ "on": round % 2 == 0 })
            ),
            harness.request(
                SWITCH_PATH,
                schemas::switch(),
                json!({ "on": round % 2 != 0 })
            ),
        );
        first.expect("the first command is answered");
        second.expect("the second command is answered");
        assert!(wait_for(|| node.command_count() >= before + 2).await);
        let device_now = last_switch_command(&node).state;
        // An optimistic confirmation can match the final state before either push arrives.
        // The node sends this marker on the same stream after both switch replies.
        assert!(node.push_binary_sensor(5, round % 2 == 0));
        harness
            .next_fact_matching(MOTION_PATH, schemas::occupancy(), Duration::from_secs(4))
            .await
            .expect("the reader passed both switch replies");
        let states = queued_switch_states(&harness, SWITCH_PATH).await;
        assert_eq!(
            states.last(),
            Some(&json!(device_now)),
            "round {round}: the node is {device_now}, yet the switch was published as {states:?}"
        );
    }
}
