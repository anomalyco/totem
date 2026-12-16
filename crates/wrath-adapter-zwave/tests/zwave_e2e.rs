//! End-to-end tests for the Z-Wave JS Server Adapter over `wrath-adapter-sdk`'s
//! `TestHarness` (a real hardened `wrath-core` EventBus plus Supervisor) against a real
//! in-process WebSocket Z-Wave JS Server:
//!
//! 1. Discovery and projection for Binary Switch, Multilevel Switch, Door Lock, Thermostat,
//!    Multilevel Sensor and Notification Command Classes.
//! 2. Live `value updated` and `notification` pushes become exact Wrath Facts.
//! 3. Outbound `switch@1`, `brightness@1` and `thermostat@1` Requests send exact
//!    `node.set_value` frames and return correlated Responses.
//! 4. `lock@1` (`SafetyClass::Critical`) security: a tainted LLM Agent is blocked by
//!    `wrath-core`, a path-glob Allow caller is suspended for `Ask`, denial never touches
//!    the mock server, approval writes `targetMode = 0`, and the Lock Thing refuses every
//!    non-`lock@1` actuation.
//! 5. Reconnect: a forced disconnect leads to a fresh `version -> initialize ->
//!    start_listening` cycle, after which pushes and commands keep working.
//! 6. SSRF: cloud metadata and out-of-policy addresses are refused by the transport.
//! 7. Hardware identity: a switch swapped for a lock rotates the `ThingId` (so a pre-existing
//!    `lock@1` Allow is downgraded to `Ask`), and a partial snapshot that forgets CC 98 can
//!    never downgrade a Critical Thing.
//! 8. Motor/barrier endpoints are `cover@1` only, and a lock node never exposes a
//!    Standard-actuatable sibling endpoint.
//! 9. No command is ever sent during a handshake window or after its deadline.
//! 10. A failed `node.set_value` result never publishes a `locked: true` Fact, and a jammed
//!     bolt clears the retained Fact.
//! 11. Snapshot parsing is resilient per node/value (numeric value properties, odd status
//!     codes) but an unusable snapshot never counts as a sync.
//! 12. Snapshot caps bound mounted Things; thousands of unique value updates do not grow the
//!     adapter's projection.
//! 13. Contradictory lock payloads and half-valid thermostat requests never reach the server.

use std::time::Duration;

use serde_json::{json, Value};
use wrath_adapter_sdk::http::EgressPolicy;
use wrath_adapter_sdk::schemas;
use wrath_adapter_sdk::wrath_core::{
    Adapter, BusAction, CoreError, Event, EventKind, Grant, GrantConstraints, GrantEffect,
    GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, SafetyClass, SchemaName,
    SchemaPattern, SubscriberClass, ThingId,
};
use wrath_adapter_sdk::{SdkError, TestHarness};
use wrath_adapter_zwave::mock::{MockZwaveServer, RecordedSetValue};
use wrath_adapter_zwave::{
    build_zwave_adapter, lock, lock_schema, zwave_notification, zwave_sensor, LockState,
    TungsteniteTransport, WsTransport, ZwaveClassEntry, ZwaveConfig, ZwaveDeviceClass, ZwaveNode,
    ZwaveValue, ZwaveValueId, ZwaveValueMetadata, CC_BINARY_SWITCH, CC_CONFIGURATION, CC_DOOR_LOCK,
    CC_MULTILEVEL_SENSOR, CC_MULTILEVEL_SWITCH, CC_NOTIFICATION, CC_THERMOSTAT_MODE,
    CC_THERMOSTAT_SETPOINT,
};

const WAIT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn unit(unit: &str) -> ZwaveValueMetadata {
    ZwaveValueMetadata {
        unit: Some(unit.to_string()),
        ..Default::default()
    }
}

fn binary_switch_node(node_id: u16, on: bool) -> ZwaveNode {
    ZwaveNode {
        node_id,
        name: Some("Porch light".to_string()),
        ready: Some(true),
        values: vec![
            ZwaveValue::new(CC_BINARY_SWITCH, 0, "currentValue").with_value(json!(on)),
            ZwaveValue::new(CC_BINARY_SWITCH, 0, "targetValue").with_value(json!(on)),
        ],
        ..Default::default()
    }
}

fn multilevel_switch_node(node_id: u16, level: u8) -> ZwaveNode {
    ZwaveNode {
        node_id,
        name: Some("Kitchen dimmer".to_string()),
        ready: Some(true),
        values: vec![
            ZwaveValue::new(CC_MULTILEVEL_SWITCH, 0, "currentValue").with_value(json!(level)),
            ZwaveValue::new(CC_MULTILEVEL_SWITCH, 0, "targetValue").with_value(json!(level)),
        ],
        ..Default::default()
    }
}

fn door_lock_node(node_id: u16, current_mode: u8) -> ZwaveNode {
    ZwaveNode {
        node_id,
        name: Some("Front door".to_string()),
        ready: Some(true),
        values: vec![
            ZwaveValue::new(CC_DOOR_LOCK, 0, "currentMode").with_value(json!(current_mode)),
            ZwaveValue::new(CC_DOOR_LOCK, 0, "targetMode").with_value(json!(current_mode)),
        ],
        ..Default::default()
    }
}

fn thermostat_node(node_id: u16, mode: &str, setpoint: f64, setpoint_unit: &str) -> ZwaveNode {
    ZwaveNode {
        node_id,
        name: Some("Hall thermostat".to_string()),
        ready: Some(true),
        values: vec![
            ZwaveValue::new(CC_THERMOSTAT_MODE, 0, "mode").with_value(json!(mode)),
            ZwaveValue::new(CC_THERMOSTAT_SETPOINT, 0, "setpoint")
                .with_property_key(json!("1"))
                .with_value(json!(setpoint))
                .with_metadata(unit(setpoint_unit)),
        ],
        ..Default::default()
    }
}

fn multilevel_sensor_node(node_id: u16) -> ZwaveNode {
    ZwaveNode {
        node_id,
        name: Some("Living sensors".to_string()),
        ready: Some(true),
        values: vec![
            ZwaveValue::new(CC_MULTILEVEL_SENSOR, 0, "Air temperature")
                .with_value(json!(71.6))
                .with_metadata(unit("°F")),
            ZwaveValue::new(CC_MULTILEVEL_SENSOR, 0, "Humidity")
                .with_value(json!(48.5))
                .with_metadata(unit("%")),
            ZwaveValue::new(CC_MULTILEVEL_SENSOR, 0, "Illuminance")
                .with_value(json!(120.0))
                .with_metadata(unit("lux")),
        ],
        ..Default::default()
    }
}

fn notification_node(node_id: u16) -> ZwaveNode {
    ZwaveNode {
        node_id,
        name: Some("Hall motion".to_string()),
        ready: Some(true),
        values: vec![
            ZwaveValue::new(CC_NOTIFICATION, 0, "Motion sensor status").with_value(json!(0))
        ],
        ..Default::default()
    }
}

/// A dual-relay node whose second channel lives on endpoint `1`.
fn dual_relay_node(node_id: u16) -> ZwaveNode {
    ZwaveNode {
        node_id,
        name: Some("Dual relay".to_string()),
        ready: Some(true),
        values: vec![
            ZwaveValue::new(CC_BINARY_SWITCH, 0, "currentValue").with_value(json!(false)),
            ZwaveValue::new(CC_BINARY_SWITCH, 1, "currentValue").with_value(json!(true)),
        ],
        ..Default::default()
    }
}

/// A plain binary-switch device class: *not* a barrier or motor drive.
fn binary_switch_device_class() -> ZwaveDeviceClass {
    ZwaveDeviceClass::new(
        None,
        Some(ZwaveClassEntry::new(
            Some(0x10),
            Some("Binary Switch".to_string()),
        )),
        Some(ZwaveClassEntry::new(
            Some(0x01),
            Some("Power Switch Binary".to_string()),
        )),
    )
}

/// A Binary Switch node that reports a full hardware identity.
fn switch_with_hardware(node_id: u16, on: bool, product_id: u32) -> ZwaveNode {
    ZwaveNode {
        node_id,
        name: Some("Hall switch".to_string()),
        ready: Some(true),
        manufacturer_id: Some(0x0001),
        product_type: Some(0x0001),
        product_id: Some(product_id),
        firmware_version: Some("1.0".to_string()),
        device_class: Some(binary_switch_device_class()),
        values: vec![
            ZwaveValue::new(CC_BINARY_SWITCH, 0, "currentValue").with_value(json!(on)),
            ZwaveValue::new(CC_BINARY_SWITCH, 0, "targetValue").with_value(json!(on)),
        ],
        ..Default::default()
    }
}

/// A Door Lock node that reports a full hardware identity.
fn lock_with_hardware(node_id: u16, current_mode: u8, product_id: u32) -> ZwaveNode {
    ZwaveNode {
        node_id,
        name: Some("Front door".to_string()),
        ready: Some(true),
        manufacturer_id: Some(0x0001),
        product_type: Some(0x0001),
        product_id: Some(product_id),
        firmware_version: Some("1.0".to_string()),
        device_class: Some(binary_switch_device_class()),
        values: vec![
            ZwaveValue::new(CC_DOOR_LOCK, 0, "currentMode").with_value(json!(current_mode)),
            ZwaveValue::new(CC_DOOR_LOCK, 0, "targetMode").with_value(json!(current_mode)),
        ],
        ..Default::default()
    }
}

fn config_for(mock: &MockZwaveServer) -> ZwaveConfig {
    ZwaveConfig::default()
        .with_server_url(mock.ws_url())
        .with_egress_cidrs(["127.0.0.0/8"])
        .with_backoff(Duration::from_millis(20), Duration::from_millis(120))
        .with_request_timeout(Duration::from_secs(2))
        .with_connect_timeout(Duration::from_secs(2))
        .with_confirm_window(Duration::from_millis(300))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn wait_for_sync(mock: &MockZwaveServer, target: usize) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while mock.sync_count() < target {
        assert!(
            tokio::time::Instant::now() < deadline,
            "mock z-wave js server never completed {target} start_listening handshake(s)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_connections(mock: &MockZwaveServer, target: usize) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while mock.connection_count() < target {
        assert!(
            tokio::time::Instant::now() < deadline,
            "mock z-wave js server never accepted {target} connection(s)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_thing(harness: &TestHarness, path: &str) -> Path {
    let parsed = Path::new(path).expect("valid test path");
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if harness.bus().paths().resolve(&parsed).is_some() {
            return parsed;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Thing '{path}' was never mounted"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn lock_writes(mock: &MockZwaveServer) -> Vec<RecordedSetValue> {
    mock.recorded_set_values()
        .into_iter()
        .filter(|frame| frame.command_class == CC_DOOR_LOCK)
        .collect()
}

/// Awaits a Fact on `path`/`schema` whose payload equals `expected`, skipping any stale
/// Fact left over from discovery or from a reconnect resync.
async fn wait_for_fact_with(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    expected: &Value,
) -> Value {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "no Fact on '{path}' reached the expected payload {expected}"
        );
        let fact = harness
            .next_fact_matching(path, schema.clone(), remaining)
            .await
            .expect("Fact while waiting for the expected payload");
        if &fact.payload == expected {
            return fact.payload;
        }
    }
}

fn last_switch_write(mock: &MockZwaveServer) -> RecordedSetValue {
    mock.recorded_set_values()
        .into_iter()
        .rev()
        .find(|frame| frame.command_class == CC_BINARY_SWITCH)
        .expect("a switch write must have been recorded")
}

/// Resolves `path` until it points at a `ThingId` other than `previous`.
async fn wait_for_thing_id_change(harness: &TestHarness, path: &str, previous: ThingId) -> ThingId {
    let parsed = Path::new(path).expect("valid test path");
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if let Some(current) = harness.bus().paths().resolve(&parsed) {
            if current != previous {
                return current;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Thing '{path}' never received a new ThingId"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until exactly `target` Things are mounted under `glob`.
async fn wait_for_mounted_count(harness: &TestHarness, glob: &str, target: usize) {
    let glob = PathGlob::new(glob).expect("valid test glob");
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let mounted = harness.bus().paths().match_glob(&glob).len();
        if mounted == target {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected {target} mounted Things, saw {mounted}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn mounted_count(harness: &TestHarness, glob: &str) -> usize {
    let glob = PathGlob::new(glob).expect("valid test glob");
    harness.bus().paths().match_glob(&glob).len()
}

/// Asserts that no Fact with `payload` reaches `path`/`schema` within `window`.
async fn assert_no_fact_with(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    payload: &Value,
    window: Duration,
) {
    let deadline = tokio::time::Instant::now() + window;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        match harness
            .next_fact_matching(path, schema.clone(), remaining)
            .await
        {
            Ok(fact) => assert_ne!(
                &fact.payload, payload,
                "a Fact on '{path}' reached {payload} but must not have"
            ),
            Err(_) => return,
        }
    }
}

/// Resolves a path that must never be mounted.
fn assert_not_mounted(harness: &TestHarness, path: &str) {
    let parsed = Path::new(path).expect("valid test path");
    assert!(
        harness.bus().paths().resolve(&parsed).is_none(),
        "Thing '{path}' must never be mounted"
    );
}

/// Pins root's `Request` grant for `schema` on `path` so a handler runs without an `Ask`.
fn pin_root_request(harness: &TestHarness, path: &str, schema: SchemaName) {
    harness
        .pin_path(
            &PrincipalId::root(),
            BusAction::Request,
            path,
            SchemaPattern::Exact(schema),
        )
        .expect("pin root request grant");
}

/// Pins every grant a Critical (`lock@1` / `cover@1`) Thing needs to be observable and
/// commandable: the Adapter's own `Receive` + `Emit`, and root's `Receive` for the observer.
fn pin_critical_grants(
    harness: &TestHarness,
    adapter_principal: &PrincipalId,
    path: &str,
    schema: SchemaName,
) {
    for principal in [adapter_principal, &PrincipalId::root()] {
        harness
            .pin_path(
                principal,
                BusAction::Receive,
                path,
                SchemaPattern::Exact(schema.clone()),
            )
            .expect("pin receive grant");
    }
    harness
        .pin_path(
            adapter_principal,
            BusAction::Emit,
            path,
            SchemaPattern::Exact(schema),
        )
        .expect("pin adapter emit grant");
}

// ---------------------------------------------------------------------------
// 1. Discovery and projection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn discovery_projects_every_supported_command_class() {
    let mock = MockZwaveServer::start().await;
    let mut thermostat = thermostat_node(5, "heat", 21.5, "°C");
    thermostat.values[0].value = Some(json!(1));
    mock.set_nodes(vec![
        binary_switch_node(2, true),
        multilevel_switch_node(3, 99),
        door_lock_node(4, 255),
        thermostat,
        multilevel_sensor_node(6),
        notification_node(7),
        dual_relay_node(9),
    ]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    let lock_registered = harness
        .bus()
        .schemas()
        .get(&lock())
        .map(|schema| schema.safety);
    assert!(
        lock_registered.is_none(),
        "the harness must not pre-register lock@1"
    );
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;

    // Binary Switch -> switch@1.
    wait_for_thing(&harness, "/zwave/node/2").await;
    let switched = harness
        .next_fact_matching("/zwave/node/2", schemas::switch(), WAIT)
        .await
        .expect("switch@1 Fact");
    assert_eq!(switched.payload, json!({ "on": true }));

    // Multilevel Switch -> brightness@1 plus switch@1.
    wait_for_thing(&harness, "/zwave/node/3").await;
    let brightness = harness
        .next_fact_matching("/zwave/node/3", schemas::brightness(), WAIT)
        .await
        .expect("brightness@1 Fact");
    assert_eq!(brightness.payload, json!({ "level": 1.0 }));

    // Multilevel Sensor -> temperature@1 (converted from °F), humidity@1, zwave.sensor@1.
    wait_for_thing(&harness, "/zwave/node/6").await;
    let temperature = harness
        .next_fact_matching("/zwave/node/6", schemas::temperature(), WAIT)
        .await
        .expect("temperature@1 Fact");
    let celsius = temperature.payload["celsius"]
        .as_f64()
        .expect("numeric celsius");
    assert!(
        (celsius - 22.0).abs() < 0.05,
        "71.6 °F must normalize to 22 °C, got {celsius}"
    );
    assert_eq!(temperature.payload["unit"], json!("°F"));

    let humidity = harness
        .next_fact_matching("/zwave/node/6", schemas::humidity(), WAIT)
        .await
        .expect("humidity@1 Fact");
    assert_eq!(humidity.payload, json!({ "percent": 48.5 }));

    let raw_sensor = harness
        .next_fact_matching("/zwave/node/6", zwave_sensor(), WAIT)
        .await
        .expect("zwave.sensor@1 Fact");
    assert_eq!(raw_sensor.payload["property"], json!("Illuminance"));
    assert_eq!(raw_sensor.payload["value"], json!(120.0));
    assert_eq!(
        raw_sensor.payload["command_class"],
        json!(CC_MULTILEVEL_SENSOR)
    );

    // Thermostat Mode + Setpoint -> thermostat@1.
    wait_for_thing(&harness, "/zwave/node/5").await;
    let climate = harness
        .next_fact_matching("/zwave/node/5", schemas::thermostat(), WAIT)
        .await
        .expect("thermostat@1 Fact");
    assert_eq!(climate.payload["mode"], json!("heat"));
    assert_eq!(climate.payload["target_celsius"], json!(21.5));

    // Notification -> zwave.notification@1 capable Thing with an occupancy projection.
    let motion_path = wait_for_thing(&harness, "/zwave/node/7").await;
    let occupancy = harness
        .next_fact_matching("/zwave/node/7", schemas::occupancy(), WAIT)
        .await
        .expect("occupancy@1 Fact");
    assert_eq!(occupancy.payload, json!({ "occupied": false }));
    let motion_id = harness
        .bus()
        .paths()
        .resolve(&motion_path)
        .expect("notification Thing is mounted");
    let motion_record = harness
        .bus()
        .paths()
        .get(motion_id)
        .expect("notification Thing record");
    assert!(motion_record
        .schemas_emitted
        .contains(&zwave_notification()));
    assert!(
        motion_record.schemas_accepted.is_empty(),
        "a Notification Thing is read-only"
    );

    // A value on a non-root endpoint mounts its own Thing under `/ep/{endpoint}`.
    wait_for_thing(&harness, "/zwave/node/9").await;
    wait_for_thing(&harness, "/zwave/node/9/ep/1").await;
    let secondary = harness
        .next_fact_matching("/zwave/node/9/ep/1", schemas::switch(), WAIT)
        .await
        .expect("endpoint Thing switch@1 Fact");
    assert_eq!(secondary.payload, json!({ "on": true }));

    // Door Lock -> lock@1 only, registered SafetyClass::Critical and retained.
    let lock_path = wait_for_thing(&harness, "/zwave/node/4").await;
    let registered = harness
        .bus()
        .schemas()
        .get(&lock())
        .expect("lock@1 must be registered by the adapter");
    assert_eq!(registered.safety, SafetyClass::Critical);
    assert!(registered.retained);
    assert!(!registered.ephemeral);

    let lock_id = harness
        .bus()
        .paths()
        .resolve(&lock_path)
        .expect("lock Thing is mounted");
    let record = harness
        .bus()
        .paths()
        .get(lock_id)
        .expect("lock Thing record");
    assert_eq!(record.schemas_accepted, vec![lock()]);
    assert!(
        !record.schemas_accepted.contains(&schemas::switch()),
        "a Door Lock Thing must never accept switch@1"
    );

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 2. Live pushes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn live_value_updates_and_notifications_become_exact_facts() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![binary_switch_node(2, true), notification_node(7)]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    wait_for_thing(&harness, "/zwave/node/2").await;
    wait_for_thing(&harness, "/zwave/node/7").await;

    mock.push_value_updated(
        2,
        &ZwaveValueId::new(CC_BINARY_SWITCH, 0, "currentValue"),
        json!(false),
    );
    let switched = wait_for_fact_with(
        &harness,
        "/zwave/node/2",
        schemas::switch(),
        &json!({ "on": false }),
    )
    .await;
    assert_eq!(switched, json!({ "on": false }));

    mock.push_notification(7, 7, 6, "Home Security", "Motion detection");
    let notification = harness
        .next_fact_matching("/zwave/node/7", zwave_notification(), WAIT)
        .await
        .expect("live zwave.notification@1 Fact");
    assert_eq!(notification.payload["node_id"], json!(7));
    assert_eq!(notification.payload["notification_type"], json!(7));
    assert_eq!(notification.payload["event"], json!(6));
    assert_eq!(notification.payload["label"], json!("Home Security"));
    assert_eq!(
        notification.payload["event_label"],
        json!("Motion detection")
    );

    wait_for_fact_with(
        &harness,
        "/zwave/node/7",
        schemas::occupancy(),
        &json!({ "occupied": true }),
    )
    .await;

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 3. Outbound commands
// ---------------------------------------------------------------------------

#[tokio::test]
async fn outbound_requests_send_exact_set_value_frames() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![
        binary_switch_node(2, false),
        multilevel_switch_node(3, 0),
        thermostat_node(5, "heat", 21.5, "°C"),
    ]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    wait_for_thing(&harness, "/zwave/node/2").await;
    wait_for_thing(&harness, "/zwave/node/3").await;
    wait_for_thing(&harness, "/zwave/node/5").await;

    // switch@1 -> CC 37 targetValue bool.
    let response = harness
        .request("/zwave/node/2", schemas::switch(), json!({ "on": true }))
        .await
        .expect("switch@1 request succeeds");
    assert_eq!(response.schema, schemas::switch());
    assert_eq!(response.payload, json!({ "on": true }));
    let frame = last_switch_write(&mock);
    assert_eq!(frame.node_id, 2);
    assert_eq!(frame.property, "targetValue");
    assert_eq!(frame.endpoint, 0);
    assert_eq!(frame.value, json!(true));

    // brightness@1 -> CC 38 targetValue 0..=99.
    let response = harness
        .request(
            "/zwave/node/3",
            schemas::brightness(),
            json!({ "level": 0.5 }),
        )
        .await
        .expect("brightness@1 request succeeds");
    assert_eq!(response.schema, schemas::brightness());
    assert_eq!(response.payload["level"], json!(50.0 / 99.0));
    let frame = mock
        .recorded_set_values()
        .into_iter()
        .rev()
        .find(|frame| frame.command_class == CC_MULTILEVEL_SWITCH)
        .expect("a dimmer write must have been recorded");
    assert_eq!(frame.node_id, 3);
    assert_eq!(frame.property, "targetValue");
    assert_eq!(frame.value, json!(50));

    // switch@1 on a dimmer is routed through Command Class 38 (`99` = fully on).
    let response = harness
        .request("/zwave/node/3", schemas::switch(), json!({ "on": true }))
        .await
        .expect("switch@1 on a dimmer succeeds");
    assert_eq!(response.schema, schemas::switch());
    assert_eq!(response.payload, json!({ "on": true }));
    let frame = mock
        .recorded_set_values()
        .into_iter()
        .rev()
        .find(|frame| frame.command_class == CC_MULTILEVEL_SWITCH)
        .expect("a dimmer switch write must have been recorded");
    assert_eq!(frame.property, "targetValue");
    assert_eq!(frame.value, json!(99));

    // thermostat@1 -> CC 64 mode and CC 67 setpoint frames.
    let response = harness
        .request(
            "/zwave/node/5",
            schemas::thermostat(),
            json!({ "mode": "cool", "target_celsius": 22.0 }),
        )
        .await
        .expect("thermostat@1 request succeeds");
    assert_eq!(response.schema, schemas::thermostat());
    assert_eq!(response.payload["mode"], json!("cool"));
    assert_eq!(response.payload["target_celsius"], json!(22.0));

    let recorded = mock.recorded_set_values();
    let mode_frame = recorded
        .iter()
        .rev()
        .find(|frame| frame.command_class == CC_THERMOSTAT_MODE)
        .expect("a thermostat mode write must have been recorded");
    assert_eq!(mode_frame.property, "mode");
    assert_eq!(mode_frame.value, json!(2));

    let setpoint_frame = recorded
        .iter()
        .rev()
        .find(|frame| frame.command_class == CC_THERMOSTAT_SETPOINT)
        .expect("a thermostat setpoint write must have been recorded");
    assert_eq!(setpoint_frame.property, "setpoint");
    assert_eq!(setpoint_frame.property_key, Some(json!("1")));
    assert_eq!(setpoint_frame.value, json!(22.0));

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn outbound_validation_rejects_out_of_range_requests() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![multilevel_switch_node(3, 0)]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    wait_for_thing(&harness, "/zwave/node/3").await;

    for bad_level in [json!(1.5), json!(-0.2)] {
        let response = harness
            .request(
                "/zwave/node/3",
                schemas::brightness(),
                json!({ "level": bad_level }),
            )
            .await
            .expect("the request is answered with an error response");
        assert_eq!(response.schema, schemas::adapter_error());
        assert_eq!(response.payload["code"], json!("invalid_level"));
    }

    assert!(
        mock.recorded_set_values().is_empty(),
        "invalid Requests must never reach the Z-Wave JS Server"
    );

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 4. Critical Door Lock security
// ---------------------------------------------------------------------------

#[tokio::test]
async fn critical_lock_blocks_tainted_llm_and_requires_human_approval() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![door_lock_node(4, 255)]);

    let harness = TestHarness::new();

    // A human operator with an *unpinned* path-glob Allow: a newly mounted Critical Thing
    // downgrades this to Ask.
    let operator = harness
        .register_principal(
            "/principals/operator",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .expect("register the operator");
    harness
        .allow(
            &operator,
            BusAction::Request,
            "/zwave/**",
            SchemaPattern::Exact(lock()),
        )
        .expect("operator request allow");
    harness
        .allow(
            &operator,
            BusAction::Receive,
            "/zwave/**",
            SchemaPattern::Any,
        )
        .expect("operator receive allow");

    // An LLM agent whose Request grant blocks tainted LLM-derived callers outright.
    let llm_agent = harness
        .register_principal(
            "/agents/assistant",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .expect("register the LLM agent");
    harness
        .grant(
            Grant::new(
                llm_agent.clone(),
                BusAction::Request,
                GrantTarget::PathGlob(PathGlob::new("/zwave/**").expect("valid glob")),
                SchemaPattern::Exact(lock()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_constraints(GrantConstraints {
                deny_tainted_llm: true,
                ..Default::default()
            }),
        )
        .expect("llm request grant");

    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    let lock_path = wait_for_thing(&harness, "/zwave/node/4").await;
    let lock_thing_id = harness
        .bus()
        .paths()
        .resolve(&lock_path)
        .expect("lock Thing resolves");

    // The Adapter's own Emit/Receive and the callers' Receive grants must be pinned to the
    // Critical ThingId; the operator's Request grant stays unpinned so it still asks.
    for principal in [&adapter_principal, &operator, &PrincipalId::root()] {
        harness
            .pin_path(
                principal,
                BusAction::Receive,
                lock_path.as_str(),
                SchemaPattern::Exact(lock()),
            )
            .expect("pin receive grant");
    }
    for action in [BusAction::Emit, BusAction::Receive] {
        harness
            .pin_path(
                &adapter_principal,
                action,
                lock_path.as_str(),
                SchemaPattern::Exact(lock()),
            )
            .expect("pin adapter grant");
    }

    // `lock@1` is registered as Critical, and the Thing accepts nothing else.
    let registered = harness
        .bus()
        .schemas()
        .get(&lock())
        .expect("lock@1 registered");
    assert_eq!(registered.safety, SafetyClass::Critical);
    let record = harness
        .bus()
        .paths()
        .get(lock_thing_id)
        .expect("lock Thing record");
    assert_eq!(record.schemas_accepted, vec![lock_schema().name]);
    assert!(record.schemas_emitted.contains(&lock()));

    // A confirmed state push projects to lock@1 now that the Adapter Emit grant is pinned.
    mock.push_value_updated(
        4,
        &ZwaveValueId::new(CC_DOOR_LOCK, 0, "currentMode"),
        json!(0),
    );
    let lock_fact = wait_for_fact_with(
        &harness,
        lock_path.as_str(),
        lock(),
        &json!({ "locked": false, "state": "unlocked" }),
    )
    .await;
    assert_eq!(lock_fact["locked"], json!(false));

    // (a) A tainted LLM Agent request is denied by wrath-core before any protocol write.
    let mut tainted = Event::request(
        lock_thing_id,
        lock_path.clone(),
        lock(),
        json!({ "locked": false }),
        2_000,
        llm_agent.clone(),
        Origin::LlmDerived,
    );
    tainted.inherit_taint(&wrath_core::Provenance::from_origin(wrath_core::Origin::ExternalUntrusted));
    let outcome = harness.bus().request(tainted).await;
    assert!(
        matches!(outcome, Err(CoreError::Denied(_)))
            || matches!(outcome, Ok(ref event) if matches!(event.kind, EventKind::Rejection { .. })),
        "a tainted LLM caller must be blocked by deny_tainted_llm, got {outcome:?}"
    );
    assert!(
        lock_writes(&mock).is_empty(),
        "a blocked tainted LLM caller must NEVER write to the Z-Wave JS Server"
    );

    // (b) A path-glob Allow caller is suspended for Ask; denial writes nothing.
    let denied_ask = harness
        .assert_ask_required(
            &operator,
            lock_path.as_str(),
            lock(),
            json!({ "locked": false }),
        )
        .await;
    let denied = denied_ask
        .deny("resident did not confirm")
        .await
        .expect("denial completes");
    assert!(
        matches!(denied.kind, EventKind::Rejection { .. }),
        "a denied Ask must resolve as a rejection, got {:?}",
        denied.kind
    );
    assert!(
        lock_writes(&mock).is_empty(),
        "a denied Ask must NEVER write to the Z-Wave JS Server"
    );

    // (c) Human approval executes node.set_value with CC 98 targetMode = 0 (unlocked).
    let approved_ask = harness
        .assert_ask_required(
            &operator,
            lock_path.as_str(),
            lock(),
            json!({ "locked": false }),
        )
        .await;
    let approved = approved_ask.approve().await.expect("approval completes");
    assert_eq!(approved.schema, lock());
    assert_eq!(approved.payload["locked"], json!(false));
    assert_eq!(approved.payload["state"], json!("unlocked"));

    let writes = lock_writes(&mock);
    assert_eq!(writes.len(), 1, "exactly one Door Lock write must be sent");
    assert_eq!(writes[0].node_id, 4);
    assert_eq!(writes[0].command_class, CC_DOOR_LOCK);
    assert_eq!(writes[0].property, "targetMode");
    assert_eq!(writes[0].endpoint, 0);
    assert_eq!(writes[0].value, json!(0));

    // (d) No Standard bypass: switch@1 on the Lock path is refused by the Adapter.
    let bypass = harness
        .request(lock_path.as_str(), schemas::switch(), json!({ "on": true }))
        .await
        .expect("the bypass request is answered");
    assert_eq!(
        bypass.schema,
        schemas::adapter_error(),
        "a non-lock@1 actuation must answer with adapter.error@1"
    );
    assert_eq!(bypass.payload["code"], json!("schema_not_accepted"));
    assert_eq!(
        lock_writes(&mock).len(),
        1,
        "a Standard-schema bypass must NEVER write to the Z-Wave JS Server"
    );

    // (e) brightness@1 is refused in the same way.
    let bypass = harness
        .request(
            lock_path.as_str(),
            schemas::brightness(),
            json!({ "level": 0.5 }),
        )
        .await
        .expect("the brightness bypass is answered");
    assert_eq!(bypass.schema, schemas::adapter_error());
    assert_eq!(bypass.payload["code"], json!("schema_not_accepted"));
    assert_eq!(lock_writes(&mock).len(), 1);

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 5. Reconnect and resync
// ---------------------------------------------------------------------------

#[tokio::test]
async fn forced_disconnect_resyncs_and_keeps_working() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![binary_switch_node(2, true)]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    wait_for_thing(&harness, "/zwave/node/2").await;

    let connections_before = mock.connection_count();
    mock.drop_active_connections();

    wait_for_connections(&mock, connections_before + 1).await;
    wait_for_sync(&mock, 2).await;

    // Live pushes still project after the resync.
    mock.push_value_updated(
        2,
        &ZwaveValueId::new(CC_BINARY_SWITCH, 0, "currentValue"),
        json!(false),
    );
    let fact = wait_for_fact_with(
        &harness,
        "/zwave/node/2",
        schemas::switch(),
        &json!({ "on": false }),
    )
    .await;
    assert_eq!(fact, json!({ "on": false }));

    // Outbound commands still correlate over the new session.
    let response = harness
        .request("/zwave/node/2", schemas::switch(), json!({ "on": true }))
        .await
        .expect("post-reconnect switch@1 request");
    assert_eq!(response.payload, json!({ "on": true }));
    assert_eq!(last_switch_write(&mock).value, json!(true));

    assert!(
        mock.sync_count() >= 2,
        "the adapter must re-run start_listening after a reconnect"
    );

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 6. SSRF / egress policy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn transport_blocks_cloud_metadata_and_out_of_policy_addresses() {
    let policy = EgressPolicy::local_only(["127.0.0.0/8"]);

    for url in [
        "ws://169.254.169.254:3000/",
        "ws://[fd00:ec2::254]:3000/",
        "ws://metadata.google.internal:3000/",
        "ws://192.0.2.10:3000/",
    ] {
        let transport = TungsteniteTransport::new(url, policy.clone());
        let outcome = transport.connect().await;
        assert!(
            matches!(outcome, Err(SdkError::EgressDenied(_))),
            "expected '{url}' to be blocked by the egress policy, got {:?}",
            outcome.map(|_| "connected")
        );
    }

    // Positive control: the same policy lets a loopback Z-Wave JS Server through.
    let mock = MockZwaveServer::start().await;
    let permitted = TungsteniteTransport::new(mock.ws_url(), policy);
    let mut connection = permitted.connect().await.expect("loopback is allowed");
    let frame = connection
        .recv_text()
        .await
        .expect("read the version frame")
        .expect("a version frame must arrive");
    assert!(frame.contains("\"type\":\"version\""));
    connection.close().await.expect("clean close");

    mock.shutdown();
}

// ---------------------------------------------------------------------------
// Extra: value payload helpers stay type-safe
// ---------------------------------------------------------------------------

#[test]
fn lock_payload_matches_the_declared_schema_shape() {
    assert_eq!(
        serde_json::to_value(LockState::confirmed(true)).expect("serialize lock state"),
        json!({ "locked": true, "state": "locked" })
    );
    assert_eq!(
        serde_json::to_value(LockState::confirmed(false)).expect("serialize lock state"),
        json!({ "locked": false, "state": "unlocked" })
    );
    let schema: Value = serde_json::to_value(lock_schema()).expect("serialize schema");
    assert_eq!(schema["name"], json!("lock@1"));
}

// ---------------------------------------------------------------------------
// 7. Hardware identity: swaps rotate the ThingId, partial snapshots never downgrade
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hardware_swap_from_switch_to_lock_rotates_identity_and_requires_approval() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![switch_with_hardware(4, true, 0x0100)]);

    let harness = TestHarness::new();

    // A human operator whose `lock@1` Allow is a path glob created *before* any Thing.
    let operator = harness
        .register_principal(
            "/principals/operator",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .expect("register the operator");
    harness
        .allow(
            &operator,
            BusAction::Request,
            "/zwave/**",
            SchemaPattern::Exact(lock()),
        )
        .expect("operator request allow");
    harness
        .allow(
            &operator,
            BusAction::Receive,
            "/zwave/**",
            SchemaPattern::Any,
        )
        .expect("operator receive allow");

    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    let path = wait_for_thing(&harness, "/zwave/node/4").await;

    let switch_id = harness
        .bus()
        .paths()
        .resolve(&path)
        .expect("the switch Thing is mounted");
    let record = harness
        .bus()
        .paths()
        .get(switch_id)
        .expect("switch Thing record");
    assert_eq!(record.schemas_accepted, vec![schemas::switch()]);

    // Physical swap: same node id and same path, different product, Door Lock Command Class.
    mock.set_nodes(vec![lock_with_hardware(4, 255, 0x0200)]);
    mock.drop_active_connections();
    wait_for_sync(&mock, 2).await;

    let lock_id = wait_for_thing_id_change(&harness, path.as_str(), switch_id).await;
    assert_ne!(
        lock_id, switch_id,
        "hardware replacement must mint a brand-new ThingId"
    );

    // The new identity accepts only `lock@1`: the old Standard bypass is gone.
    let bypass = harness
        .request(path.as_str(), schemas::switch(), json!({ "on": true }))
        .await
        .expect("the bypass request is answered");
    assert_eq!(bypass.schema, schemas::adapter_error());
    assert_eq!(bypass.payload["code"], json!("schema_not_accepted"));
    assert!(
        mock.recorded_set_values().is_empty(),
        "a Standard schema must never reach a bolt"
    );

    // A pre-existing unpinned `lock@1` Allow must be downgraded to `Ask` on the new identity.
    let ask = harness
        .assert_ask_required(&operator, path.as_str(), lock(), json!({ "locked": true }))
        .await;
    let denied = ask
        .deny("operator did not confirm the new lock")
        .await
        .expect("denial completes");
    assert!(
        matches!(denied.kind, EventKind::Rejection { .. }),
        "a denied Ask must resolve as a rejection, got {:?}",
        denied.kind
    );
    assert!(
        mock.recorded_set_values().is_empty(),
        "an unanswered Ask must never write to the Z-Wave JS Server"
    );

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn partial_snapshot_never_downgrades_a_critical_lock() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![lock_with_hardware(4, 255, 0x0200)]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    let path = wait_for_thing(&harness, "/zwave/node/4").await;
    let critical_id = harness
        .bus()
        .paths()
        .resolve(&path)
        .expect("the lock Thing is mounted");

    // Same hardware, but a partial snapshot that only reports the Binary Switch CC.
    mock.set_nodes(vec![switch_with_hardware(4, false, 0x0200)]);
    mock.drop_active_connections();
    wait_for_sync(&mock, 2).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(
        harness.bus().paths().resolve(&path),
        Some(critical_id),
        "a partial snapshot must neither rotate nor downgrade a Critical Thing"
    );

    for (schema, payload) in [
        (schemas::switch(), json!({ "on": true })),
        (schemas::brightness(), json!({ "level": 0.5 })),
    ] {
        let response = harness
            .request(path.as_str(), schema, payload)
            .await
            .expect("the request is answered");
        assert_eq!(
            response.schema,
            schemas::adapter_error(),
            "a Critical Thing must keep rejecting Standard schemas"
        );
        assert_eq!(response.payload["code"], json!("schema_not_accepted"));
    }
    assert!(
        mock.recorded_set_values().is_empty(),
        "zero writes may follow a downgrade attempt"
    );

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn snapshot_drops_absent_nodes_and_endpoints() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![dual_relay_node(9), binary_switch_node(2, true)]);
    let harness = TestHarness::new();
    harness
        .mount_app(build_zwave_adapter(config_for(&mock)).unwrap())
        .await
        .unwrap();
    wait_for_mounted_count(&harness, "/zwave/node/**", 3).await;
    mock.set_nodes(vec![binary_switch_node(9, false)]);
    mock.drop_active_connections();
    wait_for_sync(&mock, 2).await;
    wait_for_mounted_count(&harness, "/zwave/node/**", 1).await;
    assert!(harness
        .bus()
        .paths()
        .resolve(&Path::new("/zwave/node/9").unwrap())
        .is_some());
    harness.shutdown();
}

#[tokio::test]
async fn node_removed_retires_the_thing_identity() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![door_lock_node(4, 255)]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    let path = wait_for_thing(&harness, "/zwave/node/4").await;
    let original = harness
        .bus()
        .paths()
        .resolve(&path)
        .expect("the lock Thing is mounted");

    mock.push_node_removed(4);
    wait_for_mounted_count(&harness, "/zwave/node/**", 0).await;
    assert!(harness.bus().paths().resolve(&path).is_none());
    assert!(mock.recorded_set_values().is_empty());

    // A node re-added under the same id mounts again under a *fresh* identity.
    mock.set_nodes(vec![door_lock_node(4, 255)]);
    mock.drop_active_connections();
    wait_for_sync(&mock, 2).await;
    wait_for_thing(&harness, "/zwave/node/4").await;
    let re_added = harness
        .bus()
        .paths()
        .resolve(&path)
        .expect("the re-added Thing is mounted");
    assert_ne!(re_added, original, "the retired identity must stay retired");
    pin_root_request(&harness, path.as_str(), lock());
    pin_critical_grants(&harness, &adapter_principal, path.as_str(), lock());
    let response = harness
        .request(path.as_str(), lock(), json!({ "locked": false }))
        .await
        .expect("the re-added lock answers");
    assert_eq!(response.schema, lock());
    assert_eq!(lock_writes(&mock).len(), 1);

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 8. Motor / barrier endpoints and node-level lock isolation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn motor_control_endpoints_are_cover_only_and_never_standard_switches() {
    let mock = MockZwaveServer::start().await;
    // A shutter/dimmer that advertises Multilevel Switch *and* a motor-control device class.
    mock.set_state_json(json!({
        "nodes": [{
            "nodeId": 8,
            "name": "Patio shutter",
            "ready": true,
            "deviceClass": {
                "basic": { "key": 4, "label": "Routing Slave" },
                "generic": { "key": 17, "label": "Switch Multilevel" },
                "specific": { "key": 6, "label": "Motor Control Class B" }
            },
            "values": [
                { "commandClass": 38, "endpoint": 0, "property": "currentValue", "value": 50 },
                { "commandClass": 38, "endpoint": 0, "property": "targetValue", "value": 50 }
            ]
        }]
    }));

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    let path = wait_for_thing(&harness, "/zwave/node/8").await;

    let thing_id = harness
        .bus()
        .paths()
        .resolve(&path)
        .expect("the cover Thing is mounted");
    let record = harness
        .bus()
        .paths()
        .get(thing_id)
        .expect("cover Thing record");
    assert!(
        record.schemas_emitted.contains(&schemas::cover()),
        "a motor endpoint is exposed as cover@1, got {:?}",
        record.schemas_emitted
    );
    assert!(
        record.schemas_accepted.is_empty(),
        "a motor/barrier endpoint accepts no actuation schema at all"
    );

    for (schema, payload) in [
        (schemas::switch(), json!({ "on": true })),
        (schemas::brightness(), json!({ "level": 0.5 })),
    ] {
        let response = harness
            .request(path.as_str(), schema, payload)
            .await
            .expect("the request is answered");
        assert_eq!(response.schema, schemas::adapter_error());
        assert_eq!(response.payload["code"], json!("schema_not_accepted"));
    }
    assert!(
        mock.recorded_set_values().is_empty(),
        "a motor/barrier endpoint must NEVER receive a node.set_value write"
    );

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn lock_node_sibling_endpoints_are_not_standard_actuatable() {
    let mock = MockZwaveServer::start().await;
    mock.set_state_json(json!({
        "nodes": [{
            "nodeId": 4,
            "name": "Front door",
            "ready": true,
            "values": [
                { "commandClass": 98, "endpoint": 0, "property": "currentMode", "value": 255 },
                { "commandClass": 37, "endpoint": 1, "property": "currentValue", "value": true }
            ]
        }]
    }));

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    wait_for_thing(&harness, "/zwave/node/4").await;

    assert_not_mounted(&harness, "/zwave/node/4/ep/1");

    let outcome = harness
        .request(
            "/zwave/node/4/ep/1",
            schemas::switch(),
            json!({ "on": true }),
        )
        .await;
    assert!(
        matches!(outcome, Err(SdkError::Core(CoreError::PathNotFound(_)))),
        "a switch sibling of a lock must not be mounted at all, got {:?}",
        outcome.map(|event| event.schema)
    );
    assert!(
        mock.recorded_set_values().is_empty(),
        "a Standard sibling actuation must never write to the server"
    );

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 9. No late actuation around handshakes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn commands_are_never_sent_during_a_handshake_window() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![door_lock_node(4, 0)]);

    let harness = TestHarness::new();
    let app =
        build_zwave_adapter(config_for(&mock).with_request_timeout(Duration::from_millis(150)))
            .expect("build the adapter");
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    let path = wait_for_thing(&harness, "/zwave/node/4").await;
    pin_root_request(&harness, path.as_str(), lock());
    pin_critical_grants(&harness, &adapter_principal, path.as_str(), lock());

    // Hold the next `start_listening` reply open far beyond the request timeout.
    mock.set_listen_delay(Duration::from_millis(700));
    let connections_before = mock.connection_count();
    mock.drop_active_connections();
    wait_for_connections(&mock, connections_before + 1).await;

    // A lock Request issued while the adapter is still handshaking must fail immediately.
    let response = harness
        .request(path.as_str(), lock(), json!({ "locked": true }))
        .await
        .expect("the request is answered with an error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(
        response.payload["code"],
        json!("disconnected"),
        "a Request during the handshake must be refused, not queued"
    );

    // Once the handshake finishes, the timed-out command must still never be sent.
    wait_for_sync(&mock, 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        mock.recorded_set_values().is_empty(),
        "a timed-out lock Request must never be actuated later"
    );

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 10. Failed writes never publish a locked Fact
// ---------------------------------------------------------------------------

#[tokio::test]
async fn failed_set_value_result_never_publishes_a_locked_fact() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![door_lock_node(4, 0)]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    let path = wait_for_thing(&harness, "/zwave/node/4").await;
    pin_root_request(&harness, path.as_str(), lock());
    pin_critical_grants(&harness, &adapter_principal, path.as_str(), lock());

    // `success: true` with an explicit device-level failure status.
    mock.set_set_value_result(Some(json!({ "status": 254 })));

    let response = harness
        .request(path.as_str(), lock(), json!({ "locked": true }))
        .await
        .expect("the failed request is answered");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], json!("set_value_failed"));
    assert_eq!(
        lock_writes(&mock).len(),
        1,
        "the write did reach the server"
    );

    assert_no_fact_with(
        &harness,
        path.as_str(),
        lock(),
        &json!({ "locked": true, "state": "locked" }),
        Duration::from_millis(300),
    )
    .await;

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn jammed_bolt_clears_a_stale_locked_fact() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![door_lock_node(4, 0)]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    let path = wait_for_thing(&harness, "/zwave/node/4").await;
    pin_critical_grants(&harness, &adapter_principal, path.as_str(), lock());

    mock.push_value_updated(
        4,
        &ZwaveValueId::new(CC_DOOR_LOCK, 0, "currentMode"),
        json!(255),
    );
    wait_for_fact_with(
        &harness,
        path.as_str(),
        lock(),
        &json!({ "locked": true, "state": "locked" }),
    )
    .await;

    // A jammed bolt is not locked: the retained Fact must flip to `false`.
    mock.push_value_updated(
        4,
        &ZwaveValueId::new(CC_DOOR_LOCK, 0, "currentMode"),
        json!(254),
    );
    let jammed = wait_for_fact_with(
        &harness,
        path.as_str(),
        lock(),
        &json!({ "locked": false, "state": "jammed" }),
    )
    .await;
    assert_eq!(jammed["locked"], json!(false));

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 11. Resilient snapshot parsing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn numeric_value_properties_and_odd_node_status_still_project() {
    let mock = MockZwaveServer::start().await;
    mock.set_state_json(json!({
        "nodes": [
            {
                "nodeId": 2,
                "name": "Porch light",
                "status": 999,
                "values": [
                    { "commandClass": 37, "property": "currentValue", "value": true },
                    { "commandClass": CC_CONFIGURATION, "property": 3, "value": 7 },
                    { "commandClass": 37, "property": { "bad": true }, "value": true }
                ]
            },
            { "nodeId": "not-a-node" },
            {
                "nodeId": 4,
                "name": "Front door",
                "status": "alive",
                "values": [
                    { "commandClass": 98, "property": "currentMode", "value": 255 }
                ]
            },
            {
                "nodeId": 8,
                "status": "weird",
                "values": [
                    { "commandClass": 38, "property": "currentValue", "value": 50 }
                ]
            }
        ]
    }));

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;

    // The switch with a numeric Configuration value and a malformed sibling value mounts.
    let switch_path = wait_for_thing(&harness, "/zwave/node/2").await;
    let switched = harness
        .next_fact_matching("/zwave/node/2", schemas::switch(), WAIT)
        .await
        .expect("switch@1 Fact");
    assert_eq!(switched.payload, json!({ "on": true }));

    // The lock with a non-numeric status still mounts as Critical `lock@1` only.
    let lock_path = wait_for_thing(&harness, "/zwave/node/4").await;
    let lock_id = harness
        .bus()
        .paths()
        .resolve(&lock_path)
        .expect("lock Thing record");
    let record = harness
        .bus()
        .paths()
        .get(lock_id)
        .expect("lock Thing record");
    assert_eq!(record.schemas_accepted, vec![lock()]);

    // A dimmer with a nonsense status still projects brightness.
    wait_for_thing(&harness, "/zwave/node/8").await;
    let brightness = harness
        .next_fact_matching("/zwave/node/8", schemas::brightness(), WAIT)
        .await
        .expect("brightness@1 Fact");
    let level = brightness.payload["level"].as_f64().expect("numeric level");
    assert!(
        (level - 50.0 / 99.0).abs() < 0.01,
        "50/99 must normalize to ~0.505, got {level}"
    );

    // The malformed node never produced a Thing.
    assert_not_mounted(&harness, "/zwave/node/unknown");
    let node_glob = "/zwave/node/**";
    assert_eq!(
        mounted_count(&harness, node_glob),
        3,
        "only the three usable nodes may mount"
    );
    let _ = switch_path;

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn unusable_snapshot_is_never_reported_as_synced() {
    let mock = MockZwaveServer::start().await;
    mock.set_state_json(json!("this is not a state snapshot"));

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");

    let deadline = tokio::time::Instant::now() + WAIT;
    while mock.connection_count() < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "an unusable snapshot must trigger a reconnect, not a silent 'synced' session"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        mounted_count(&harness, "/zwave/node/**"),
        0,
        "an unusable snapshot must not mount anything"
    );

    // A later usable snapshot recovers normally.
    mock.set_nodes(vec![binary_switch_node(2, true)]);
    wait_for_thing(&harness, "/zwave/node/2").await;

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 12. Bounded projection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn max_things_caps_how_many_endpoints_are_mounted() {
    let mock = MockZwaveServer::start().await;
    let endpoints: Vec<ZwaveValue> = (0..20u16)
        .map(|endpoint| {
            ZwaveValue::new(CC_BINARY_SWITCH, endpoint, "currentValue").with_value(json!(true))
        })
        .collect();
    mock.set_nodes(vec![ZwaveNode {
        node_id: 2,
        name: Some("Twenty relays".to_string()),
        ready: Some(true),
        values: endpoints,
        ..Default::default()
    }]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock).with_max_things(5)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    wait_for_mounted_count(&harness, "/zwave/node/**", 5).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(
        mounted_count(&harness, "/zwave/node/**"),
        5,
        "max_things must cap the mounted Things"
    );
    assert_not_mounted(&harness, "/zwave/node/2/ep/5");

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn max_endpoints_per_node_caps_projected_endpoints() {
    let mock = MockZwaveServer::start().await;
    let endpoints: Vec<ZwaveValue> = (0..20u16)
        .map(|endpoint| {
            ZwaveValue::new(CC_BINARY_SWITCH, endpoint, "currentValue").with_value(json!(true))
        })
        .collect();
    mock.set_nodes(vec![ZwaveNode {
        node_id: 2,
        name: Some("Twenty relays".to_string()),
        ready: Some(true),
        values: endpoints,
        ..Default::default()
    }]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock).with_max_endpoints_per_node(3))
        .expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    wait_for_mounted_count(&harness, "/zwave/node/**", 3).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(mounted_count(&harness, "/zwave/node/**"), 3);
    assert_not_mounted(&harness, "/zwave/node/2/ep/3");

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn thousands_of_unique_value_updates_do_not_grow_adapter_state() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![multilevel_sensor_node(6)]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    wait_for_thing(&harness, "/zwave/node/6").await;

    // Per-value state is not retained at all (there is no value cache), and a unique property
    // must never mint a new Thing.
    for index in 0..2_000 {
        mock.push_value_updated(
            6,
            &ZwaveValueId::new(CC_MULTILEVEL_SENSOR, 0, format!("Diagnostic {index}")),
            json!(index),
        );
    }

    // A final update on a known property flushes the pipeline: the adapter is still alive and
    // still projects exactly one Thing for this node.
    mock.push_value_updated(
        6,
        &ZwaveValueId::new(CC_MULTILEVEL_SENSOR, 0, "Humidity"),
        json!(41.5),
    );
    wait_for_fact_with(
        &harness,
        "/zwave/node/6",
        schemas::humidity(),
        &json!({ "percent": 41.5 }),
    )
    .await;
    assert_eq!(
        mounted_count(&harness, "/zwave/node/**"),
        1,
        "unique value properties must not grow the projection"
    );

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 13. Payload validation before any write
// ---------------------------------------------------------------------------

#[tokio::test]
async fn contradictory_lock_payloads_are_rejected_without_a_write() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![door_lock_node(4, 0)]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    let adapter_principal = app.manifest().principal.clone();
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    let path = wait_for_thing(&harness, "/zwave/node/4").await;
    pin_root_request(&harness, path.as_str(), lock());
    pin_critical_grants(&harness, &adapter_principal, path.as_str(), lock());

    for payload in [
        json!({ "locked": false, "state": "locked" }),
        json!({ "locked": true, "state": "unlocked" }),
    ] {
        let response = harness
            .request(path.as_str(), lock(), payload)
            .await
            .expect("the contradictory request is answered");
        assert_eq!(response.schema, schemas::adapter_error());
        assert_eq!(response.payload["code"], json!("invalid_lock_request"));
    }

    assert!(
        mock.recorded_set_values().is_empty(),
        "a contradictory lock payload must never reach the server"
    );

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn thermostat_fields_are_all_validated_before_any_write() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![thermostat_node(5, "heat", 21.5, "°C")]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    wait_for_thing(&harness, "/zwave/node/5").await;

    // A valid mode with an out-of-range setpoint: the mode write must not happen first.
    let response = harness
        .request(
            "/zwave/node/5",
            schemas::thermostat(),
            json!({ "mode": "heat", "target_celsius": 1000.0 }),
        )
        .await
        .expect("the invalid request is answered");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], json!("invalid_setpoint"));

    // An unsupported mode with a valid setpoint: neither write may happen.
    let response = harness
        .request(
            "/zwave/node/5",
            schemas::thermostat(),
            json!({ "mode": "dry", "target_celsius": 21.0 }),
        )
        .await
        .expect("the invalid request is answered");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(
        response.payload["code"],
        json!("unsupported_thermostat_mode")
    );

    assert!(
        mock.recorded_set_values().is_empty(),
        "a partly valid thermostat request must never half-apply"
    );

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn target_value_never_masquerades_as_switch_state() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![binary_switch_node(2, true)]);

    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    wait_for_thing(&harness, "/zwave/node/2").await;
    wait_for_fact_with(
        &harness,
        "/zwave/node/2",
        schemas::switch(),
        &json!({ "on": true }),
    )
    .await;

    // `targetValue` is the last *requested* level, never observed state.
    mock.push_value_updated(
        2,
        &ZwaveValueId::new(CC_BINARY_SWITCH, 0, "targetValue"),
        json!(false),
    );
    assert_no_fact_with(
        &harness,
        "/zwave/node/2",
        schemas::switch(),
        &json!({ "on": false }),
        Duration::from_millis(300),
    )
    .await;

    // The measured `currentValue` is what publishes a Fact.
    mock.push_value_updated(
        2,
        &ZwaveValueId::new(CC_BINARY_SWITCH, 0, "currentValue"),
        json!(false),
    );
    wait_for_fact_with(
        &harness,
        "/zwave/node/2",
        schemas::switch(),
        &json!({ "on": false }),
    )
    .await;

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// The last word is the node's newest.
// ---------------------------------------------------------------------------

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

/// A node accepts the write but reports it stayed off (a local override, a refused value). The
/// person who asked is told the device did not do it, and the asked-for state is never
/// published over what the node reports.
#[tokio::test]
async fn a_command_the_device_refuses_is_corrected_and_the_request_says_so() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![binary_switch_node(2, false)]);
    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    wait_for_thing(&harness, "/zwave/node/2").await;
    harness.drain_events();

    let request = harness.request("/zwave/node/2", schemas::switch(), json!({ "on": true }));
    let refuse = async {
        let deadline = tokio::time::Instant::now() + WAIT;
        while mock.recorded_set_values().is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the write never arrived"
            );
            tokio::task::yield_now().await;
        }
        mock.push_value_updated(
            2,
            &ZwaveValueId::new(CC_BINARY_SWITCH, 0, "currentValue"),
            json!(false),
        );
    };
    let (response, ()) = tokio::join!(request, refuse);
    let response = response.expect("the request is answered");
    assert_eq!(
        response.schema.as_str(),
        "adapter.error@1",
        "the node stayed off, yet the request was answered {}",
        response.payload
    );

    let states = queued_switch_states(&harness, "/zwave/node/2").await;
    assert_eq!(
        states,
        vec![json!(false)],
        "only the node's own word may be published, yet the switch was published as {states:?}"
    );
}

/// Two switch writes race to a node that reports the state it reached after each. Whatever
/// order the confirmations are handled in, the switch ends up published as the node's last
/// word.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![binary_switch_node(2, false)]);
    mock.set_echo_current_value(true);
    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(&mock)).expect("build the adapter");
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(&mock, 1).await;
    wait_for_thing(&harness, "/zwave/node/2").await;

    for round in 0..200 {
        harness.drain_events();
        let before = mock.recorded_set_values().len();
        let (first, second) = tokio::join!(
            harness.request(
                "/zwave/node/2",
                schemas::switch(),
                json!({ "on": round % 2 == 0 })
            ),
            harness.request(
                "/zwave/node/2",
                schemas::switch(),
                json!({ "on": round % 2 != 0 })
            ),
        );
        first.expect("the first write is answered");
        second.expect("the second write is answered");
        let writes = mock.recorded_set_values();
        assert_eq!(writes.len(), before + 2);
        let node_now = writes.last().expect("a write").value.clone();
        // The node's report after its last write is published at some point; nothing older
        // may follow it.
        let mut states = Vec::new();
        loop {
            let fact = harness
                .next_fact_matching("/zwave/node/2", schemas::switch(), WAIT)
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "round {round}: the node's word {node_now} was never published: {states:?}"
                    )
                });
            states.push(fact.payload["on"].clone());
            if fact.payload["on"] == node_now {
                break;
            }
        }
        states.extend(queued_switch_states(&harness, "/zwave/node/2").await);
        assert_eq!(
            states.last(),
            Some(&node_now),
            "round {round}: the node is {node_now}, yet the switch was published as {states:?}"
        );
    }
}
