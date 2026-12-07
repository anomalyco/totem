//! End-to-end tests for the entity kinds beyond the original seven, and for light colour.
//!
//! Every test runs the real Adapter on `totem-adapter-sdk`'s `TestHarness` (a real
//! hardened `totem-core` EventBus and Supervisor) against the in-memory mock ESPHome node
//! speaking the native API framing over `tokio::io::duplex`, the same wire a `:6053` node
//! speaks.
//!
//! Covered: fan (`switch@1` + `fan@1`), lock (`lock@1`, Critical, never optimistic),
//! valve (`valve@1`, Critical, never optimistic), number (`number@1` clamped and snapped),
//! select (`select@1` validated), text sensor (`text_sensor@1`, read-only), siren
//! (`switch@1`) and an RGB plus colour temperature light (`color@1` and `color_temp@1`).

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use totem_adapter_esphome::mock::{
    MockEntitySpec, MockEsphomeNode, MockNodeConfig, RecordedCommand,
};
use totem_adapter_esphome::proto::{self, FanStateUpdate};
use totem_adapter_esphome::{
    build_esphome_adapter, node_info, DuplexEsphomeConnector, EsphomeConfig,
};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::{
    Adapter, BusAction, Event, EventKind, PrincipalId, PrincipalKind, SchemaName, SchemaPattern,
    SubscriberClass,
};
use totem_adapter_sdk::TestHarness;

const NODE_NAME: &str = "workshop-node";
const LIGHT_PATH: &str = "/esphome/light/desk-strip";
const FAN_PATH: &str = "/esphome/fan/ceiling-fan";
const LOCK_PATH: &str = "/esphome/lock/front-door";
const VALVE_PATH: &str = "/esphome/valve/main-water";
const NUMBER_PATH: &str = "/esphome/number/target-humidity";
const SELECT_PATH: &str = "/esphome/select/fan-mode";
const TEXT_PATH: &str = "/esphome/text_sensor/wifi-ssid";
const SIREN_PATH: &str = "/esphome/siren/yard-siren";

/// A deadline longer than the Adapter's own command window, so a silent node is answered
/// by the Adapter rather than by the bus timing the request out.
const LONG_DEADLINE_MS: u64 = 8_000;

fn config() -> EsphomeConfig {
    EsphomeConfig::default()
        .with_request_timeout(Duration::from_secs(2))
        .with_discovery_timeout(Duration::from_secs(3))
        .with_keepalive_interval(Duration::from_millis(100))
        .with_backoff(Duration::from_millis(20), Duration::from_millis(100))
}

fn node_config() -> MockNodeConfig {
    MockNodeConfig::new(NODE_NAME)
        .with_entity(MockEntitySpec::rgb_light(1, "desk-strip", "Desk Strip"))
        .with_entity(MockEntitySpec::fan(2, "ceiling-fan", "Ceiling Fan", 4))
        .with_entity(MockEntitySpec::lock(3, "front-door", "Front Door"))
        .with_entity(MockEntitySpec::valve(4, "main-water", "Main Water"))
        .with_entity(MockEntitySpec::number(
            5,
            "target-humidity",
            "Target Humidity",
            [10.0, 90.0, 5.0],
            "%",
        ))
        .with_entity(MockEntitySpec::select(
            6,
            "fan-mode",
            "Fan Mode",
            &["low", "medium", "high"],
        ))
        .with_entity(MockEntitySpec::text_sensor(7, "wifi-ssid", "WiFi SSID"))
        .with_entity(MockEntitySpec::siren(8, "yard-siren", "Yard Siren"))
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

fn f64_of(event: &Event, key: &str) -> f64 {
    event.payload[key]
        .as_f64()
        .unwrap_or_else(|| panic!("missing numeric '{key}' in {:?}", event.payload))
}

fn last_command<T>(node: &MockEsphomeNode, pick: impl Fn(&RecordedCommand) -> Option<T>) -> T {
    node.commands()
        .iter()
        .rev()
        .find_map(pick)
        .expect("the command reached the mock node")
}

async fn fact(harness: &TestHarness, path: &str, schema: SchemaName) -> Event {
    harness
        .next_fact_matching(path, schema.clone(), Duration::from_secs(3))
        .await
        .unwrap_or_else(|_| panic!("no {schema} fact for {path}"))
}

async fn no_fact(harness: &TestHarness, path: &str, schema: SchemaName) -> bool {
    harness
        .next_fact_matching(path, schema, Duration::from_millis(300))
        .await
        .is_err()
}

/// Critical schemas downgrade path-glob grants to Ask for newly mounted Things, so the
/// Adapter's own Emit/Receive and root's Request/Receive are pinned on the exact Thing.
fn pin_critical(harness: &TestHarness, adapter: &PrincipalId, path: &str, schema: SchemaName) {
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
                path,
                SchemaPattern::Exact(schema.clone()),
            )
            .expect("pin Critical grant");
    }
}

async fn start(node_cfg: MockNodeConfig) -> (TestHarness, MockEsphomeNode, PrincipalId) {
    let harness = TestHarness::new();
    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(server_rx, node_cfg);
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
    assert!(
        wait_for(|| node.subscribe_count() >= 1).await,
        "adapter never subscribed to state pushes"
    );
    let adapter = app.manifest().principal.clone();
    pin_critical(&harness, &adapter, LOCK_PATH, schemas::lock());
    pin_critical(&harness, &adapter, VALVE_PATH, schemas::valve());
    (harness, node, adapter)
}

fn is_error(event: &Event) -> bool {
    event.schema.as_str() == "adapter.error@1"
}

#[tokio::test]
async fn rgb_and_color_temperature_light_end_to_end() {
    let (harness, node, _) = start(node_config()).await;

    // An RGB push becomes color@1 (hue, saturation and bytes) beside switch and brightness,
    // and the stale colour temperature a light keeps reporting in RGB mode is not published.
    assert!(node.push_rgb_light(1, true, 0.8, [1.0, 0.5, 0.0]));
    let on = fact(&harness, LIGHT_PATH, schemas::switch()).await;
    assert_eq!(on.payload["on"], true);
    let level = fact(&harness, LIGHT_PATH, schemas::brightness()).await;
    assert!((f64_of(&level, "level") - 0.8).abs() < 1e-6);
    let color = fact(&harness, LIGHT_PATH, schemas::color()).await;
    assert!(
        (f64_of(&color, "hue") - 30.0).abs() < 0.2,
        "{:?}",
        color.payload
    );
    assert!((f64_of(&color, "saturation") - 1.0).abs() < 1e-6);
    assert_eq!(color.payload["r"], 255);
    assert_eq!(color.payload["g"], 128);
    assert_eq!(color.payload["b"], 0);
    assert!(
        no_fact(&harness, LIGHT_PATH, schemas::color_temp()).await,
        "a light in RGB mode must not publish its stale colour temperature"
    );

    // hue + saturation -> normalized RGB at full value.
    let response = harness
        .request(
            LIGHT_PATH,
            schemas::color(),
            json!({ "hue": 240.0, "saturation": 0.5 }),
        )
        .await
        .expect("color request");
    assert!(!is_error(&response), "{}", response.payload);
    assert!((f64_of(&response, "hue") - 240.0).abs() < 0.2);
    assert!((f64_of(&response, "saturation") - 0.5).abs() < 1e-3);
    let command = last_command(&node, |c| match c {
        RecordedCommand::Light(c) => Some(*c),
        _ => None,
    });
    assert_eq!(command.key, 1);
    assert_eq!(command.rgb, Some([0.5, 0.5, 1.0]));
    assert_eq!(command.color_temperature_mireds, None);
    let color = fact(&harness, LIGHT_PATH, schemas::color()).await;
    assert!((f64_of(&color, "hue") - 240.0).abs() < 0.2);

    // Saturation alone keeps the last reported hue.
    let response = harness
        .request(LIGHT_PATH, schemas::color(), json!({ "saturation": 1.0 }))
        .await
        .expect("saturation request");
    assert!(!is_error(&response), "{}", response.payload);
    let command = last_command(&node, |c| match c {
        RecordedCommand::Light(c) => Some(*c),
        _ => None,
    });
    assert_eq!(command.rgb, Some([0.0, 0.0, 1.0]));

    // r, g, b are accepted too, and an out-of-range channel is refused before the wire.
    let response = harness
        .request(
            LIGHT_PATH,
            schemas::color(),
            json!({ "r": 0, "g": 255, "b": 0 }),
        )
        .await
        .expect("rgb request");
    assert!((f64_of(&response, "hue") - 120.0).abs() < 0.2);
    let before = node.command_count();
    let refused = harness
        .request(LIGHT_PATH, schemas::color(), json!({ "hue": 400.0 }))
        .await
        .expect("answered");
    assert!(is_error(&refused));
    assert_eq!(
        node.command_count(),
        before,
        "an invalid colour never reaches the node"
    );

    // Kelvin -> mireds, clamped into the light's advertised 153..=500 mired range.
    harness.drain_events();
    let response = harness
        .request(LIGHT_PATH, schemas::color_temp(), json!({ "kelvin": 1800 }))
        .await
        .expect("color temperature request");
    assert!(!is_error(&response), "{}", response.payload);
    assert_eq!(response.payload["mireds"], 500);
    assert_eq!(response.payload["kelvin"], 2000);
    let command = last_command(&node, |c| match c {
        RecordedCommand::Light(c) => Some(*c),
        _ => None,
    });
    assert_eq!(command.color_temperature_mireds, Some(500.0));
    let ct = fact(&harness, LIGHT_PATH, schemas::color_temp()).await;
    assert_eq!(ct.payload["kelvin"], 2000);

    harness.shutdown();
}

#[tokio::test]
async fn fan_number_select_text_sensor_and_siren_end_to_end() {
    let (harness, node, _) = start(node_config()).await;

    // ---- fan: switch@1 + fan@1 ------------------------------------------------
    assert!(node.push_fan(FanStateUpdate {
        key: 2,
        state: true,
        oscillating: true,
        direction: proto::fan_direction::REVERSE,
        speed_level: 2,
    }));
    let on = fact(&harness, FAN_PATH, schemas::switch()).await;
    assert_eq!(on.payload["on"], true);
    let fan = fact(&harness, FAN_PATH, schemas::fan()).await;
    assert_eq!(fan.payload["on"], true);
    assert_eq!(f64_of(&fan, "speed"), 50.0);
    assert_eq!(fan.payload["oscillating"], true);
    assert_eq!(fan.payload["direction"], "reverse");

    let response = harness
        .request(
            FAN_PATH,
            schemas::fan(),
            json!({ "speed": 75.0, "direction": "forward" }),
        )
        .await
        .expect("fan request");
    assert!(!is_error(&response), "{}", response.payload);
    assert_eq!(f64_of(&response, "speed"), 75.0);
    let command = last_command(&node, |c| match c {
        RecordedCommand::Fan(c) => Some(*c),
        _ => None,
    });
    assert_eq!(command.key, 2);
    assert_eq!(command.state, Some(true));
    assert_eq!(command.speed_level, Some(3));
    assert_eq!(command.direction, Some(proto::fan_direction::FORWARD));

    let response = harness
        .request(FAN_PATH, schemas::switch(), json!({ "on": false }))
        .await
        .expect("fan switch request");
    assert_eq!(response.payload, json!({ "on": false }));
    let command = last_command(&node, |c| match c {
        RecordedCommand::Fan(c) => Some(*c),
        _ => None,
    });
    assert_eq!(command.state, Some(false));
    assert_eq!(command.speed_level, None);

    let before = node.command_count();
    let refused = harness
        .request(FAN_PATH, schemas::fan(), json!({ "speed": 150.0 }))
        .await
        .expect("answered");
    assert!(is_error(&refused));
    assert_eq!(node.command_count(), before);

    // ---- number: clamped and snapped ------------------------------------------
    let number = totem_adapter_esphome::number();
    assert!(node.push_number(5, 45.0));
    let value = fact(&harness, NUMBER_PATH, number.clone()).await;
    assert_eq!(f64_of(&value, "value"), 45.0);
    assert_eq!(f64_of(&value, "min"), 10.0);
    assert_eq!(f64_of(&value, "max"), 90.0);
    assert_eq!(f64_of(&value, "step"), 5.0);
    assert_eq!(value.payload["unit"], "%");

    let response = harness
        .request(NUMBER_PATH, number.clone(), json!({ "value": 47.0 }))
        .await
        .expect("number request");
    assert!(!is_error(&response), "{}", response.payload);
    assert_eq!(f64_of(&response, "value"), 45.0);
    let command = last_command(&node, |c| match c {
        RecordedCommand::Number(c) => Some(*c),
        _ => None,
    });
    assert_eq!((command.key, command.state), (5, 45.0));

    let response = harness
        .request(NUMBER_PATH, number.clone(), json!({ "value": 1000.0 }))
        .await
        .expect("number request above max");
    assert_eq!(f64_of(&response, "value"), 90.0);
    let command = last_command(&node, |c| match c {
        RecordedCommand::Number(c) => Some(*c),
        _ => None,
    });
    assert_eq!(command.state, 90.0);

    // ---- select: only advertised options ---------------------------------------
    let select = totem_adapter_esphome::select();
    assert!(node.push_select(6, "low"));
    let chosen = fact(&harness, SELECT_PATH, select.clone()).await;
    assert_eq!(chosen.payload["option"], "low");
    assert_eq!(chosen.payload["options"], json!(["low", "medium", "high"]));

    let response = harness
        .request(SELECT_PATH, select.clone(), json!({ "option": "high" }))
        .await
        .expect("select request");
    assert!(!is_error(&response), "{}", response.payload);
    assert_eq!(response.payload["option"], "high");
    let command = last_command(&node, |c| match c {
        RecordedCommand::Select(c) => Some(c.clone()),
        _ => None,
    });
    assert_eq!((command.key, command.state.as_str()), (6, "high"));

    let before = node.command_count();
    let refused = harness
        .request(SELECT_PATH, select.clone(), json!({ "option": "turbo" }))
        .await
        .expect("answered");
    assert!(is_error(&refused), "{}", refused.payload);
    assert_eq!(
        node.command_count(),
        before,
        "an unknown option never reaches the node"
    );

    // ---- text sensor: read-only ------------------------------------------------
    let text = totem_adapter_esphome::text_sensor();
    assert!(node.push_text_sensor(7, "home-net"));
    let reading = fact(&harness, TEXT_PATH, text.clone()).await;
    assert_eq!(reading.payload["text"], "home-net");
    let before = node.command_count();
    let write = harness
        .request(TEXT_PATH, text.clone(), json!({ "text": "evil" }))
        .await;
    assert!(
        !matches!(write, Ok(ref ev) if matches!(ev.kind, EventKind::Response { .. }) && !is_error(ev)),
        "a text sensor must not accept writes: {write:?}"
    );
    assert_eq!(node.command_count(), before);

    // ---- siren: switch@1 ---------------------------------------------------------
    assert!(node.push_siren(8, true));
    let sounding = fact(&harness, SIREN_PATH, schemas::switch()).await;
    assert_eq!(sounding.payload["on"], true);
    let response = harness
        .request(SIREN_PATH, schemas::switch(), json!({ "on": false }))
        .await
        .expect("siren request");
    assert_eq!(response.payload, json!({ "on": false }));
    let command = last_command(&node, |c| match c {
        RecordedCommand::Siren(c) => Some(c.clone()),
        _ => None,
    });
    assert_eq!((command.key, command.state), (8, Some(false)));

    harness.shutdown();
}

#[tokio::test]
async fn critical_lock_and_valve_are_answered_by_the_device_end_to_end() {
    let (harness, node, _) = start(node_config()).await;

    // ---- lock ------------------------------------------------------------------
    assert!(node.push_lock(3, proto::lock_state::LOCKED));
    let locked = fact(&harness, LOCK_PATH, schemas::lock()).await;
    assert_eq!(locked.payload, json!({ "locked": true, "state": "locked" }));

    let response = harness
        .request_as(
            &PrincipalId::root(),
            LOCK_PATH,
            schemas::lock(),
            json!({ "locked": false }),
            LONG_DEADLINE_MS,
        )
        .await
        .expect("unlock request");
    assert!(!is_error(&response), "{}", response.payload);
    assert_eq!(
        response.payload,
        json!({ "locked": false, "state": "unlocked" })
    );
    let command = last_command(&node, |c| match c {
        RecordedCommand::Lock(c) => Some(c.clone()),
        _ => None,
    });
    assert_eq!(command.key, 3);
    assert_eq!(command.command, proto::lock_command::UNLOCK);
    assert_eq!(command.code, None);
    // Only the device's own words were published: moving, then where it ended.
    let moving = fact(&harness, LOCK_PATH, schemas::lock()).await;
    assert_eq!(
        moving.payload,
        json!({ "locked": false, "state": "unlocking" })
    );
    let settled = fact(&harness, LOCK_PATH, schemas::lock()).await;
    assert_eq!(
        settled.payload,
        json!({ "locked": false, "state": "unlocked" })
    );
    assert!(no_fact(&harness, LOCK_PATH, schemas::lock()).await);

    let response = harness
        .request_as(
            &PrincipalId::root(),
            LOCK_PATH,
            schemas::lock(),
            json!({ "locked": true }),
            LONG_DEADLINE_MS,
        )
        .await
        .expect("lock request");
    assert_eq!(
        response.payload,
        json!({ "locked": true, "state": "locked" })
    );
    let command = last_command(&node, |c| match c {
        RecordedCommand::Lock(c) => Some(c.clone()),
        _ => None,
    });
    assert_eq!(command.command, proto::lock_command::LOCK);

    // A lock Thing accepts lock@1 only.
    let before = node.command_count();
    let wrong = harness
        .request(LOCK_PATH, schemas::switch(), json!({ "on": false }))
        .await;
    assert!(
        !matches!(wrong, Ok(ref ev) if matches!(ev.kind, EventKind::Response { .. }) && !is_error(ev)),
        "a lock must not accept switch@1: {wrong:?}"
    );
    assert_eq!(node.command_count(), before);

    // A key-only LockStateResponse is LOCK_STATE_NONE: nothing is claimed.
    harness.drain_events();
    assert!(node.push_frame(proto::msg::LOCK_STATE_RESPONSE, vec![0x0d, 3, 0, 0, 0]));
    assert!(no_fact(&harness, LOCK_PATH, schemas::lock()).await);

    // ---- valve -----------------------------------------------------------------
    assert!(node.push_frame(proto::msg::VALVE_STATE_RESPONSE, vec![0x0d, 4, 0, 0, 0]));
    let closed = fact(&harness, VALVE_PATH, schemas::valve()).await;
    assert_eq!(closed.payload["state"], "closed");
    assert_eq!(closed.payload["active"], false);
    assert_eq!(f64_of(&closed, "position"), 0.0);

    let response = harness
        .request_as(
            &PrincipalId::root(),
            VALVE_PATH,
            schemas::valve(),
            json!({ "active": true }),
            LONG_DEADLINE_MS,
        )
        .await
        .expect("valve open request");
    assert!(!is_error(&response), "{}", response.payload);
    assert_eq!(response.payload["state"], "open");
    assert_eq!(response.payload["active"], true);
    assert_eq!(f64_of(&response, "position"), 1.0);
    let command = last_command(&node, |c| match c {
        RecordedCommand::Valve(c) => Some(*c),
        _ => None,
    });
    assert_eq!(
        (command.key, command.position, command.stop),
        (4, Some(1.0), false)
    );
    let opening = fact(&harness, VALVE_PATH, schemas::valve()).await;
    assert_eq!(opening.payload["state"], "opening");
    let open = fact(&harness, VALVE_PATH, schemas::valve()).await;
    assert_eq!(open.payload["state"], "open");

    let response = harness
        .request_as(
            &PrincipalId::root(),
            VALVE_PATH,
            schemas::valve(),
            json!({ "action": "close" }),
            LONG_DEADLINE_MS,
        )
        .await
        .expect("valve close request");
    assert_eq!(response.payload["state"], "closed");
    let command = last_command(&node, |c| match c {
        RecordedCommand::Valve(c) => Some(*c),
        _ => None,
    });
    assert_eq!(command.position, Some(0.0));

    let before = node.command_count();
    let refused = harness
        .request(VALVE_PATH, schemas::valve(), json!({ "position": 1.5 }))
        .await
        .expect("answered");
    assert!(is_error(&refused));
    assert_eq!(node.command_count(), before);

    harness.shutdown();
}

/// With a silent node, a lock or valve request fails and nothing is published on the
/// device's behalf: the requested state is never shown as if the device had reached it.
#[tokio::test]
async fn critical_commands_are_never_optimistic_when_the_node_is_silent() {
    let (harness, node, _) = start(node_config().with_auto_ack_commands(false)).await;
    harness.drain_events();

    for (path, schema, payload) in [
        (LOCK_PATH, schemas::lock(), json!({ "locked": true })),
        (VALVE_PATH, schemas::valve(), json!({ "on": true })),
    ] {
        let before = node.command_count();
        let response = harness
            .request_as(
                &PrincipalId::root(),
                path,
                schema.clone(),
                payload,
                LONG_DEADLINE_MS,
            )
            .await
            .expect("the request is answered");
        assert!(
            is_error(&response),
            "a silent {path} must not be answered as done: {}",
            response.payload
        );
        assert_eq!(
            response.payload["code"], "device_unconfirmed",
            "{}",
            response.payload
        );
        assert!(
            wait_for(|| node.command_count() > before).await,
            "the command reached the node"
        );
        assert!(
            no_fact(&harness, path, schema).await,
            "nothing may be published for {path} on the device's behalf"
        );
    }

    harness.shutdown();
}

/// A lock that jams answers the request with an error at once, and only the device's
/// words (moving, then jammed) are published; it is never shown as locked.
#[tokio::test]
async fn a_jammed_lock_fails_the_request_and_is_never_shown_locked() {
    let (harness, node, _) = start(node_config().with_refused_commands(true)).await;
    harness.drain_events();

    let response = harness
        .request_as(
            &PrincipalId::root(),
            LOCK_PATH,
            schemas::lock(),
            json!({ "locked": true }),
            LONG_DEADLINE_MS,
        )
        .await
        .expect("the request is answered");
    assert!(is_error(&response), "{}", response.payload);
    assert_eq!(
        response.payload["code"], "device_refused",
        "{}",
        response.payload
    );
    assert!(
        response.payload.to_string().contains("jammed"),
        "the person is told the lock jammed: {}",
        response.payload
    );
    assert!(wait_for(|| node.command_count() >= 1).await);

    let mut states: Vec<Value> = Vec::new();
    while let Ok(event) = harness
        .next_fact_matching(LOCK_PATH, schemas::lock(), Duration::from_millis(300))
        .await
    {
        states.push(event.payload.clone());
    }
    assert_eq!(
        states,
        vec![
            json!({ "locked": false, "state": "locking" }),
            json!({ "locked": false, "state": "jammed" }),
        ]
    );

    harness.shutdown();
}

/// A person granted lock@1 by path glob is asked for approval before the lock moves, as
/// for every Critical schema; approval sends the command and the device answers.
#[tokio::test]
async fn critical_lock_requires_approval_for_a_glob_grant() {
    let harness = TestHarness::new();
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
            SchemaPattern::Exact(schemas::lock()),
        )
        .expect("human lock request grant");

    let (connector, server_rx) = DuplexEsphomeConnector::plaintext(64 * 1024);
    let node = MockEsphomeNode::start(server_rx, node_config());
    let app = build_esphome_adapter(config(), connector).expect("adapter builds");
    harness
        .mount_app(Arc::clone(&app))
        .await
        .expect("adapter mounts");
    harness
        .next_fact_matching("/esphome/node", node_info(), Duration::from_secs(4))
        .await
        .expect("node info fact");
    assert!(wait_for(|| node.subscribe_count() >= 1).await);
    let adapter = app.manifest().principal.clone();
    for (principal, action) in [
        (&adapter, BusAction::Emit),
        (&adapter, BusAction::Receive),
        (&human, BusAction::Receive),
        (&PrincipalId::root(), BusAction::Receive),
    ] {
        harness
            .pin_path(
                principal,
                action,
                LOCK_PATH,
                SchemaPattern::Exact(schemas::lock()),
            )
            .expect("pin Critical lock grant");
    }

    let ask = harness
        .assert_ask_required(
            &human,
            LOCK_PATH,
            schemas::lock(),
            json!({ "locked": false }),
        )
        .await;
    assert_eq!(node.command_count(), 0, "nothing moves before approval");
    let response = ask.approve().await.expect("approved lock request");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(
        response.payload,
        json!({ "locked": false, "state": "unlocked" })
    );
    assert_eq!(node.command_count(), 1);

    harness.shutdown();
}
