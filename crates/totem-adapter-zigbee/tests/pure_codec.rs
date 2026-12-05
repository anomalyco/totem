//! Pure-codec tests: bridge documents and coordinator bytes in, deltas and publish frames out.
//!
//! Nothing here starts a runtime, opens a transport or touches the bus — every assertion is
//! about a function from values to values, which is what makes the adapter replayable.

use serde_json::{json, Value};
use totem_adapter_sdk::pure::{AlgebraError, SchemaTag, StreamAdapter, ThingDelta, ThingKey};
use totem_adapter_zigbee::{
    attribute_field, classify, classify_topic, decode_cluster_frame, parse_capability_key,
    reports_to_fields, slugify, IasZoneKind, InboundTopic, ZclValue, ZigbeeCapability, ZigbeeCodec,
    ZigbeeCommand, ZigbeeDeviceClass, ZigbeeFrame, ZigbeeState, MAX_DEVICES,
    MAX_EXPOSES_PER_DEVICE, MAX_PAYLOAD_BYTES,
};

fn codec() -> ZigbeeCodec {
    ZigbeeCodec::new("zigbee2mqtt")
}

fn frame(topic: &str, payload: &str) -> ZigbeeFrame {
    ZigbeeFrame {
        topic: topic.to_string(),
        payload: payload.as_bytes().to_vec(),
        retained: false,
    }
}

fn key(raw: &str) -> ThingKey {
    ThingKey::new(raw).expect("valid test key")
}

fn command(schema: &str, payload: Value) -> ZigbeeCommand {
    ZigbeeCommand {
        schema: SchemaTag::new(schema).expect("valid test tag"),
        payload,
    }
}

fn upsert<'a>(deltas: &'a [ThingDelta], raw_key: &str) -> Option<&'a Value> {
    deltas.iter().find_map(|delta| match delta {
        ThingDelta::Upsert { key, state, .. } if key.as_str() == raw_key => Some(state),
        _ => None,
    })
}

fn schemas_of(deltas: &[ThingDelta], raw_key: &str) -> Option<Vec<String>> {
    deltas.iter().find_map(|delta| match delta {
        ThingDelta::Upsert { key, schemas, .. } if key.as_str() == raw_key => {
            Some(schemas.iter().map(|tag| tag.as_str().to_string()).collect())
        }
        _ => None,
    })
}

fn discovered(payload: &str) -> ZigbeeState {
    codec()
        .decode_frame(
            &ZigbeeState::default(),
            frame("zigbee2mqtt/bridge/devices", payload),
        )
        .expect("inventory decodes")
        .0
}

/// One inventory entry per standard device class.
const FULL_INVENTORY: &str = r#"[
    { "friendly_name": "lamp", "definition": { "exposes": [
        { "type": "light", "name": "light", "property": "light", "features": [
            { "type": "switch", "name": "state", "property": "state", "access": 7 },
            { "type": "numeric", "name": "brightness", "property": "brightness", "access": 7 },
            { "type": "numeric", "name": "color_temp", "property": "color_temp", "access": 7 },
            { "type": "composite", "name": "color", "property": "color", "access": 7 }
        ] }
    ] } },
    { "friendly_name": "plug", "definition": { "exposes": [
        { "type": "switch", "name": "state", "property": "state", "access": 7 },
        { "type": "numeric", "name": "power", "property": "power", "access": 1 },
        { "type": "numeric", "name": "energy", "property": "energy", "access": 1 }
    ] } },
    { "friendly_name": "relay", "definition": { "exposes": [
        { "type": "switch", "name": "state", "property": "state", "access": 7 }
    ] } },
    { "friendly_name": "lock", "definition": { "exposes": [
        { "type": "lock", "name": "state", "property": "state", "access": 3 }
    ] } },
    { "friendly_name": "blind", "definition": { "exposes": [
        { "type": "cover", "name": "cover", "property": "cover", "features": [
            { "type": "numeric", "name": "position", "property": "position", "access": 7 },
            { "type": "numeric", "name": "tilt", "property": "tilt", "access": 7 }
        ] }
    ] } },
    { "friendly_name": "thermostat", "definition": { "exposes": [
        { "type": "climate", "name": "climate", "property": "climate", "features": [
            { "type": "numeric", "name": "local_temperature", "property": "local_temperature", "access": 1 },
            { "type": "numeric", "name": "current_heating_setpoint", "property": "current_heating_setpoint", "access": 7 },
            { "type": "enum", "name": "system_mode", "property": "system_mode", "access": 7 }
        ] }
    ] } },
    { "friendly_name": "door", "definition": { "exposes": [
        { "type": "binary", "name": "contact", "property": "contact", "access": 1 },
        { "type": "numeric", "name": "battery", "property": "battery", "access": 1 }
    ] } },
    { "friendly_name": "motion", "definition": { "exposes": [
        { "type": "binary", "name": "occupancy", "property": "occupancy", "access": 1 },
        { "type": "binary", "name": "motion", "property": "motion", "access": 1 }
    ] } },
    { "friendly_name": "climate-sensor", "definition": { "exposes": [
        { "type": "numeric", "name": "temperature", "property": "temperature", "access": 1 },
        { "type": "numeric", "name": "humidity", "property": "humidity", "access": 1 },
        { "type": "numeric", "name": "illuminance_lux", "property": "illuminance_lux", "access": 1 }
    ] } },
    { "friendly_name": "leak", "definition": { "exposes": [
        { "type": "binary", "name": "water_leak", "property": "water_leak", "access": 1 }
    ] } },
    { "friendly_name": "smoke", "definition": { "exposes": [
        { "type": "binary", "name": "smoke", "property": "smoke", "access": 1 }
    ] } },
    { "friendly_name": "co", "definition": { "exposes": [
        { "type": "binary", "name": "carbon_monoxide", "property": "carbon_monoxide", "access": 1 }
    ] } },
    { "friendly_name": "remote", "definition": { "exposes": [
        { "type": "enum", "name": "action", "property": "action", "access": 1 }
    ] } }
]"#;

#[test]
fn every_standard_device_class_is_discovered_and_classified() {
    let state = discovered(FULL_INVENTORY);
    let class = |slug: &str| {
        state
            .device_by_slug(slug)
            .unwrap_or_else(|| panic!("{slug} is discovered"))
            .class()
    };
    assert_eq!(class("lamp"), ZigbeeDeviceClass::Light);
    assert_eq!(class("plug"), ZigbeeDeviceClass::Plug);
    assert_eq!(class("relay"), ZigbeeDeviceClass::Switch);
    assert_eq!(class("lock"), ZigbeeDeviceClass::Lock);
    assert_eq!(class("blind"), ZigbeeDeviceClass::Cover);
    assert_eq!(class("thermostat"), ZigbeeDeviceClass::Thermostat);
    assert_eq!(class("door"), ZigbeeDeviceClass::Sensor);
    assert_eq!(class("motion"), ZigbeeDeviceClass::Sensor);
    assert_eq!(class("climate-sensor"), ZigbeeDeviceClass::Sensor);
    assert_eq!(class("leak"), ZigbeeDeviceClass::Sensor);
    assert_eq!(class("smoke"), ZigbeeDeviceClass::Sensor);
    assert_eq!(class("co"), ZigbeeDeviceClass::Sensor);
    assert_eq!(class("remote"), ZigbeeDeviceClass::Button);
    assert_eq!(state.device_count(), 13);
}

#[test]
fn every_capability_projects_its_own_schema_on_its_own_key() {
    let state = discovered(FULL_INVENTORY);

    let cases: [(&str, &str, &str); 16] = [
        (
            "lamp",
            r#"{"state":"ON","brightness":254,"color_temp":250,"color":{"hue":10.0,"saturation":90.0}}"#,
            "lamp/switch",
        ),
        (
            "plug",
            r#"{"state":"ON","power":40.0,"energy":2.5}"#,
            "plug/outlet",
        ),
        ("relay", r#"{"state":"OFF"}"#, "relay/switch"),
        ("lock", r#"{"state":"LOCK"}"#, "lock/lock"),
        ("blind", r#"{"position":100,"tilt":50}"#, "blind/cover"),
        (
            "thermostat",
            r#"{"local_temperature":20.0,"current_heating_setpoint":22.0,"system_mode":"heat"}"#,
            "thermostat/thermostat",
        ),
        ("door", r#"{"contact":false,"battery":55}"#, "door/contact"),
        (
            "motion",
            r#"{"occupancy":true,"motion":true}"#,
            "motion/motion",
        ),
        (
            "climate-sensor",
            r#"{"temperature":18.5,"humidity":55.0,"illuminance_lux":120}"#,
            "climate-sensor/temperature",
        ),
        ("leak", r#"{"water_leak":true}"#, "leak/leak"),
        ("smoke", r#"{"smoke":true}"#, "smoke/smoke"),
        ("co", r#"{"carbon_monoxide":true}"#, "co/co"),
        ("door", r#"{"contact":false,"battery":55}"#, "door/battery"),
        (
            "motion",
            r#"{"occupancy":true,"motion":true}"#,
            "motion/occupancy",
        ),
        (
            "climate-sensor",
            r#"{"temperature":18.5,"humidity":55.0,"illuminance_lux":120}"#,
            "climate-sensor/illuminance",
        ),
        ("blind", r#"{"position":100,"tilt":50}"#, "blind/blind"),
    ];

    for (device, payload, expected_key) in cases {
        let (_, deltas) = codec()
            .decode_frame(&state, frame(&format!("zigbee2mqtt/{device}"), payload))
            .expect("state decodes");
        assert!(
            upsert(&deltas, expected_key).is_some(),
            "{expected_key} must be upserted from {payload}"
        );
        let tags = schemas_of(&deltas, expected_key).expect("schemas");
        assert_eq!(tags.len(), 1, "{expected_key} advertises one schema");
    }
}

#[test]
fn the_payload_shapes_match_the_workspace_conventions() {
    let state = discovered(FULL_INVENTORY);
    let (_, deltas) = codec()
        .decode_frame(
            &state,
            frame(
                "zigbee2mqtt/lamp",
                r#"{"state":"ON","brightness":127,"color_temp":370,"color":{"hue":120.0,"saturation":50.0}}"#,
            ),
        )
        .expect("state decodes");

    assert_eq!(upsert(&deltas, "lamp/switch"), Some(&json!({ "on": true })));
    assert_eq!(
        upsert(&deltas, "lamp/brightness"),
        Some(&json!({ "level": 0.5 }))
    );
    assert_eq!(
        upsert(&deltas, "lamp/color-temp"),
        Some(&json!({ "kelvin": 2703, "mireds": 370 }))
    );
    assert_eq!(
        upsert(&deltas, "lamp/color"),
        Some(&json!({ "hue": 120.0, "saturation": 0.5 }))
    );
    assert_eq!(
        upsert(&deltas, "lamp/availability"),
        Some(&json!({ "status": "up" }))
    );
}

#[test]
fn cover_and_blind_positions_are_normalized_with_zero_closed() {
    let state = discovered(FULL_INVENTORY);
    let (_, deltas) = codec()
        .decode_frame(
            &state,
            frame("zigbee2mqtt/blind", r#"{"position":40,"tilt":100}"#),
        )
        .expect("state decodes");
    assert_eq!(
        upsert(&deltas, "blind/cover"),
        Some(&json!({ "position": 0.4, "tilt": 1.0 }))
    );
    assert_eq!(
        upsert(&deltas, "blind/blind"),
        Some(&json!({ "position": 0.4, "tilt": 1.0 }))
    );
}

#[test]
fn a_stateless_button_emits_an_event_and_never_state() {
    let state = discovered(FULL_INVENTORY);
    for (action, shared) in [
        ("single", json!({ "action": "press" })),
        ("double", json!({ "action": "double_press" })),
        ("hold", json!({ "action": "hold_press" })),
        ("release", json!({ "action": "hold_release" })),
        ("2_single", json!({ "action": "press", "button": 2 })),
        ("button_3_double", json!({ "action": "double_press", "button": 3 })),
        ("brightness_up", json!({ "action": "brightness_up" })),
    ] {
        let (_, deltas) = codec()
            .decode_frame(
                &state,
                frame("zigbee2mqtt/remote", &format!(r#"{{"action":"{action}"}}"#)),
            )
            .expect("state decodes");
        let event = deltas.iter().find_map(|delta| match delta {
            ThingDelta::Emit {
                key,
                schema,
                payload,
            } => Some((key, schema, payload)),
            _ => None,
        });
        let (event_key, schema, payload) = event.expect("a press is an event");
        assert_eq!(event_key.as_str(), "remote/button");
        assert_eq!(schema.as_str(), "button@1");
        assert_eq!(payload, &shared, "{action}");
        assert!(upsert(&deltas, "remote/button").is_none());
    }
}

#[test]
fn commands_round_trip_through_the_stream_adapter_trait() {
    let state = discovered(FULL_INVENTORY);
    let (state, _) = codec()
        .decode_frame(&state, frame("zigbee2mqtt/lamp", r#"{"state":"ON"}"#))
        .expect("state decodes");

    // The trait is the shape a host interpreter would drive; it must agree with the inherent
    // methods.
    let published = StreamAdapter::encode_command(
        &codec(),
        &state,
        &key("lamp/switch"),
        command("switch@1", json!({ "on": true })),
    )
    .expect("command encodes");
    assert_eq!(published.topic, "zigbee2mqtt/lamp/set");
    assert_eq!(
        serde_json::from_slice::<Value>(&published.payload).expect("json"),
        json!({ "state": "ON" })
    );

    let (next, deltas) = StreamAdapter::decode_frame(
        &codec(),
        &state,
        frame("zigbee2mqtt/lamp", r#"{"state":"OFF"}"#),
    )
    .expect("state decodes");
    assert_eq!(
        upsert(&deltas, "lamp/switch"),
        Some(&json!({ "on": false }))
    );
    assert_eq!(next.device_count(), state.device_count());
}

#[test]
fn a_colour_command_turns_the_shared_saturation_into_the_bridge_percent() {
    let state = discovered(FULL_INVENTORY);
    let published = StreamAdapter::encode_command(
        &codec(),
        &state,
        &key("lamp/color"),
        command("color@1", json!({ "hue": 200.0, "saturation": 0.8 })),
    )
    .expect("command encodes");
    assert_eq!(
        serde_json::from_slice::<Value>(&published.payload).expect("json"),
        json!({ "color": { "hue": 200.0, "saturation": 80.0 } })
    );
    assert!(
        StreamAdapter::encode_command(
            &codec(),
            &state,
            &key("lamp/color"),
            command("color@1", json!({ "hue": 200.0, "saturation": 80.0 })),
        )
        .is_err(),
        "a percent is refused, never sent as a fraction of one"
    );
}

#[test]
fn a_blind_moves_to_a_target_position() {
    let state = discovered(FULL_INVENTORY);
    let published = StreamAdapter::encode_command(
        &codec(),
        &state,
        &key("blind/blind"),
        command("blind@1", json!({ "target_position": 0.25 })),
    )
    .expect("command encodes");
    assert_eq!(
        serde_json::from_slice::<Value>(&published.payload).expect("json"),
        json!({ "position": 25 })
    );
}

#[test]
fn a_cover_command_publishes_a_position_or_a_verb_but_never_both() {
    let state = discovered(FULL_INVENTORY);
    let (state, _) = codec()
        .decode_frame(&state, frame("zigbee2mqtt/blind", r#"{"position":50}"#))
        .expect("state decodes");

    let published = codec()
        .encode_command(
            &state,
            &key("blind/cover"),
            command("cover@1", json!({ "position": 1.0 })),
        )
        .expect("command encodes");
    assert_eq!(
        serde_json::from_slice::<Value>(&published.payload).expect("json"),
        json!({ "position": 100 })
    );

    let published = codec()
        .encode_command(
            &state,
            &key("blind/cover"),
            command("cover@1", json!({ "action": "stop" })),
        )
        .expect("command encodes");
    assert_eq!(
        serde_json::from_slice::<Value>(&published.payload).expect("json"),
        json!({ "state": "STOP" })
    );

    let err = codec()
        .encode_command(
            &state,
            &key("blind/cover"),
            command("cover@1", json!({ "action": "open", "tilt": 0.5 })),
        )
        .expect_err("an action with a tilt must be refused");
    assert!(matches!(err, AlgebraError::UnsupportedCommand { .. }));
}

#[test]
fn a_lock_command_encodes_only_for_a_declared_lock_capability() {
    let state = discovered(FULL_INVENTORY);
    // A device that declares no lock never owns a lock key.
    assert!(matches!(
        codec().encode_command(
            &state,
            &key("lamp/lock"),
            command("lock@1", json!({ "locked": true }))
        ),
        Err(AlgebraError::UnknownThing { .. })
    ));

    // Discovery alone publishes no lock state, so the thing does not exist yet; the shell's
    // mounted check is what refuses a command until the device reports. The codec still
    // refuses to actuate a lock through a Standard schema.
    assert!(matches!(
        codec().encode_command(
            &state,
            &key("lock/switch"),
            command("switch@1", json!({ "on": true }))
        ),
        Err(AlgebraError::UnknownThing { .. })
    ));

    let (state, deltas) = codec()
        .decode_frame(&state, frame("zigbee2mqtt/lock", r#"{"state":"UNLOCK"}"#))
        .expect("state decodes");
    assert_eq!(
        upsert(&deltas, "lock/lock"),
        Some(&json!({ "locked": false, "state": "unlocked" }))
    );

    let published = codec()
        .encode_command(
            &state,
            &key("lock/lock"),
            command("lock@1", json!({ "locked": true })),
        )
        .expect("command encodes");
    assert_eq!(published.topic, "zigbee2mqtt/lock/set");
    assert_eq!(
        serde_json::from_slice::<Value>(&published.payload).expect("json"),
        json!({ "state": "LOCK" })
    );
}

#[test]
fn native_zcl_frames_decode_to_the_same_fields_a_bridge_publishes() {
    // On/Off report, then a Temperature Measurement report.
    let mut on_off = vec![0x18, 0x01, 0x0A];
    on_off.extend_from_slice(&0x0000u16.to_le_bytes());
    on_off.push(0x10);
    on_off.push(1);
    let reports = decode_cluster_frame(0x0006, &on_off).expect("decode");
    assert_eq!(
        reports_to_fields(&reports, None),
        vec![("state", json!("ON"))]
    );

    let mut temperature = vec![0x18, 0x02, 0x0A];
    temperature.extend_from_slice(&0x0000u16.to_le_bytes());
    temperature.push(0x29);
    temperature.extend_from_slice(&2150i16.to_le_bytes());
    let reports = decode_cluster_frame(0x0402, &temperature).expect("decode");
    assert_eq!(
        reports_to_fields(&reports, None),
        vec![("temperature", json!(21.5))]
    );

    // An IAS Zone notification maps onto the kind the device declared.
    let mut zone = vec![0x19, 0x03, 0x00];
    zone.extend_from_slice(&0x0001u16.to_le_bytes());
    zone.push(0x00);
    zone.push(0x01);
    zone.extend_from_slice(&0x0000u16.to_le_bytes());
    let reports = decode_cluster_frame(0x0500, &zone).expect("decode");
    assert_eq!(
        reports_to_fields(&reports, Some(IasZoneKind::Smoke)),
        vec![("smoke", json!(true))]
    );
    assert!(reports_to_fields(&reports, None).is_empty());
}

#[test]
fn a_native_frame_folds_into_a_discovered_device() {
    let state = discovered(FULL_INVENTORY);
    let mut payload = vec![0x18, 0x01, 0x0A];
    payload.extend_from_slice(&0x0000u16.to_le_bytes());
    payload.push(0x10);
    payload.push(0);

    let (next, deltas) = codec()
        .decode_frame(
            &state,
            ZigbeeFrame {
                topic: "zigbee2mqtt/zcl/0006/lamp".to_string(),
                payload,
                retained: false,
            },
        )
        .expect("zcl frame decodes");
    assert_eq!(
        upsert(&deltas, "lamp/switch"),
        Some(&json!({ "on": false }))
    );
    assert_eq!(next.device_count(), state.device_count());
}

#[test]
fn an_unknown_attribute_produces_no_field_and_no_delta() {
    let state = discovered(FULL_INVENTORY);
    let mut payload = vec![0x18, 0x01, 0x0A];
    payload.extend_from_slice(&0x4003u16.to_le_bytes());
    payload.push(0x20);
    payload.push(1);

    let (next, deltas) = codec()
        .decode_frame(
            &state,
            ZigbeeFrame {
                topic: "zigbee2mqtt/zcl/0006/lamp".to_string(),
                payload,
                retained: false,
            },
        )
        .expect("zcl frame decodes");
    assert!(deltas.is_empty());
    assert_eq!(next, state);
}

#[test]
fn a_malformed_native_frame_is_a_decode_error() {
    let err = codec()
        .decode_frame(
            &ZigbeeState::default(),
            ZigbeeFrame {
                topic: "zigbee2mqtt/zcl/0006/lamp".to_string(),
                payload: vec![0x18, 0x01],
                retained: false,
            },
        )
        .expect_err("a truncated frame must be refused");
    assert!(matches!(err, AlgebraError::Decode { .. }));
}

#[test]
fn decoding_the_same_capture_twice_gives_the_same_result() {
    let capture = [
        frame("zigbee2mqtt/bridge/devices", FULL_INVENTORY),
        frame("zigbee2mqtt/lamp", r#"{"state":"ON","brightness":10}"#),
        frame("zigbee2mqtt/plug", r#"{"state":"OFF","power":0.5}"#),
        frame("zigbee2mqtt/bridge/state", "online"),
        frame("zigbee2mqtt/door/availability", r#"{"state":"offline"}"#),
        frame("zigbee2mqtt/remote", r#"{"action":"hold"}"#),
    ];

    let replay = || {
        let mut state = ZigbeeState::default();
        let mut all = Vec::new();
        for message in &capture {
            let (next, deltas) = codec()
                .decode_frame(&state, message.clone())
                .expect("capture decodes");
            state = next;
            all.extend(deltas);
        }
        (state, all)
    };

    assert_eq!(replay(), replay());
}

#[test]
fn state_is_never_mutated_by_a_decode() {
    let state = ZigbeeState::default();
    let before = state.clone();
    let _ = codec()
        .decode_frame(&state, frame("zigbee2mqtt/bridge/devices", FULL_INVENTORY))
        .expect("inventory decodes");
    assert_eq!(state, before);
}

#[test]
fn bridge_and_device_availability_compose() {
    let state = discovered(FULL_INVENTORY);
    let (state, deltas) = codec()
        .decode_frame(
            &state,
            frame("zigbee2mqtt/bridge/state", r#"{"state":"offline"}"#),
        )
        .expect("bridge state decodes");
    assert_eq!(
        upsert(&deltas, "lamp/availability"),
        Some(&json!({ "status": "down" }))
    );

    let (_, deltas) = codec()
        .decode_frame(&state, frame("zigbee2mqtt/lamp/availability", "online"))
        .expect("availability decodes");
    assert_eq!(
        upsert(&deltas, "lamp/availability"),
        Some(&json!({ "status": "up" }))
    );
}

#[test]
fn keys_are_slugs_and_carry_no_bridge_supplied_separator() {
    let state = discovered(
        r#"[
        { "friendly_name": "Living Room Lamp", "definition": { "exposes": [
            { "type": "switch", "name": "state", "property": "state", "access": 7 }
        ] } },
        { "friendly_name": "..escape", "definition": { "exposes": [
            { "type": "switch", "name": "state", "property": "state", "access": 7 }
        ] } }
    ]"#,
    );

    let mut slugs: Vec<String> = state.slugs.keys().cloned().collect();
    slugs.sort_unstable();
    assert_eq!(slugs, vec!["escape", "living-room-lamp"]);

    for slug in &slugs {
        assert!(!slug.contains('/'));
        assert!(!slug.contains('.'));
        assert!(ThingKey::new(format!("{slug}/switch")).is_ok());
    }

    // A friendly name carrying a topic separator is not a device this adapter can address at
    // all, so it is dropped rather than half-read.
    let rejected = discovered(r#"[{ "friendly_name": "a/b" }]"#);
    assert_eq!(rejected.device_count(), 0);
}

#[test]
fn topic_classification_rejects_everything_outside_the_grammar() {
    assert_eq!(
        classify_topic("zigbee2mqtt", "zigbee2mqtt/bridge/devices"),
        InboundTopic::BridgeDevices
    );
    for topic in [
        "zigbee2mqtt/bridge/devices/extra",
        "zigbee2mqtt/#",
        "zigbee2mqtt/+/+",
        "zigbee2mqtt/lamp/set",
        "zigbee2mqtt/zcl/0006",
        "zigbee2mqtt/zcl/6/lamp",
        "elsewhere/lamp",
    ] {
        assert_eq!(classify_topic("zigbee2mqtt", topic), InboundTopic::Ignored);
    }
}

#[test]
fn bounds_are_enforced_and_narrowing_only() {
    let narrow = codec().with_limits(2, 2, MAX_PAYLOAD_BYTES);
    assert_eq!(narrow.max_devices(), 2);
    assert_eq!(narrow.max_exposes_per_device(), 2);

    // A configuration can only narrow: asking for more than the ceiling clamps to it.
    let wide = codec().with_limits(100_000, 100_000, 100_000_000);
    assert_eq!(wide.max_devices(), MAX_DEVICES);
    assert_eq!(wide.max_exposes_per_device(), MAX_EXPOSES_PER_DEVICE);
    assert_eq!(wide.max_payload_bytes(), MAX_PAYLOAD_BYTES);

    let state = narrow
        .decode_frame(
            &ZigbeeState::default(),
            frame("zigbee2mqtt/bridge/devices", FULL_INVENTORY),
        )
        .expect("inventory decodes")
        .0;
    assert_eq!(state.device_count(), 2);

    // A narrowed payload bound refuses an oversized frame outright.
    let tiny = codec().with_limits(2, 2, 64);
    assert!(matches!(
        tiny.decode_frame(
            &ZigbeeState::default(),
            frame("zigbee2mqtt/bridge/devices", FULL_INVENTORY)
        ),
        Err(AlgebraError::Decode { .. })
    ));
}

#[test]
fn classification_and_capability_metadata_agree() {
    let empty = std::collections::BTreeSet::new();
    assert_eq!(classify(&empty), ZigbeeDeviceClass::Unknown);
    for capability in ZigbeeCapability::ALL {
        assert!(
            parse_capability_key(&key(&format!("device/{}", capability.key_segment()))).is_some()
        );
        assert_eq!(
            ZigbeeCapability::from_schema_tag(capability.schema_tag()),
            Some(capability)
        );
    }
    assert_eq!(slugify(""), "device");
}

#[test]
fn zcl_attribute_mapping_is_total_and_bounded() {
    // Every modelled attribute maps; nothing panics on an odd value.
    assert_eq!(
        attribute_field(0x0006, 0x0000, ZclValue::Uint8(0)),
        Some(("state", json!("OFF")))
    );
    assert_eq!(attribute_field(0x0006, 0x0000, ZclValue::Single(1.0)), None);
    assert_eq!(attribute_field(0x0702, 0x0000, ZclValue::Uint32(1)), None);
}
