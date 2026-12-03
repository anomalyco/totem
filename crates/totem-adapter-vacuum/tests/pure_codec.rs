//! Pure-codec tests for `totem-adapter-vacuum`, driven entirely through the public surface.
//!
//! Nothing here opens a socket, spawns a task or reads a clock: every test hands the codec
//! bytes or values and asserts on the values that come back. That is the whole point of the
//! split - a recorded Valetudo document must replay to exactly the same facts and the same
//! outbound request as a live one.

use serde_json::{json, Value};
use totem_adapter_sdk::pure::{AlgebraError, HttpMethod, SchemaTag, ThingDelta, ThingKey};
use totem_adapter_vacuum::{
    looks_like_valetudo_state, BatteryReading, CommandPlan, FanSpeedPreset, MqttMessage,
    MqttPublish, MqttTopicBase, Observation, SegmentId, VacuumAction, VacuumCodec, VacuumCommand,
    VacuumReading, VacuumState, VacuumStatus, BASIC_CONTROL_PATH, BATTERY_KEY, BATTERY_SCHEMA_TAG,
    FAN_SPEED_CAPABILITY_PATH, LOCATE_CAPABILITY_PATH, MAP_SEGMENTATION_CAPABILITY_PATH,
    MAX_MQTT_PAYLOAD_BYTES, MAX_SEGMENTS, MAX_STATE_BYTES, MAX_TOPIC_BYTES, MQTT_COMMAND_QOS,
    ROBOT_KEY, STATE_PATH, VACUUM_SCHEMA_TAG,
};

/// A state document shaped like the one Valetudo answers `/api/v2/robot/state` with.
const STATE_FIXTURE: &[u8] = br#"{
    "meta": { "version": "2024.01.0", "identifier": "roborock-s5", "name": "Hallway Robot" },
    "attributes": [
        { "__class": "StatusStateAttribute", "value": "docked", "flag": "none" },
        { "__class": "BatteryStateAttribute", "level": 87, "flag": "charging" },
        { "__class": "FanSpeedStateAttribute", "value": "medium" }
    ]
}"#;

const PRESETS_FIXTURE: &[u8] = br#"{
    "type": "FanSpeedControlCapability",
    "properties": { "availablePresets": ["min", "low", "medium", "high", "max"] }
}"#;

const SEGMENTS_FIXTURE: &[u8] = br#"{
    "type": "MapSegmentationCapability",
    "properties": {
        "segments": [
            { "id": "1", "name": "Kitchen" },
            { "id": "2", "name": "Hallway" }
        ]
    }
}"#;

fn key(raw: &str) -> ThingKey {
    ThingKey::new(raw).expect("a canonical key is valid")
}

fn tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("a canonical schema tag is valid")
}

fn base() -> MqttTopicBase {
    MqttTopicBase::new("valetudo", "robot-1").expect("a static topic base is valid")
}

fn synced_state() -> VacuumState {
    let codec = VacuumCodec::new();
    let (state, _) = codec
        .decode_state(&VacuumState::default(), 200, STATE_FIXTURE)
        .expect("the fixture decodes");
    let (state, _) = codec
        .decode_fan_speed_capability(&state, 200, PRESETS_FIXTURE)
        .expect("the fixture decodes");
    let (state, _) = codec
        .decode_map_segmentation_capability(&state, 200, SEGMENTS_FIXTURE)
        .expect("the fixture decodes");
    state
}

fn upsert_payloads(deltas: &[ThingDelta], wanted: &str) -> Vec<Value> {
    deltas
        .iter()
        .filter_map(|delta| match delta {
            ThingDelta::Upsert { key, state, .. } if key.as_str() == wanted => Some(state.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_state_document_projects_exactly_the_two_things_this_adapter_owns() {
    let codec = VacuumCodec::new();
    let (state, deltas) = codec
        .decode_state(&VacuumState::default(), 200, STATE_FIXTURE)
        .expect("decodes");

    assert!(state.synced);
    let keys: Vec<&str> = deltas.iter().map(|delta| delta.key().as_str()).collect();
    assert_eq!(keys, vec![ROBOT_KEY, BATTERY_KEY]);

    for delta in &deltas {
        match delta {
            ThingDelta::Upsert { schemas, .. } => assert_eq!(schemas.len(), 1),
            other => panic!("a poll only upserts, got {other:?}"),
        }
    }
}

#[test]
fn the_published_payloads_deserialize_into_the_typed_schema_structs() {
    let codec = VacuumCodec::new();
    let (_, deltas) = codec
        .decode_state(&VacuumState::default(), 200, STATE_FIXTURE)
        .expect("decodes");

    let robot = upsert_payloads(&deltas, ROBOT_KEY);
    assert_eq!(robot.len(), 1);
    let reading: VacuumReading =
        serde_json::from_value(robot[0].clone()).expect("the payload matches vacuum@1");
    assert_eq!(reading.state, "docked");
    assert_eq!(reading.fan_speed.as_deref(), Some("medium"));
    assert!(reading.segments.is_empty());
    assert_eq!(reading.error_code, "none");

    let battery = upsert_payloads(&deltas, BATTERY_KEY);
    assert_eq!(battery.len(), 1);
    let reading: BatteryReading =
        serde_json::from_value(battery[0].clone()).expect("the payload matches battery@1");
    assert_eq!(reading.level, 87.0);
    assert!(!reading.low);
    assert_eq!(reading.charging, Some(true));
}

#[test]
fn every_status_value_maps_and_everything_else_is_ignored() {
    for (raw, expected) in [
        ("docked", Some(VacuumStatus::Docked)),
        ("cleaning", Some(VacuumStatus::Cleaning)),
        ("paused", Some(VacuumStatus::Paused)),
        ("returning", Some(VacuumStatus::Returning)),
        ("error", Some(VacuumStatus::Error)),
        ("idle", None),
        ("Docked", None),
        ("", None),
        ("../../etc/passwd", None),
    ] {
        assert_eq!(VacuumStatus::from_wire(raw), expected, "{raw:?}");
    }
    for status in VacuumStatus::ALL {
        assert_eq!(VacuumStatus::from_wire(status.as_str()), Some(status));
    }
}

#[test]
fn a_status_the_codec_does_not_model_keeps_the_retained_fact() {
    let codec = VacuumCodec::new();
    let (state, _) = codec
        .decode_state(&VacuumState::default(), 200, STATE_FIXTURE)
        .expect("decodes");
    let (next, deltas) = codec
        .decode_state(
            &state,
            200,
            br#"{"attributes":[{"__class":"StatusStateAttribute","value":"sweeping"}]}"#,
        )
        .expect("decodes");
    assert_eq!(next.status, Some(VacuumStatus::Docked));
    assert_eq!(upsert_payloads(&deltas, ROBOT_KEY)[0]["state"], json!("docked"));
}

#[test]
fn the_low_battery_flag_uses_this_adapters_own_threshold() {
    let codec = VacuumCodec::new();
    for (level, low) in [(0u8, true), (20, true), (21, false), (100, false)] {
        let body = format!(
            r#"{{"attributes":[{{"__class":"BatteryStateAttribute","level":{level},"flag":"discharging"}}]}}"#
        );
        let (_, deltas) = codec
            .decode_state(&VacuumState::default(), 200, body.as_bytes())
            .expect("decodes");
        let battery = upsert_payloads(&deltas, BATTERY_KEY);
        assert_eq!(battery[0]["level"], json!(level));
        assert_eq!(battery[0]["low"], json!(low), "level {level}");
        assert_eq!(battery[0]["charging"], json!(false));
    }
}

#[test]
fn a_battery_flag_the_robot_never_sent_is_not_invented() {
    let codec = VacuumCodec::new();
    let (_, deltas) = codec
        .decode_state(
            &VacuumState::default(),
            200,
            br#"{"attributes":[{"__class":"BatteryStateAttribute","level":50}]}"#,
        )
        .expect("decodes");
    let battery = upsert_payloads(&deltas, BATTERY_KEY);
    assert!(
        battery[0].get("charging").is_none(),
        "an unreported flag must stay absent rather than default to false"
    );
}

#[test]
fn an_error_is_reduced_to_a_short_token_and_clears_when_the_robot_recovers() {
    let codec = VacuumCodec::new();
    let (state, deltas) = codec
        .decode_state(
            &VacuumState::default(),
            200,
            br#"{"attributes":[
                {"__class":"StatusStateAttribute","value":"error"},
                {"__class":"ErrorStateAttribute","error":{"severity":"error","subsystem":"brush","message":"Main brush jammed!!"}}
            ]}"#,
        )
        .expect("decodes");
    assert_eq!(state.status, Some(VacuumStatus::Error));
    assert_eq!(
        upsert_payloads(&deltas, ROBOT_KEY)[0]["error_code"],
        json!("main-brush-jammed")
    );

    let (recovered, deltas) = codec
        .decode_state(
            &state,
            200,
            br#"{"attributes":[{"__class":"StatusStateAttribute","value":"docked"}]}"#,
        )
        .expect("decodes");
    assert_eq!(recovered.error_code, None);
    assert_eq!(
        upsert_payloads(&deltas, ROBOT_KEY)[0]["error_code"],
        json!("none")
    );
}

#[test]
fn a_document_with_no_modelled_attribute_is_a_decode_failure_not_an_empty_robot() {
    let codec = VacuumCodec::new();
    for body in [
        br#"{"meta":{"name":"x"}}"#.as_slice(),
        br#"{"attributes":[]}"#.as_slice(),
        br#"{"attributes":[{"__class":"MapStateAttribute","map":"x"}]}"#.as_slice(),
        br#"["not","an","object"]"#.as_slice(),
        br#"{"attributes":[{"value":"docked"}]}"#.as_slice(),
    ] {
        assert!(
            matches!(
                codec.decode_state(&VacuumState::default(), 200, body),
                Err(AlgebraError::Decode { .. })
            ),
            "{body:?} must not be read as a robot state"
        );
    }
}

#[test]
fn a_non_2xx_status_is_reported_rather_than_decoded() {
    let codec = VacuumCodec::new();
    for status in [301u16, 400, 401, 404, 500, 503] {
        assert!(matches!(
            codec.decode_state(&VacuumState::default(), status, STATE_FIXTURE),
            Err(AlgebraError::UnexpectedStatus { status: seen, .. }) if seen == status
        ));
    }
}

#[test]
fn an_oversized_document_is_refused_before_it_is_parsed() {
    let codec = VacuumCodec::new();
    let big = vec![b'x'; MAX_STATE_BYTES + 1];
    assert!(matches!(
        codec.decode_state(&VacuumState::default(), 200, &big),
        Err(AlgebraError::Decode { .. })
    ));
}

#[test]
fn the_capability_lists_are_bounded_deduplicated_and_sorted() {
    let codec = VacuumCodec::new();
    let mut segments = Vec::new();
    for index in 0..(MAX_SEGMENTS + 20) {
        segments.push(format!(r#"{{"id":"{index}","name":"room {index}"}}"#));
    }
    let document = format!(r#"{{"properties":{{"segments":[{}]}}}}"#, segments.join(","));
    let (state, _) = codec
        .decode_map_segmentation_capability(&VacuumState::default(), 200, document.as_bytes())
        .expect("decodes");
    assert_eq!(state.segments.len(), MAX_SEGMENTS, "the list is bounded");
    assert!(state.segments_known);
    let mut sorted = state.segments.clone();
    sorted.sort();
    assert_eq!(state.segments, sorted, "ids come back sorted");
    assert!(
        state
            .segments
            .iter()
            .all(|id| SegmentId::parse(id.as_str()).is_some()),
        "every kept id is a validated identifier"
    );
}

#[test]
fn a_capability_document_without_its_property_leaves_the_list_unknown() {
    let codec = VacuumCodec::new();
    for body in [
        br#"{"type":"FanSpeedControlCapability"}"#.as_slice(),
        br#"{"properties":{}}"#.as_slice(),
        br#"{"properties":{"availablePresets":"not-an-array"}}"#.as_slice(),
    ] {
        let (state, _) = codec
            .decode_fan_speed_capability(&VacuumState::default(), 200, body)
            .expect("decodes");
        assert!(!state.presets_known, "{body:?} must not claim knowledge");
    }
}

#[test]
fn every_action_encodes_the_request_and_the_mqtt_message_together() {
    let codec = VacuumCodec::new();
    let state = synced_state();
    let robot = key(ROBOT_KEY);
    let schema = tag(VACUUM_SCHEMA_TAG);
    let topic_base = base();

    for (action, wire_name) in [
        (VacuumAction::Start, "start"),
        (VacuumAction::Pause, "pause"),
        (VacuumAction::Stop, "stop"),
        (VacuumAction::Dock, "home"),
    ] {
        let rest_path = format!("{BASIC_CONTROL_PATH}/{wire_name}");
        let mqtt_suffix = format!("BasicControlCapability/{wire_name}/set");
        let command = VacuumCommand::new(action);
        let plan = codec
            .plan(&state, &robot, &schema, &command)
            .expect("the action is expressible");
        assert_eq!(plan.rest.method, HttpMethod::Post, "{action:?}");
        assert_eq!(plan.rest.relative_path, rest_path, "{action:?}");
        assert!(plan.rest.body.is_none(), "{action:?} carries no body");
        assert_eq!(plan.mqtt_topic_suffix, mqtt_suffix, "{action:?}");
        assert!(plan.mqtt_payload.is_empty(), "{action:?} publishes no payload");

        // The two encodings come from the same plan, so they cannot disagree.
        let spec = codec
            .encode_command(&state, &robot, &schema, command.clone())
            .expect("encodes");
        assert_eq!(spec, plan.rest);
        let publish = codec
            .encode_mqtt_command(&topic_base, &state, &robot, &schema, command)
            .expect("encodes");
        assert_eq!(publish.topic, topic_base.command_topic(&mqtt_suffix));
        assert_eq!(publish.payload, plan.mqtt_payload);
        assert_eq!(publish.qos, MQTT_COMMAND_QOS);
        assert!(!publish.retain);
    }

    let locate = VacuumCommand::new(VacuumAction::Locate);
    let plan = codec
        .plan(&state, &robot, &schema, &locate)
        .expect("the action is expressible");
    assert_eq!(
        plan.rest.relative_path,
        format!("{LOCATE_CAPABILITY_PATH}/locate")
    );
    assert_eq!(plan.mqtt_topic_suffix, "LocateCapability/locate/set");
}

#[test]
fn a_fan_speed_command_carries_the_validated_lowercase_preset() {
    let codec = VacuumCodec::new();
    let state = synced_state();
    let plan = codec
        .plan(
            &state,
            &key(ROBOT_KEY),
            &tag(VACUUM_SCHEMA_TAG),
            &VacuumCommand::set_fan_speed("MAX"),
        )
        .expect("encodes");
    assert_eq!(plan.rest.method, HttpMethod::Put);
    assert_eq!(
        plan.rest.relative_path,
        format!("{FAN_SPEED_CAPABILITY_PATH}/preset")
    );
    assert_eq!(
        plan.rest.body.as_deref(),
        Some(br#"{"name":"max"}"#.as_slice())
    );
    assert_eq!(plan.mqtt_payload, br#"{"name":"max"}"#.to_vec());
    assert_eq!(plan.mqtt_topic_suffix, "FanSpeedControlCapability/preset/set");
}

#[test]
fn a_segment_clean_command_collapses_duplicates_and_defaults_one_pass() {
    let codec = VacuumCodec::new();
    let state = synced_state();
    let plan = codec
        .plan(
            &state,
            &key(ROBOT_KEY),
            &tag(VACUUM_SCHEMA_TAG),
            &VacuumCommand::clean_segments(["2", "1", "2"]),
        )
        .expect("encodes");
    assert_eq!(plan.rest.method, HttpMethod::Put);
    assert_eq!(
        plan.rest.relative_path,
        format!("{MAP_SEGMENTATION_CAPABILITY_PATH}/clean")
    );
    let body: Value =
        serde_json::from_slice(plan.rest.body.as_deref().expect("a body")).expect("json");
    assert_eq!(body["segment_ids"], json!(["2", "1"]));
    assert_eq!(body["repeat_count"], json!(1));
    assert_eq!(
        plan.mqtt_topic_suffix,
        "MapSegmentationCapability/clean/set"
    );

    let mut twice = VacuumCommand::clean_segments(["1"]);
    twice.repeat = Some(2);
    let plan = codec
        .plan(&state, &key(ROBOT_KEY), &tag(VACUUM_SCHEMA_TAG), &twice)
        .expect("encodes");
    let body: Value =
        serde_json::from_slice(plan.rest.body.as_deref().expect("a body")).expect("json");
    assert_eq!(body["repeat_count"], json!(2));
}

#[test]
fn a_command_the_codec_cannot_express_is_refused_with_a_stable_error() {
    let codec = VacuumCodec::new();
    let state = synced_state();
    let robot = key(ROBOT_KEY);
    let schema = tag(VACUUM_SCHEMA_TAG);

    // A key this adapter does not own.
    assert!(matches!(
        codec.encode_command(
            &state,
            &key(BATTERY_KEY),
            &schema,
            VacuumCommand::new(VacuumAction::Start)
        ),
        Err(AlgebraError::UnknownThing { .. })
    ));
    // A schema the robot thing does not accept.
    assert!(matches!(
        codec.encode_command(
            &state,
            &robot,
            &tag(BATTERY_SCHEMA_TAG),
            VacuumCommand::new(VacuumAction::Start)
        ),
        Err(AlgebraError::UnsupportedCommand { .. })
    ));
    // A field the action does not accept.
    let mut extra = VacuumCommand::new(VacuumAction::Start);
    extra.fan_speed = Some("max".to_string());
    assert!(matches!(
        codec.encode_command(&state, &robot, &schema, extra),
        Err(AlgebraError::UnsupportedCommand { .. })
    ));
    // A missing required field.
    assert!(codec
        .encode_command(
            &state,
            &robot,
            &schema,
            VacuumCommand::new(VacuumAction::SetFanSpeed)
        )
        .is_err());
    assert!(codec
        .encode_command(
            &state,
            &robot,
            &schema,
            VacuumCommand::new(VacuumAction::CleanSegments)
        )
        .is_err());
    // A preset and a segment the robot never reported.
    assert!(codec
        .encode_command(
            &state,
            &robot,
            &schema,
            VacuumCommand::set_fan_speed("turbo")
        )
        .is_err());
    assert!(codec
        .encode_command(
            &state,
            &robot,
            &schema,
            VacuumCommand::clean_segments(["9"])
        )
        .is_err());
    // An out-of-range repeat count.
    let mut repeat = VacuumCommand::clean_segments(["1"]);
    repeat.repeat = Some(0);
    assert!(codec.encode_command(&state, &robot, &schema, repeat).is_err());
}

#[test]
fn an_unread_capability_list_leaves_a_command_permissive() {
    let codec = VacuumCodec::new();
    let (state, _) = codec
        .decode_state(&VacuumState::default(), 200, STATE_FIXTURE)
        .expect("decodes");
    assert!(!state.presets_known && !state.segments_known);
    assert!(codec
        .encode_command(
            &state,
            &key(ROBOT_KEY),
            &tag(VACUUM_SCHEMA_TAG),
            VacuumCommand::set_fan_speed("turbo")
        )
        .is_ok());
    assert!(codec
        .encode_command(
            &state,
            &key(ROBOT_KEY),
            &tag(VACUUM_SCHEMA_TAG),
            VacuumCommand::clean_segments(["42"])
        )
        .is_ok());
}

#[test]
fn identifiers_are_validated_before_they_can_be_published_or_sent() {
    assert!(SegmentId::parse("1").is_some());
    assert!(SegmentId::parse("kitchen-2_b").is_some());
    for hostile in ["", " ", "a b", "a/b", "../x", "a.b", &"x".repeat(33)] {
        assert!(SegmentId::parse(hostile).is_none(), "{hostile:?}");
    }

    assert_eq!(
        FanSpeedPreset::parse("MAX").map(|preset| preset.as_str().to_string()),
        Some("max".to_string())
    );
    for hostile in ["", " ", "a b", "a/b", "../x", "a.b", &"x".repeat(25)] {
        assert!(FanSpeedPreset::parse(hostile).is_none(), "{hostile:?}");
    }
}

#[test]
fn an_mqtt_state_topic_updates_only_the_field_it_names() {
    let codec = VacuumCodec::new();
    let state = synced_state();
    let topic_base = base();

    let (next, deltas) = codec
        .decode_mqtt_message(
            &state,
            &topic_base,
            &topic_base.state_topic("StatusStateAttribute/status"),
            br#"{"value":"cleaning","flag":"none"}"#,
        )
        .expect("decodes");
    assert_eq!(next.status, Some(VacuumStatus::Cleaning));
    assert_eq!(next.battery_level, Some(87), "the battery is untouched");
    assert_eq!(
        upsert_payloads(&deltas, ROBOT_KEY)[0]["state"],
        json!("cleaning")
    );

    let (next, deltas) = codec
        .decode_mqtt_message(
            &next,
            &topic_base,
            &topic_base.state_topic("BatteryStateAttribute/level"),
            br#"{"level":15}"#,
        )
        .expect("decodes");
    assert_eq!(next.battery_level, Some(15));
    assert_eq!(upsert_payloads(&deltas, BATTERY_KEY)[0]["low"], json!(true));

    let (next, _) = codec
        .decode_mqtt_message(
            &next,
            &topic_base,
            &topic_base.state_topic("MapSegmentationCapability/segments"),
            br#"{"segments":[{"id":"7","name":"Attic"}]}"#,
        )
        .expect("decodes");
    assert_eq!(next.segments.len(), 1);
    assert_eq!(next.segments[0].as_str(), "7");
    assert!(next.segments_known);
}

#[test]
fn traffic_that_is_not_this_robots_is_ignored() {
    let codec = VacuumCodec::new();
    let state = synced_state();
    let topic_base = base();

    for topic in [
        "valetudo/other-robot/StatusStateAttribute/status",
        "valetudo/robot-1",
        "valetudo/robot-1/",
        "valetudo/robot-1/+/status",
        "valetudo/robot-1/#",
        "valetudo/robot-1/BasicControlCapability/start/set",
        "valetudo/robot-1/MapData/map",
        "homeassistant/vacuum/robot/state",
        "",
    ] {
        let (next, deltas) = codec
            .decode_mqtt_message(&state, &topic_base, topic, br#"{"value":"error"}"#)
            .expect("unrelated traffic never fails the loop");
        assert_eq!(next, state, "{topic:?} must change nothing");
        assert!(deltas.is_empty(), "{topic:?} must produce no deltas");
    }
}

#[test]
fn oversized_or_malformed_mqtt_traffic_is_refused() {
    let codec = VacuumCodec::new();
    let state = synced_state();
    let topic_base = base();

    let long_topic = format!("valetudo/robot-1/{}", "x".repeat(MAX_TOPIC_BYTES));
    assert!(codec
        .decode_mqtt_message(&state, &topic_base, &long_topic, b"{}")
        .is_err());

    let big = vec![b'x'; MAX_MQTT_PAYLOAD_BYTES + 1];
    assert!(codec
        .decode_mqtt_message(
            &state,
            &topic_base,
            &topic_base.state_topic("StatusStateAttribute/status"),
            &big
        )
        .is_err());

    for payload in [b"not json".as_slice(), b"[1,2]".as_slice(), b"\"text\"".as_slice()] {
        assert!(
            codec
                .decode_mqtt_message(
                    &state,
                    &topic_base,
                    &topic_base.state_topic("StatusStateAttribute/status"),
                    payload
                )
                .is_err(),
            "{payload:?} on a modelled topic must be refused"
        );
    }
}

#[test]
fn a_topic_base_refuses_anything_that_could_redirect_a_publish() {
    for (prefix, robot) in [
        ("valetudo", "robot/1"),
        ("valetudo", "robot+1"),
        ("valetudo", "robot#1"),
        ("valetudo", ""),
        ("valetudo", "robot 1"),
        ("", "robot"),
        ("vale tudo", "robot"),
    ] {
        assert!(
            MqttTopicBase::new(prefix, robot).is_err(),
            "{prefix:?}/{robot:?} must be refused"
        );
    }
    let base = base();
    assert_eq!(base.base(), "valetudo/robot-1");
    assert_eq!(base.prefix(), "valetudo");
    assert_eq!(base.robot(), "robot-1");
    assert_eq!(
        base.state_topic("StatusStateAttribute/status"),
        "valetudo/robot-1/StatusStateAttribute/status"
    );
    assert_eq!(
        base.suffix_of("valetudo/robot-1/BatteryStateAttribute/level"),
        Some("BatteryStateAttribute/level")
    );
}

#[test]
fn a_publish_never_carries_a_retain_flag_or_a_wildcard() {
    let codec = VacuumCodec::new();
    let state = synced_state();
    let publish = codec
        .encode_mqtt_command(
            &base(),
            &state,
            &key(ROBOT_KEY),
            &tag(VACUUM_SCHEMA_TAG),
            VacuumCommand::clean_segments(["1"]),
        )
        .expect("encodes");
    assert!(!publish.retain, "a command must never be retained");
    assert!(!publish.topic.contains('+') && !publish.topic.contains('#'));
    assert!(publish.topic.starts_with("valetudo/robot-1/"));
    assert!(publish.topic.ends_with("/set"));
    let _: MqttPublish = publish.clone();
    let _: MqttMessage = MqttMessage::new("valetudo/robot-1/x", Vec::new());
}

#[test]
fn a_command_reply_never_contributes_a_payload_and_a_state_reply_folds() {
    let codec = VacuumCodec::new();
    let state = synced_state();
    let robot = key(ROBOT_KEY);

    let (next, deltas, payload) = codec
        .decode_command_response(&state, &robot, 200, b"")
        .expect("an empty reply is fine");
    assert_eq!(next, state);
    assert!(deltas.is_empty());
    assert!(payload.is_none());

    let (next, deltas, payload) = codec
        .decode_command_response(&state, &robot, 200, br#"{"ok":true}"#)
        .expect("an envelope is fine");
    assert_eq!(next, state);
    assert!(deltas.is_empty());
    assert!(payload.is_none());

    let (next, deltas, payload) = codec
        .decode_command_response(&state, &robot, 200, STATE_FIXTURE)
        .expect("a state document folds");
    assert_eq!(next.status, Some(VacuumStatus::Docked));
    assert_eq!(deltas.len(), 2);
    assert!(payload.is_none(), "device JSON never becomes a payload");

    assert!(matches!(
        codec.decode_command_response(&state, &robot, 500, b""),
        Err(AlgebraError::UnexpectedStatus { status: 500, .. })
    ));
    assert!(matches!(
        codec.decode_command_response(&state, &key(BATTERY_KEY), 200, b""),
        Err(AlgebraError::UnknownThing { .. })
    ));
}

#[test]
fn observations_are_the_single_place_a_reading_becomes_state() {
    let codec = VacuumCodec::new();
    let (via_observation, deltas) = codec
        .observe(
            &VacuumState::default(),
            Observation::Battery {
                level: Some(33),
                flag: Some("charging".to_string()),
            },
        )
        .expect("observes");
    let (via_document, document_deltas) = codec
        .decode_state(
            &VacuumState::default(),
            200,
            br#"{"attributes":[{"__class":"BatteryStateAttribute","level":33,"flag":"charging"}]}"#,
        )
        .expect("decodes");
    assert_eq!(via_observation.battery_level, via_document.battery_level);
    assert_eq!(via_observation.charging, via_document.charging);
    assert_eq!(deltas, document_deltas);
}

#[test]
fn a_plan_is_a_value_that_both_transports_can_be_built_from() {
    let codec = VacuumCodec::new();
    let state = synced_state();
    let plan: CommandPlan = codec
        .plan(
            &state,
            &key(ROBOT_KEY),
            &tag(VACUUM_SCHEMA_TAG),
            &VacuumCommand::set_fan_speed("max"),
        )
        .expect("plans");
    plan.rest.validate().expect("the plan is a safe request");
    assert_eq!(plan.mqtt_payload, br#"{"name":"max"}"#.to_vec());
}

#[test]
fn the_probe_only_accepts_a_valetudo_state_document() {
    assert!(looks_like_valetudo_state(STATE_FIXTURE));
    assert!(looks_like_valetudo_state(
        br#"{"attributes":[{"__class":"BatteryStateAttribute","level":10}]}"#
    ));
    for body in [
        br#"{"status":"ok"}"#.as_slice(),
        br#"{"attributes":[]}"#.as_slice(),
        br#"[]"#.as_slice(),
        b"".as_slice(),
        b"<html>not json</html>".as_slice(),
    ] {
        assert!(!looks_like_valetudo_state(body), "{body:?}");
    }
    assert_eq!(STATE_PATH, "/api/v2/robot/state");
    assert_eq!(ROBOT_KEY, "robot");
    assert_eq!(BATTERY_KEY, "robot/battery");
}

#[test]
fn replaying_a_recorded_session_is_deterministic() {
    let codec = VacuumCodec::new();
    let topic_base = base();
    let documents: Vec<Vec<u8>> = vec![
        STATE_FIXTURE.to_vec(),
        br#"{"attributes":[{"__class":"StatusStateAttribute","value":"cleaning"}]}"#.to_vec(),
        br#"{"attributes":[{"__class":"BatteryStateAttribute","level":9,"flag":"discharging"}]}"#.to_vec(),
        br#"{"attributes":[{"__class":"StatusStateAttribute","value":"returning"}]}"#.to_vec(),
    ];

    let mut left_state = VacuumState::default();
    let mut right_state = VacuumState::default();
    for document in &documents {
        let (left, left_deltas) = codec
            .decode_state(&left_state, 200, document)
            .expect("decodes");
        let (right, right_deltas) = codec
            .decode_state(&right_state, 200, document)
            .expect("decodes");
        assert_eq!(left, right);
        assert_eq!(left_deltas, right_deltas);
        left_state = left;
        right_state = right;
    }

    let topic = topic_base.state_topic("StatusStateAttribute/status");
    let payload = br#"{"value":"paused"}"#.to_vec();
    let (left, left_deltas) = codec
        .decode_mqtt_message(&left_state, &topic_base, &topic, &payload)
        .expect("decodes");
    let (right, right_deltas) = codec
        .decode_mqtt_message(&right_state, &topic_base, &topic, &payload)
        .expect("decodes");
    assert_eq!(left, right);
    assert_eq!(left_deltas, right_deltas);
    assert_eq!(left.status, Some(VacuumStatus::Paused));
}

#[test]
fn command_payloads_deserialize_exactly_and_reject_anything_else() {
    let command: VacuumCommand =
        serde_json::from_str(r#"{"action":"clean_segments","segment_ids":["1","2"],"repeat":3}"#)
            .expect("deserializes");
    assert_eq!(command.action, VacuumAction::CleanSegments);
    assert_eq!(command.segment_ids.as_deref(), Some(&["1".to_string(), "2".to_string()][..]));
    assert_eq!(command.repeat, Some(3));

    for hostile in [
        r#"{"action":"start","on":true}"#,
        r#"{"action":"fly"}"#,
        r#"{"action":"START"}"#,
        r#"{}"#,
        r#"{"action":"start","action":"stop"}"#,
        r#"null"#,
    ] {
        assert!(
            serde_json::from_str::<VacuumCommand>(hostile).is_err(),
            "{hostile} must not deserialize"
        );
    }

    // Every action round-trips through its own wire name.
    for action in VacuumAction::ALL {
        let encoded = serde_json::to_string(&VacuumCommand::new(action)).expect("serializes");
        let decoded: VacuumCommand = serde_json::from_str(&encoded).expect("deserializes");
        assert_eq!(decoded.action, action);
    }
}
