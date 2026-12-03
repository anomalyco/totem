//! Pure codec tests: values in, values out, with no bus and no transport.
//!
//! These tests exist so the protocol rules can be checked without booting an adapter: every
//! assertion is about the state the codec returns or the bytes it says to publish.

use serde_json::{json, Value};
use totem_adapter_bambu::{
    is_critical_schema_tag, parse_printer_action, parse_thing_key, printer_key, printer_slug,
    thing_key, BambuCodec, BambuCommand, BambuFrame, BambuState, BambuThing, GcodeState,
    PrinterAction, SpeedLevel, PRINTER3D_SCHEMA_TAG, SWITCH_SCHEMA_TAG,
};
use totem_adapter_sdk::pure::{AlgebraError, SchemaTag, ThingDelta};

const SERIAL: &str = "01S00C123456789";

fn codec() -> BambuCodec {
    BambuCodec::new(SERIAL).expect("serial")
}

fn frame(payload: &str) -> BambuFrame {
    BambuFrame {
        topic: format!("device/{SERIAL}/report"),
        payload: payload.as_bytes().to_vec(),
        retained: false,
    }
}

fn tag(raw: &str) -> SchemaTag {
    SchemaTag::new(raw).expect("tag")
}

fn upsert_state<'a>(deltas: &'a [ThingDelta], key: &str) -> Option<&'a Value> {
    deltas.iter().find_map(|delta| match delta {
        ThingDelta::Upsert {
            key: actual, state, ..
        } if actual.as_str() == key => Some(state),
        _ => None,
    })
}

#[test]
fn a_partial_report_merges_with_earlier_telemetry() {
    let codec = codec();
    let (state, _) = codec
        .decode_frame(
            &BambuState::default(),
            frame(r#"{"print":{"gcode_state":"RUNNING","nozzle_temper":200,"bed_temper":60}}"#),
        )
        .expect("first report");
    let (state, deltas) = codec
        .decode_frame(&state, frame(r#"{"print":{"mc_percent":55}}"#))
        .expect("second report");

    assert_eq!(state.gcode_state, Some(GcodeState::Printing));
    assert_eq!(state.progress_percent, Some(55));
    assert_eq!(state.nozzle_temperature, Some(200.0));
    assert_eq!(state.bed_temperature, Some(60.0));
    let printer = upsert_state(&deltas, "01s00c123456789/printer").expect("printer delta");
    assert_eq!(printer["progress_percent"], 55);
    assert!(upsert_state(&deltas, "01s00c123456789/nozzle-temperature").is_none());
}

#[test]
fn an_unknown_state_word_never_becomes_a_guess() {
    let (state, deltas) = codec()
        .decode_frame(
            &BambuState::default(),
            frame(r#"{"print":{"gcode_state":"CALIBRATE"}}"#),
        )
        .expect("report");
    assert_eq!(state.gcode_state, None);
    assert!(deltas.is_empty());
}

#[test]
fn malformed_reports_are_rejected_without_panicking() {
    let codec = codec();
    for payload in ["not json", "[]", r#"{"print":"nope"}"#] {
        assert!(
            codec
                .decode_frame(&BambuState::default(), frame(payload))
                .is_err(),
            "{payload}"
        );
    }

    // A single unreadable field is dropped, not an error for the whole report.
    let (state, deltas) = codec
        .decode_frame(
            &BambuState::default(),
            frame(r#"{"print":{"gcode_state":"IDLE","mc_percent":"many"}}"#),
        )
        .expect("readable report");
    assert_eq!(state.progress_percent, None);
    assert_eq!(deltas.len(), 1);
}

#[test]
fn an_oversized_payload_is_a_decode_error() {
    let codec = codec().with_max_payload_bytes(8);
    let error = codec
        .decode_frame(&BambuState::default(), frame(r#"{"print":{}}"#))
        .expect_err("payload is larger than the bound");
    assert!(matches!(error, AlgebraError::Decode { .. }));
}

#[test]
fn actions_parse_from_the_documented_shapes() {
    assert_eq!(
        parse_printer_action(&json!({ "action": "pause" })).expect("pause"),
        PrinterAction::Pause
    );
    assert_eq!(
        parse_printer_action(&json!({ "command": "resume" })).expect("resume"),
        PrinterAction::Resume
    );
    assert_eq!(
        parse_printer_action(&json!({ "action": "set_speed", "speed": "ludicrous" }))
            .expect("speed"),
        PrinterAction::SetSpeed(SpeedLevel::Ludicrous)
    );
    assert_eq!(
        parse_printer_action(&json!({ "action": "set_speed", "level": 1 })).expect("level"),
        PrinterAction::SetSpeed(SpeedLevel::Silent)
    );
    assert_eq!(
        parse_printer_action(&json!({ "action": "set_chamber_light", "on": true })).expect("light"),
        PrinterAction::SetChamberLight(true)
    );
    assert_eq!(
        parse_printer_action(&json!({ "action": "pushall" })).expect("pushall"),
        PrinterAction::PushAll
    );
    assert!(parse_printer_action(&json!({ "action": "explode" })).is_err());
    assert!(parse_printer_action(&json!({ "action": "set_speed" })).is_err());
}

#[test]
fn a_stop_is_only_allowed_while_a_job_is_active() {
    let codec = codec();
    let key = printer_key(SERIAL).expect("key");
    let command = || BambuCommand {
        schema: tag(PRINTER3D_SCHEMA_TAG),
        payload: json!({ "action": "stop" }),
    };

    assert!(codec
        .encode_command(&BambuState::default(), &key, command())
        .is_err());

    let state = BambuState {
        gcode_state: Some(GcodeState::Paused),
        ..BambuState::default()
    };
    let (next, frame) = codec
        .encode_command(&state, &key, command())
        .expect("stop a paused job");
    assert_eq!(next.sequence_id, 1);
    let body: Value = serde_json::from_slice(&frame.payload).expect("json");
    assert_eq!(body["print"]["command"], "stop");
}

#[test]
fn a_temperature_thing_is_not_commandable() {
    let codec = codec();
    let key = thing_key(SERIAL, BambuThing::NozzleTemperature).expect("key");
    let error = codec
        .encode_command(
            &BambuState::default(),
            &key,
            BambuCommand {
                schema: tag("temperature@1"),
                payload: json!({ "celsius": 20 }),
            },
        )
        .expect_err("a reading is not a control");
    assert!(matches!(error, AlgebraError::UnsupportedCommand { .. }));
}

#[test]
fn a_wrong_schema_or_foreign_key_is_refused() {
    let codec = codec();
    let key = thing_key(SERIAL, BambuThing::ChamberLight).expect("key");
    let error = codec
        .encode_command(
            &BambuState::default(),
            &key,
            BambuCommand {
                schema: tag(PRINTER3D_SCHEMA_TAG),
                payload: json!({ "on": true }),
            },
        )
        .expect_err("schema mismatch");
    assert!(matches!(error, AlgebraError::UnsupportedCommand { .. }));

    let foreign = printer_key("OTHERPRINTER").expect("foreign key");
    let error = codec
        .encode_command(
            &BambuState::default(),
            &foreign,
            BambuCommand {
                schema: tag(PRINTER3D_SCHEMA_TAG),
                payload: json!({ "action": "pushall" }),
            },
        )
        .expect_err("foreign key");
    assert!(matches!(error, AlgebraError::UnknownThing { .. }));
}

#[test]
fn keys_and_roles_round_trip() {
    for thing in BambuThing::ALL {
        let key = thing_key(SERIAL, thing).expect("key");
        assert_eq!(parse_thing_key(&key, SERIAL), Some(thing));
        assert_eq!(parse_thing_key(&key, "OTHER"), None);
    }
    assert_eq!(printer_slug(SERIAL), "01s00c123456789");
    assert_eq!(
        printer_key(SERIAL).expect("key").as_str(),
        "01s00c123456789/printer"
    );
}

#[test]
fn the_printer_descriptor_is_the_only_critical_one() {
    assert!(is_critical_schema_tag(PRINTER3D_SCHEMA_TAG));
    assert!(!is_critical_schema_tag(SWITCH_SCHEMA_TAG));
    assert!(!is_critical_schema_tag("temperature@1"));
}

#[test]
fn the_light_switch_accepts_only_a_boolean() {
    let codec = codec();
    let key = thing_key(SERIAL, BambuThing::ChamberLight).expect("key");
    assert!(codec
        .encode_command(
            &BambuState::default(),
            &key,
            BambuCommand {
                schema: tag(SWITCH_SCHEMA_TAG),
                payload: json!({ "on": "maybe" }),
            },
        )
        .is_err());
}
