//! One WLED strip is one device: its on and off, brightness, color, color temperature, effect
//! and preset are all controls of that one device. Its segments are devices of their own only
//! when the strip has several, and every control a device offers works.
//!
//! Before, each aspect was a device of its own named after its last path part, so one strip
//! with two segments was 16 devices, three of them called "Brightness", and every one of them
//! offered every control while refusing all but its own.

use std::collections::BTreeMap;

use serde_json::json;
use totem_adapter_sdk::pure::{SchemaTag, ThingDelta, ThingKey};
use totem_adapter_wled::{WledCodec, WledCommand, WledState, STATE_FIXTURE};

const ALL: [&str; 5] = ["switch@1", "brightness@1", "color@1", "color_temp@1", "wled.effect@1"];

/// Every device a document implies, with the schemas it declares and the states it reports.
fn devices(body: &[u8]) -> BTreeMap<String, (Vec<String>, BTreeMap<String, serde_json::Value>)> {
    let (_, deltas) = WledCodec::new().decode_state(&WledState::default(), 200, body).expect("decode");
    let mut found: BTreeMap<String, (Vec<String>, BTreeMap<String, serde_json::Value>)> = BTreeMap::new();
    for delta in deltas {
        if let ThingDelta::Upsert { key, schemas, state } = delta {
            let entry = found.entry(key.as_str().to_string()).or_default();
            let mut declared: Vec<String> = schemas.iter().map(|tag| tag.as_str().to_string()).collect();
            declared.sort();
            if entry.0.is_empty() {
                entry.0 = declared;
            } else {
                assert_eq!(entry.0, declared, "{key} declares one set of schemas");
            }
            entry.1.insert(schemas[0].as_str().to_string(), state);
        }
    }
    found
}

fn sorted(tags: &[&str]) -> Vec<String> {
    let mut tags: Vec<String> = tags.iter().map(|tag| (*tag).to_string()).collect();
    tags.sort();
    tags
}

#[test]
fn a_strip_with_two_segments_is_three_devices_each_with_every_control() {
    let found = devices(STATE_FIXTURE);
    assert_eq!(
        found.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["seg/0", "seg/1", "strip"],
        "one strip and its two segments"
    );
    for (key, (schemas, states)) in &found {
        assert_eq!(schemas, &sorted(&ALL), "{key} offers every control a strip has");
        for tag in ALL {
            assert!(states.contains_key(tag), "{key} reports {tag}");
        }
    }
    // The preset is part of the strip's effect, not a device of its own.
    assert_eq!(found["strip"].1["wled.effect@1"]["preset"], json!(3));
}

#[test]
fn a_strip_with_one_segment_is_one_device() {
    let body = br#"{"on":true,"bri":128,"mainseg":0,"seg":[{"id":0,"on":true,"bri":255,"col":[[255,160,0]],"cct":127,"fx":0,"pal":0}]}"#;
    let found = devices(body);
    assert_eq!(found.keys().map(String::as_str).collect::<Vec<_>>(), vec!["strip"]);
}

#[test]
fn every_control_a_strip_or_segment_offers_works() {
    let codec = WledCodec::new();
    let (state, _) = codec.decode_state(&WledState::default(), 200, STATE_FIXTURE).expect("decode");
    let commands: [(&str, WledCommand); 6] = [
        ("switch@1", WledCommand { on: Some(false), ..WledCommand::default() }),
        ("brightness@1", WledCommand { level: Some(0.4), ..WledCommand::default() }),
        ("color@1", WledCommand { hue: Some(120.0), saturation: Some(1.0), ..WledCommand::default() }),
        ("color_temp@1", WledCommand { kelvin: Some(3_000), ..WledCommand::default() }),
        ("wled.effect@1", WledCommand { effect: Some(2), ..WledCommand::default() }),
        ("wled.effect@1", WledCommand { palette: Some(1), ..WledCommand::default() }),
    ];
    for key in ["strip", "seg/0", "seg/1"] {
        for (tag, command) in &commands {
            let spec = codec.encode_command(
                &state,
                &ThingKey::new(key).unwrap(),
                &SchemaTag::new(*tag).unwrap(),
                command.clone(),
            );
            assert!(spec.is_ok(), "{tag} on {key}: {spec:?}");
        }
    }
    let preset = codec.encode_command(
        &state,
        &ThingKey::new("strip").unwrap(),
        &SchemaTag::new("wled.effect@1").unwrap(),
        WledCommand { preset: Some(2), ..WledCommand::default() },
    );
    assert!(preset.is_ok(), "a preset on the strip: {preset:?}");
}
