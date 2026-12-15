//! `wrath routines add` and the app refuse the same sentences with the same reason when the hub
//! lacks what a routine needs. The sentences, homes and reasons are in the app's
//! `tests/hub_needs.json`, which the app's own test reads too.

use serde_json::{json, Value};
use wrath_cli::routines::read_sentence;
use wrath_routines::rooms::HomeLayout;
use wrath_routines::{HomeSnapshot, ThingRecord};

const SHARED: &str = include_str!("../../../apps/wrath-ui/tests/hub_needs.json");

fn home(devices: &Value) -> HomeSnapshot {
    let things: Vec<ThingRecord> = devices
        .as_array()
        .expect("a home is a list of devices")
        .iter()
        .map(|device| {
            serde_json::from_value(json!({
                "thing_id": { "id": device["path"], "generation": 1 },
                "primary_path": device["path"],
                "schemas_emitted": device["emits"],
                "schemas_accepted": device["accepts"],
            }))
            .expect("a device")
        })
        .collect();
    HomeSnapshot { things, scene_ids: Vec::new(), layout: HomeLayout::default() }
}

#[test]
fn the_command_line_refuses_what_the_hub_lacks_with_the_apps_words() {
    let shared: Value = serde_json::from_str(SHARED).expect("hub_needs.json is JSON");
    let mut wrong = Vec::new();
    for case in shared["sentences"].as_array().expect("sentences") {
        let sentence = case["sentence"].as_str().expect("a sentence");
        let home = home(&shared["homes"][case["home"].as_str().expect("a home")]);
        let want = case["refused"].as_str().map(str::to_owned);
        let got = read_sentence(sentence, &home, &[], Default::default()).err();
        if got != want {
            wrong.push(format!("{sentence}\n  want {want:?}\n  got  {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
