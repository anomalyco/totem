//! A change to a helper is answered as done only once it will survive a restart.
//!
//! The values switches, numbers, choices, counters and timers hold are kept in a file in the
//! hub's data folder. When that folder cannot be written, a change is refused with a sentence
//! naming the folder and why, the helper keeps the value it had, the integration says saving
//! is failing, and it recovers on its own once the folder can be written again.

#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use wrath_adapter_helpers::config::HelpersConfig;
use wrath_adapter_helpers::counter::CounterConfig;
use wrath_adapter_helpers::input_boolean::InputBooleanConfig;
use wrath_adapter_helpers::input_number::InputNumberConfig;
use wrath_adapter_helpers::input_select::InputSelectConfig;
use wrath_adapter_helpers::schemas::{self, TimerAction, TimerRequest};
use wrath_adapter_sdk::schemas::{adapter_error, switch};
use wrath_adapter_sdk::{SdkResult, TestHarness};
use wrath_core::{Event, EventKind, SchemaName};

const SWITCH: &str = "/helpers/porch";
const NUMBER: &str = "/helpers/target-temp";
const CHOICE: &str = "/helpers/mode";
const COUNTER: &str = "/helpers/visits";
const TIMER: &str = "/helpers/tea";

/// A data folder of its own, made writable again and removed when the test ends.
struct DataFolder(PathBuf);

impl DataFolder {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wrath-helpers-saving-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("data folder");
        Self(dir)
    }

    fn file(&self) -> PathBuf {
        self.0.join("helpers.json")
    }

    fn read_only(&self) {
        set_mode(&self.0, 0o500);
    }

    fn writable(&self) {
        set_mode(&self.0, 0o700);
    }
}

impl Drop for DataFolder {
    fn drop(&mut self) {
        self.writable();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn set_mode(dir: &Path, mode: u32) {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).expect("change the folder's mode");
}

fn config(folder: &DataFolder) -> HelpersConfig {
    HelpersConfig::new("/helpers")
        .with_state_file(folder.file())
        .with_save_retry_every(Duration::from_millis(20))
        .with_input_boolean(InputBooleanConfig::new(SWITCH, "Porch", true))
        .with_input_number(InputNumberConfig::new(NUMBER, "Target temperature", 10.0, 30.0, 1.0, 22.0))
        .with_input_select(InputSelectConfig::new(
            CHOICE,
            "Mode",
            vec!["home".to_owned(), "away".to_owned()],
        ))
        .with_counter(CounterConfig::new(COUNTER, "Visits"))
        .with_timer(wrath_adapter_helpers::timer::TimerConfig::new(TIMER, "Tea timer", 300.0))
}

async fn boot(config: HelpersConfig) -> SdkResult<TestHarness> {
    let harness = TestHarness::new();
    let app = common::helpers_app(config)?;
    common::mount_helpers(&harness, app).await?;
    Ok(harness)
}

fn retained(harness: &TestHarness, path: &str, schema: &SchemaName) -> Value {
    common::retained_payload(harness, path, schema)
        .unwrap_or_else(|| panic!("no retained {schema} payload is held for {path}"))
}

/// Every change the five kinds take, each one that moves its helper.
async fn changes(harness: &TestHarness) -> Vec<(&'static str, Event)> {
    let timer = serde_json::to_value(TimerRequest {
        action: TimerAction::Start,
        duration_secs: Some(600.0),
    })
    .expect("timer request");
    vec![
        (
            "switch",
            harness.request(SWITCH, switch(), json!({ "on": false })).await.expect("routed"),
        ),
        (
            "toggle",
            harness
                .request(SWITCH, schemas::switch_toggle_request(), json!({}))
                .await
                .expect("routed"),
        ),
        (
            "number",
            harness
                .request(NUMBER, schemas::helper_number_request(), json!({ "action": "set", "value": 26 }))
                .await
                .expect("routed"),
        ),
        (
            "choice",
            harness
                .request(CHOICE, schemas::helper_select_request(), json!({ "action": "select", "option": "away" }))
                .await
                .expect("routed"),
        ),
        (
            "counter",
            harness
                .request(COUNTER, schemas::helper_counter_request(), json!({ "action": "increment" }))
                .await
                .expect("routed"),
        ),
        (
            "timer",
            harness.request(TIMER, schemas::helper_timer_request(), timer).await.expect("routed"),
        ),
    ]
}

fn assert_refused_naming_the_folder(what: &str, answer: &Event, folder: &DataFolder) {
    assert!(matches!(answer.kind, EventKind::Response { .. }), "{what}: {answer:?}");
    assert_eq!(answer.schema, adapter_error(), "{what}: a change that was not kept is refused: {}", answer.payload);
    assert_eq!(answer.payload["code"], json!("not_kept"), "{what}: {}", answer.payload);
    let message = answer.payload["message"].as_str().unwrap_or_default();
    assert!(message.contains(&folder.0.display().to_string()), "{what}: names the data folder: {message}");
    assert!(message.contains("may not write"), "{what}: says why: {message}");
    assert!(message.contains("Nothing was changed"), "{what}: {message}");
}

fn assert_unchanged(harness: &TestHarness) {
    assert_eq!(retained(harness, SWITCH, &switch()), json!({ "on": true }));
    assert_eq!(retained(harness, SWITCH, &schemas::helper_boolean()), json!({ "on": true }));
    assert_eq!(retained(harness, NUMBER, &schemas::helper_number())["value"], json!(22.0));
    assert_eq!(retained(harness, CHOICE, &schemas::helper_select())["option"], json!("home"));
    assert_eq!(retained(harness, COUNTER, &schemas::helper_counter())["value"], json!(0));
    assert_eq!(retained(harness, TIMER, &schemas::helper_timer())["state"], json!("idle"));
}

async fn health_where(harness: &TestHarness, predicate: impl Fn(&Value) -> bool) -> Value {
    if let Some(now) = common::retained_payload(harness, "/helpers/connection", &SchemaName::adapter_health()) {
        if predicate(&now) {
            return now;
        }
    }
    common::expect_fact_where(harness, "/helpers/connection", SchemaName::adapter_health(), predicate).await
}

#[tokio::test]
async fn a_change_that_cannot_be_kept_is_refused_and_the_helper_keeps_its_value() {
    let folder = DataFolder::new("refused");
    let harness = boot(config(&folder)).await.expect("adapter mounts");
    folder.read_only();

    for (what, answer) in changes(&harness).await {
        assert_refused_naming_the_folder(what, &answer, &folder);
    }
    assert_unchanged(&harness);

    let failing = health_where(&harness, |report| report["status"] != json!("running")).await;
    let reason = failing["reason"].as_str().unwrap_or_default();
    assert!(reason.starts_with("Saving is failing"), "{failing}");
    assert!(reason.contains(&folder.0.display().to_string()), "{failing}");

    // It recovers on its own, without a change being made.
    folder.writable();
    health_where(&harness, |report| report["status"] == json!("running")).await;

    // And a change is kept once more.
    harness.drain_events();
    let answer = harness.request(SWITCH, switch(), json!({ "on": false })).await.expect("routed");
    assert_eq!(answer.payload, json!({ "on": false }));
    let kept: Value = serde_json::from_slice(&std::fs::read(folder.file()).expect("kept")).expect("json");
    assert_eq!(kept["helpers"][SWITCH], json!({ "on": false }));
}

#[tokio::test]
async fn nothing_refused_comes_back_after_a_restart() {
    let folder = DataFolder::new("restart");
    {
        let harness = boot(config(&folder)).await.expect("adapter mounts");
        folder.read_only();
        let _ = changes(&harness).await;
        harness.shutdown();
    }
    folder.writable();
    let harness = boot(config(&folder)).await.expect("adapter mounts again");
    assert_unchanged(&harness);
}

#[tokio::test]
async fn a_meter_restores_its_total_and_counts_only_the_next_delta() {
    use wrath_adapter_helpers::utility_meter::{MeterSource, UtilityMeterConfig};

    let folder = DataFolder::new("meter");
    let path = "/helpers/meter";
    let config = config(&folder).with_utility_meter(UtilityMeterConfig::new(
        path, "Meter", "/grid", MeterSource::Energy, schemas::MeterCycle::Daily,
    ));
    for (prior, samples) in [(0, vec![30, 34]), (4, vec![37])] {
        let h = boot(config.clone()).await.unwrap();
        assert_eq!(retained(&h, path, &schemas::utility_meter())["total"].as_f64(), Some(f64::from(prior)));
        let schema = MeterSource::Energy.schema();
        h.register_schema(wrath_core::Schema::new(schema.clone(), json!({"type":"object"}))).unwrap();
        h.register_thing("/grid", vec![schema.clone()], vec![]).unwrap();
        h.drain_events();
        for sample in samples {
            h.emit("/grid", schema.clone(), json!({"kwh": sample})).unwrap();
            let event = h.next_fact_matching(path, schemas::utility_meter(), Duration::from_secs(2)).await.unwrap();
            assert_eq!(event.payload["total"].as_f64(), Some(f64::from(sample - 30)));
        }
        // The acknowledged switch write is a barrier for autonomous meter saves.
        h.request(SWITCH, switch(), json!({"on":prior != 0})).await.unwrap();
        h.shutdown();
    }
}

#[tokio::test]
async fn a_switch_keeps_its_value_when_its_path_changes() {
    let folder = DataFolder::new("renamed");
    let harness = boot(config(&folder)).await.unwrap();
    harness.request(SWITCH, switch(), json!({"on":false})).await.unwrap();
    harness.shutdown();
    let mut next = config(&folder);
    next.input_booleans[0].path = "/helpers/entry".into();
    let restarted = boot(next).await.unwrap();
    assert_eq!(retained(&restarted, "/helpers/entry", &switch()), json!({"on":false}));
}

#[tokio::test]
async fn a_change_answered_as_done_is_on_disk() {
    let folder = DataFolder::new("kept");
    let harness = boot(config(&folder)).await.expect("adapter mounts");
    for (what, answer) in changes(&harness).await {
        assert_ne!(answer.schema, adapter_error(), "{what}: {}", answer.payload);
    }
    // Read straight away: an answer of done means the value is already on disk.
    let kept: Value = serde_json::from_slice(&std::fs::read(folder.file()).expect("kept")).expect("json");
    assert_eq!(kept["helpers"][SWITCH], json!({ "on": true }), "switched off, then toggled back on");
    assert_eq!(kept["helpers"][NUMBER]["value"], json!(26.0));
    assert_eq!(kept["helpers"][CHOICE]["option"], json!("away"));
    assert_eq!(kept["helpers"][COUNTER]["value"], json!(1));
    assert_eq!(kept["helpers"][TIMER]["state"], json!("active"));
}
