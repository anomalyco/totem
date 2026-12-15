//! A routine at a time of day across real hub restarts: a time that came while the hub was
//! down runs late when the hub is back soon enough, is recorded as missed when it is not, and
//! never runs twice.
//!
//! Each hub is booted from a `wrath.toml` over the same data folder. The clock is driven by
//! hand: every tick is written with the time it stands for, so nothing depends on the time of
//! day the test runs at.

use std::path::{Path as FsPath, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeZone, Utc};
use serde_json::{json, Value};
use wrath_adapter_flow::{EmitAction, FilterPredicate, FlowListResponse, FlowSpec, RunOutcome, TransformSpec, TriggerRoute};
use wrath_core::{
    Event, GrantTarget, Origin, Path, PathGlob, PrincipalId, RouteFilter, Schema, SchemaName, SchemaPattern,
};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};
use uuid::Uuid;

const ROOT_TOKEN: &str = "wrath_e2e_root_token_times_0123456789abcd";
const CLOCK: &str = "/adapters/clock/minute";
const PORCH: &str = "/helpers/porch-light";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-times-e2e-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("create temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

fn at(h: u32, mi: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 5, h, mi, s).unwrap()
}

/// A hub with a porch light, routines, and no clock of its own: the test is the clock.
fn hub_config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "wrath-times-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"
time_zone = "Asia/Dhaka"

[flows]
enabled = true

[helpers]
enabled = true
owned_prefix = "/helpers"

[[helpers.input_booleans]]
path = "{PORCH}"
name = "Porch light"
initial = false
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| (name == "WRATH_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string()))
        .expect("fixture configuration")
}

/// A routine that turns the porch light on at `hour:minute` in the home's zone.
fn porch_at(id: &str, hour: u8, minute: u8) -> FlowSpec {
    FlowSpec {
        id: id.to_owned(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/clock/**").unwrap()),
            SchemaPattern::Exact(schema("clock.tick@1")),
        )),
        filter_predicates: vec![FilterPredicate::at_time_local(hour, minute)],
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: p(PORCH),
            schema: schema("switch@1"),
            deadline_ms: 5_000,
            payload_override: Some(json!({ "on": true })),
            idempotency_key_template: None,
        }],
    }
}

async fn ask_engine(daemon: &RunningDaemon, request: &str, payload: Value) -> Value {
    let bus = daemon.bus();
    let flow = bus.paths().resolve(&p("/adapters/flow")).expect("the routines engine runs");
    bus.request(Event::request(flow, p("/adapters/flow"), schema(request), payload, 5_000, PrincipalId::root(), Origin::Human))
        .await
        .expect("the routines engine answers")
        .payload
}

// A device can publish its new state before the engine records the run that changed it.
async fn wait_for_run(daemon: &RunningDaemon, id: &str) -> wrath_adapter_flow::RoutineRun {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut listed: FlowListResponse =
            serde_json::from_value(ask_engine(daemon, "flow.list.request@1", json!({})).await).expect("a list");
        assert!(listed.ok, "failed to list routines: {:?}", listed.error);
        if let Some(run) = listed.runs.remove(id) {
            return run;
        }
        assert!(Instant::now() < deadline, "no run recorded for {id}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for<F: std::future::Future<Output = bool>>(what: &str, mut done: impl FnMut() -> F) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn porch_on(daemon: &RunningDaemon) -> bool {
    let bus = daemon.bus();
    let thing = bus.paths().resolve(&p(PORCH)).expect("the porch light is there");
    bus.retained_event(thing, &schema("switch@1")).is_some_and(|event| event.payload["on"] == json!(true))
}

/// The clock, driven by hand: mounted once per hub, each tick written at `when`.
fn tick(daemon: &RunningDaemon, when: DateTime<Utc>) {
    let bus = daemon.bus();
    let _ = bus.schemas().register(Schema::new(schema("clock.tick@1"), json!({})).with_retained(false));
    let thing = match bus.paths().resolve(&p(CLOCK)) {
        Some(thing) => thing,
        None => {
            let _ = bus.paths().register_owned(p(CLOCK), vec![schema("clock.tick@1")], vec![], PrincipalId::root());
            bus.paths().resolve(&p(CLOCK)).expect("the clock path")
        }
    };
    bus.emit(Event::fact(
        thing,
        p(CLOCK),
        schema("clock.tick@1"),
        json!({ "schedule": "minute", "interval_ms": 60_000, "sequence": 1, "emitted_at": when.to_rfc3339() }),
        PrincipalId::root(),
        Origin::Adapter,
    ))
    .expect("the tick is sent");
}

fn kept_times(dir: &TempDir) -> Value {
    std::fs::read(dir.0.join("routine-times.json"))
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or(Value::Null)
}

async fn turn_porch_off(daemon: &RunningDaemon) {
    let bus = daemon.bus();
    let thing = bus.paths().resolve(&p(PORCH)).unwrap();
    bus.request(Event::request(thing, p(PORCH), schema("switch@1"), json!({ "on": false }), 5_000, PrincipalId::root(), Origin::Human))
        .await
        .expect("the porch light answers");
    assert!(!porch_on(daemon));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_time_missed_across_a_restart_runs_late_once_or_is_recorded_as_missed() {
    let dir = TempDir::new();

    // ---- First run: two routines, at 7:00 and 8:00 in Dhaka (01:00 and 02:00 UTC). The hub
    // sees 6:58 and 6:59, then stops.
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    for (id, hour) in [("flow-porch-at-7", 7), ("flow-porch-at-8", 8)] {
        let saved = ask_engine(&daemon, "flow.upsert.request@1", json!({ "spec": porch_at(id, hour, 0) })).await;
        assert_eq!(saved["ok"], json!(true), "{saved}");
    }
    tick(&daemon, at(0, 58, 9));
    tick(&daemon, at(0, 59, 9));
    wait_for("the hub to keep how far it has seen", || async { kept_times(&dir)["hub_through"] == json!("2026-12-05T00:58:09Z") }).await;
    daemon.shutdown().await.expect("the hub stops");

    // ---- Back at 7:04: 7:00 came while it was down, four minutes ago. It runs, late, once.
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts again");
    assert!(!porch_on(&daemon));
    tick(&daemon, at(1, 4, 9));
    wait_for("the late run", || async { porch_on(&daemon) }).await;
    let run = wait_for_run(&daemon, "flow-porch-at-7").await;
    assert_eq!(run.outcome, RunOutcome::RanLate);
    assert_eq!(run.summary, "Ran at 7:04 AM instead of 7:00 AM: the hub was not running at 7:00 AM.");
    turn_porch_off(&daemon).await;
    tick(&daemon, at(1, 5, 9));
    wait_for("the hub to keep how far it has seen", || async { kept_times(&dir)["hub_through"] == json!("2026-12-05T01:04:09Z") }).await;
    assert!(!porch_on(&daemon), "7:00 runs once");
    daemon.shutdown().await.expect("the hub stops");

    // ---- Restarted within the same minutes: 7:00 was handled, so it does not run again.
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts a third time");
    tick(&daemon, at(1, 5, 39));
    tick(&daemon, at(1, 6, 39));
    wait_for("the hub to keep how far it has seen", || async { kept_times(&dir)["hub_through"] == json!("2026-12-05T01:05:39Z") }).await;
    assert!(!porch_on(&daemon), "never twice for one time");
    daemon.shutdown().await.expect("the hub stops");

    // ---- Back at 8:30: 8:00 came half an hour ago, too long to run now. It is recorded as
    // missed, and the porch is left alone.
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts a fourth time");
    tick(&daemon, at(2, 30, 9));
    let missed = wait_for_run(&daemon, "flow-porch-at-8").await;
    assert_eq!(missed.outcome, RunOutcome::Missed);
    assert_eq!(missed.summary, "Didn't run at 8:00 AM: the hub was not running then. It runs at its next time.");
    assert!(!porch_on(&daemon));
    daemon.shutdown().await.expect("the hub stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hub_publishes_its_time_zone_for_the_app_and_the_command_line() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    let bus = daemon.bus();
    let deadline = Instant::now() + Duration::from_secs(10);
    let zone = loop {
        let published = bus
            .paths()
            .resolve(&p("/system/time-zone"))
            .and_then(|thing| bus.retained_event(thing, &schema("home.time_zone@1")))
            .map(|event| event.payload);
        if let Some(zone) = published {
            break zone;
        }
        assert!(Instant::now() < deadline, "the zone was never published");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(zone["name"], json!("Asia/Dhaka"));
    assert_eq!(zone["offset_minutes"], json!(360));
    assert!(!zone["offsets"].as_array().unwrap().is_empty(), "{zone}");
    daemon.shutdown().await.expect("the hub stops");
}
