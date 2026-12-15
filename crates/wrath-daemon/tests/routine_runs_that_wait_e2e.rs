//! A routine that waits between its steps, set off by its trigger on a real hub: its last run
//! says how it went once it is done, a rename while it waits never cuts it short, a routine
//! changed or a hub stopped while it waits says what was not done, and routines that set each
//! other off say where the hub stopped them.
//!
//! Each hub is booted from a `wrath.toml` with switches that live in the hub. No test reads the
//! time of day: only how the switches end up and what each routine's last run says.

use std::path::{Path as FsPath, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use wrath_adapter_flow::{
    EmitAction, FilterPredicate, FlowListResponse, FlowSpec, RoutineRun, RunOutcome, ScriptStep, TransformSpec,
    TriggerRoute,
};
use wrath_core::{Event, GrantTarget, Origin, Path, PrincipalId, RouteFilter, SchemaName, SchemaPattern};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};
use uuid::Uuid;

const ROOT_TOKEN: &str = "wrath_e2e_root_token_waits_0123456789abcd";
const GUEST: &str = "/helpers/guest-mode";
const DESK: &str = "/helpers/desk-lamp";
const HALL: &str = "/helpers/hallway-light";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-waits-e2e-{}", Uuid::now_v7()));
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

fn hub_config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "wrath-waits-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"
time_zone = "Etc/UTC"

[flows]
enabled = true

[helpers]
enabled = true
owned_prefix = "/helpers"

[[helpers.input_booleans]]
path = "{GUEST}"
name = "Guest mode"
initial = false

[[helpers.input_booleans]]
path = "{DESK}"
name = "Desk lamp"
initial = false

[[helpers.input_booleans]]
path = "{HALL}"
name = "Hallway light"
initial = false
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| (name == "WRATH_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string()))
        .expect("fixture configuration")
}

fn switch_request(path: &str, on: bool) -> ScriptStep {
    ScriptStep::EmitRequest {
        target_path: p(path),
        schema: schema("switch@1"),
        deadline_ms: 5_000,
        payload_override: Some(json!({ "on": on })),
        idempotency_key_template: None,
    }
}

fn when_turns(path: &str, on: bool) -> (TriggerRoute, Vec<FilterPredicate>) {
    (
        // As the routines a sentence makes: set off by a change, never by the state a switch had.
        TriggerRoute::new(
            RouteFilter::new(GrantTarget::ExactPath(p(path)), SchemaPattern::Exact(schema("switch@1"))).with_retained(false),
        ),
        vec![FilterPredicate::FieldEquals { pointer: "on".into(), value: json!(on) }],
    )
}

/// "When Guest mode turns on, turn on the desk lamp, wait `wait_ms`, then turn it off."
fn desk_for_a_while(id: &str, name: &str, wait_ms: u64) -> FlowSpec {
    let (trigger_route, filter_predicates) = when_turns(GUEST, true);
    FlowSpec {
        id: id.to_owned(),
        name: Some(name.to_owned()),
        enabled: true,
        trigger_route,
        filter_predicates,
        transform: TransformSpec::Script {
            steps: vec![switch_request(DESK, true), ScriptStep::Delay { ms: wait_ms }, switch_request(DESK, false)],
        },
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: Vec::new(),
    }
}

/// "When `when` turns `on`, turn `then` `to`."
fn plain(id: &str, when: &str, on: bool, then: &str, to: bool) -> FlowSpec {
    let (trigger_route, filter_predicates) = when_turns(when, on);
    FlowSpec {
        id: id.to_owned(),
        name: None,
        enabled: true,
        trigger_route,
        filter_predicates,
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: p(then),
            schema: schema("switch@1"),
            deadline_ms: 5_000,
            payload_override: Some(json!({ "on": to })),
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

async fn save(daemon: &RunningDaemon, spec: FlowSpec) {
    let saved = ask_engine(daemon, "flow.upsert.request@1", json!({ "spec": spec })).await;
    assert_eq!(saved["ok"], json!(true), "{saved}");
}

async fn last_run(daemon: &RunningDaemon, id: &str) -> Option<RoutineRun> {
    let listed: FlowListResponse =
        serde_json::from_value(ask_engine(daemon, "flow.list.request@1", json!({})).await).expect("a list");
    listed.runs.get(id).cloned()
}

async fn eventually<F: std::future::Future<Output = bool>>(what: &str, mut done: impl FnMut() -> F) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn is_on(daemon: &RunningDaemon, path: &str) -> bool {
    let bus = daemon.bus();
    let thing = bus.paths().resolve(&p(path)).expect("the switch is there");
    bus.retained_event(thing, &schema("switch@1")).is_some_and(|event| event.payload["on"] == json!(true))
}

async fn set(daemon: &RunningDaemon, path: &str, on: bool) {
    let bus = daemon.bus();
    let thing = bus.paths().resolve(&p(path)).unwrap();
    bus.request(Event::request(thing, p(path), schema("switch@1"), json!({ "on": on }), 5_000, PrincipalId::root(), Origin::Human))
        .await
        .expect("the switch answers");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_set_off_by_its_trigger_that_waits_keeps_its_last_run_once_done() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    save(&daemon, desk_for_a_while("flow-desk", "Desk for a while", 1_000)).await;
    set(&daemon, GUEST, true).await;
    eventually("the desk lamp to come on", || async { is_on(&daemon, DESK) }).await;
    // While it waits, it has not run yet: its last run is not "Ran." before its last step.
    assert_eq!(last_run(&daemon, "flow-desk").await, None);
    eventually("the desk lamp to go off again", || async { !is_on(&daemon, DESK) }).await;
    eventually("its last run", || async { last_run(&daemon, "flow-desk").await.is_some() }).await;
    let run = last_run(&daemon, "flow-desk").await.unwrap();
    assert_eq!(run.outcome, RunOutcome::Ran, "{run:?}");
    // When it is told (after the wait, not when it was set off) is checked on the clock driven
    // by hand, in `a_routine_at_a_time_that_waits_is_told_as_of_when_it_was_done`.
    daemon.shutdown().await.expect("the hub stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renaming_a_routine_while_it_waits_never_cuts_it_short() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    save(&daemon, desk_for_a_while("flow-desk", "Desk for a while", 1_500)).await;
    set(&daemon, GUEST, true).await;
    eventually("the desk lamp to come on", || async { is_on(&daemon, DESK) }).await;
    // Renamed while it waits: the same routine, so the rest of it still happens.
    save(&daemon, desk_for_a_while("flow-desk", "Desk lamp a while", 1_500)).await;
    eventually("the desk lamp to go off after the wait", || async { !is_on(&daemon, DESK) }).await;
    eventually("its last run", || async { last_run(&daemon, "flow-desk").await.is_some() }).await;
    assert_eq!(last_run(&daemon, "flow-desk").await.unwrap().outcome, RunOutcome::Ran);
    daemon.shutdown().await.expect("the hub stops");
}

/// A rename leaves the run waiting, and the routine's: removing the routine afterwards still
/// stops it, so a routine that is gone never acts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_renamed_then_removed_while_it_waits_does_nothing_more() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    // After its wait it would turn the desk lamp off again.
    save(&daemon, desk_for_a_while("flow-desk", "Desk for a while", 1_500)).await;
    set(&daemon, GUEST, true).await;
    eventually("the desk lamp to come on", || async { is_on(&daemon, DESK) }).await;
    save(&daemon, desk_for_a_while("flow-desk", "Desk lamp a while", 1_500)).await;
    let removed = ask_engine(&daemon, "flow.remove.request@1", json!({ "id": "flow-desk" })).await;
    assert_eq!(removed["removed"], json!(true), "{removed}");
    assert_eq!(removed["cut_short"], json!(true), "{removed}");
    // A second routine with the same wait, set off now, ends after the removed one would have:
    // once it is done, the removed one's steps after the wait were not.
    save(&daemon, {
        let mut marker = desk_for_a_while("flow-marker", "Marker", 1_500);
        let (trigger_route, filter_predicates) = when_turns(GUEST, false);
        marker.trigger_route = trigger_route;
        marker.filter_predicates = filter_predicates;
        marker.transform =
            TransformSpec::Script { steps: vec![ScriptStep::Delay { ms: 1_500 }, switch_request(HALL, false)] };
        marker
    })
    .await;
    set(&daemon, GUEST, false).await;
    eventually("the later routine to be done", || async { last_run(&daemon, "flow-marker").await.is_some() }).await;
    assert!(is_on(&daemon, DESK), "the removed routine turned the desk lamp off after its wait");
    daemon.shutdown().await.expect("the hub stops");
}

/// A rename, then a real change while the run still waits: the run stops as it would have
/// without the rename, and says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_renamed_then_changed_while_it_waits_says_the_rest_was_not_done() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    save(&daemon, desk_for_a_while("flow-desk", "Desk for a while", 60_000)).await;
    set(&daemon, GUEST, true).await;
    eventually("the desk lamp to come on", || async { is_on(&daemon, DESK) }).await;
    save(&daemon, desk_for_a_while("flow-desk", "Desk lamp a while", 60_000)).await;
    assert_eq!(last_run(&daemon, "flow-desk").await, None, "a rename stops nothing");
    save(&daemon, desk_for_a_while("flow-desk", "Desk lamp a while", 30_000)).await;
    eventually("its last run", || async { last_run(&daemon, "flow-desk").await.is_some() }).await;
    let run = last_run(&daemon, "flow-desk").await.unwrap();
    assert_eq!(run.outcome, RunOutcome::Failed, "{run:?}");
    assert!(run.summary.contains("changed while it ran"), "{}", run.summary);
    assert!(is_on(&daemon, DESK), "the step after the wait was done all the same");
    daemon.shutdown().await.expect("the hub stops");
}

/// A rename, then the hub stops while the run still waits: told when the hub starts again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_stopped_after_a_rename_while_a_routine_waits_says_so_when_it_starts_again() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    save(&daemon, desk_for_a_while("flow-desk", "Desk for a while", 60_000)).await;
    set(&daemon, GUEST, true).await;
    eventually("the desk lamp to come on", || async { is_on(&daemon, DESK) }).await;
    save(&daemon, desk_for_a_while("flow-desk", "Desk lamp a while", 60_000)).await;
    daemon.shutdown().await.expect("the hub stops");

    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts again");
    eventually("the run cut short to be told", || async { last_run(&daemon, "flow-desk").await.is_some() }).await;
    let run = last_run(&daemon, "flow-desk").await.unwrap();
    assert_eq!(run.outcome, RunOutcome::Failed, "{run:?}");
    assert!(run.summary.contains("the hub stopped"), "{}", run.summary);
    daemon.shutdown().await.expect("the hub stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_changed_while_it_waits_says_the_rest_was_not_done() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    save(&daemon, desk_for_a_while("flow-desk", "Desk for a while", 60_000)).await;
    set(&daemon, GUEST, true).await;
    eventually("the desk lamp to come on", || async { is_on(&daemon, DESK) }).await;
    // A real change (another wait): the run in progress stops, and its last run says so.
    save(&daemon, desk_for_a_while("flow-desk", "Desk for a while", 30_000)).await;
    eventually("its last run", || async { last_run(&daemon, "flow-desk").await.is_some() }).await;
    let run = last_run(&daemon, "flow-desk").await.unwrap();
    assert_eq!(run.outcome, RunOutcome::Failed, "{run:?}");
    assert!(run.summary.contains("changed while it ran"), "{}", run.summary);
    daemon.shutdown().await.expect("the hub stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_stopped_while_a_routine_waits_says_so_when_it_starts_again() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    save(&daemon, desk_for_a_while("flow-desk", "Desk for a while", 60_000)).await;
    set(&daemon, GUEST, true).await;
    eventually("the desk lamp to come on", || async { is_on(&daemon, DESK) }).await;
    daemon.shutdown().await.expect("the hub stops");

    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts again");
    eventually("the run cut short to be told", || async { last_run(&daemon, "flow-desk").await.is_some() }).await;
    let run = last_run(&daemon, "flow-desk").await.unwrap();
    assert_eq!(run.outcome, RunOutcome::Failed, "{run:?}");
    assert!(run.summary.contains("the hub stopped"), "{}", run.summary);
    daemon.shutdown().await.expect("the hub stops");

    // Told once: the next start has nothing left to tell.
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts a third time");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(last_run(&daemon, "flow-desk").await.is_none());
    daemon.shutdown().await.expect("the hub stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routines_that_set_each_other_off_say_where_the_hub_stopped_them() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    let ids = ["loop-a", "loop-b", "loop-c", "loop-d"];
    save(&daemon, plain("loop-a", GUEST, true, HALL, true)).await;
    save(&daemon, plain("loop-b", HALL, true, GUEST, false)).await;
    save(&daemon, plain("loop-c", GUEST, false, HALL, false)).await;
    save(&daemon, plain("loop-d", HALL, false, GUEST, true)).await;
    set(&daemon, GUEST, true).await;
    // However far the chain goes, the hub stops it, and the routine whose step it refused does
    // not say it ran.
    eventually("a routine to say where the chain was stopped", || async {
        for id in ids {
            if let Some(run) = last_run(&daemon, id).await {
                if run.outcome == RunOutcome::Failed && run.summary.contains("set each other off") {
                    return true;
                }
            }
        }
        false
    })
    .await;
    daemon.shutdown().await.expect("the hub stops");
}
/// The clock, driven by hand: each tick stands for `when`.
fn tick(daemon: &RunningDaemon, when: chrono::DateTime<chrono::Utc>) {
    let bus = daemon.bus();
    let clock = p("/adapters/clock/minute");
    let _ = bus.schemas().register(wrath_core::Schema::new(schema("clock.tick@1"), json!({})).with_retained(false));
    let thing = match bus.paths().resolve(&clock) {
        Some(thing) => thing,
        None => {
            let _ = bus.paths().register_owned(clock.clone(), vec![schema("clock.tick@1")], vec![], PrincipalId::root());
            bus.paths().resolve(&clock).expect("the clock path")
        }
    };
    bus.emit(Event::fact(
        thing,
        clock,
        schema("clock.tick@1"),
        json!({ "schedule": "minute", "interval_ms": 60_000, "sequence": 1, "emitted_at": when.to_rfc3339() }),
        PrincipalId::root(),
        Origin::Adapter,
    ))
    .expect("the tick is sent");
}

/// A routine at a time of day that waits is told as of when it was done, not its time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_at_a_time_that_waits_is_told_as_of_when_it_was_done() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    let mut spec = desk_for_a_while("flow-desk-at-7", "Desk at 7", 400);
    spec.trigger_route = TriggerRoute::new(
        RouteFilter::new(
            GrantTarget::PathGlob(wrath_core::PathGlob::new("/adapters/clock/**").unwrap()),
            SchemaPattern::Exact(schema("clock.tick@1")),
        )
        .with_retained(false),
    );
    spec.filter_predicates = vec![FilterPredicate::at_time_local(7, 0)];
    save(&daemon, spec).await;
    // Seven in the morning on the clock's first day: no real date.
    let seven = chrono::DateTime::<chrono::Utc>::UNIX_EPOCH + chrono::Duration::hours(7) + chrono::Duration::seconds(9);
    tick(&daemon, seven);
    eventually("its last run", || async { last_run(&daemon, "flow-desk-at-7").await.is_some() }).await;
    let run = last_run(&daemon, "flow-desk-at-7").await.unwrap();
    assert_eq!(run.outcome, RunOutcome::Ran, "{run:?}");
    assert!(run.at - seven >= chrono::Duration::milliseconds(350), "{run:?}");
    assert!(!is_on(&daemon, DESK));
    daemon.shutdown().await.expect("the hub stops");
}

/// Removing a routine while it waits says the steps after the wait will not be done.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_a_routine_while_it_waits_says_it_was_cut_short() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    save(&daemon, desk_for_a_while("flow-desk", "Desk for a while", 60_000)).await;
    set(&daemon, GUEST, true).await;
    eventually("the desk lamp to come on", || async { is_on(&daemon, DESK) }).await;
    let removed = ask_engine(&daemon, "flow.remove.request@1", json!({ "id": "flow-desk" })).await;
    assert_eq!(removed["removed"], json!(true), "{removed}");
    assert_eq!(removed["cut_short"], json!(true), "{removed}");
    // A routine removed while nothing of it runs cuts nothing short.
    save(&daemon, desk_for_a_while("flow-idle", "Idle", 60_000)).await;
    let removed = ask_engine(&daemon, "flow.remove.request@1", json!({ "id": "flow-idle" })).await;
    assert_eq!(removed["removed"], json!(true), "{removed}");
    assert_ne!(removed["cut_short"], json!(true), "{removed}");
    daemon.shutdown().await.expect("the hub stops");
}

/// A routine whose starting device is not in the hub (removed from the configuration) says so,
/// rather than sitting on and never running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_whose_starting_device_is_gone_says_so() {
    let dir = TempDir::new();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.expect("the hub starts");
    save(&daemon, plain("flow-gone", "/helpers/visitors", true, DESK, true)).await;
    save(&daemon, plain("flow-here", GUEST, true, DESK, true)).await;
    eventually("the missing device to be told", || async { last_run(&daemon, "flow-gone").await.is_some() }).await;
    let run = last_run(&daemon, "flow-gone").await.unwrap();
    assert_eq!(run.outcome, RunOutcome::Failed, "{run:?}");
    assert!(run.summary.contains("/helpers/visitors"), "{}", run.summary);
    assert!(run.summary.contains("not in the hub"), "{}", run.summary);
    assert_eq!(last_run(&daemon, "flow-here").await, None, "a routine whose device is there says nothing");
    daemon.shutdown().await.expect("the hub stops");
}
