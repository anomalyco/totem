//! A routine on the demo hub that unlocks the simulated lock waits for a person, as on the hub.
//!
//! The demo hub is what newcomers try first. Its routines engine once had no rule for locks,
//! garage doors and the alarm, so a routine "when the patio light turns on, unlock the front
//! door" unlocked the door a moment after the light came on, with no approval asked.

use std::time::Duration;

use serde_json::{json, Value};
use simulated_home::{start_simulated_home, RunningSimulatedHome, SimulatedHomeConfig};
use wrath_core::{
    DeliveryClass, Event, EventKind, GrantApprovalPayload, GrantAskPayload, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, Route, RouteFilter, SchemaName, SchemaPattern, Subscription,
    SubscriberClass,
};

const LOCK: &str = "/simulated/rooms/living-room/front-door-lock";
const PATIO_LIGHT: &str = "/simulated/rooms/patio/patio-light";
const CEILING_LAMP: &str = "/simulated/rooms/living-room/ceiling-lamp";
/// Bounds every wait so a broken build fails instead of hanging; never asserted on.
const WAIT: Duration = Duration::from_secs(15);

fn path(raw: &str) -> Path {
    Path::new(raw).expect("valid path")
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("valid schema")
}

async fn boot() -> RunningSimulatedHome {
    boot_ticking(20).await
}

/// The demo hub with its simulation ticking every `tick_ms`.
async fn boot_ticking(tick_ms: u64) -> RunningSimulatedHome {
    start_simulated_home(SimulatedHomeConfig {
        bind: "127.0.0.1:0".parse().expect("loopback"),
        homekit_port: 0,
        tick_ms,
        ..SimulatedHomeConfig::default()
    })
    .await
    .expect("the demo hub starts")
}

/// The owner sends `payload` to `target` and waits for the answer.
async fn owner_request(home: &RunningSimulatedHome, target: &str, name: &str, payload: Value) -> Event {
    let thing = home.bus.paths().resolve(&path(target)).expect("mounted");
    let event = Event::request(
        thing,
        path(target),
        schema(name),
        payload,
        5_000,
        PrincipalId::root(),
        Origin::Human,
    );
    tokio::time::timeout(WAIT, home.bus.request(event))
        .await
        .expect("an answer")
        .expect("the request is taken")
}

fn watch(home: &RunningSimulatedHome, target: GrantTarget, name: &str) -> Subscription {
    home.bus.subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(target, SchemaPattern::Exact(schema(name))),
        DeliveryClass::Latest { capacity: 64 },
    ))
}

async fn next(sub: &Subscription, what: &str) -> Event {
    tokio::time::timeout(WAIT, sub.recv())
        .await
        .unwrap_or_else(|_| panic!("no {what} arrived"))
        .expect("the bus is running")
        .event
}

/// Installs "when the patio light turns on, unlock the front door" on the demo hub.
async fn install_unlock_routine(home: &RunningSimulatedHome) {
    let answer = owner_request(
        home,
        "/adapters/flow",
        "flow.upsert.request@1",
        json!({ "spec": {
            "id": "unlock-on-patio-light",
            "enabled": true,
            "trigger_route": {
                "filter": {
                    "target": { "kind": "path_glob", "value": PATIO_LIGHT },
                    "schema": { "kind": "exact", "value": "switch@1" },
                    "include_retained": false
                },
                "delivery": { "class": "latest", "capacity": 64 },
                "execution_mode": { "mode": "single" }
            },
            "filter_predicates": [{ "op": "field_equals", "pointer": "/on", "value": true }],
            "transform": { "kind": "identity" },
            "conditions": [],
            "emit_actions": [{
                "kind": "emit_request",
                "target_path": LOCK,
                "schema": "lock.request@1",
                "deadline_ms": 5000,
                "payload_override": { "locked": false }
            }]
        }}),
    )
    .await;
    assert!(matches!(answer.kind, EventKind::Response { .. }), "routine saved: {answer:?}");
}

fn lock_target(home: &RunningSimulatedHome) -> bool {
    let house = home.house.lock();
    let lock = house
        .devices()
        .iter()
        .find(|device| device.path.as_str() == LOCK)
        .expect("the demo has a lock");
    lock.state.lock_target
}

fn answer(ask: &GrantAskPayload, approved: bool) -> GrantApprovalPayload {
    GrantApprovalPayload {
        approval_id: ask.approval_id,
        correlation_id: ask.correlation_id,
        payload_hash: ask.payload_hash.clone(),
        expires_at: ask.expires_at,
        approved,
        reason: None,
    }
}

/// The routine's unlock is held for a person; returns what it asks.
async fn trigger_and_wait_for_ask(home: &RunningSimulatedHome) -> GrantAskPayload {
    let asks = watch(home, GrantTarget::PathGlob(PathGlob::any()), "grant.ask@1");
    install_unlock_routine(home).await;
    owner_request(home, PATIO_LIGHT, "switch.request@1", json!({ "on": false })).await;
    owner_request(home, PATIO_LIGHT, "switch.request@1", json!({ "on": true })).await;
    let ask: GrantAskPayload =
        serde_json::from_value(next(&asks, "approval request for the routine's unlock").await.payload)
            .expect("an approval request");
    assert_eq!(ask.path.as_str(), LOCK);
    ask
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_unlock_on_the_demo_hub_waits_and_a_denial_keeps_the_door_locked() {
    let home = boot().await;
    assert!(lock_target(&home), "the demo's door starts locked");
    let ask = trigger_and_wait_for_ask(&home).await;
    assert!(lock_target(&home), "the door was told to unlock before anyone allowed it");

    let runs = watch(&home, GrantTarget::ExactPath(path("/adapters/flow")), "routine.run@1");
    home.bus
        .submit_approval(&PrincipalId::root(), answer(&ask, false))
        .expect("the owner denies it");
    let run = next(&runs, "routine run").await;
    assert_eq!(run.payload["outcome"], json!("failed"), "{run:?}");
    assert!(lock_target(&home), "a denied unlock reached the door");
    home.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_unlock_on_the_demo_hub_happens_once_the_owner_allows_it() {
    let home = boot().await;
    let ask = trigger_and_wait_for_ask(&home).await;
    let lock_facts = watch(&home, GrantTarget::ExactPath(path(LOCK)), "lock@1");
    home.bus
        .submit_approval(&PrincipalId::root(), answer(&ask, true))
        .expect("the owner allows it");
    loop {
        let fact = next(&lock_facts, "lock state").await;
        if fact.payload["locked"] == json!(false) {
            break;
        }
    }
    assert!(!lock_target(&home));
    // An approval answers one request, once.
    assert!(home.bus.submit_approval(&PrincipalId::root(), answer(&ask, true)).is_err());
    home.shutdown().await;
}

/// Whether the demo's ceiling lamp is on.
fn lamp_on(home: &RunningSimulatedHome) -> bool {
    let house = home.house.lock();
    house
        .devices()
        .iter()
        .find(|device| device.path.as_str() == CEILING_LAMP)
        .expect("the demo has a ceiling lamp")
        .state
        .on
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn running_a_demo_routine_by_hand_does_what_it_says() {
    // No simulated motion while the test runs: only the run by hand can turn the lamp on.
    let home = boot_ticking(3_600_000).await;
    let lamp = home.bus.paths().resolve(&path(CEILING_LAMP)).expect("mounted");
    let initial = home.bus.retained_event(lamp, &schema("switch@1"))
        .expect("the lamp has reported its state before boot returns");
    assert_eq!(initial.payload["on"], lamp_on(&home));
    owner_request(
        &home,
        CEILING_LAMP,
        "switch.request@1",
        json!({ "on": false }),
    )
    .await;
    assert!(!lamp_on(&home));
    let ran = owner_request(
        &home,
        "/adapters/flow",
        "flow.run.request@1",
        json!({ "id": "living-room-motion-light" }),
    )
    .await;
    assert_eq!(ran.payload["ran"], json!(true), "{ran:?}");
    tokio::time::timeout(WAIT, async {
        while !lamp_on(&home) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the routine run by hand turns the lamp on");
    home.shutdown().await;
}
