//! What a person sees and can answer when a routine asks to change a protected device, read
//! over the API the app and `totem approvals` use.
//!
//! A routine's approval once carried no change ("no payload"), so it could not be allowed from
//! `totem approvals`, and it expired after the routine's five-second step time. Asking again
//! raised a second approval, and a lock that was already locked was still asked about.

use std::time::Duration;

use serde_json::{json, Value};
use simulated_home::{start_simulated_home, RunningSimulatedHome, SimulatedHomeConfig};
use totem_core::{Event, EventKind, Origin, Path, PrincipalId, SchemaName};

const LOCK: &str = "/simulated/rooms/living-room/front-door-lock";
const PATIO_LIGHT: &str = "/simulated/rooms/patio/patio-light";
const ROUTINE: &str = "Front door on patio light";
/// Bounds every wait so a broken build fails instead of hanging; never asserted on.
const WAIT: Duration = Duration::from_secs(15);

async fn boot() -> RunningSimulatedHome {
    start_simulated_home(SimulatedHomeConfig {
        bind: "127.0.0.1:0".parse().expect("loopback"),
        homekit_port: 0,
        tick_ms: 20,
        ..SimulatedHomeConfig::default()
    })
    .await
    .expect("the demo hub starts")
}

async fn owner_request(home: &RunningSimulatedHome, target: &str, name: &str, payload: Value) -> Event {
    let path = Path::new(target).expect("path");
    let thing = home.bus.paths().resolve(&path).expect("mounted");
    let event = Event::request(
        thing,
        path,
        SchemaName::parse(name).expect("schema"),
        payload,
        5_000,
        PrincipalId::root(),
        Origin::Human,
    );
    tokio::time::timeout(WAIT, home.bus.request(event))
        .await
        .expect("an answer")
        .expect("taken")
}

/// Saves a routine that, when the patio light turns on, sends `changes` to the lock in order.
async fn save_routine(home: &RunningSimulatedHome, changes: &[Value]) {
    let actions: Vec<Value> = changes
        .iter()
        .map(|change| {
            json!({
                "kind": "emit_request",
                "target_path": LOCK,
                "schema": "lock.request@1",
                "deadline_ms": 5000,
                "payload_override": change
            })
        })
        .collect();
    let answer = owner_request(
        home,
        "/adapters/flow",
        "flow.upsert.request@1",
        json!({ "spec": {
            "id": "front-door-on-patio-light",
            "name": ROUTINE,
            "enabled": true,
            "trigger_route": {
                "filter": {
                    "target": { "kind": "path_glob", "value": PATIO_LIGHT },
                    "schema": { "kind": "exact", "value": "switch@1" },
                    "include_retained": false
                },
                "delivery": { "class": "latest", "capacity": 64 },
                "execution_mode": { "mode": "parallel" }
            },
            "filter_predicates": [{ "op": "field_equals", "pointer": "/on", "value": true }],
            "transform": { "kind": "identity" },
            "conditions": [],
            "emit_actions": actions
        }}),
    )
    .await;
    assert!(matches!(answer.kind, EventKind::Response { .. }), "routine saved: {answer:?}");
}

async fn patio_light_on(home: &RunningSimulatedHome) {
    owner_request(home, PATIO_LIGHT, "switch.request@1", json!({ "on": false })).await;
    owner_request(home, PATIO_LIGHT, "switch.request@1", json!({ "on": true })).await;
}

async fn approvals(home: &RunningSimulatedHome) -> Vec<Value> {
    let body: Value = reqwest::Client::new()
        .get(format!("http://{}/v1/approvals", home.http_addr))
        .bearer_auth(&home.bearer_token)
        .send()
        .await
        .expect("GET /v1/approvals")
        .json()
        .await
        .expect("JSON");
    body["approvals"].as_array().cloned().unwrap_or_default()
}

/// Waits until `count` approvals are listed and returns them.
async fn listed(home: &RunningSimulatedHome, count: usize) -> Vec<Value> {
    tokio::time::timeout(WAIT, async {
        loop {
            let list = approvals(home).await;
            if list.len() >= count {
                return list;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the routine's approval is listed")
}

fn lock_target(home: &RunningSimulatedHome) -> bool {
    let house = home.house.lock();
    house
        .devices()
        .iter()
        .find(|device| device.path.as_str() == LOCK)
        .expect("the demo has a lock")
        .state
        .lock_target
}

#[tokio::test]
async fn a_routines_unlock_says_what_who_and_why_waits_minutes_and_can_be_allowed() {
    let home = boot().await;
    save_routine(&home, &[json!({ "locked": false })]).await;
    patio_light_on(&home).await;
    let approval = listed(&home, 1).await.remove(0);
    assert_eq!(approval["device_name"], json!("Front Door Lock"));
    assert_eq!(approval["change"], json!("Unlock"), "{approval}");
    assert_eq!(approval["payload"], json!({ "locked": false }));
    assert!(approval["requested_by"].as_str().unwrap().contains(ROUTINE), "{approval}");
    assert!(approval["reason"].as_str().unwrap().contains(ROUTINE), "{approval}");
    let window = approval["expires_ms"].as_i64().unwrap() - approval["created_ms"].as_i64().unwrap();
    assert!(window >= 4 * 60 * 1000, "a person gets minutes to answer, not {window} ms");
    assert!(lock_target(&home), "nothing reached the lock before it was allowed");

    let allowed = reqwest::Client::new()
        .post(format!("http://{}/v1/approvals/{}", home.http_addr, approval["id"].as_str().unwrap()))
        .bearer_auth(&home.bearer_token)
        .json(&json!({
            "correlation_id": approval["correlation_id"],
            "payload_hash": approval["payload_hash"],
            "expires_at": approval["expires_at"],
            "approved": true,
        }))
        .send()
        .await
        .expect("POST /v1/approvals/{id}");
    assert!(allowed.status().is_success(), "{:?}", allowed.text().await);
    tokio::time::timeout(WAIT, async {
        while lock_target(&home) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the allowed unlock reaches the lock");
    home.shutdown().await;
}

#[tokio::test]
async fn asking_again_while_it_waits_and_a_change_that_changes_nothing_raise_no_approval() {
    let home = boot().await;
    // The door is locked: "lock" changes nothing and is never asked; "unlock" is asked once,
    // however often the routine runs while it waits.
    save_routine(&home, &[json!({ "locked": true }), json!({ "locked": false })]).await;
    patio_light_on(&home).await;
    listed(&home, 1).await;
    let runs = home.bus.subscribe(totem_core::Route::observer(
        PrincipalId::root(),
        totem_core::SubscriberClass::Standard,
        totem_core::RouteFilter::new(
            totem_core::GrantTarget::ExactPath(Path::new("/adapters/flow").unwrap()),
            totem_core::SchemaPattern::Exact(SchemaName::parse("routine.run@1").unwrap()),
        ),
        totem_core::DeliveryClass::Latest { capacity: 16 },
    ));
    patio_light_on(&home).await;
    // The second run says its change is the one already waiting, not that it was refused.
    let run = tokio::time::timeout(WAIT, runs.recv()).await.expect("the run is told").expect("bus");
    let summary = run.event.payload["summary"].as_str().unwrap_or_default().to_owned();
    assert!(summary.contains("already waiting for approval"), "{summary}");
    let list = approvals(&home).await;
    assert_eq!(list.len(), 1, "{list:?}");
    assert_eq!(list[0]["change"], json!("Unlock"));
    assert_eq!(home.bus.pending_ask_count(), 1);
    home.shutdown().await;
}
