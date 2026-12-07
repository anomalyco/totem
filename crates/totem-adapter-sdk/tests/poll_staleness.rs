//! A polled device that silently drops out of an otherwise good answer must stop looking live.
//!
//! Every poll adapter keeps its last facts when a device disappears from a successful poll. A
//! garage door the vendor stops reporting would otherwise read "Closed" forever. The poll
//! interpreter therefore tracks, per mounted Thing, the last successful poll that *observed* it,
//! and after a few successful polls without it publishes `availability@1` `stale` (with when it
//! was last seen) and reports the adapter `degraded`, naming the device. When the device comes
//! back it publishes `availability@1` `up` and `running` again.
//!
//! Freshness is per observation, not per emitted fact: an unchanged device produces no new fact
//! (the interpreter deduplicates), yet it is plainly live and must never be called stale.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use totem_adapter_sdk::{schemas, HostBindings, PollInterpreter, TestHarness};
use totem_adapter_sdk::{AlgebraError, HttpSpec, PollAdapter, SchemaTag, ThingDelta, ThingKey};
use totem_adapter_vault::{EgressBroker, VaultStore};
use totem_core::{Adapter, EgressRule, Schema, SchemaName};

const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(300);
const CLOCK: &str = "/adapters/clock/stale-test";

/// A door list poller: every door in the answer is upserted; the first answer also carries a
/// one-off doorbell event, an `Emit` at a key nothing upserts, which is never judged for staleness.
struct DoorPoller;

impl PollAdapter for DoorPoller {
    type State = u64;
    type Command = Value;

    fn poll_spec(&self) -> HttpSpec {
        HttpSpec::get("/doors")
    }

    fn decode_poll(
        &self,
        state: &Self::State,
        status: u16,
        body: &[u8],
    ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
        if status != 200 {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: "poll failed".to_string(),
            });
        }
        let value: Value = serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
            message: err.to_string(),
        })?;
        let mut deltas = Vec::new();
        for door in value["doors"].as_array().cloned().unwrap_or_default() {
            let id = door["id"].as_str().unwrap_or_default();
            deltas.push(ThingDelta::Upsert {
                key: ThingKey::new(format!("doors/{id}"))?,
                schemas: vec![SchemaTag::new("door.state@1")?],
                state: json!({ "state": door["state"] }),
            });
        }
        if *state == 0 {
            deltas.push(ThingDelta::Emit {
                key: ThingKey::new("bell")?,
                schema: SchemaTag::new("bell.ring@1")?,
                payload: json!({ "rang": true }),
            });
        }
        Ok((state + 1, deltas))
    }

    fn encode_command(
        &self,
        _state: &Self::State,
        key: &ThingKey,
        _cmd: Self::Command,
    ) -> Result<HttpSpec, AlgebraError> {
        Err(AlgebraError::UnknownThing { key: key.clone() })
    }
}

/// One answer from the cloud: the doors it lists, or `None` for a 503.
type Answer = Option<Vec<(&'static str, &'static str)>>;

/// A cloud that answers each poll from a script; the last answer repeats.
struct Cloud {
    hits: AtomicUsize,
    script: Mutex<Vec<Answer>>,
}

impl Cloud {
    async fn wait_for_hits(&self, n: usize) {
        let deadline = tokio::time::Instant::now() + WAIT;
        while self.hits.load(Ordering::SeqCst) < n {
            assert!(
                tokio::time::Instant::now() < deadline,
                "poll {n} never reached the cloud"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

async fn start_cloud(script: Vec<Answer>) -> (String, Arc<Cloud>) {
    let cloud = Arc::new(Cloud {
        hits: AtomicUsize::new(0),
        script: Mutex::new(script),
    });
    let app = Router::new()
        .route(
            "/doors",
            get(|State(cloud): State<Arc<Cloud>>| async move {
                let index = cloud.hits.load(Ordering::SeqCst);
                let answer = {
                    let script = cloud.script.lock().unwrap_or_else(|p| p.into_inner());
                    script[index.min(script.len() - 1)].clone()
                };
                cloud.hits.fetch_add(1, Ordering::SeqCst);
                match answer {
                    None => Err(StatusCode::SERVICE_UNAVAILABLE),
                    Some(doors) => Ok(Json(json!({
                        "doors": doors
                            .iter()
                            .map(|(id, state)| json!({ "id": id, "state": state }))
                            .collect::<Vec<_>>()
                    }))),
                }
            }),
        )
        .with_state(Arc::clone(&cloud));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, cloud)
}

fn bindings(base: String) -> HostBindings {
    HostBindings::new(
        "stale-test",
        "/test",
        base,
        EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.0/8".to_string()],
        },
    )
    .expect("bindings")
    .with_schema(Schema::new(
        SchemaName::parse("door.state@1").expect("schema"),
        json!({ "type": "object" }),
    ))
    .with_schema(Schema::new(
        SchemaName::parse("bell.ring@1").expect("schema"),
        json!({ "type": "object" }),
    ))
    // Configured, but the cloud never reports it: mounted, never observed, never stale.
    .with_initial_thing(
        ThingKey::new("doors/bay-9").expect("key"),
        vec![SchemaTag::new("door.state@1").expect("tag")],
    )
    .with_poll_on_start(false)
}

async fn mount(bindings: HostBindings) -> (TestHarness, Arc<PollInterpreter<DoorPoller>>) {
    let harness = TestHarness::new();
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    let interpreter =
        Arc::new(PollInterpreter::new(DoorPoller, bindings, broker).expect("interpreter"));
    harness
        .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
        .await
        .expect("mount");
    interpreter.wait_ready().await.expect("ready");
    (harness, interpreter)
}

/// Every `availability@1` fact published under the owned prefix since the last read, in order.
async fn availability_changes(harness: &TestHarness) -> Vec<(String, Value)> {
    let mut seen = Vec::new();
    while let Ok(event) = harness
        .next_fact_matching("/test/**", schemas::availability(), QUIET)
        .await
    {
        seen.push((event.path.to_string(), event.payload));
    }
    seen
}

/// Every connection health report since the last read, as `(status, reason)`, in order.
async fn health_reports(harness: &TestHarness) -> Vec<(String, String)> {
    let mut seen = Vec::new();
    while let Ok(event) = harness
        .next_fact_matching("/test/connection", SchemaName::adapter_health(), QUIET)
        .await
    {
        seen.push((
            event.payload["status"].as_str().unwrap_or_default().to_string(),
            event.payload["reason"].as_str().unwrap_or_default().to_string(),
        ));
    }
    seen
}

async fn poll(harness: &TestHarness, cloud: &Cloud, n: usize) {
    harness
        .emit_clock_tick(CLOCK, "stale-test", n as u64)
        .expect("clock tick");
    cloud.wait_for_hits(n).await;
}

fn up(path: &str) -> (String, Value) {
    (path.to_string(), json!({ "status": "up" }))
}

fn running() -> (String, String) {
    ("running".to_string(), String::new())
}

#[test]
fn stale_detection_is_on_by_default_after_three_polls_and_can_be_tuned_or_disabled() {
    let bindings = bindings("http://127.0.0.1:9".to_string());
    assert_eq!(HostBindings::DEFAULT_STALE_AFTER_POLLS, 3);
    assert_eq!(bindings.stale_after_polls, Some(3));
    assert_eq!(
        bindings.clone().with_stale_after_polls(5).stale_after_polls,
        Some(5)
    );
    assert_eq!(bindings.clone().with_stale_after_polls(0).stale_after_polls, None);
    assert_eq!(bindings.without_stale_detection().stale_after_polls, None);
}

#[test]
fn the_manifest_may_emit_availability_only_while_stale_detection_is_on() {
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    let on = PollInterpreter::new(
        DoorPoller,
        bindings("http://127.0.0.1:9".to_string()),
        Arc::clone(&broker),
    )
    .expect("interpreter");
    assert!(on
        .manifest()
        .schemas_emitted
        .contains(&schemas::availability()));
    let off = PollInterpreter::new(
        DoorPoller,
        bindings("http://127.0.0.1:9".to_string()).without_stale_detection(),
        broker,
    )
    .expect("interpreter");
    assert!(!off
        .manifest()
        .schemas_emitted
        .contains(&schemas::availability()));
}
#[tokio::test]
async fn a_door_that_drops_out_goes_stale_and_comes_back_up() {
    let both: Answer = Some(vec![("bay-1", "closed"), ("bay-2", "closed")]);
    let one: Answer = Some(vec![("bay-1", "closed")]);
    let (base, cloud) = start_cloud(vec![
        both.clone(), // 1: both doors seen
        one.clone(),  // 2: bay-2 missing (1 successful miss)
        None,         // 3: the cloud fails: not a miss, and never "stale"
        one.clone(),  // 4: bay-2 missing (2 successful misses)
        one.clone(),  // 5: bay-2 missing (3 successful misses): stale
        both.clone(), // 6: bay-2 is back
    ])
    .await;
    let (harness, _interpreter) = mount(bindings(base)).await;

    for n in 1..=4 {
        poll(&harness, &cloud, n).await;
    }
    // Both doors were seen; nothing is stale yet, and neither the configured door the cloud
    // never reported nor the one-off bell is judged at all.
    assert_eq!(
        availability_changes(&harness).await,
        vec![up("/test/doors/bay-1"), up("/test/doors/bay-2")]
    );
    let statuses: Vec<String> = health_reports(&harness)
        .await
        .into_iter()
        .map(|(status, _)| status)
        .collect();
    assert_eq!(statuses, vec!["running", "disconnected", "running"]);

    // The third successful poll without bay-2: stale, with when it was last seen.
    poll(&harness, &cloud, 5).await;
    let changes = availability_changes(&harness).await;
    assert_eq!(changes.len(), 1, "only bay-2 goes stale: {changes:?}");
    let (path, payload) = &changes[0];
    assert_eq!(path, "/test/doors/bay-2");
    assert_eq!(payload["status"], "stale");
    assert!(
        payload["last_seen_ms"].as_i64().is_some(),
        "stale says when it was last seen: {payload}"
    );
    assert_eq!(
        health_reports(&harness).await,
        vec![(
            "degraded".to_string(),
            "1 device not reported in the last 3 polls: doors/bay-2".to_string()
        )]
    );

    // It comes back: up again, and the adapter is running again.
    poll(&harness, &cloud, 6).await;
    assert_eq!(
        availability_changes(&harness).await,
        vec![up("/test/doors/bay-2")]
    );
    assert_eq!(health_reports(&harness).await, vec![running()]);

    // bay-1 never changed, so after its first fact it was deduplicated on every poll; it was
    // observed on each one all the same and never called stale.
    let mut bay_1_facts = 0;
    while harness
        .next_fact_matching(
            "/test/doors/bay-1",
            SchemaName::parse("door.state@1").expect("schema"),
            QUIET,
        )
        .await
        .is_ok()
    {
        bay_1_facts += 1;
    }
    assert_eq!(bay_1_facts, 1);
}

#[tokio::test]
async fn the_last_seen_time_is_the_last_successful_observation() {
    let (base, cloud) = start_cloud(vec![
        Some(vec![("bay-1", "closed")]),
        Some(Vec::new()),
    ])
    .await;
    let (harness, _interpreter) = mount(bindings(base).with_stale_after_polls(1)).await;

    poll(&harness, &cloud, 1).await;
    let seen = harness
        .next_fact_matching(
            "/test/doors/bay-1",
            SchemaName::parse("door.state@1").expect("schema"),
            WAIT,
        )
        .await
        .expect("bay-1 seen");
    poll(&harness, &cloud, 2).await;
    let stale = loop {
        let event = harness
            .next_fact_matching("/test/doors/bay-1", schemas::availability(), WAIT)
            .await
            .expect("availability");
        if event.payload["status"] == "stale" {
            break event;
        }
    };
    let last_seen_ms = stale.payload["last_seen_ms"].as_i64().expect("last_seen_ms");
    // Measured against the bus's own timestamps, not a wall clock: the observation came just
    // before the fact it produced, and well before the stale report.
    assert!(last_seen_ms <= seen.timestamp.timestamp_millis());
    assert!(last_seen_ms >= seen.timestamp.timestamp_millis() - 1_000);
    assert!(last_seen_ms <= stale.timestamp.timestamp_millis());
}

#[tokio::test]
async fn with_stale_detection_off_nothing_changes() {
    let (base, cloud) = start_cloud(vec![
        Some(vec![("bay-1", "closed"), ("bay-2", "closed")]),
        Some(vec![("bay-1", "closed")]),
    ])
    .await;
    let (harness, _interpreter) = mount(bindings(base).without_stale_detection()).await;
    for n in 1..=5 {
        poll(&harness, &cloud, n).await;
    }
    assert_eq!(availability_changes(&harness).await, Vec::new());
    let statuses: Vec<String> = health_reports(&harness)
        .await
        .into_iter()
        .map(|(status, _)| status)
        .collect();
    assert_eq!(statuses, vec!["running"]);
}

/// Drops every door the answer no longer lists, as Shelly and the calendar do.
struct RemovingPoller;

impl PollAdapter for RemovingPoller {
    type State = Vec<String>;
    type Command = Value;

    fn poll_spec(&self) -> HttpSpec {
        HttpSpec::get("/doors")
    }

    fn decode_poll(
        &self,
        state: &Self::State,
        status: u16,
        body: &[u8],
    ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
        let (_, mut deltas) = DoorPoller.decode_poll(&1, status, body)?;
        let now: Vec<String> = deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Upsert { key, .. } => Some(key.as_str().to_string()),
                _ => None,
            })
            .collect();
        for gone in state.iter().filter(|key| !now.contains(key)) {
            deltas.push(ThingDelta::Remove {
                key: ThingKey::new(gone.as_str())?,
            });
        }
        Ok((now, deltas))
    }

    fn encode_command(
        &self,
        _state: &Self::State,
        key: &ThingKey,
        _cmd: Self::Command,
    ) -> Result<HttpSpec, AlgebraError> {
        Err(AlgebraError::UnknownThing { key: key.clone() })
    }
}

#[tokio::test]
async fn a_device_the_adapter_removes_is_gone_not_stale() {
    let (base, cloud) = start_cloud(vec![
        Some(vec![("bay-1", "closed"), ("bay-2", "closed")]),
        Some(vec![("bay-1", "closed")]),
    ])
    .await;
    let harness = TestHarness::new();
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    let interpreter = Arc::new(
        PollInterpreter::new(RemovingPoller, bindings(base), broker).expect("interpreter"),
    );
    harness
        .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
        .await
        .expect("mount");
    interpreter.wait_ready().await.expect("ready");
    for n in 1..=5 {
        poll(&harness, &cloud, n).await;
    }
    assert_eq!(
        availability_changes(&harness).await,
        vec![up("/test/doors/bay-1"), up("/test/doors/bay-2")]
    );
    let statuses: Vec<String> = health_reports(&harness)
        .await
        .into_iter()
        .map(|(status, _)| status)
        .collect();
    assert_eq!(statuses, vec!["running"]);
}