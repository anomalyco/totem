//! A scene reports each device truthfully: a device that took the setting but answered after
//! the deadline is "no answer in time", never "refused".

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::json;
use tokio::sync::watch;
use wrath_adapter_flow::{
    FlowEngineAdapter, FlowEngineConfig, SceneActivateRequest, SceneActivateResponse, SceneEntry,
    SceneSpec, scene_activate_request_schema_name,
};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventBus, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, Provenance, RouteFilter, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor,
};

const QUICK: &str = "/home/quick-light";
const SLOW: &str = "/home/slow-light";

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn switch() -> SchemaName {
    SchemaName::parse("switch@1").unwrap()
}

/// Two lights: one answers at once, the other takes the setting and answers `slow` later.
struct Lights {
    manifest: AdapterManifest,
    slow: Duration,
    /// What the slow light answers with.
    slow_answer: serde_json::Value,
    received: Arc<Mutex<Vec<String>>>,
    ready: watch::Sender<bool>,
}

impl Lights {
    fn new(slow: Duration, slow_answer: serde_json::Value) -> Arc<Self> {
        let me = PrincipalId::new("/adapters/lights").unwrap();
        let own = GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap());
        let mut bus_grants = vec![Grant::new(
            me.clone(),
            BusAction::RegisterSchema,
            GrantTarget::ExactPath(p("/system/bus")),
            SchemaPattern::Exact(switch()),
            GrantEffect::Allow,
            PrincipalId::root(),
        )];
        for action in [BusAction::Receive, BusAction::Emit] {
            bus_grants.push(Grant::new(
                me.clone(),
                action,
                own.clone(),
                SchemaPattern::Exact(switch()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }
        Arc::new(Self {
            manifest: AdapterManifest {
                name: "lights".to_string(),
                version: "0.1.0".to_string(),
                principal: me,
                principal_kind: PrincipalKind::Adapter,
                subscriber_class: SubscriberClass::Standard,
                owned_prefix: p("/home"),
                is_policy_adapter: false,
                schemas_emitted: vec![switch()],
                schemas_accepted: vec![switch()],
                bus_grants,
                sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
            },
            slow,
            slow_answer,
            received: Arc::new(Mutex::new(Vec::new())),
            ready: watch::channel(false).0,
        })
    }
}

#[async_trait]
impl Adapter for Lights {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(&self, ctx: AdapterContext, mut shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        ctx.register_schema(Schema::new(switch(), json!({ "type": "object" })))?;
        let mut subs = Vec::new();
        for path in [QUICK, SLOW] {
            let thing = ctx.register_thing(p(path), vec![switch()], vec![switch()])?;
            subs.push(ctx.subscribe(
                RouteFilter::new(GrantTarget::Thing(thing), SchemaPattern::Exact(switch())).with_retained(false),
                DeliveryClass::Reliable { capacity: 8 },
            ));
        }
        let _ = self.ready.send(true);
        let slow_sub = subs.pop().expect("slow");
        let quick_sub = subs.pop().expect("quick");
        loop {
            let (delivery, delay, payload) = tokio::select! {
                _ = shutdown.changed() => break,
                d = quick_sub.recv() => (d, Duration::ZERO, json!({ "on": true })),
                d = slow_sub.recv() => (d, self.slow, self.slow_answer.clone()),
            };
            let Some(delivery) = delivery else { break };
            // A light answers what it is asked; what it says itself is not a question.
            if !matches!(delivery.event.kind, wrath_core::EventKind::Request { .. }) {
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
                continue;
            }
            self.received.lock().push(delivery.event.path.as_str().to_owned());
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
            let ctx = ctx.clone();
            let request = delivery.event;
            if request.path.as_str() == QUICK && matches!(request.kind, wrath_core::EventKind::Request { .. }) {
                // The light's new state, as a real light reports it.
                let _ = ctx.emit(Event::fact(
                    request.thing_id,
                    request.path.clone(),
                    switch(),
                    json!({ "on": true }),
                    ctx.principal().clone(),
                    Origin::Adapter,
                ));
            }
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let answer = Event::response_to(&request, switch(), payload, ctx.principal().clone(), Origin::Adapter);
                let _ = ctx.emit(answer);
            });
        }
        Ok(())
    }
}

fn evening() -> SceneSpec {
    let entry = |path: &str| SceneEntry {
        target_path: p(path),
        schema: switch(),
        payload: json!({ "on": true }),
        provenance: Provenance::from_origin(Origin::Human),
    };
    SceneSpec {
        id: "scene-evening".to_string(),
        name: "Evening".to_string(),
        entries: vec![entry(QUICK), entry(SLOW)],
        captured_at: None,
        captured_by: None,
        capture_provenance: Provenance::from_origin(Origin::Human),
    }
}

async fn activate(config: FlowEngineConfig, slow: Duration, deadline_ms: u64) -> (SceneActivateResponse, Vec<String>) {
    activate_answering(config, slow, deadline_ms, json!({ "on": true })).await
}

async fn activate_answering(
    config: FlowEngineConfig,
    slow: Duration,
    deadline_ms: u64,
    slow_answer: serde_json::Value,
) -> (SceneActivateResponse, Vec<String>) {
    let (response, received, _) = activate_told(evening(), config, slow, deadline_ms, slow_answer, None).await;
    (response, received)
}

/// Activates the scene and also returns what the engine told the home's activity.
async fn activate_told(
    scene: SceneSpec,
    config: FlowEngineConfig,
    slow: Duration,
    deadline_ms: u64,
    slow_answer: serde_json::Value,
    ask_for: Option<&str>,
) -> (SceneActivateResponse, Vec<String>, Vec<serde_json::Value>) {
    let bus = EventBus::new("bus-scene-answers");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let admin = PrincipalId::new("/principals/admin").unwrap();
    bus.grants().register_principal(admin.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        bus.grants()
            .add_grant(Grant::new(
                admin.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    let lights = Lights::new(slow, slow_answer);
    supervisor.start_root_adapter(Arc::clone(&lights) as Arc<dyn Adapter>).unwrap();
    let mut ready = lights.ready.subscribe();
    while !*ready.borrow() {
        ready.changed().await.unwrap();
    }
    if let Some(path) = ask_for {
        bus.grants().set_policy_active(true);
        bus.grants().add_grant(Grant::new(
            admin.clone(),
            BusAction::Request,
            GrantTarget::Thing(bus.paths().resolve(&p(path)).unwrap()),
            SchemaPattern::Exact(switch()),
            GrantEffect::Ask,
            PrincipalId::root(),
        )).unwrap();
    }
    let engine = Arc::new(
        FlowEngineAdapter::new(
            config
                .with_manager(admin.clone())
                .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
                .with_initial_scenes(vec![scene]),
        )
        .unwrap(),
    );
    // As the hub does: what the engine does because someone asked, it does as them.
    supervisor.bus().grants().allow_acting_for_callers(engine.manifest().principal.clone());
    supervisor.start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>).unwrap();
    engine.wait_ready().await.unwrap();
    let path = p("/adapters/flow");
    let thing = bus.paths().resolve(&path).unwrap();
    let told = bus.subscribe(wrath_core::Route::new(
        admin.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(path.clone()),
            SchemaPattern::Exact(SchemaName::parse("scene.run@1").unwrap()),
        ),
        DeliveryClass::Reliable { capacity: 8 },
    ));
    let request = Event::request(
        thing,
        path,
        scene_activate_request_schema_name(),
        serde_json::to_value(SceneActivateRequest { id: "scene-evening".to_string(), deadline_ms: Some(deadline_ms) }).unwrap(),
        10_000,
        admin,
        Origin::Human,
    );
    let answer = bus.request(request).await.unwrap();
    let response: SceneActivateResponse = serde_json::from_value(answer.payload).unwrap();
    let received = lights.received.lock().clone();
    let mut activity = Vec::new();
    if response.rejected + response.no_answer + response.unresolved + response.not_sent > 0 {
        // Told before the answer; bounded so a broken build fails instead of hanging.
        if let Ok(Some(delivery)) = tokio::time::timeout(Duration::from_secs(5), told.recv()).await {
            activity.push(delivery.event.payload.clone());
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
        }
    }
    supervisor.shutdown_all();
    (response, received, activity)
}

#[tokio::test]
async fn scene_activation_waiting_for_approval_is_not_a_failure() {
    let mut scene = evening();
    scene.entries.retain(|entry| entry.target_path == p(QUICK));
    let (response, received, _) = activate_told(
        scene, FlowEngineConfig::new(), Duration::ZERO, 5_000, json!({}), Some(QUICK),
    ).await;
    assert_eq!(response.waiting_approval, 1, "{response:?}");
    assert_eq!(response.waiting_approval_paths, [QUICK]);
    assert_eq!(response.confirmed, 0);
    assert!(received.is_empty());
    assert!(response.ok, "{response:?}");
    assert!(response.error.is_none());
}

#[tokio::test]
async fn total_timeout_fails_the_scene_and_tells_activity_which_device_did_not_answer() {
    let mut scene = evening();
    scene.entries.retain(|entry| entry.target_path == p(SLOW));
    let (response, received, activity) = activate_told(
        scene, FlowEngineConfig::new(), Duration::from_secs(2), 100, json!({ "on": true }), None,
    ).await;
    assert_eq!(received, [SLOW]);
    assert_eq!(response.no_answer, 1);
    assert!(!response.ok, "{response:?}");
    assert!(response.error.unwrap().contains("did not answer"));
    assert_eq!(activity.len(), 1);
    assert_eq!(activity[0]["no_answer_paths"], json!([SLOW]));
    assert_eq!(activity[0]["refused"], json!([]));
}

#[tokio::test]
async fn a_device_that_answers_after_its_deadline_is_not_reported_as_refusing() {
    let (response, received) = activate(FlowEngineConfig::new(), Duration::from_millis(300), 50).await;
    assert!(received.contains(&SLOW.to_owned()), "the slow light was sent the setting: {received:?}");
    assert!(response.ok, "{response:?}");
    assert_eq!(response.requested, 2, "{response:?}");
    assert_eq!(response.confirmed, 1, "{response:?}");
    assert_eq!(response.rejected, 0, "a late answer is not a refusal: {response:?}");
    assert_eq!(response.no_answer, 1, "{response:?}");
}

#[tokio::test]
async fn the_scenes_overall_deadline_reports_sent_settings_as_unanswered_not_failed() {
    let config = FlowEngineConfig::new().with_scene_activate_total_ms(100);
    let (response, received) = activate(config, Duration::from_millis(2_000), 5_000).await;
    assert!(received.contains(&SLOW.to_owned()), "{received:?}");
    assert_eq!(response.confirmed, 1, "{response:?}");
    assert_eq!(response.rejected, 0, "{response:?}");
    assert_eq!(response.no_answer, 1, "a setting that was sent is not counted as failed: {response:?}");
    assert_eq!(response.not_sent, 0, "{response:?}");
}

#[tokio::test]
async fn a_scenes_answer_names_the_devices_that_did_not_answer() {
    let (response, _) = activate(FlowEngineConfig::new(), Duration::from_millis(300), 50).await;
    assert_eq!(response.no_answer_paths, vec![SLOW.to_owned()], "{response:?}");
    assert!(response.refused_paths.is_empty(), "{response:?}");
    assert!(response.not_sent_paths.is_empty(), "{response:?}");
    assert!(response.unresolved_paths.is_empty(), "{response:?}");
}

#[tokio::test]
async fn a_device_its_integration_cannot_reach_is_told_as_not_answering_never_as_set() {
    // The integration answers at once for the device it cannot reach: it did not do it.
    let not_reached = json!({ "ok": false, "code": "not_connected", "message": "the device has not answered yet" });
    let (response, _) = activate_answering(FlowEngineConfig::new(), Duration::ZERO, 5_000, not_reached).await;
    assert_eq!(response.confirmed, 1, "only the light that answered was set: {response:?}");
    assert_eq!(response.no_answer, 1, "{response:?}");
    assert_eq!(response.no_answer_paths, vec![SLOW.to_owned()], "{response:?}");
    assert_eq!(response.rejected, 0, "{response:?}");

    // One that was reached but would not take the setting refused it.
    let refused = json!({ "ok": false, "code": "unsupported_schema", "message": "no" });
    let (response, _) = activate_answering(FlowEngineConfig::new(), Duration::ZERO, 5_000, refused).await;
    assert_eq!(response.confirmed, 1, "{response:?}");
    assert_eq!(response.refused_paths, vec![SLOW.to_owned()], "{response:?}");
}

/// A routine: when the quick light is on, turn the slow light on.
fn follow_quick() -> wrath_adapter_flow::FlowSpec {
    use wrath_adapter_flow::{EmitAction, FlowSpec, TransformSpec, TriggerRoute};
    FlowSpec {
        id: "follow".to_string(),
        name: Some("Follow".to_string()),
        enabled: true,
        trigger_route: TriggerRoute::new(
            RouteFilter::new(GrantTarget::ExactPath(p(QUICK)), SchemaPattern::Exact(switch())).with_retained(false),
        ),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: p(SLOW),
            schema: switch(),
            deadline_ms: 5_000,
            payload_override: Some(json!({ "on": true })),
            idempotency_key_template: None,
        }],
    }
}

#[tokio::test]
async fn one_change_of_a_device_sets_a_routine_off_once() {
    // The quick light is asked to turn on: the request, its new state and its answer are three
    // events on it, but only one change.
    let config = FlowEngineConfig::new().with_initial_flows(vec![follow_quick()]);
    let bus = EventBus::new("bus-routine-once");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let admin = PrincipalId::new("/principals/admin").unwrap();
    bus.grants().register_principal(admin.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        bus.grants()
            .add_grant(Grant::new(
                admin.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    let lights = Lights::new(Duration::ZERO, json!({ "on": true }));
    supervisor.start_root_adapter(Arc::clone(&lights) as Arc<dyn Adapter>).unwrap();
    let mut ready = lights.ready.subscribe();
    while !*ready.borrow() {
        ready.changed().await.unwrap();
    }
    let engine = Arc::new(
        FlowEngineAdapter::new(
            config
                .with_manager(admin.clone())
                .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
        )
        .unwrap(),
    );
    supervisor.start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>).unwrap();
    engine.wait_ready().await.unwrap();

    let thing = bus.paths().resolve(&p(QUICK)).unwrap();
    let request = Event::request(thing, p(QUICK), switch(), json!({ "on": true }), 5_000, admin, Origin::Human);
    bus.request(request).await.unwrap();
    // Long enough for every run the change sets off to have asked the slow light.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let asked = lights.received.lock().iter().filter(|path| path.as_str() == SLOW).count();
    supervisor.shutdown_all();
    assert_eq!(asked, 1, "the routine ran once for one change");
}

#[tokio::test]
async fn a_refused_setting_says_why_in_the_scenes_answer() {
    let refused = json!({ "ok": false, "code": "out_of_range", "message": "Slow light did not take its swing: the device does not take that value." });
    let (response, _, activity) = activate_told(evening(), FlowEngineConfig::new(), Duration::ZERO, 5_000, refused, None).await;
    assert_eq!(response.refused_paths, vec![SLOW.to_owned()], "{response:?}");
    assert_eq!(
        activity,
        vec![json!({
            "scene_id": "scene-evening",
            "scene_name": "Evening",
            "refused": [{ "path": SLOW, "reason": "Slow light did not take its swing: the device does not take that value" }],
        })],
        "the home's activity says which device refused and why"
    );
    assert_eq!(
        response.refused,
        vec![wrath_adapter_flow::SceneRefused {
            path: SLOW.to_owned(),
            reason: "Slow light did not take its swing: the device does not take that value".to_owned(),
        }],
        "{response:?}"
    );
    let encoded = serde_json::to_value(&response).expect("json");
    assert_eq!(encoded["refused"][0]["path"], json!(SLOW), "{encoded}");
}
