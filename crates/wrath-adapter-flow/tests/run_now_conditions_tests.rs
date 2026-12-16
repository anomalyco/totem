//! Routines run by hand, conditions on the home's state, scenes used by reference and
//! scene renames, exercised through the real `EventBus` + `Supervisor`.
//!
//! The last test pins the safety contract: an unlock sent by a routine waits for a
//! person's approval whether the routine was triggered, run by hand, or unlocks through a
//! scene, because every one of those requests is sent by the engine's own principal and
//! goes through the same grant check.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_flow::{
    flow_run_request_schema_name, flow_run_response_schema_name, scene_capture_request_schema_name,
    scene_list_request_schema_name, scene_rename_request_schema_name,
    scene_rename_response_schema_name, EmitAction, FilterPredicate, FlowEngineAdapter,
    FlowEngineConfig, FlowNotRun, FlowRunResponse, FlowSpec, SceneCaptureRequest,
    SceneCaptureResponse, SceneListResponse, SceneRenameResponse, ScriptStep, StateCondition,
    TimeZoneSpec, TransformSpec, TriggerRoute,
};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, DeliveryClass, EgressRule, Event,
    EventBus, EventKind, Grant, GrantApprovalPayload, GrantAskPayload, GrantEffect, GrantTarget,
    Origin, Path, PathGlob, PrincipalId, PrincipalKind, Provenance, Route, RouteFilter,
    SafetyClass, SandboxCapability, Schema, SchemaName, SchemaPattern, SubscriberClass,
    Supervisor,
};

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

async fn wait_for<F>(what: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(6);
    while !cond() {
        if Instant::now() > deadline {
            panic!("timed out waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// A small home: things that report their own state and answer every request sent to
/// them, recording what they received.
struct Home {
    manifest: AdapterManifest,
    things: Vec<(Path, SchemaName, bool)>,
    received: Arc<Mutex<Vec<Event>>>,
    ctx: Mutex<Option<AdapterContext>>,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
}

const HOME_PRINCIPAL: &str = "/adapters/test-home";
const CONFIRMED: &str = "home.confirmed@1";

impl Home {
    /// `things` are `(path, schema, critical)`.
    fn new(things: Vec<(&str, &str, bool)>) -> Arc<Self> {
        let me = principal(HOME_PRINCIPAL);
        let own = GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap());
        let things: Vec<(Path, SchemaName, bool)> = things
            .into_iter()
            .map(|(path, name, critical)| (p(path), schema(name), critical))
            .collect();
        let mut names: Vec<SchemaName> = things.iter().map(|(_, s, _)| s.clone()).collect();
        names.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        names.dedup();
        let mut bus_grants = Vec::new();
        for name in names.iter().chain(std::iter::once(&schema(CONFIRMED))) {
            bus_grants.push(Grant::new(
                me.clone(),
                BusAction::RegisterSchema,
                GrantTarget::ExactPath(p("/system/bus")),
                SchemaPattern::Exact(name.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
            for action in [BusAction::Receive, BusAction::Emit] {
                bus_grants.push(Grant::new(
                    me.clone(),
                    action,
                    own.clone(),
                    SchemaPattern::Exact(name.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ));
            }
        }
        let manifest = AdapterManifest {
            name: "test-home".to_string(),
            version: "0.1.0".to_string(),
            principal: me,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/home"),
            is_policy_adapter: false,
            schemas_emitted: names.iter().cloned().chain([schema(CONFIRMED)]).collect(),
            schemas_accepted: names,
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        let (ready_tx, ready_rx) = watch::channel(false);
        Arc::new(Self {
            manifest,
            things,
            received: Arc::new(Mutex::new(Vec::new())),
            ctx: Mutex::new(None),
            ready_tx,
            ready_rx,
        })
    }

    async fn wait_ready(&self) {
        let mut rx = self.ready_rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    /// Reports `payload` as the current state of `path`.
    fn report(&self, path: &str, name: &str, payload: Value) {
        let ctx = self.ctx.lock().clone().expect("home is running");
        let token = ctx
            .mint_stream_token(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 60)
            .unwrap();
        let tid = ctx
            .open_session(&token)
            .ok()
            .and_then(|session| session.resolve_path(&p(path)))
            .expect("a thing of this home");
        ctx.emit(Event::fact(
            tid,
            p(path),
            schema(name),
            payload,
            ctx.principal().clone(),
            Origin::Adapter,
        ))
        .unwrap();
    }

    fn received_at(&self, path: &str) -> Vec<Event> {
        self.received
            .lock()
            .iter()
            .filter(|event| event.path.as_str() == path)
            .cloned()
            .collect()
    }
}

#[async_trait]
impl Adapter for Home {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), wrath_core::CoreError> {
        ctx.register_schema(Schema::new(schema(CONFIRMED), json!({ "type": "object" })))?;
        let mut subs = Vec::new();
        for (path, name, critical) in &self.things {
            let mut descriptor = Schema::new(name.clone(), json!({ "type": "object" }));
            if *critical {
                descriptor = descriptor.with_safety(SafetyClass::Critical);
            }
            let _ = ctx.register_schema(descriptor);
            ctx.register_thing(path.clone(), vec![name.clone()], vec![name.clone()])?;
            subs.push(ctx.subscribe(
                RouteFilter::new(
                    GrantTarget::ExactPath(path.clone()),
                    SchemaPattern::Exact(name.clone()),
                )
                .with_retained(false),
                DeliveryClass::Reliable { capacity: 32 },
            ));
        }
        *self.ctx.lock() = Some(ctx.clone());
        let _ = self.ready_tx.send(true);

        let mut tasks = Vec::new();
        for sub in subs {
            let ctx = ctx.clone();
            let received = Arc::clone(&self.received);
            let mut stop = shutdown.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.changed() => break,
                        delivery = sub.recv() => {
                            let Some(delivery) = delivery else { break };
                            let request = delivery.event;
                            if matches!(request.kind, EventKind::Request { .. }) {
                                received.lock().push(request.clone());
                                let _ = ctx.emit(Event::response_to(
                                    &request,
                                    schema(CONFIRMED),
                                    json!({ "applied": true }),
                                    ctx.principal().clone(),
                                    Origin::Adapter,
                                ));
                            }
                            if let Some(ack) = delivery.ack {
                                ack.ack();
                            }
                        }
                    }
                }
            }));
        }
        let _ = shutdown.changed().await;
        for task in tasks {
            task.abort();
        }
        Ok(())
    }
}

/// The owner's access token: root, allowed everywhere, as the hub sets it up.
fn allow_owner(bus: &Arc<EventBus>) {
    let owner = PrincipalId::root();
    bus.grants()
        .register_principal(owner.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        bus.grants()
            .add_grant(Grant::new(
                owner.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
}

async fn start_engine(supervisor: &Arc<Supervisor>, flows: Vec<FlowSpec>) -> Arc<FlowEngineAdapter> {
    // The same access the hub gives its routines engine.
    let cfg = FlowEngineConfig::new()
        .with_initial_flows(flows)
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
        .with_manager(PrincipalId::root());
    let engine = Arc::new(FlowEngineAdapter::new(cfg).unwrap());
    // As the hub does: what the engine does because someone asked, it does as them.
    supervisor.bus().grants().allow_acting_for_callers(engine.manifest().principal.clone());
    supervisor
        .start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>)
        .unwrap();
    engine.wait_ready().await.unwrap();
    engine
}

async fn start_home(supervisor: &Arc<Supervisor>, things: Vec<(&str, &str, bool)>) -> Arc<Home> {
    let home = Home::new(things);
    supervisor
        .start_root_adapter(Arc::clone(&home) as Arc<dyn Adapter>)
        .unwrap();
    home.wait_ready().await;
    home
}

/// A routine that never triggers on its own (03:33 UTC on a clock nobody ticks).
fn manual_routine(id: &str, conditions: Vec<StateCondition>, transform: TransformSpec, emit: Vec<EmitAction>) -> FlowSpec {
    FlowSpec {
        id: id.to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/home/clock")),
            SchemaPattern::Exact(schema("clock.tick@1")),
        )),
        filter_predicates: vec![FilterPredicate::at_time_utc(3, 33)],
        transform,
        condition_mode: Default::default(),
        conditions,
        emit_actions: emit,
    }
}

fn switch_on(path: &str) -> EmitAction {
    EmitAction::EmitRequest {
        target_path: p(path),
        schema: schema("switch@1"),
        deadline_ms: 3_000,
        payload_override: Some(json!({ "on": true })),
        idempotency_key_template: None,
    }
}

async fn manage(bus: &Arc<EventBus>, request_schema: SchemaName, payload: Value, who: &PrincipalId, provenance: Provenance) -> Event {
    let flow_tid = bus.paths().resolve(&p("/adapters/flow")).unwrap();
    let mut request = Event::request(
        flow_tid,
        p("/adapters/flow"),
        request_schema,
        payload,
        8_000,
        who.clone(),
        provenance.origin,
    );
    request.inherit_taint(&provenance);
    bus.request(request).await.unwrap()
}

async fn run_now(bus: &Arc<EventBus>, id: &str, check_conditions: bool) -> FlowRunResponse {
    let response = manage(
        bus,
        flow_run_request_schema_name(),
        json!({ "id": id, "check_conditions": check_conditions }),
        &PrincipalId::root(),
        Provenance::from_origin(Origin::Human),
    )
    .await;
    assert_eq!(response.schema, flow_run_response_schema_name(), "{:?} {}", response.kind, response.payload);
    serde_json::from_value(response.payload).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_now_runs_the_actions_and_checks_conditions_only_when_asked() {
    let bus = EventBus::new("bus-run-now");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    allow_owner(&bus);
    let home = start_home(
        &supervisor,
        vec![
            ("/home/clock", "clock.tick@1", false),
            ("/home/sun", "sun@1", false),
            ("/home/den/lamp", "switch@1", false),
        ],
    )
    .await;
    let mut either = manual_routine(
        "either",
        vec![StateCondition::Sun { daytime: true }, StateCondition::Sun { daytime: false }],
        TransformSpec::Identity,
        vec![switch_on("/home/den/lamp")],
    );
    either.condition_mode = wrath_adapter_flow::ConditionMode::Any;
    let engine = start_engine(
        &supervisor,
        vec![either, manual_routine(
            "evening-lamp",
            vec![StateCondition::Sun { daytime: false }],
            TransformSpec::Identity,
            vec![switch_on("/home/den/lamp")],
        )],
    )
    .await;

    let missing = run_now(&bus, "either", true).await;
    assert_eq!(missing.not_run, Some(FlowNotRun::ReadingMissing { condition: 0 }));

    // The sun is up: a run that respects the conditions does nothing and says why.
    home.report("/home/sun", "sun@1", json!({ "above_horizon": true }));
    let checked = run_now(&bus, "evening-lamp", true).await;
    assert!(checked.ok, "{:?}", checked.error);
    assert!(!checked.ran);
    assert_eq!(checked.not_run, Some(FlowNotRun::ConditionNotMet { condition: 0 }));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(home.received_at("/home/den/lamp").is_empty(), "nothing is sent");

    // A plain "run now" ignores the conditions and sends the actions.
    let forced = run_now(&bus, "evening-lamp", false).await;
    assert!(forced.ok && forced.ran, "{forced:?}");
    wait_for("the lamp to be switched on", || {
        home.received_at("/home/den/lamp").len() == 1
    })
    .await;
    let sent = &home.received_at("/home/den/lamp")[0];
    assert_eq!(sent.payload, json!({ "on": true }));
    // Run by hand, the routine acts for the one who ran it (decision 0008).
    assert_eq!(sent.emitter, PrincipalId::root(), "sent as the one who ran it");

    // Once the sun is down, the checked run goes ahead too.
    home.report("/home/sun", "sun@1", json!({ "above_horizon": false }));
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        assert!(Instant::now() < deadline, "the checked run never went ahead");
        let checked = run_now(&bus, "evening-lamp", true).await;
        if checked.ran {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    wait_for("the checked run to switch the lamp on", || {
        home.received_at("/home/den/lamp").len() == 2
    })
    .await;
    assert!(engine.stats().manual_runs >= 3);
    assert!(run_now(&bus, "either", true).await.ran, "the second alternative holds");

    // An unknown routine is refused with a reason.
    let unknown = run_now(&bus, "no-such-routine", false).await;
    assert!(!unknown.ok && !unknown.ran);
    assert!(unknown.error.unwrap().contains("unknown flow"));

    supervisor.shutdown_all();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_triggered_routine_only_acts_when_another_devices_state_allows() {
    let bus = EventBus::new("bus-state-condition");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    allow_owner(&bus);
    let home = start_home(
        &supervisor,
        vec![
            ("/home/hall/motion", "motion@1", false),
            ("/home/entry/front", "lock@1", false),
            ("/home/hall/light", "switch@1", false),
        ],
    )
    .await;
    let routine = FlowSpec {
        id: "hall-light".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(
            RouteFilter::new(
                GrantTarget::ExactPath(p("/home/hall/motion")),
                SchemaPattern::Exact(schema("motion@1")),
            )
            .with_retained(false),
        ),
        filter_predicates: vec![FilterPredicate::FieldEquals {
            pointer: "detected".into(),
            value: json!(true),
        }],
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: vec![StateCondition::State {
            path: p("/home/entry/front"),
            schema: schema("lock@1"),
            predicate: FilterPredicate::FieldEquals {
                pointer: "locked".into(),
                value: json!(true),
            },
        }],
        emit_actions: vec![switch_on("/home/hall/light")],
    };
    let engine = start_engine(&supervisor, vec![routine]).await;

    // Unknown lock state: the condition does not hold.
    home.report("/home/hall/motion", "motion@1", json!({ "detected": true }));
    wait_for("the first trigger to be skipped", || engine.stats().condition_skips >= 1).await;

    home.report("/home/entry/front", "lock@1", json!({ "locked": false }));
    home.report("/home/hall/motion", "motion@1", json!({ "detected": true }));
    wait_for("the unlocked trigger to be skipped", || engine.stats().condition_skips >= 2).await;
    assert!(home.received_at("/home/hall/light").is_empty());

    home.report("/home/entry/front", "lock@1", json!({ "locked": true }));
    // The state observer and the trigger are separate subscriptions: retrigger until the
    // locked state has been seen.
    let deadline = Instant::now() + Duration::from_secs(6);
    while home.received_at("/home/hall/light").is_empty() {
        assert!(Instant::now() < deadline, "the light was never switched on");
        home.report("/home/hall/motion", "motion@1", json!({ "detected": true }));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(home.received_at("/home/hall/light")[0].payload, json!({ "on": true }));

    supervisor.shutdown_all();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_activates_a_scene_by_reference_and_a_rename_keeps_it() {
    let bus = EventBus::new("bus-scene-reference");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    allow_owner(&bus);
    let home = start_home(
        &supervisor,
        vec![
            ("/home/clock", "clock.tick@1", false),
            ("/home/den/lamp", "brightness@1", false),
            ("/home/den/blind", "cover@1", false),
        ],
    )
    .await;
    let routine = manual_routine(
        "movie-time",
        Vec::new(),
        TransformSpec::Script {
            steps: vec![ScriptStep::ActivateScene {
                scene_id: "scene-movie".into(),
                deadline_ms: 3_000,
            }],
        },
        Vec::new(),
    );
    assert!(routine.validate().is_ok(), "a scene step is enough for a routine to act");
    let engine = start_engine(&supervisor, vec![routine]).await;
    let root = PrincipalId::root();
    let human = Provenance::from_origin(Origin::Human);

    home.report("/home/den/lamp", "brightness@1", json!({ "brightness": 0.2 }));
    home.report("/home/den/blind", "cover@1", json!({ "position": 0.0 }));
    let mut entries = 0;
    for _ in 0..100 {
        let response = manage(
            &bus,
            scene_capture_request_schema_name(),
            serde_json::to_value(SceneCaptureRequest {
                id: "scene-movie".into(),
                name: "Movie night".into(),
                target: Some(GrantTarget::PathGlob(PathGlob::new("/home/den/**").unwrap())),
                schemas: None,
                ..Default::default()
            })
            .unwrap(),
            &root,
            human,
        )
        .await;
        let captured: SceneCaptureResponse = serde_json::from_value(response.payload).unwrap();
        entries = captured.entries;
        if entries == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(entries, 2);

    // Renaming changes only the name.
    let renamed = manage(
        &bus,
        scene_rename_request_schema_name(),
        json!({ "id": "scene-movie", "name": "Film night" }),
        &root,
        human,
    )
    .await;
    assert_eq!(renamed.schema, scene_rename_response_schema_name());
    let renamed: SceneRenameResponse = serde_json::from_value(renamed.payload).unwrap();
    assert!(renamed.ok && renamed.renamed, "{renamed:?}");
    let listed = manage(&bus, scene_list_request_schema_name(), json!({}), &root, human).await;
    let listed: SceneListResponse = serde_json::from_value(listed.payload).unwrap();
    assert_eq!(listed.scenes[0].name, "Film night");
    assert_eq!(listed.scenes[0].entries.len(), 2);

    // The scene changes after the routine was saved; the routine uses it as it is now.
    home.report("/home/den/lamp", "brightness@1", json!({ "brightness": 0.6 }));
    let mut lamp_level = None;
    for _ in 0..100 {
        let response = manage(
            &bus,
            scene_capture_request_schema_name(),
            serde_json::to_value(SceneCaptureRequest {
                id: "scene-movie".into(),
                name: "Film night".into(),
                target: Some(GrantTarget::PathGlob(PathGlob::new("/home/den/**").unwrap())),
                schemas: None,
                ..Default::default()
            })
            .unwrap(),
            &root,
            human,
        )
        .await;
        let _: SceneCaptureResponse = serde_json::from_value(response.payload).unwrap();
        let listed = manage(&bus, scene_list_request_schema_name(), json!({}), &root, human).await;
        let listed: SceneListResponse = serde_json::from_value(listed.payload).unwrap();
        lamp_level = listed.scenes[0]
            .entries
            .iter()
            .find(|entry| entry.target_path.as_str() == "/home/den/lamp")
            .map(|entry| entry.payload.clone());
        if lamp_level == Some(json!({ "brightness": 0.6 })) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(lamp_level, Some(json!({ "brightness": 0.6 })));

    let ran = run_now(&bus, "movie-time", false).await;
    assert!(ran.ok && ran.ran, "{ran:?}");
    wait_for("both scene devices to be set", || {
        !home.received_at("/home/den/lamp").is_empty() && !home.received_at("/home/den/blind").is_empty()
    })
    .await;
    assert_eq!(home.received_at("/home/den/lamp")[0].payload, json!({ "brightness": 0.6 }));
    assert_eq!(home.received_at("/home/den/blind")[0].payload, json!({ "position": 0.0 }));
    wait_for("the scripted run to complete", || engine.stats().script_runs_completed >= 1).await;

    supervisor.shutdown_all();
}

/// Waits for the next approval the bus raises.
async fn next_ask(asks: &wrath_core::Subscription) -> GrantAskPayload {
    let event = tokio::time::timeout(Duration::from_secs(4), asks.recv())
        .await
        .expect("an approval was asked for")
        .expect("ask stream open")
        .event;
    serde_json::from_value(event.payload).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_cannot_unlock_without_approval_whichever_way_it_runs() {
    let bus = EventBus::new("bus-unlock-approval");
    // The hub's policy adapter is running, so a critical change waits for a person.
    bus.grants().set_policy_active(true);
    let supervisor = Supervisor::new(Arc::clone(&bus));
    allow_owner(&bus);

    let unlock = EmitAction::EmitRequest {
        target_path: p("/home/entry/front"),
        schema: schema("lock@1"),
        deadline_ms: 30_000,
        payload_override: Some(json!({ "locked": false })),
        idempotency_key_template: None,
    };
    let triggered = FlowSpec {
        id: "unlock-on-button".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(
            RouteFilter::new(
                GrantTarget::ExactPath(p("/home/entry/button")),
                SchemaPattern::Exact(schema("switch@1")),
            )
            .with_retained(false),
        ),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![unlock.clone()],
    };
    let by_hand = manual_routine(
        "unlock-by-hand",
        Vec::new(),
        TransformSpec::Identity,
        vec![unlock],
    );
    let through_scene = manual_routine(
        "welcome-scene",
        Vec::new(),
        TransformSpec::Script {
            steps: vec![ScriptStep::ActivateScene {
                scene_id: "scene-welcome".into(),
                deadline_ms: 30_000,
            }],
        },
        Vec::new(),
    );
    // The routines engine starts first, as in the hub: the lock is mounted after its
    // grants were made, so its critical requests are asked about.
    let engine = start_engine(&supervisor, vec![triggered, by_hand, through_scene]).await;
    let home = start_home(
        &supervisor,
        vec![
            ("/home/clock", "clock.tick@1", false),
            ("/home/entry/button", "switch@1", false),
            ("/home/entry/front", "lock@1", true),
        ],
    )
    .await;

    // The lock itself may report its state and take requests (grants pinned to it).
    let lock_tid = bus.paths().resolve(&p("/home/entry/front")).unwrap();
    for action in [BusAction::Emit, BusAction::Receive] {
        bus.grants()
            .add_grant(Grant::new(
                principal(HOME_PRINCIPAL),
                action,
                GrantTarget::Thing(lock_tid),
                SchemaPattern::Exact(schema("lock@1")),
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    // Reading a critical state is its own grant: the engine may read this lock (to keep a
    // scene of it), which changes nothing about what its requests to the lock need.
    bus.grants()
        .add_grant(Grant::new(
            principal("/adapters/flow"),
            BusAction::Receive,
            GrantTarget::Thing(lock_tid),
            SchemaPattern::Exact(schema("lock@1")),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let watcher = principal("/users/owner");
    bus.grants()
        .register_principal(watcher.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in [BusAction::Receive, BusAction::Approve] {
        bus.grants()
            .add_grant(Grant::new(
                watcher.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    let asks = bus.subscribe(Route::new(
        watcher.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(SchemaName::grant_ask()),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));

    // 1. Triggered.
    home.report("/home/entry/button", "switch@1", json!({ "on": true }));
    let first = next_ask(&asks).await;
    assert_eq!(first.path.as_str(), "/home/entry/front");
    assert_eq!(first.principal.as_str(), "/adapters/flow");

    // 2. Run by hand: asked for as the one who ran it (decision 0008), who here holds only a
    // grant written before the lock appeared, so a person must still approve.
    let ran = run_now(&bus, "unlock-by-hand", false).await;
    assert!(ran.ok && ran.ran, "{ran:?}");
    let second = next_ask(&asks).await;
    assert_eq!(second.path.as_str(), "/home/entry/front");
    assert_eq!(second.principal, PrincipalId::root(), "the one who ran it asks");

    // Nothing reached the lock while the approvals are pending.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(home.received_at("/home/entry/front").is_empty(), "no unlock without approval");

    // Approving the run by hand releases exactly that request, as any approval does.
    bus.submit_approval(
        &watcher,
        GrantApprovalPayload {
            approval_id: second.approval_id,
            correlation_id: second.correlation_id,
            payload_hash: second.payload_hash.clone(),
            expires_at: second.expires_at,
            approved: true,
            reason: None,
        },
    )
    .unwrap();
    wait_for("the approved unlock to reach the lock", || {
        home.received_at("/home/entry/front").len() == 1
    })
    .await;
    let delivered = &home.received_at("/home/entry/front")[0];
    assert_eq!(delivered.payload, json!({ "locked": false }));
    assert_eq!(delivered.emitter, PrincipalId::root());

    // 3. Through a scene that holds an unlocked door. While the same unlock waited for the
    // run by hand it was not asked again; now that one was answered, the scene asks anew.
    home.report("/home/entry/front", "lock@1", json!({ "locked": false }));
    let mut entries = 0;
    for _ in 0..100 {
        let response = manage(
            &bus,
            scene_capture_request_schema_name(),
            serde_json::to_value(SceneCaptureRequest {
                id: "scene-welcome".into(),
                name: "Welcome".into(),
                target: Some(GrantTarget::ExactPath(p("/home/entry/front"))),
                schemas: None,
                ..Default::default()
            })
            .unwrap(),
            &PrincipalId::root(),
            Provenance::from_origin(Origin::Human),
        )
        .await;
        let captured: SceneCaptureResponse = serde_json::from_value(response.payload).unwrap();
        entries = captured.entries;
        if entries == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(entries, 1);
    let ran = run_now(&bus, "welcome-scene", false).await;
    assert!(ran.ok && ran.ran, "{ran:?}");
    let third = next_ask(&asks).await;
    assert_eq!(third.path.as_str(), "/home/entry/front");
    assert_eq!(third.principal, PrincipalId::root());

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(home.received_at("/home/entry/front").len(), 1, "the scene's unlock waits");

    // A tainted request cannot run a routine at all.
    let tainted = manage(
        &bus,
        flow_run_request_schema_name(),
        json!({ "id": "unlock-by-hand" }),
        &PrincipalId::root(),
        Provenance::from_origin(Origin::LlmDerived),
    )
    .await;
    let tainted: FlowRunResponse = serde_json::from_value(tainted.payload).unwrap();
    assert!(!tainted.ok && !tainted.ran);
    assert!(tainted.error.unwrap().contains("unauthorized"));
    assert!(engine.stats().manual_runs >= 2);

    supervisor.shutdown_all();
}

#[test]
fn conditions_and_new_predicates_validate_in_a_routine() {
    let mut routine = manual_routine(
        "weekday-sunrise",
        vec![
            StateCondition::Sun { daytime: true },
            StateCondition::Time {
                predicate: FilterPredicate::time_window(6, 0, 9, 0, TimeZoneSpec::Local),
            },
        ],
        TransformSpec::Identity,
        vec![switch_on("/home/den/lamp")],
    );
    assert!(routine.validate().is_ok());
    routine.conditions.push(StateCondition::Time {
        predicate: FilterPredicate::FieldExists {
            pointer: "on".into(),
        },
    });
    assert!(routine.validate().is_err());
}

/// With no sun reading at all, a checked run says the reading is missing, never that it is not
/// dark; once the sun reports, the same run says the condition does not hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_reading_is_reported_as_missing_not_as_false() {
    let bus = EventBus::new("bus-run-now-missing-reading");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    allow_owner(&bus);
    let home = start_home(&supervisor, vec![("/home/sun", "sun@1", false), ("/home/den/lamp", "switch@1", false)]).await;
    let _engine = start_engine(
        &supervisor,
        vec![manual_routine(
            "dark-lamp",
            vec![StateCondition::Sun { daytime: false }],
            TransformSpec::Identity,
            vec![switch_on("/home/den/lamp")],
        )],
    )
    .await;
    let checked = run_now(&bus, "dark-lamp", true).await;
    assert_eq!(checked.not_run, Some(FlowNotRun::ReadingMissing { condition: 0 }), "{checked:?}");
    home.report("/home/sun", "sun@1", json!({ "above_horizon": true }));
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let checked = run_now(&bus, "dark-lamp", true).await;
        if checked.not_run == Some(FlowNotRun::ConditionNotMet { condition: 0 }) {
            break;
        }
        assert!(Instant::now() < deadline, "the sun report was never read: {checked:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The sun leaves the hub (its integration removed): its last report is no reading any more.
    let ctx = home.ctx.lock().clone().expect("home is running");
    ctx.unmount_owned(&p("/home/sun")).expect("the sun was the home's");
    let checked = run_now(&bus, "dark-lamp", true).await;
    assert_eq!(checked.not_run, Some(FlowNotRun::ReadingMissing { condition: 0 }), "{checked:?}");
    assert!(home.received_at("/home/den/lamp").is_empty());
    supervisor.shutdown_all();
}

/// A routine's lock of a door the hub holds as locked is skipped only while the lock's own
/// report says so and no change to it is on its way: right after an unlock that the lock took
/// but has not finished, the hub still holds "locked", and the routine must ask (decision 0013).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routines_lock_is_asked_while_an_unlock_is_still_on_its_way() {
    let bus = EventBus::new("bus-lock-after-unlock");
    bus.grants().set_policy_active(true);
    let supervisor = Supervisor::new(Arc::clone(&bus));
    allow_owner(&bus);
    let lock = EmitAction::EmitRequest {
        target_path: p("/home/entry/front"),
        schema: schema("lock@1"),
        deadline_ms: 30_000,
        payload_override: Some(json!({ "locked": true })),
        idempotency_key_template: None,
    };
    let on_button = FlowSpec {
        id: "lock-on-button".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(
            RouteFilter::new(GrantTarget::ExactPath(p("/home/entry/button")), SchemaPattern::Exact(schema("switch@1")))
                .with_retained(false),
        ),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![lock],
    };
    let engine = start_engine(&supervisor, vec![on_button]).await;
    // A lock's state is kept by the hub, as its real integration registers it.
    bus.schemas()
        .register(
            Schema::new(schema("lock@1"), json!({ "type": "object" }))
                .with_retained(true)
                .with_safety(SafetyClass::Critical),
        )
        .unwrap();
    // As the hub does: the routines engine asks a person before it changes a protected device.
    bus.grants().set_critical_rule(engine.manifest().principal.clone(), wrath_core::CriticalRule::AskFirst);
    let home = start_home(
        &supervisor,
        vec![("/home/entry/button", "switch@1", false), ("/home/entry/front", "lock@1", true)],
    )
    .await;
    let lock_tid = bus.paths().resolve(&p("/home/entry/front")).unwrap();
    for (who, actions) in [
        (principal(HOME_PRINCIPAL), vec![BusAction::Emit, BusAction::Receive]),
        (principal("/adapters/flow"), vec![BusAction::Receive]),
    ] {
        for action in actions {
            bus.grants()
                .add_grant(Grant::new(
                    who.clone(),
                    action,
                    GrantTarget::Thing(lock_tid),
                    SchemaPattern::Exact(schema("lock@1")),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ))
                .unwrap();
        }
    }
    let watcher = principal("/users/owner");
    bus.grants()
        .register_principal(watcher.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in [BusAction::Receive, BusAction::Approve] {
        bus.grants()
            .add_grant(Grant::new(
                watcher.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    let asks = bus.subscribe(Route::new(
        watcher.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Exact(SchemaName::grant_ask())),
        DeliveryClass::Latest { capacity: 16 },
    ));
    let allow = |ask: &GrantAskPayload| {
        bus.submit_approval(
            &watcher,
            GrantApprovalPayload {
                approval_id: ask.approval_id,
                correlation_id: ask.correlation_id,
                payload_hash: ask.payload_hash.clone(),
                expires_at: ask.expires_at,
                approved: true,
                reason: None,
            },
        )
        .unwrap();
    };

    // The lock says it is locked and nothing is on its way: locking it again asks no one.
    home.report("/home/entry/front", "lock@1", json!({ "locked": true, "state": 1 }));
    let before = engine.stats().requests_confirmed;
    home.report("/home/entry/button", "switch@1", json!({ "on": true }));
    wait_for("the routine to find the door locked", || engine.stats().requests_confirmed == before + 1).await;
    assert_eq!(bus.pending_ask_count(), 0);
    assert!(home.received_at("/home/entry/front").is_empty());

    // The owner unlocks it: the lock takes the change and starts to move, but has not yet
    // reported it, so the hub still holds "locked".
    let unlock_bus = Arc::clone(&bus);
    let unlock = tokio::spawn(async move {
        let request = Event::request(
            lock_tid,
            p("/home/entry/front"),
            schema("lock@1"),
            json!({ "locked": false }),
            30_000,
            PrincipalId::root(),
            Origin::Human,
        );
        unlock_bus.request(request).await.unwrap()
    });
    // The owner's unlock may wait for a person too, depending on its grants: allow it if so.
    let mut unlock = unlock;
    let answered = loop {
        tokio::select! {
            done = &mut unlock => break done.unwrap(),
            Some(delivery) = asks.recv() => {
                let ask: GrantAskPayload = serde_json::from_value(delivery.event.payload).unwrap();
                allow(&ask);
            }
        }
    };
    assert!(matches!(answered.kind, EventKind::Response { .. }), "{answered:?}");
    assert_eq!(home.received_at("/home/entry/front").len(), 1);

    // The routine locks it now: the hub's "locked" is stale, so the change is asked for.
    home.report("/home/entry/button", "switch@1", json!({ "on": false }));
    let relock = next_ask(&asks).await;
    assert_eq!(relock.path.as_str(), "/home/entry/front");
    assert_eq!(relock.principal.as_str(), "/adapters/flow");
    allow(&relock);
    wait_for("the lock to reach the device", || home.received_at("/home/entry/front").len() == 2).await;
    assert_eq!(home.received_at("/home/entry/front")[1].payload, json!({ "locked": true }));

    supervisor.shutdown_all();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn assistant_triggered_routine_refuses_protected_step_and_routine_asks_preserves_causality() {
    let bus = EventBus::new("bus-assistant-taint-protected");
    bus.grants().set_policy_active(true);
    let supervisor = Supervisor::new(Arc::clone(&bus));
    allow_owner(&bus);
    let unlock = EmitAction::EmitRequest {
        target_path: p("/home/entry/front"),
        schema: schema("lock@1"),
        deadline_ms: 30_000,
        payload_override: Some(json!({ "locked": false })),
        idempotency_key_template: None,
    };
    let on_lamp = FlowSpec {
        id: "unlock-on-lamp".to_string(),
        name: Some("RLock".to_string()),
        enabled: true,
        trigger_route: TriggerRoute::new(
            RouteFilter::new(
                GrantTarget::ExactPath(p("/home/hall/lamp")),
                SchemaPattern::Exact(schema("switch@1")),
            )
            .with_retained(false),
        ),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![unlock],
    };
    let engine = start_engine(&supervisor, vec![on_lamp]).await;
    bus.schemas()
        .register(
            Schema::new(schema("lock@1"), json!({ "type": "object" }))
                .with_retained(true)
                .with_safety(SafetyClass::Critical),
        )
        .unwrap();
    bus.grants()
        .set_critical_rule(engine.manifest().principal.clone(), wrath_core::CriticalRule::AskFirst);
    let home = start_home(
        &supervisor,
        vec![
            ("/home/hall/lamp", "switch@1", false),
            ("/home/entry/front", "lock@1", true),
        ],
    )
    .await;
    let lamp_tid = bus.paths().resolve(&p("/home/hall/lamp")).unwrap();
    let lock_tid = bus.paths().resolve(&p("/home/entry/front")).unwrap();
    for (who, actions) in [
        (principal(HOME_PRINCIPAL), vec![BusAction::Emit, BusAction::Receive]),
        (principal("/adapters/flow"), vec![BusAction::Receive]),
    ] {
        for action in actions {
            bus.grants()
                .add_grant(Grant::new(
                    who.clone(),
                    action,
                    GrantTarget::Thing(lock_tid),
                    SchemaPattern::Exact(schema("lock@1")),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ))
                .unwrap();
        }
    }

    let watcher = principal("/users/owner");
    bus.grants()
        .register_principal(watcher.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in [BusAction::Receive, BusAction::Approve] {
        bus.grants()
            .add_grant(Grant::new(
                watcher.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    let grant_asks = bus.subscribe(Route::new(
        watcher.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(SchemaName::grant_ask()),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));
    let routine_asks = bus.subscribe(Route::new(
        watcher.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(SchemaName::parse("routine.asks@1").unwrap()),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));

    // 1. Assistant-derived trigger (llm_derived: true): must be refused by FollowsFromAssistant,
    // NEVER held for approval and NEVER emit routine.asks@1.
    let agent = principal("/principals/assistant");
    bus.grants()
        .register_principal(agent.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);
    let agent_req = Event::request(
        lamp_tid,
        p("/home/hall/lamp"),
        schema("switch@1"),
        json!({ "on": true }),
        5_000,
        agent,
        Origin::LlmDerived,
    );
    let tainted_fact = Event::derived_from(
        &agent_req,
        lamp_tid,
        p("/home/hall/lamp"),
        schema("switch@1"),
        json!({ "on": true }),
        EventKind::Fact,
        principal(HOME_PRINCIPAL),
        Origin::Adapter,
    );
    assert!(tainted_fact.provenance().llm_derived);
    let rejected_before = engine.stats().requests_rejected;
    bus.emit(tainted_fact).unwrap();
    wait_for("assistant-derived protected step to be refused", || {
        engine.stats().requests_rejected > rejected_before
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        bus.pending_ask_count(),
        0,
        "assistant-triggered routine must refuse protected step, never hold for approval"
    );
    assert!(
        grant_asks.try_recv().is_none(),
        "no grant.ask@1 may be emitted for an assistant-triggered routine"
    );
    assert!(
        routine_asks.try_recv().is_none(),
        "no routine.asks@1 may be emitted for an assistant-triggered routine"
    );
    assert!(
        home.received_at("/home/entry/front").is_empty(),
        "lock must never receive an unlock from an assistant-triggered routine"
    );

    // 2. Untainted human/adapter trigger: asks for approval AND routine.asks@1 preserves caused_by.
    home.report("/home/hall/lamp", "switch@1", json!({ "on": true }));
    let ask = next_ask(&grant_asks).await;
    assert_eq!(ask.path.as_str(), "/home/entry/front");
    let announced = tokio::time::timeout(Duration::from_secs(2), routine_asks.recv())
        .await
        .expect("routine.asks@1 announced")
        .expect("delivery")
        .event;
    assert!(
        announced.causality.caused_by.is_some(),
        "routine.asks@1 must derive from the routine's request so causality is never dropped: {announced:?}"
    );
    assert_eq!(announced.payload["routine_name"], json!("RLock"));

    supervisor.shutdown_all();
}
