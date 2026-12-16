//! End-to-end coverage for Routines (multi-step Scripts + execution modes), Scenes
//! (capture / activate) and the dry-run simulator, exercised through the real
//! `EventBus` + `Supervisor` rather than by calling pure helpers directly.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_flow::{
    flow_simulate_request_schema_name, flow_simulate_response_schema_name, scene_activate_request_schema_name,
    scene_activate_response_schema_name, scene_capture_request_schema_name,
    scene_capture_response_schema_name, scene_list_request_schema_name,
    scene_list_response_schema_name, EmitAction, ExecutionMode, FilterPredicate, FlowClock,
    FlowEngineAdapter, FlowEngineConfig, FlowManagerPolicy, FlowSpec, PredictedAction, ScriptStep,
    SimulationOptions, SimulationReport, SimulationRequest, TransformSpec, TriggerRoute,
    VirtualFlowClock,
};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, Delivery, DeliveryClass, EgressRule, Event,
    EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, Route, RouteFilter, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor, ThingId,
};

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn pg(raw: &str) -> PathGlob {
    PathGlob::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

fn register_schemas(bus: &EventBus, names: &[&str]) {
    for name in names {
        bus.schemas()
            .register(Schema::new(schema(name), json!({ "type": "object" })))
            .unwrap();
    }
}

fn allow_all_with_kind(
    bus: &EventBus,
    who: &PrincipalId,
    kind: PrincipalKind,
    sub_class: SubscriberClass,
) {
    bus.grants().register_principal(who.clone(), kind, sub_class);
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        bus.grants()
            .add_grant(Grant::new(
                who.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
}

fn allow_all(bus: &EventBus, who: &PrincipalId) {
    allow_all_with_kind(bus, who, PrincipalKind::Adapter, SubscriberClass::Standard);
}

/// Polls `cond` on the real runtime until it holds, or panics after a generous timeout.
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

/// Polls `cond` while advancing the injected virtual clock, so `Delay` / `Hold` /
/// `Debounce` timers make deterministic progress without real wall-clock sleeps.
async fn pump_clock_until<F>(clock: &Arc<VirtualFlowClock>, step: Duration, what: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cond() {
        if Instant::now() > deadline {
            panic!("timed out waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        clock.advance(step);
    }
}

async fn start_engine(
    supervisor: &Arc<Supervisor>,
    cfg: FlowEngineConfig,
) -> Arc<FlowEngineAdapter> {
    let engine = Arc::new(FlowEngineAdapter::new(cfg).unwrap());
    // As the hub does: what the engine does because someone asked, it does as them.
    supervisor.bus().grants().allow_acting_for_callers(engine.manifest().principal.clone());
    supervisor
        .start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>)
        .unwrap();
    engine.wait_ready().await.unwrap();
    engine
}

/// A Flow whose transform is a single `Delay` Script step, so an admitted run stays
/// in flight until the injected clock is advanced.
fn delay_script_flow(id: &str, mode: ExecutionMode, delay_ms: u64, out_path: &str) -> FlowSpec {
    FlowSpec {
        id: id.to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/sensors/zone-a")),
            SchemaPattern::Exact(schema("reading@1")),
        ))
        .with_execution_mode(mode),
        filter_predicates: vec![],
        transform: TransformSpec::Script {
            steps: vec![ScriptStep::Delay { ms: delay_ms }],
        },
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p(out_path),
            schema: schema("alert@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    }
}

fn observe_path(
    bus: &Arc<EventBus>,
    who: &PrincipalId,
    path: &str,
    schema_name: &str,
    capacity: usize,
) -> wrath_core::Subscription {
    bus.subscribe(Route::observer(
        who.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p(path)),
            SchemaPattern::Exact(schema(schema_name)),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity },
    ))
}

fn trigger(in_tid: ThingId, seq: u64, emitter: &PrincipalId) -> Event {
    Event::fact(
        in_tid,
        p("/sensors/zone-a"),
        schema("reading@1"),
        json!({ "seq": seq }),
        emitter.clone(),
        Origin::Adapter,
    )
}

// ============================================================================
// 1. ExecutionMode::Single
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_execution_mode_single_drops_overlapping_script_triggers() {
    let bus = EventBus::new("bus-rss-single");
    register_schemas(&bus, &["reading@1", "alert@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let in_tid = bus
        .paths()
        .register(p("/sensors/zone-a"), vec![schema("reading@1")], vec![])
        .unwrap();
    bus.paths()
        .register(p("/alerts/out"), vec![schema("alert@1")], vec![])
        .unwrap();

    let vclock = Arc::new(VirtualFlowClock::new());
    let engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_clock(Arc::clone(&vclock) as Arc<dyn FlowClock>)
            .with_initial_flows(vec![delay_script_flow(
                "single-mode",
                ExecutionMode::Single,
                60_000,
                "/alerts/out",
            )])
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;

    let tester = principal("/principals/tester");
    allow_all(&bus, &tester);
    let obs = observe_path(&bus, &tester, "/alerts/out", "alert@1", 32);

    let first = trigger(in_tid, 1, &tester);
    let first_id = first.id;
    bus.emit(first).unwrap();
    wait_for("the first script run to start", || {
        engine.stats().script_runs_started >= 1
    })
    .await;

    // Second trigger lands while the first run is still blocked in its Delay.
    bus.emit(trigger(in_tid, 2, &tester)).unwrap();
    wait_for("the overlapping trigger to be suppressed", || {
        engine.stats().script_runs_suppressed >= 1
    })
    .await;

    assert_eq!(engine.stats().script_runs_started, 1);
    assert!(engine.stats().script_runs_suppressed >= 1);
    assert_eq!(engine.stats().script_runs_completed, 0);

    pump_clock_until(
        &vclock,
        Duration::from_secs(60),
        "the single admitted run to complete",
        || engine.stats().script_runs_completed >= 1,
    )
    .await;

    let emitted = tokio::time::timeout(Duration::from_secs(3), obs.recv())
        .await
        .expect("expected exactly one output event")
        .unwrap()
        .event;
    assert_eq!(emitted.path.as_str(), "/alerts/out");
    assert_eq!(emitted.schema, schema("alert@1"));
    assert_eq!(emitted.payload, json!({ "seq": 1 }));
    assert_eq!(emitted.causality.caused_by, Some(first_id));

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        obs.try_recv().is_none(),
        "a suppressed trigger must never reach the target"
    );

    let stats = engine.stats();
    assert_eq!(stats.script_runs_started, 1);
    assert_eq!(stats.script_runs_completed, 1);
    assert_eq!(stats.script_runs_cancelled, 0);
    assert!(stats.script_runs_suppressed >= 1);

    supervisor.shutdown_all();
}

// ============================================================================
// 2. ExecutionMode::Restart
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_execution_mode_restart_cancels_the_in_flight_run() {
    let bus = EventBus::new("bus-rss-restart");
    register_schemas(&bus, &["reading@1", "alert@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let in_tid = bus
        .paths()
        .register(p("/sensors/zone-a"), vec![schema("reading@1")], vec![])
        .unwrap();
    bus.paths()
        .register(p("/alerts/out"), vec![schema("alert@1")], vec![])
        .unwrap();

    let vclock = Arc::new(VirtualFlowClock::new());
    let engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_clock(Arc::clone(&vclock) as Arc<dyn FlowClock>)
            .with_initial_flows(vec![delay_script_flow(
                "restart-mode",
                ExecutionMode::Restart,
                60_000,
                "/alerts/out",
            )])
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;

    let tester = principal("/principals/tester");
    allow_all(&bus, &tester);
    let obs = observe_path(&bus, &tester, "/alerts/out", "alert@1", 32);

    let first = trigger(in_tid, 1, &tester);
    bus.emit(first).unwrap();
    wait_for("the first script run to start", || {
        engine.stats().script_runs_started >= 1
    })
    .await;

    let second = trigger(in_tid, 2, &tester);
    let second_id = second.id;
    bus.emit(second).unwrap();
    wait_for("the in-flight run to be cancelled and restarted", || {
        let s = engine.stats();
        s.script_runs_started >= 2 && s.script_runs_cancelled >= 1
    })
    .await;

    assert!(engine.stats().script_runs_cancelled >= 1);
    assert_eq!(engine.stats().script_runs_started, 2);

    pump_clock_until(
        &vclock,
        Duration::from_secs(60),
        "the restarted run to complete",
        || engine.stats().script_runs_completed >= 1,
    )
    .await;

    let emitted = tokio::time::timeout(Duration::from_secs(3), obs.recv())
        .await
        .expect("expected the restarted run to emit")
        .unwrap()
        .event;
    assert_eq!(emitted.causality.caused_by, Some(second_id));
    assert_eq!(emitted.payload, json!({ "seq": 2 }));

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        obs.try_recv().is_none(),
        "the cancelled run must never emit"
    );

    let stats = engine.stats();
    assert_eq!(stats.script_runs_started, 2);
    assert_eq!(stats.script_runs_completed, 1);
    assert!(stats.script_runs_cancelled >= 1);

    supervisor.shutdown_all();
}

// ============================================================================
// 3. ExecutionMode::Queued
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_execution_mode_queued_runs_triggers_one_after_another() {
    let bus = EventBus::new("bus-rss-queued");
    register_schemas(&bus, &["reading@1", "alert@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let in_tid = bus
        .paths()
        .register(p("/sensors/zone-a"), vec![schema("reading@1")], vec![])
        .unwrap();
    bus.paths()
        .register(p("/alerts/out"), vec![schema("alert@1")], vec![])
        .unwrap();

    let vclock = Arc::new(VirtualFlowClock::new());
    let engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_clock(Arc::clone(&vclock) as Arc<dyn FlowClock>)
            .with_initial_flows(vec![delay_script_flow(
                "queued-mode",
                ExecutionMode::Queued { max_depth: 2 },
                60_000,
                "/alerts/out",
            )])
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;

    let tester = principal("/principals/tester");
    allow_all(&bus, &tester);
    let obs = observe_path(&bus, &tester, "/alerts/out", "alert@1", 32);

    let mut ids = Vec::new();
    let first = trigger(in_tid, 1, &tester);
    ids.push(first.id);
    bus.emit(first).unwrap();
    wait_for("the first queued-mode run to start", || {
        engine.stats().script_runs_started >= 1
    })
    .await;

    // Two more triggers fit inside the queue; the fourth exceeds `max_depth: 2`.
    for seq in 2..=4 {
        let ev = trigger(in_tid, seq, &tester);
        ids.push(ev.id);
        bus.emit(ev).unwrap();
    }
    wait_for("all four triggers to be processed", || {
        let s = engine.stats();
        s.events_received >= 4 && s.script_runs_suppressed >= 1
    })
    .await;

    assert_eq!(
        engine.stats().script_runs_started,
        1,
        "only the first trigger may start while the run is in flight"
    );
    assert!(engine.stats().script_runs_suppressed >= 1);

    pump_clock_until(
        &vclock,
        Duration::from_secs(60),
        "every queued run to drain sequentially",
        || engine.stats().script_runs_completed >= 3,
    )
    .await;

    let stats = engine.stats();
    assert_eq!(stats.script_runs_started, 3, "nothing queued may be dropped");
    assert_eq!(stats.script_runs_completed, 3);
    assert_eq!(stats.script_runs_cancelled, 0);
    assert!(stats.script_runs_suppressed >= 1);

    let mut order = Vec::new();
    for _ in 0..3 {
        let delivery = tokio::time::timeout(Duration::from_secs(3), obs.recv())
            .await
            .expect("expected three sequential outputs")
            .unwrap();
        order.push(delivery.event.causality.caused_by);
    }
    assert_eq!(
        order,
        vec![Some(ids[0]), Some(ids[1]), Some(ids[2])],
        "queued runs must execute strictly one after another"
    );

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        obs.try_recv().is_none(),
        "the trigger beyond capacity must be dropped, never emitted"
    );

    supervisor.shutdown_all();
}

// ============================================================================
// 4. ExecutionMode::Parallel
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_execution_mode_parallel_runs_concurrently_up_to_the_cap() {
    let bus = EventBus::new("bus-rss-parallel");
    register_schemas(&bus, &["reading@1", "alert@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let in_tid = bus
        .paths()
        .register(p("/sensors/zone-a"), vec![schema("reading@1")], vec![])
        .unwrap();
    bus.paths()
        .register(p("/alerts/out"), vec![schema("alert@1")], vec![])
        .unwrap();

    let vclock = Arc::new(VirtualFlowClock::new());
    let engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_clock(Arc::clone(&vclock) as Arc<dyn FlowClock>)
            .with_initial_flows(vec![delay_script_flow(
                "parallel-mode",
                ExecutionMode::Parallel { max_concurrent: 2 },
                60_000,
                "/alerts/out",
            )])
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;

    let tester = principal("/principals/tester");
    allow_all(&bus, &tester);
    let obs = observe_path(&bus, &tester, "/alerts/out", "alert@1", 32);

    let first = trigger(in_tid, 1, &tester);
    bus.emit(first).unwrap();
    wait_for("the first parallel run to start", || {
        engine.stats().script_runs_started >= 1
    })
    .await;

    for seq in 2..=4 {
        bus.emit(trigger(in_tid, seq, &tester)).unwrap();
    }
    wait_for("all four triggers to be admitted or suppressed", || {
        let s = engine.stats();
        s.events_received >= 4 && s.script_runs_started >= 2 && s.script_runs_suppressed >= 2
    })
    .await;

    let stats = engine.stats();
    assert_eq!(stats.script_runs_started, 2, "exactly two runs may start");
    assert_eq!(stats.script_runs_suppressed, 2, "the other two are dropped");

    pump_clock_until(
        &vclock,
        Duration::from_secs(60),
        "both parallel runs to complete",
        || engine.stats().script_runs_completed >= 2,
    )
    .await;

    for _ in 0..2 {
        let delivery = tokio::time::timeout(Duration::from_secs(3), obs.recv())
            .await
            .expect("expected two concurrent outputs")
            .unwrap();
        assert_eq!(delivery.event.path.as_str(), "/alerts/out");
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(obs.try_recv().is_none());

    let stats = engine.stats();
    assert_eq!(stats.script_runs_started, 2);
    assert_eq!(stats.script_runs_completed, 2);
    assert_eq!(stats.script_runs_suppressed, 2);

    supervisor.shutdown_all();
}

// ============================================================================
// 5. Script Delay + WaitForEvent + Condition: causality and provenance
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_script_delay_wait_for_event_and_condition_preserve_causality_and_provenance() {
    let bus = EventBus::new("bus-rss-script");
    register_schemas(&bus, &["reading@1", "alert@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let zone_a = bus
        .paths()
        .register(p("/sensors/zone-a"), vec![schema("reading@1")], vec![])
        .unwrap();
    let zone_b = bus
        .paths()
        .register(p("/sensors/zone-b"), vec![schema("reading@1")], vec![])
        .unwrap();
    for target in [
        "/alerts/pre",
        "/alerts/out",
        "/actuators/valve-1",
        "/actuators/valve-2",
    ] {
        bus.paths()
            .register(p(target), vec![schema("alert@1")], vec![])
            .unwrap();
    }

    let clean = principal("/adapters/local-sensor");
    allow_all(&bus, &clean);
    let ext = principal("/adapters/external-feed");
    allow_all_with_kind(
        &bus,
        &ext,
        PrincipalKind::ExternalUntrusted,
        SubscriberClass::Standard,
    );

    let emit_fact = |target: &str| ScriptStep::EmitFact {
        target_path: p(target),
        schema: schema("alert@1"),
        payload_override: None,
        idempotency_key_template: None,
    };

    let steps = vec![
        // Emitted BEFORE the awaited event: must still be clean.
        emit_fact("/alerts/pre"),
        ScriptStep::Delay { ms: 50 },
        ScriptStep::WaitForEvent {
            route: RouteFilter::new(
                GrantTarget::ExactPath(p("/sensors/zone-b")),
                SchemaPattern::Exact(schema("reading@1")),
            ),
            timeout_ms: 10_000,
        },
        ScriptStep::Condition {
            predicate: FilterPredicate::FieldEquals {
                pointer: "mode".to_string(),
                value: json!("movie"),
            },
            then_steps: vec![emit_fact("/actuators/valve-1")],
            else_steps: vec![emit_fact("/actuators/valve-2")],
        },
    ];

    let flow = FlowSpec {
        id: "script-causality".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/sensors/zone-a")),
            SchemaPattern::Exact(schema("reading@1")),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Script { steps },
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/alerts/out"),
            schema: schema("alert@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };
    assert!(flow.validate().is_ok());

    let vclock = Arc::new(VirtualFlowClock::new());
    let engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_clock(Arc::clone(&vclock) as Arc<dyn FlowClock>)
            .with_initial_flows(vec![flow])
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;

    let pre_obs = observe_path(&bus, &clean, "/alerts/pre", "alert@1", 16);
    let then_obs = observe_path(&bus, &clean, "/actuators/valve-1", "alert@1", 16);
    let else_obs = observe_path(&bus, &clean, "/actuators/valve-2", "alert@1", 16);
    let out_obs = observe_path(&bus, &clean, "/alerts/out", "alert@1", 16);

    let trig = Event::fact(
        zone_a,
        p("/sensors/zone-a"),
        schema("reading@1"),
        json!({ "mode": "movie", "seq": 1 }),
        clean.clone(),
        Origin::Adapter,
    );
    let trig_id = trig.id;
    let trig_trace = trig.causality.trace_id;
    assert!(!trig.provenance().tainted_by_external);
    bus.emit(trig).unwrap();

    wait_for("the script run to start", || {
        engine.stats().script_runs_started >= 1
    })
    .await;

    let pre = tokio::time::timeout(Duration::from_secs(3), pre_obs.recv())
        .await
        .expect("expected the pre-wait emission")
        .unwrap()
        .event;
    assert_eq!(pre.causality.trace_id, trig_trace);
    assert_eq!(pre.causality.caused_by, Some(trig_id));
    assert!(
        !pre.provenance().tainted_by_external,
        "an emission made before awaiting untrusted input must stay clean"
    );

    // Drive the Delay, then feed the awaited Event from an ExternalUntrusted principal.
    let deadline = Instant::now() + Duration::from_secs(8);
    while engine.stats().script_runs_completed < 1 {
        if Instant::now() > deadline {
            panic!("timed out waiting for the script run to finish");
        }
        bus.emit(Event::fact(
            zone_b,
            p("/sensors/zone-b"),
            schema("reading@1"),
            json!({ "note": "untrusted" }),
            ext.clone(),
            Origin::ExternalUntrusted,
        ))
        .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        vclock.advance(Duration::from_millis(100));
    }

    let then_ev = tokio::time::timeout(Duration::from_secs(3), then_obs.recv())
        .await
        .expect("expected the then-branch emission")
        .unwrap()
        .event;
    assert_eq!(then_ev.causality.trace_id, trig_trace);
    assert_eq!(then_ev.causality.caused_by, Some(trig_id));
    assert!(
        then_ev.provenance().tainted_by_external,
        "the awaited untrusted Event's provenance must be merged into later emissions"
    );

    let out_ev = tokio::time::timeout(Duration::from_secs(3), out_obs.recv())
        .await
        .expect("expected the terminal emit_actions output")
        .unwrap()
        .event;
    assert_eq!(out_ev.causality.trace_id, trig_trace);
    assert_eq!(out_ev.causality.caused_by, Some(trig_id));
    assert!(out_ev.provenance().tainted_by_external);

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        else_obs.try_recv().is_none(),
        "only the branch selected by the Condition may fire"
    );

    supervisor.shutdown_all();
}

// ============================================================================
// Scene actuator adapter (answers activation Requests for several Things)
// ============================================================================

struct SceneActuatorAdapter {
    manifest: AdapterManifest,
    things: Vec<(Path, SchemaName)>,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
}

impl SceneActuatorAdapter {
    fn new(owned_prefix: Path, things: Vec<(Path, SchemaName)>) -> Self {
        let act_p = principal("/adapters/scene-actuator");
        let resp_schema = schema("actuator.confirmed@1");
        let (ready_tx, ready_rx) = watch::channel(false);
        let own_glob = pg(&format!("{}/**", owned_prefix.as_str()));

        let mut bus_grants = vec![Grant::new(
            act_p.clone(),
            BusAction::RegisterSchema,
            GrantTarget::ExactPath(p("/system/bus")),
            SchemaPattern::Exact(resp_schema.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        )];
        for (_, req_schema) in &things {
            bus_grants.push(Grant::new(
                act_p.clone(),
                BusAction::RegisterSchema,
                GrantTarget::ExactPath(p("/system/bus")),
                SchemaPattern::Exact(req_schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
            bus_grants.push(Grant::new(
                act_p.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(own_glob.clone()),
                SchemaPattern::Exact(req_schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }
        bus_grants.push(Grant::new(
            act_p.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(own_glob),
            SchemaPattern::Exact(resp_schema.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ));

        let manifest = AdapterManifest {
            name: "scene-actuator".to_string(),
            version: "0.1.0".to_string(),
            principal: act_p,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix,
            is_policy_adapter: false,
            schemas_emitted: vec![resp_schema],
            schemas_accepted: things.iter().map(|(_, s)| s.clone()).collect(),
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        Self {
            manifest,
            things,
            ready_tx,
            ready_rx,
        }
    }

    async fn wait_ready(&self) {
        let mut rx = self.ready_rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    /// Answers one activation Request with a correlated confirmation.
    /// Returns `false` when the subscription closed.
    fn confirm(ctx: &AdapterContext, resp_schema: &SchemaName, maybe: Option<Delivery>) -> bool {
        let Some(delivery) = maybe else {
            return false;
        };
        let req = delivery.event;
        let confirmation = Event::response_to(
            &req,
            resp_schema.clone(),
            json!({ "applied": true }),
            ctx.principal().clone(),
            Origin::Adapter,
        );
        let _ = ctx.emit(confirmation);
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
        true
    }
}

#[async_trait]
impl Adapter for SceneActuatorAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), wrath_core::CoreError> {
        let resp_schema = schema("actuator.confirmed@1");
        ctx.register_schema(Schema::new(resp_schema.clone(), json!({ "type": "object" })))?;

        let mut subs = Vec::new();
        for (path, req_schema) in &self.things {
            ctx.register_schema(Schema::new(req_schema.clone(), json!({ "type": "object" })))?;
            let tid = ctx.register_thing(
                path.clone(),
                vec![req_schema.clone()],
                vec![req_schema.clone()],
            )?;
            subs.push(ctx.subscribe(
                RouteFilter::new(
                    GrantTarget::Thing(tid),
                    SchemaPattern::Exact(req_schema.clone()),
                )
                .with_retained(false),
                DeliveryClass::Reliable { capacity: 32 },
            ));
        }
        let _ = self.ready_tx.send(true);

        let mut iter = subs.into_iter();
        let sub_a = iter.next().expect("two things declared");
        let sub_b = iter.next().expect("two things declared");

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                maybe = sub_a.recv() => {
                    if !Self::confirm(&ctx, &resp_schema, maybe) {
                        break;
                    }
                }
                maybe = sub_b.recv() => {
                    if !Self::confirm(&ctx, &resp_schema, maybe) {
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// 6. Scene capture then activate
// ============================================================================

#[tokio::test]
async fn e2e_scene_capture_then_activate_restores_multi_thing_state() {
    let bus = EventBus::new("bus-rss-scene");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let actuator = Arc::new(SceneActuatorAdapter::new(
        p("/rooms"),
        vec![
            (p("/rooms/office/lamp"), schema("brightness@1")),
            (p("/rooms/office/switch"), schema("switch@1")),
        ],
    ));
    supervisor
        .start_root_adapter(Arc::clone(&actuator) as Arc<dyn Adapter>)
        .unwrap();
    actuator.wait_ready().await;

    let admin = principal("/principals/admin");
    allow_all_with_kind(&bus, &admin, PrincipalKind::Human, SubscriberClass::Standard);

    // Invariant 1 (owner-fact rule): the actuator owns both Things, so only the actuator may
    // emit facts on them. Seed the device state as the device itself.
    let actuator_p = principal("/adapters/scene-actuator");
    for state_schema in [schema("brightness@1"), schema("switch@1")] {
        bus.grants()
            .add_grant(Grant::new(
                actuator_p.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(pg("/rooms/**")),
                SchemaPattern::Exact(state_schema),
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }

    let engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_manager(admin.clone())
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;
    let flow_tid = bus.paths().resolve(&p("/adapters/flow")).unwrap();

    // Report current state for both Things.
    let lamp_tid = bus.paths().resolve(&p("/rooms/office/lamp")).unwrap();
    let switch_tid = bus.paths().resolve(&p("/rooms/office/switch")).unwrap();
    bus.emit(Event::fact(
        lamp_tid,
        p("/rooms/office/lamp"),
        schema("brightness@1"),
        json!({ "level": 0.40 }),
        actuator_p.clone(),
        Origin::Adapter,
    ))
    .unwrap();
    bus.emit(Event::fact(
        switch_tid,
        p("/rooms/office/switch"),
        schema("switch@1"),
        json!({ "on": true }),
        actuator_p,
        Origin::Adapter,
    ))
    .unwrap();

    // Both reports were queued before capture. The first response must include both.
    let req = Event::request(
        flow_tid,
        p("/adapters/flow"),
        scene_capture_request_schema_name(),
        serde_json::to_value(wrath_adapter_flow::SceneCaptureRequest {
            id: "movie-night".to_string(),
            name: "Movie Night".to_string(),
            target: None,
            schemas: None,
            ..Default::default()
        })
        .unwrap(),
        3_000,
        admin.clone(),
        Origin::Human,
    );
    let resp = bus.request(req).await.unwrap();
    assert_eq!(resp.schema, scene_capture_response_schema_name());
    let captured: wrath_adapter_flow::SceneCaptureResponse =
        serde_json::from_value(resp.payload).unwrap();
    assert!(captured.ok, "capture failed: {:?}", captured.error);
    assert_eq!(captured.entries, 2);
    assert_eq!(captured.id, "movie-night");
    assert_eq!(captured.scenes, 1);
    assert_eq!(engine.stats().scene_captures, 1);

    // The stored Scene holds exactly the captured payloads.
    let list_resp = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            scene_list_request_schema_name(),
            json!({}),
            3_000,
            admin.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert_eq!(list_resp.schema, scene_list_response_schema_name());
    let list: wrath_adapter_flow::SceneListResponse =
        serde_json::from_value(list_resp.payload).unwrap();
    assert!(list.ok);
    assert_eq!(list.scenes.len(), 1);
    assert_eq!(list.scenes[0].id, "movie-night");
    assert_eq!(list.scenes[0].name, "Movie Night");
    assert_eq!(list.scenes[0].entries.len(), 2);

    let lamp_obs = observe_path(&bus, &admin, "/rooms/office/lamp", "brightness@1", 16);
    let switch_obs = observe_path(&bus, &admin, "/rooms/office/switch", "switch@1", 16);

    let activate_resp = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            scene_activate_request_schema_name(),
            serde_json::to_value(wrath_adapter_flow::SceneActivateRequest {
                id: "movie-night".to_string(),
                deadline_ms: Some(2_000),
            })
            .unwrap(),
            8_000,
            admin.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert_eq!(activate_resp.schema, scene_activate_response_schema_name());
    let activated: wrath_adapter_flow::SceneActivateResponse =
        serde_json::from_value(activate_resp.payload).unwrap();
    assert!(activated.ok, "activate failed: {:?}", activated.error);
    assert_eq!(activated.requested, 2);
    assert_eq!(activated.confirmed, 2);
    assert_eq!(activated.rejected, 0);
    assert_eq!(activated.unresolved, 0);

    let lamp_req = tokio::time::timeout(Duration::from_secs(3), lamp_obs.recv())
        .await
        .expect("expected an activation Request for the lamp")
        .unwrap()
        .event;
    assert!(matches!(lamp_req.kind, EventKind::Request { .. }));
    assert_eq!(lamp_req.payload, json!({ "level": 0.40 }));
    assert_eq!(lamp_req.causality.trace_id, activate_resp.causality.trace_id);

    let switch_req = tokio::time::timeout(Duration::from_secs(3), switch_obs.recv())
        .await
        .expect("expected an activation Request for the switch")
        .unwrap()
        .event;
    assert!(matches!(switch_req.kind, EventKind::Request { .. }));
    assert_eq!(switch_req.payload, json!({ "on": true }));

    assert_eq!(engine.stats().scene_activations, 1);
    assert_eq!(engine.stats().scene_entries_unresolved, 0);

    supervisor.shutdown_all();
}

// ============================================================================
// 7. Scene activation never substitutes an unresolved Thing
// ============================================================================

#[tokio::test]
async fn e2e_scene_activate_reports_unresolved_entries_and_never_substitutes_a_thing() {
    let bus = EventBus::new("bus-rss-scene-unresolved");
    register_schemas(&bus, &["brightness@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let zone_tid = bus
        .paths()
        .register(p("/sensors/zone-a"), vec![schema("brightness@1")], vec![schema("brightness@1")])
        .unwrap();
    bus.paths()
        .register(p("/actuators/valve-1"), vec![schema("brightness@1")], vec![])
        .unwrap();

    let admin = principal("/principals/admin");
    allow_all_with_kind(&bus, &admin, PrincipalKind::Human, SubscriberClass::Standard);

    let engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_manager(admin.clone())
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;
    let flow_tid = bus.paths().resolve(&p("/adapters/flow")).unwrap();

    bus.emit(Event::fact(
        zone_tid,
        p("/sensors/zone-a"),
        schema("brightness@1"),
        json!({ "level": 0.7 }),
        admin.clone(),
        Origin::Human,
    ))
    .unwrap();

    let mut captured = false;
    for _ in 0..60 {
        let resp = bus
            .request(Event::request(
                flow_tid,
                p("/adapters/flow"),
                scene_capture_request_schema_name(),
                serde_json::to_value(wrath_adapter_flow::SceneCaptureRequest {
                    id: "movie-night".to_string(),
                    name: "Movie Night".to_string(),
                    target: None,
                    schemas: None,
                    ..Default::default()
                })
                .unwrap(),
                3_000,
                admin.clone(),
                Origin::Human,
            ))
            .await
            .unwrap();
        let body: wrath_adapter_flow::SceneCaptureResponse =
            serde_json::from_value(resp.payload).unwrap();
        assert!(body.ok);
        if body.entries == 1 {
            captured = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(captured, "the captured state must be recorded before unmounting");

    // The captured target disappears before activation.
    bus.paths().unmount(&p("/sensors/zone-a")).unwrap();
    assert!(bus.paths().resolve(&p("/sensors/zone-a")).is_none());

    let catch_all = bus.subscribe(Route::observer(
        admin.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Latest { capacity: 128 },
    ));

    let activate_resp = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            scene_activate_request_schema_name(),
            serde_json::to_value(wrath_adapter_flow::SceneActivateRequest {
                id: "movie-night".to_string(),
                deadline_ms: Some(2_000),
            })
            .unwrap(),
            8_000,
            admin.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    let activated: wrath_adapter_flow::SceneActivateResponse =
        serde_json::from_value(activate_resp.payload).unwrap();
    assert!(!activated.ok, "a missing target cannot confirm the scene");
    assert!(activated.error.as_deref().is_some_and(|error| error.contains("could not be found")));
    assert_eq!(activated.unresolved, 1);
    assert_eq!(activated.requested, 0);
    assert_eq!(activated.confirmed, 0);
    assert_eq!(activated.rejected, 0);

    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut seen = Vec::new();
    while let Some(delivery) = catch_all.try_recv() {
        seen.push(delivery.event);
    }
    assert!(
        !seen.is_empty(),
        "the management request/response traffic must be observable"
    );
    assert!(seen.iter().any(|event| event.schema.as_str() == "scene.run@1"
        && event.payload["unresolved_paths"] == json!(["/sensors/zone-a"])));
    for event in &seen {
        assert_eq!(
            event.path.as_str(),
            "/adapters/flow",
            "an unresolved Scene entry must never be substituted onto another Thing"
        );
    }
    assert!(
        !seen
            .iter()
            .any(|event| event.path.as_str() == "/actuators/valve-1"),
        "no unrelated Thing may receive an activation"
    );

    assert_eq!(engine.stats().scene_entries_unresolved, 1);
    assert_eq!(engine.stats().requests_sent, 0);
    assert_eq!(engine.stats().facts_emitted, 0);

    supervisor.shutdown_all();
}

// ============================================================================
// 8. Scene + simulate management is fail-closed
// ============================================================================

#[tokio::test]
async fn e2e_scene_management_is_fail_closed_for_unauthorized_and_tainted_principals() {
    let bus = EventBus::new("bus-rss-scene-authz");
    register_schemas(&bus, &["reading@1", "alert@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    bus.paths()
        .register(p("/sandbox/in"), vec![schema("reading@1")], vec![])
        .unwrap();
    bus.paths()
        .register(p("/sandbox/out"), vec![schema("alert@1")], vec![])
        .unwrap();

    let admin = principal("/principals/admin");
    allow_all_with_kind(&bus, &admin, PrincipalKind::Human, SubscriberClass::Standard);
    let rogue = principal("/adapters/rogue");
    allow_all_with_kind(
        &bus,
        &rogue,
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );
    let blocked_llm = principal("/agents/blocked-llm");
    allow_all_with_kind(
        &bus,
        &blocked_llm,
        PrincipalKind::LlmAgent,
        SubscriberClass::Agent,
    );
    let scoped_llm = principal("/agents/scoped-llm");
    allow_all_with_kind(
        &bus,
        &scoped_llm,
        PrincipalKind::LlmAgent,
        SubscriberClass::Agent,
    );

    let engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_manager(admin.clone())
            .with_manager(blocked_llm.clone())
            .with_manager_policy(
                FlowManagerPolicy::allow_principal(scoped_llm.clone())
                    .with_trigger_targets(vec![GrantTarget::PathGlob(pg("/sandbox/**"))])
                    .with_emit_targets(vec![GrantTarget::PathGlob(pg("/sandbox/**"))])
                    .with_allow_tainted_or_llm(true),
            )
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;
    let flow_tid = bus.paths().resolve(&p("/adapters/flow")).unwrap();

    let sandbox_spec = FlowSpec {
        id: "sandbox-sim".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::PathGlob(pg("/sandbox/**")),
            SchemaPattern::Exact(schema("reading@1")),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/sandbox/out"),
            schema: schema("alert@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };
    assert!(sandbox_spec.validate().is_ok());

    let simulate_payload = serde_json::to_value(SimulationRequest {
        spec: sandbox_spec.clone(),
        events: vec![Event::fact(
            ThingId::mint(),
            p("/sandbox/in"),
            schema("reading@1"),
            json!({ "value": 1 }),
            principal("/adapters/flow"),
            Origin::Adapter,
        )],
        options: SimulationOptions::default(),
        initial_states: Vec::new(),
        scenes: Vec::new(),
    })
    .unwrap();

    // 1. A principal that is not a manager is rejected on every management surface.
    let list_resp = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            scene_list_request_schema_name(),
            json!({}),
            3_000,
            rogue.clone(),
            Origin::Adapter,
        ))
        .await
        .unwrap();
    assert_eq!(list_resp.schema, scene_list_response_schema_name());
    let list: wrath_adapter_flow::SceneListResponse =
        serde_json::from_value(list_resp.payload).unwrap();
    assert!(!list.ok);
    assert!(list.scenes.is_empty());
    assert!(list.error.unwrap().contains("not permitted"));

    let capture_resp = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            scene_capture_request_schema_name(),
            serde_json::to_value(wrath_adapter_flow::SceneCaptureRequest {
                id: "movie-night".to_string(),
                name: "Movie Night".to_string(),
                target: None,
                schemas: None,
                ..Default::default()
            })
            .unwrap(),
            3_000,
            rogue.clone(),
            Origin::Adapter,
        ))
        .await
        .unwrap();
    let capture: wrath_adapter_flow::SceneCaptureResponse =
        serde_json::from_value(capture_resp.payload).unwrap();
    assert!(!capture.ok);
    assert_eq!(capture.entries, 0);
    assert!(capture.error.unwrap().contains("not permitted"));

    let activate_resp = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            scene_activate_request_schema_name(),
            serde_json::to_value(wrath_adapter_flow::SceneActivateRequest {
                id: "movie-night".to_string(),
                deadline_ms: None,
            })
            .unwrap(),
            3_000,
            rogue.clone(),
            Origin::Adapter,
        ))
        .await
        .unwrap();
    let activate: wrath_adapter_flow::SceneActivateResponse =
        serde_json::from_value(activate_resp.payload).unwrap();
    assert!(!activate.ok);
    assert_eq!(activate.requested, 0);
    assert!(activate.error.unwrap().contains("not permitted"));

    let rogue_sim = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            flow_simulate_request_schema_name(),
            simulate_payload.clone(),
            3_000,
            rogue,
            Origin::Adapter,
        ))
        .await
        .unwrap();
    let rogue_report: SimulationReport = serde_json::from_value(rogue_sim.payload).unwrap();
    assert!(!rogue_report.ok);
    assert!(rogue_report.actions.is_empty());
    assert!(rogue_report.error.unwrap().contains("not permitted"));

    // 2. A tainted / LLM-derived manager is rejected unless its policy explicitly allows it.
    let blocked_resp = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            scene_list_request_schema_name(),
            json!({}),
            3_000,
            blocked_llm,
            Origin::LlmDerived,
        ))
        .await
        .unwrap();
    let blocked: wrath_adapter_flow::SceneListResponse =
        serde_json::from_value(blocked_resp.payload).unwrap();
    assert!(!blocked.ok);
    assert!(blocked.error.unwrap().contains("tainted"));

    // 3. The explicitly-permitted scoped LLM principal succeeds inside its scope.
    let scoped_resp = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            flow_simulate_request_schema_name(),
            simulate_payload,
            3_000,
            scoped_llm,
            Origin::LlmDerived,
        ))
        .await
        .unwrap();
    assert_eq!(scoped_resp.schema, flow_simulate_response_schema_name());
    let scoped_report: SimulationReport = serde_json::from_value(scoped_resp.payload).unwrap();
    assert!(scoped_report.ok, "error: {:?}", scoped_report.error);
    assert_eq!(scoped_report.actions.len(), 1);
    assert_eq!(scoped_report.actions[0].target_path, "/sandbox/out");

    assert_eq!(engine.stats().scene_captures, 0);
    assert_eq!(engine.stats().scene_activations, 0);
    assert_eq!(engine.stats().simulations_run, 1);

    supervisor.shutdown_all();
}

// ============================================================================
// 9. Dry-run simulate emits zero real bus traffic
// ============================================================================

fn dry_run_script_spec() -> FlowSpec {
    FlowSpec {
        id: "dry-run-script".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::PathGlob(pg("/sensors/**")),
            SchemaPattern::Exact(schema("reading@1")),
        )),
        filter_predicates: vec![FilterPredicate::GreaterThan {
            pointer: "value".to_string(),
            threshold: 10.0,
        }],
        transform: TransformSpec::Script {
            steps: vec![
                ScriptStep::Delay { ms: 25 },
                ScriptStep::EmitFact {
                    target_path: p("/alerts/out"),
                    schema: schema("alert@1"),
                    payload_override: Some(json!({ "source": "{{event.path}}" })),
                    idempotency_key_template: None,
                },
            ],
        },
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: p("/actuators/valve-1"),
            schema: schema("actuator.set.request@1"),
            deadline_ms: 2_000,
            payload_override: Some(json!({ "level": 1.0 })),
            idempotency_key_template: None,
        }],
    }
}

#[tokio::test]
async fn e2e_dry_run_simulate_emits_zero_real_bus_requests() {
    let bus = EventBus::new("bus-rss-dry-run");
    register_schemas(&bus, &["reading@1", "alert@1", "actuator.set.request@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let in_tid = bus
        .paths()
        .register(p("/sensors/zone-a"), vec![schema("reading@1")], vec![])
        .unwrap();
    bus.paths()
        .register(p("/alerts/out"), vec![schema("alert@1")], vec![])
        .unwrap();
    bus.paths()
        .register(
            p("/actuators/valve-1"),
            vec![],
            vec![schema("actuator.set.request@1")],
        )
        .unwrap();

    let spec = dry_run_script_spec();
    assert!(spec.validate().is_ok());

    let admin = principal("/principals/admin");
    allow_all_with_kind(&bus, &admin, PrincipalKind::Human, SubscriberClass::Standard);

    let engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_manager(admin.clone())
            .with_initial_flows(vec![spec.clone()])
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;
    let flow_tid = bus.paths().resolve(&p("/adapters/flow")).unwrap();

    let observer = principal("/observers/catch-all");
    allow_all(&bus, &observer);
    let catch_all = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Latest { capacity: 256 },
    ));

    let history: Vec<Event> = (0..5)
        .map(|i| {
            Event::fact(
                in_tid,
                p("/sensors/zone-a"),
                schema("reading@1"),
                json!({ "value": 20.0 + f64::from(i) }),
                principal("/adapters/flow"),
                Origin::Adapter,
            )
        })
        .collect();

    let resp = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            flow_simulate_request_schema_name(),
            serde_json::to_value(SimulationRequest {
                spec: spec.clone(),
                events: history,
                options: SimulationOptions::default(),
                initial_states: Vec::new(),
                scenes: Vec::new(),
            })
            .unwrap(),
            5_000,
            admin.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert_eq!(resp.schema, flow_simulate_response_schema_name());
    let report: SimulationReport = serde_json::from_value(resp.payload).unwrap();
    assert!(report.ok, "simulate failed: {:?}", report.error);
    assert_eq!(report.flow_id, "dry-run-script");
    assert_eq!(report.events_considered, 5);
    assert!(report.triggers_matched >= 1);
    assert!(!report.actions.is_empty());
    assert!(!report.traces.is_empty());
    assert!(!report.suppressed.is_empty());

    // The predicted actions are exactly the targets/schemas the live flow would emit.
    let predicted: Vec<(String, String)> = report
        .actions
        .iter()
        .map(|a: &PredictedAction| (a.target_path.clone(), a.schema.clone()))
        .collect();
    assert!(predicted.contains(&("/alerts/out".to_string(), "alert@1".to_string())));
    assert!(predicted.contains(&(
        "/actuators/valve-1".to_string(),
        "actuator.set.request@1".to_string()
    )));
    assert_eq!(predicted.len(), 2);

    // The only traffic on the whole bus is the simulate request and its own response.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut seen = Vec::new();
    while let Some(delivery) = catch_all.try_recv() {
        seen.push(delivery.event);
    }
    assert_eq!(
        seen.len(),
        2,
        "a dry run must produce only its own request/response pair, saw {:?}",
        seen.iter()
            .map(|e| format!("{} {}", e.path, e.schema))
            .collect::<Vec<_>>()
    );
    for event in &seen {
        assert_eq!(event.path.as_str(), "/adapters/flow");
        assert!(
            event.schema == flow_simulate_request_schema_name()
                || event.schema == flow_simulate_response_schema_name()
        );
    }

    let stats = engine.stats();
    assert_eq!(stats.simulations_run, 1);
    assert_eq!(stats.requests_sent, 0);
    assert_eq!(stats.facts_emitted, 0);
    assert_eq!(stats.script_runs_started, 0);

    supervisor.shutdown_all();
}

// ============================================================================
// 10. Dry run matches the live run for the same input
// ============================================================================

#[tokio::test]
async fn e2e_dry_run_matches_live_run_for_the_same_input() {
    let bus = EventBus::new("bus-rss-dry-vs-live");
    register_schemas(&bus, &["reading@1", "alert@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let in_tid = bus
        .paths()
        .register(p("/sensors/zone-a"), vec![schema("reading@1")], vec![])
        .unwrap();
    bus.paths()
        .register(p("/alerts/out"), vec![schema("alert@1")], vec![])
        .unwrap();

    let spec = FlowSpec {
        id: "live-vs-dry".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/sensors/zone-a")),
            SchemaPattern::Exact(schema("reading@1")),
        )),
        filter_predicates: vec![FilterPredicate::GreaterThan {
            pointer: "value".to_string(),
            threshold: 10.0,
        }],
        transform: TransformSpec::Template {
            template: json!({ "status": "high", "value": "{{payload.value}}" }),
        },
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/alerts/out"),
            schema: schema("alert@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };
    assert!(spec.validate().is_ok());

    let admin = principal("/principals/admin");
    allow_all_with_kind(&bus, &admin, PrincipalKind::Human, SubscriberClass::Standard);

    let engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_manager(admin.clone())
            .with_initial_flows(vec![spec.clone()])
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;
    let flow_tid = bus.paths().resolve(&p("/adapters/flow")).unwrap();

    let tester = principal("/principals/tester");
    allow_all(&bus, &tester);
    let obs = observe_path(&bus, &tester, "/alerts/out", "alert@1", 32);

    // Live run: two events pass the filter, one is filtered out.
    let mut history = Vec::new();
    for value in [20.0_f64, 5.0, 30.0] {
        let ev = Event::fact(
            in_tid,
            p("/sensors/zone-a"),
            schema("reading@1"),
            json!({ "value": value }),
            tester.clone(),
            Origin::Adapter,
        );
        history.push(ev.clone());
        bus.emit(ev).unwrap();
    }

    let mut live = Vec::new();
    for _ in 0..2 {
        let delivery = tokio::time::timeout(Duration::from_secs(3), obs.recv())
            .await
            .expect("expected two live outputs")
            .unwrap();
        live.push(delivery.event);
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(obs.try_recv().is_none(), "the filtered event must not emit");

    // Dry run over the very same events.
    let resp = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            flow_simulate_request_schema_name(),
            serde_json::to_value(SimulationRequest {
                spec: spec.clone(),
                events: history,
                options: SimulationOptions::default(),
                initial_states: Vec::new(),
                scenes: Vec::new(),
            })
            .unwrap(),
            5_000,
            admin.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    let report: SimulationReport = serde_json::from_value(resp.payload).unwrap();
    assert!(report.ok, "simulate failed: {:?}", report.error);
    assert_eq!(report.events_considered, 3);
    assert_eq!(report.triggers_matched, 2);

    let predicted: Vec<(String, String, Value)> = report
        .actions
        .iter()
        .map(|a| (a.target_path.clone(), a.schema.clone(), a.payload.clone()))
        .collect();
    let actual: Vec<(String, String, Value)> = live
        .iter()
        .map(|e| {
            (
                e.path.as_str().to_string(),
                e.schema.as_str().to_string(),
                e.payload.clone(),
            )
        })
        .collect();
    assert_eq!(
        predicted, actual,
        "the dry run must predict exactly what the live flow emits"
    );
    assert!(report.actions.iter().all(|a| a.kind == "fact"));
    assert!(report.actions.iter().all(|a| !a.unresolved));

    let _ = engine;

    supervisor.shutdown_all();
}

// ============================================================================
// 11. Wire contract: UI-shaped FlowSpec JSON
// ============================================================================

#[tokio::test]
async fn wire_contract_ui_shaped_flow_spec_json_round_trips() {
    let bus = EventBus::new("bus-rss-wire");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    // Exactly the document the visual routine builder synthesises.
    let ui_json = json!({
        "id": "ui-routine",
        "enabled": true,
        "trigger_route": {
            "filter": {
                "target": { "kind": "path_glob", "value": "/sensors/**" },
                "schema": { "kind": "exact", "value": "reading@1" },
                "include_retained": true
            },
            "delivery": { "class": "latest", "capacity": 64 },
            "execution_mode": { "mode": "single" }
        },
        "filter_predicates": [
            { "op": "field_equals", "pointer": "detected", "value": true }
        ],
        "transform": { "kind": "identity" },
        "emit_actions": [
            {
                "kind": "emit_request",
                "target_path": "/actuators/valve-1",
                "schema": "actuator.set.request@1",
                "deadline_ms": 5000,
                "payload_override": { "level": 1.0 }
            }
        ]
    });

    let spec: FlowSpec = serde_json::from_value(ui_json.clone())
        .expect("the UI-shaped document must deserialise into a FlowSpec");
    assert_eq!(spec.id, "ui-routine");
    assert!(spec.enabled);
    assert_eq!(
        spec.trigger_route.filter.target,
        GrantTarget::PathGlob(pg("/sensors/**"))
    );
    assert_eq!(
        spec.trigger_route.filter.schema,
        SchemaPattern::Exact(schema("reading@1"))
    );
    assert_eq!(
        spec.trigger_route.delivery,
        DeliveryClass::Latest { capacity: 64 }
    );
    assert_eq!(spec.trigger_route.execution_mode, ExecutionMode::Single);
    assert_eq!(spec.filter_predicates.len(), 1);
    assert_eq!(spec.transform, TransformSpec::Identity);
    assert_eq!(spec.emit_actions.len(), 1);
    assert_eq!(
        spec.emit_actions[0].target_path().as_str(),
        "/actuators/valve-1"
    );

    assert!(
        spec.validate().is_ok(),
        "UI-shaped spec must validate: {:?}",
        spec.validate()
    );

    let round_tripped = serde_json::to_value(&spec).unwrap();
    assert_eq!(
        round_tripped, ui_json,
        "the FlowSpec must round-trip back to the identical UI JSON shape"
    );

    // A Script transform shaped by the same builder validates too.
    let script_json = json!({
        "id": "ui-script-routine",
        "enabled": true,
        "trigger_route": {
            "filter": {
                "target": { "kind": "path_glob", "value": "/sensors/**" },
                "schema": { "kind": "exact", "value": "reading@1" },
                "include_retained": true
            },
            "delivery": { "class": "latest", "capacity": 64 },
            "execution_mode": { "mode": "single" }
        },
        "filter_predicates": [],
        "transform": {
            "kind": "script",
            "steps": [
                { "kind": "delay", "ms": 50 },
                { "kind": "emit_fact", "target_path": "/alerts/out", "schema": "alert@1" }
            ]
        },
        "emit_actions": [
            { "kind": "emit_fact", "target_path": "/alerts/out", "schema": "alert@1" }
        ]
    });

    let script_spec: FlowSpec = serde_json::from_value(script_json)
        .expect("a script-shaped document must deserialise into a FlowSpec");
    assert!(
        script_spec.validate().is_ok(),
        "script-shaped spec must validate: {:?}",
        script_spec.validate()
    );
    match &script_spec.transform {
        TransformSpec::Script { steps } => {
            assert_eq!(steps.len(), 2);
            assert_eq!(steps[0], ScriptStep::Delay { ms: 50 });
        }
        other => panic!("expected a script transform, got {other:?}"),
    }

    supervisor.shutdown_all();
}

// ============================================================================
// 12. Scene + simulate schemas are registered and declared
// ============================================================================

#[tokio::test]
async fn scene_and_simulate_schemas_are_registered_on_the_bus() {
    let bus = EventBus::new("bus-rss-schemas");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let admin = principal("/principals/admin");
    allow_all_with_kind(&bus, &admin, PrincipalKind::Human, SubscriberClass::Standard);

    let engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_manager(admin)
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;

    let expected = [
        scene_capture_request_schema_name(),
        scene_capture_response_schema_name(),
        scene_activate_request_schema_name(),
        scene_activate_response_schema_name(),
        scene_list_request_schema_name(),
        scene_list_response_schema_name(),
        flow_simulate_request_schema_name(),
        flow_simulate_response_schema_name(),
    ];

    for name in &expected {
        assert!(
            bus.schemas().get(name).is_some(),
            "schema '{name}' must be registered on the bus"
        );
    }

    let manifest = engine.manifest();
    for name in &expected {
        assert!(
            manifest.schemas_accepted.contains(name) || manifest.schemas_emitted.contains(name),
            "the adapter manifest must declare '{name}' in schemas_accepted/schemas_emitted \
             (accepted: {:?}, emitted: {:?})",
            manifest.schemas_accepted,
            manifest.schemas_emitted
        );
    }

    supervisor.shutdown_all();
}

// ============================================================================
// 13. Regression: an invalid Scene id must not wedge the management loop
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_scene_capture_with_an_invalid_id_does_not_wedge_the_management_loop() {
    use wrath_adapter_flow::{
        flow_list_request_schema_name, flow_list_response_schema_name, FlowListResponse,
        SceneCaptureRequest, SceneCaptureResponse, SceneListResponse,
    };

    let bus = EventBus::new("bus-rss-scene-invalid-id");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let admin = principal("/principals/admin");
    allow_all_with_kind(&bus, &admin, PrincipalKind::Human, SubscriberClass::Standard);

    let _engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_manager(admin.clone())
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;
    let flow_tid = bus.paths().resolve(&p("/adapters/flow")).unwrap();

    // One capture with an id containing a space used to self-deadlock the adapter's
    // whole management loop: the handler re-locked a non-reentrant mutex inside a
    // `match` arm while the scrutinee guard was still alive.
    let capture_resp = tokio::time::timeout(
        Duration::from_secs(3),
        bus.request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            scene_capture_request_schema_name(),
            serde_json::to_value(SceneCaptureRequest {
                id: "movie night".to_string(),
                name: "Movie Night".to_string(),
                target: None,
                schemas: None,
                ..Default::default()
            })
            .unwrap(),
            5_000,
            admin.clone(),
            Origin::Human,
        )),
    )
    .await
    .expect("a capture with an invalid id must still be answered")
    .unwrap();
    assert_eq!(capture_resp.schema, scene_capture_response_schema_name());
    let captured: SceneCaptureResponse = serde_json::from_value(capture_resp.payload).unwrap();
    assert!(!captured.ok, "an id containing a space must be rejected");
    assert_eq!(captured.entries, 0);
    let capture_err = captured.error.expect("a rejection must carry an error");
    assert!(
        !capture_err.is_empty(),
        "a rejected capture must explain itself"
    );

    // The part that used to hang forever: the management loop must keep serving.
    let list_resp = tokio::time::timeout(
        Duration::from_secs(3),
        bus.request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            scene_list_request_schema_name(),
            json!({}),
            5_000,
            admin.clone(),
            Origin::Human,
        )),
    )
    .await
    .expect("scene.list must still answer after a rejected capture")
    .unwrap();
    assert_eq!(list_resp.schema, scene_list_response_schema_name());
    let list: SceneListResponse = serde_json::from_value(list_resp.payload).unwrap();
    assert!(list.ok, "scene.list failed: {:?}", list.error);
    assert!(list.scenes.is_empty());

    let flow_list_resp = tokio::time::timeout(
        Duration::from_secs(3),
        bus.request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            flow_list_request_schema_name(),
            json!({}),
            5_000,
            admin.clone(),
            Origin::Human,
        )),
    )
    .await
    .expect("flow.list must still answer after a rejected capture")
    .unwrap();
    assert_eq!(flow_list_resp.schema, flow_list_response_schema_name());
    let flows: FlowListResponse = serde_json::from_value(flow_list_resp.payload).unwrap();
    assert!(flows.ok, "flow.list failed: {:?}", flows.error);

    supervisor.shutdown_all();
}

// ============================================================================
// 14. Regression: a removed flow never fires its emit_actions
// ============================================================================

#[tokio::test]
async fn e2e_a_removed_flow_never_fires_its_emit_actions_from_a_cancelled_script_run() {
    use wrath_adapter_flow::{
        flow_remove_request_schema_name, flow_remove_response_schema_name, FlowRemoveRequest,
        FlowRemoveResponse,
    };

    let bus = EventBus::new("bus-rss-cancelled-run");
    register_schemas(&bus, &["reading@1", "alert@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let in_tid = bus
        .paths()
        .register(p("/sensors/zone-a"), vec![schema("reading@1")], vec![])
        .unwrap();
    bus.paths()
        .register(p("/sensors/zone-b"), vec![schema("reading@1")], vec![])
        .unwrap();
    bus.paths()
        .register(p("/alerts/out"), vec![schema("alert@1")], vec![])
        .unwrap();

    // A single trailing WaitForEvent step: the run can only end by cancellation.
    let flow = FlowSpec {
        id: "wait-then-remove".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/sensors/zone-a")),
            SchemaPattern::Exact(schema("reading@1")),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Script {
            steps: vec![ScriptStep::WaitForEvent {
                route: RouteFilter::new(
                    GrantTarget::ExactPath(p("/sensors/zone-b")),
                    SchemaPattern::Exact(schema("reading@1")),
                ),
                timeout_ms: 3_600_000,
            }],
        },
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/alerts/out"),
            schema: schema("alert@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };
    assert!(flow.validate().is_ok());

    let admin = principal("/principals/admin");
    allow_all_with_kind(&bus, &admin, PrincipalKind::Human, SubscriberClass::Standard);

    let engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_manager(admin.clone())
            .with_initial_flows(vec![flow])
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;
    let flow_tid = bus.paths().resolve(&p("/adapters/flow")).unwrap();

    let tester = principal("/principals/tester");
    allow_all(&bus, &tester);
    let out_obs = observe_path(&bus, &tester, "/alerts/out", "alert@1", 32);

    bus.emit(trigger(in_tid, 1, &tester)).unwrap();
    wait_for("the script run to start", || {
        engine.stats().script_runs_started >= 1
    })
    .await;

    let remove_resp = tokio::time::timeout(
        Duration::from_secs(6),
        bus.request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            flow_remove_request_schema_name(),
            serde_json::to_value(FlowRemoveRequest {
                id: "wait-then-remove".to_string(),
            })
            .unwrap(),
            5_000,
            admin.clone(),
            Origin::Human,
        )),
    )
    .await
    .expect("flow.remove must answer")
    .unwrap();
    assert_eq!(remove_resp.schema, flow_remove_response_schema_name());
    let removed: FlowRemoveResponse = serde_json::from_value(remove_resp.payload).unwrap();
    assert!(removed.ok, "remove failed: {:?}", removed.error);
    assert!(removed.removed, "the installed flow must actually be removed");
    assert_eq!(removed.active_flows, 0);

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        out_obs.try_recv().is_none(),
        "a cancelled Script run must never fire the removed flow's terminal emit_actions"
    );

    let stats = engine.stats();
    assert!(stats.script_runs_started >= 1);
    assert!(
        stats.script_runs_cancelled >= 1,
        "the in-flight run must report cancellation, stats: {stats:?}"
    );
    assert_eq!(stats.script_runs_completed, 0);
    assert_eq!(
        stats.facts_emitted, 0,
        "a removed flow must never emit"
    );

    supervisor.shutdown_all();
}

// ============================================================================
// 15. Regression: an LLM-authored Scene activates with LLM provenance
// ============================================================================

#[tokio::test]
async fn e2e_a_scene_captured_by_an_llm_manager_activates_with_llm_provenance() {
    use wrath_adapter_flow::{
        SceneActivateRequest, SceneActivateResponse, SceneCaptureRequest, SceneCaptureResponse,
    };

    let bus = EventBus::new("bus-rss-scene-llm");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let actuator = Arc::new(SceneActuatorAdapter::new(
        p("/sandbox"),
        vec![
            (p("/sandbox/lamp"), schema("brightness@1")),
            (p("/sandbox/switch"), schema("switch@1")),
        ],
    ));
    supervisor
        .start_root_adapter(Arc::clone(&actuator) as Arc<dyn Adapter>)
        .unwrap();
    actuator.wait_ready().await;

    let admin = principal("/principals/admin");
    allow_all_with_kind(&bus, &admin, PrincipalKind::Human, SubscriberClass::Standard);
    let llm = principal("/agents/scoped-llm");
    allow_all_with_kind(
        &bus,
        &llm,
        PrincipalKind::LlmAgent,
        SubscriberClass::Agent,
    );

    let _engine = start_engine(
        &supervisor,
        FlowEngineConfig::new()
            .with_manager(admin.clone())
            .with_manager_policy(
                FlowManagerPolicy::allow_principal(llm.clone())
                    .with_trigger_targets(vec![GrantTarget::PathGlob(pg("/sandbox/**"))])
                    .with_emit_targets(vec![GrantTarget::PathGlob(pg("/sandbox/**"))])
                    .with_allow_tainted_or_llm(true),
            )
            .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
    )
    .await;
    let flow_tid = bus.paths().resolve(&p("/adapters/flow")).unwrap();

    // Invariant 1 (owner-fact rule): the actuator owns the lamp, so the seeded device state is
    // emitted by the device itself rather than by the human admin.
    let actuator_p = principal("/adapters/scene-actuator");
    bus.grants()
        .add_grant(Grant::new(
            actuator_p.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(pg("/sandbox/**")),
            SchemaPattern::Exact(schema("brightness@1")),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    // A clean Fact, so the passive Scene state cache has something to capture.
    let lamp_tid = bus.paths().resolve(&p("/sandbox/lamp")).unwrap();
    bus.emit(Event::fact(
        lamp_tid,
        p("/sandbox/lamp"),
        schema("brightness@1"),
        json!({ "level": 0.25 }),
        actuator_p,
        Origin::Adapter,
    ))
    .unwrap();

    let mut captured = None;
    for _ in 0..60 {
        let resp = bus
            .request(Event::request(
                flow_tid,
                p("/adapters/flow"),
                scene_capture_request_schema_name(),
                serde_json::to_value(SceneCaptureRequest {
                    id: "goodnight".to_string(),
                    name: "Goodnight".to_string(),
                    target: Some(GrantTarget::PathGlob(pg("/sandbox/**"))),
                    schemas: None,
                    ..Default::default()
                })
                .unwrap(),
                5_000,
                llm.clone(),
                Origin::LlmDerived,
            ))
            .await
            .unwrap();
        let body: SceneCaptureResponse = serde_json::from_value(resp.payload).unwrap();
        assert!(body.ok, "llm capture failed: {:?}", body.error);
        if body.entries == 1 {
            captured = Some(body);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let captured = captured.expect("the LLM principal must capture the lamp state");
    assert_eq!(captured.id, "goodnight");

    let lamp_obs = observe_path(&bus, &admin, "/sandbox/lamp", "brightness@1", 16);

    // Activation is requested by an untainted human principal: the provenance of the
    // capturing request must still travel with every derived activation Request.
    let activate_resp = tokio::time::timeout(
        Duration::from_secs(10),
        bus.request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            scene_activate_request_schema_name(),
            serde_json::to_value(SceneActivateRequest {
                id: "goodnight".to_string(),
                deadline_ms: Some(2_000),
            })
            .unwrap(),
            8_000,
            admin.clone(),
            Origin::Human,
        )),
    )
    .await
    .expect("activation must answer")
    .unwrap();
    assert_eq!(activate_resp.schema, scene_activate_response_schema_name());
    assert!(
        !activate_resp.provenance().llm_derived,
        "the activating request itself is untainted; only the derived Requests may not be"
    );
    let activated: SceneActivateResponse = serde_json::from_value(activate_resp.payload).unwrap();
    assert!(activated.ok, "activate failed: {:?}", activated.error);
    assert_eq!(activated.requested, 1);
    assert_eq!(activated.confirmed, 1);
    assert_eq!(activated.unresolved, 0);

    let lamp_req = tokio::time::timeout(Duration::from_secs(3), lamp_obs.recv())
        .await
        .expect("expected an activation Request for the lamp")
        .unwrap()
        .event;
    assert!(matches!(lamp_req.kind, EventKind::Request { .. }));
    assert_eq!(lamp_req.payload, json!({ "level": 0.25 }));
    assert!(
        lamp_req.provenance().llm_derived,
        "a Scene authored by an LLM-derived principal must never activate clean"
    );

    supervisor.shutdown_all();
}

// ============================================================================
// 16. Regression: a scoped manager cannot overwrite another principal's Scene
// ============================================================================

/// Runs `body` on a multi-threaded runtime whose teardown never waits for a wedged
/// adapter task: a management loop blocked inside a synchronous lock cannot be
/// aborted by tokio, so a plain `#[tokio::test]` would hang the whole suite instead
/// of reporting the failure.
fn run_without_waiting_for_teardown<F, Fut>(body: F)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime must build");
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.block_on(body())));
    runtime.shutdown_background();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

#[test]
fn e2e_a_scoped_manager_cannot_overwrite_another_principals_scene() {
    use wrath_adapter_flow::{SceneCaptureRequest, SceneCaptureResponse, SceneListResponse};

    async fn capture(
        bus: &Arc<EventBus>,
        flow_tid: ThingId,
        who: &PrincipalId,
        scene_id: &str,
    ) -> SceneCaptureResponse {
        let resp = bus
            .request(Event::request(
                flow_tid,
                p("/adapters/flow"),
                scene_capture_request_schema_name(),
                serde_json::to_value(SceneCaptureRequest {
                    id: scene_id.to_string(),
                    name: "Movie Night".to_string(),
                    target: Some(GrantTarget::PathGlob(pg("/sandbox/**"))),
                    schemas: None,
                    ..Default::default()
                })
                .unwrap(),
                5_000,
                who.clone(),
                Origin::Human,
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.schema,
            scene_capture_response_schema_name(),
            "unexpected response: schema={} kind={:?} payload={}",
            resp.schema,
            resp.kind,
            resp.payload
        );
        serde_json::from_value(resp.payload).unwrap()
    }

    async fn body() {
        let bus = EventBus::new("bus-rss-scene-ownership");
        register_schemas(&bus, &["brightness@1"]);
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let lamp_tid = bus
            .paths()
            .register(p("/sandbox/lamp"), vec![schema("brightness@1")], vec![schema("brightness@1")])
            .unwrap();

        let manager_a = principal("/principals/manager-a");
        allow_all_with_kind(&bus, &manager_a, PrincipalKind::Human, SubscriberClass::Standard);
        let manager_b = principal("/principals/manager-b");
        allow_all_with_kind(&bus, &manager_b, PrincipalKind::Human, SubscriberClass::Standard);

        let scoped_policy = |who: &PrincipalId| {
            FlowManagerPolicy::allow_principal(who.clone())
                .with_trigger_targets(vec![GrantTarget::PathGlob(pg("/sandbox/**"))])
                .with_emit_targets(vec![GrantTarget::PathGlob(pg("/sandbox/**"))])
        };

        let _engine = start_engine(
            &supervisor,
            FlowEngineConfig::new()
                .with_manager_policy(scoped_policy(&manager_a))
                .with_manager_policy(scoped_policy(&manager_b))
                .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
        )
        .await;
        let flow_tid = bus.paths().resolve(&p("/adapters/flow")).unwrap();

        bus.emit(Event::fact(
            lamp_tid,
            p("/sandbox/lamp"),
            schema("brightness@1"),
            json!({ "level": 0.12 }),
            manager_a.clone(),
            Origin::Adapter,
        ))
        .unwrap();

        let mut captured = None;
        for _ in 0..60 {
            let attempt = capture(&bus, flow_tid, &manager_a, "movie-night").await;
            assert!(attempt.ok, "manager A capture failed: {:?}", attempt.error);
            if attempt.entries == 1 {
                captured = Some(attempt);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let captured = captured.expect("manager A must capture one entry");
        assert_eq!(captured.id, "movie-night");
        assert_eq!(captured.entries, 1);
        assert_eq!(captured.scenes, 1);

        // Manager B targets the very same id: SceneStore::upsert used to replace any id
        // with no ownership check at all.
        let stolen = capture(&bus, flow_tid, &manager_b, "movie-night").await;
        assert!(
            !stolen.ok,
            "a scoped manager must never overwrite another principal's scene"
        );
        assert_eq!(stolen.entries, 0);
        let err = stolen
            .error
            .expect("a rejected overwrite must carry an error");
        assert!(
            err.contains("overwrite") && err.contains("another principal"),
            "unexpected error: {err}"
        );

        // Manager A still owns exactly what it captured.
        let list_resp = bus
            .request(Event::request(
                flow_tid,
                p("/adapters/flow"),
                scene_list_request_schema_name(),
                json!({}),
                5_000,
                manager_a.clone(),
                Origin::Human,
            ))
            .await
            .unwrap();
        assert_eq!(list_resp.schema, scene_list_response_schema_name());
        let list: SceneListResponse = serde_json::from_value(list_resp.payload).unwrap();
        assert!(list.ok, "scene.list failed: {:?}", list.error);
        assert_eq!(
            list.scenes.len(),
            1,
            "the rejected overwrite must not have replaced or added a scene"
        );
        assert_eq!(list.scenes[0].id, "movie-night");
        assert_eq!(list.scenes[0].entries.len(), 1);
        assert_eq!(list.scenes[0].entries[0].payload, json!({ "level": 0.12 }));
        assert_eq!(
            list.scenes[0].captured_by.as_ref(),
            Some(&manager_a),
            "manager A must still own the stored scene"
        );

        supervisor.shutdown_all();
    }

    run_without_waiting_for_teardown(body);
}
