use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use serde_json::json;
use tokio::sync::watch;
use wrath_adapter_clock::{
    build_clock_adapter, clock_tick_schema_name, ClockConfig, TickSchedule,
};
use wrath_adapter_flow::{
    apply_transform, apply_transform_at_instant, evaluate_predicate, evaluate_predicates,
    flow_list_request_schema_name, flow_list_response_schema_name,
    flow_remove_request_schema_name, flow_remove_response_schema_name,
    flow_upsert_request_schema_name, flow_upsert_response_schema_name, DebounceMode, EmitAction,
    EventKindMatch, FieldMapping, FilterPredicate, FlowEngineAdapter, FlowEngineConfig,
    FlowListResponse, FlowManagerPolicy, FlowRemoveRequest, FlowRemoveResponse, FlowRuntimeState,
    FlowSpec, FlowUpsertRequest, FlowUpsertResponse, HomeZone, MapOp, TimeZoneSpec, TransformOutcome,
    TransformSpec, TriggerRoute, VirtualFlowClock, MAX_DEBOUNCE_WINDOW_MS,
    MAX_FLOW_REQUEST_DEADLINE_MS, MAX_HOLD_DURATION_MS,
};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, AdapterStatus, BusAction, Causality, CoreError,
    DeliveryClass, EgressRule, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget,
    Origin, Path, PathGlob, PrincipalId, PrincipalKind, Provenance, Route, RouteFilter,
    SandboxCapability, Schema, SchemaName, SchemaPattern, SubscriberClass, Supervisor, ThingId,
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

#[test]
fn flow_spec_serde_and_pure_transforms_work() {
    let spec = FlowSpec {
        id: "scale-and-format".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::PathGlob(pg("/sensors/**")),
            SchemaPattern::Exact(schema("reading@1")),
        )),
        filter_predicates: vec![
            FilterPredicate::GreaterOrEqual {
                pointer: "value".to_string(),
                threshold: 10.0,
            },
            FilterPredicate::EventKindIs {
                kind: EventKindMatch::Fact,
            },
        ],
        transform: TransformSpec::Pipeline {
            steps: vec![
                TransformSpec::Map {
                    mappings: vec![
                        FieldMapping {
                            to: "scaled".to_string(),
                            from: Some("value".to_string()),
                            op: MapOp::Scale {
                                factor: 2.0,
                                offset: 5.0,
                            },
                            default: None,
                        },
                        FieldMapping {
                            to: "tag".to_string(),
                            from: None,
                            op: MapOp::Constant {
                                value: json!("elevated"),
                            },
                            default: None,
                        },
                    ],
                    preserve_unmapped: false,
                },
                TransformSpec::Template {
                    template: json!({
                        "scaled_num": "{{payload.scaled}}",
                        "summary": "{{event.path}} -> {{payload.tag}} ({{payload.scaled}})"
                    }),
                },
            ],
        },
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/alerts/high"),
            schema: schema("alert@1"),
            payload_override: None,
            idempotency_key_template: Some("alert-{{event.id}}".to_string()),
        }],
    };

    // Round-trip serializable FlowSpec through JSON.
    let serialized = serde_json::to_string(&spec).unwrap();
    let decoded: FlowSpec = serde_json::from_str(&serialized).unwrap();
    assert_eq!(decoded, spec);
    assert!(spec.validate().is_ok());

    let ev = Event::fact(
        ThingId::mint(),
        p("/sensors/zone-a"),
        schema("reading@1"),
        json!({ "value": 15.0 }),
        principal("/adapters/sensor"),
        Origin::Adapter,
    );
    assert!(evaluate_predicates(&spec.filter_predicates, &ev, &HomeZone::System));

    let mut state = FlowRuntimeState::new();
    let out = apply_transform(&spec.transform, &mut state, &ev, ev.payload.clone(), &HomeZone::System);
    assert_eq!(
        out,
        TransformOutcome::Emit {
            payload: json!({
                "scaled_num": 35.0,
                "summary": "/sensors/zone-a -> elevated (35.0)"
            }),
            provenance: ev.provenance,
        }
    );

    // Coalesce merges partial updates, suppresses unchanged duplicates, and accumulates taint.
    let coalesce = TransformSpec::Coalesce {
        key_pointer: None,
        fields: vec!["temp".to_string(), "humidity".to_string()],
        emit_on_change_only: true,
    };
    let tid = ThingId::mint();
    let ev1 = Event::fact(
        tid,
        p("/sensors/s1"),
        schema("reading@1"),
        json!({ "temp": 20.0 }),
        principal("/adapters/external"),
        Origin::ExternalUntrusted,
    );
    let ev2 = Event::fact(
        tid,
        p("/sensors/s1"),
        schema("reading@1"),
        json!({ "humidity": 55 }),
        principal("/adapters/sensor"),
        Origin::Adapter,
    );
    let ev3 = Event::fact(
        tid,
        p("/sensors/s1"),
        schema("reading@1"),
        json!({ "humidity": 55 }),
        principal("/adapters/sensor"),
        Origin::Adapter,
    );
    let mut cstate = FlowRuntimeState::new();
    let r1 = apply_transform(&coalesce, &mut cstate, &ev1, ev1.payload.clone(), &HomeZone::System);
    match r1 {
        TransformOutcome::Emit {
            payload,
            provenance,
        } => {
            assert_eq!(payload, json!({ "temp": 20.0 }));
            assert!(provenance.tainted_by_external);
        }
        other => panic!("expected Emit, got {other:?}"),
    }
    let r2 = apply_transform(&coalesce, &mut cstate, &ev2, ev2.payload.clone(), &HomeZone::System);
    match r2 {
        TransformOutcome::Emit {
            payload,
            provenance,
        } => {
            assert_eq!(payload, json!({ "temp": 20.0, "humidity": 55 }));
            assert!(
                provenance.tainted_by_external,
                "coalesce MUST preserve earlier external taint on subsequent clean updates"
            );
        }
        other => panic!("expected Emit, got {other:?}"),
    }
    assert_eq!(
        apply_transform(&coalesce, &mut cstate, &ev3, ev3.payload.clone(), &HomeZone::System),
        TransformOutcome::Suppressed
    );

    // Leading debounce uses local Instant (ignores forged future event.timestamp!).
    let debounce = TransformSpec::Debounce {
        window_ms: 500,
        key_pointer: None,
        mode: DebounceMode::Leading,
    };
    let mut dstate = FlowRuntimeState::with_capacity(2);
    let t0 = Instant::now();
    let mut forged_future_ev = ev2.clone();
    forged_future_ev.timestamp = Utc::now() + chrono::Duration::hours(24);

    assert!(matches!(
        apply_transform_at_instant(
            &debounce,
            &mut dstate,
            &ev1,
            ev1.payload.clone(),
            ev1.provenance,
            t0, &HomeZone::System
        ),
        TransformOutcome::Emit { .. }
    ));
    // Even with a +24h emitter-forged timestamp, local Instant delta is only 10ms -> suppressed!
    assert_eq!(
        apply_transform_at_instant(
            &debounce,
            &mut dstate,
            &forged_future_ev,
            forged_future_ev.payload.clone(),
            forged_future_ev.provenance,
            t0 + Duration::from_millis(10), &HomeZone::System
        ),
        TransformOutcome::Suppressed
    );
    // Once local Instant passes 500ms, it emits again.
    assert!(matches!(
        apply_transform_at_instant(
            &debounce,
            &mut dstate,
            &forged_future_ev,
            forged_future_ev.payload.clone(),
            forged_future_ev.provenance,
            t0 + Duration::from_millis(501), &HomeZone::System
        ),
        TransformOutcome::Emit { .. }
    ));

    // Bounded LRU caps coalesce & debounce keys cleanly.
    let mut lru_state = FlowRuntimeState::with_capacity(3);
    for i in 0..10 {
        let e = Event::fact(
            ThingId::mint(),
            p("/sensors/s1"),
            schema("reading@1"),
            json!({ "temp": i }),
            principal("/adapters/sensor"),
            Origin::Adapter,
        );
        let _ = apply_transform(&coalesce, &mut lru_state, &e, e.payload.clone(), &HomeZone::System);
        let _ = apply_transform(&debounce, &mut lru_state, &e, e.payload.clone(), &HomeZone::System);
    }
    assert_eq!(lru_state.coalesce_bucket_count(), 3);
    assert_eq!(lru_state.debounce_key_count(), 3);
}

fn make_tick(rfc3339: &str) -> Event {
    Event {
        id: wrath_core::EventId(uuid::Uuid::from_u128(1)),
        thing_id: ThingId { id: uuid::Uuid::from_u128(2), generation: 1 },
        path: p("/adapters/clock/minute"),
        schema: clock_tick_schema_name(),
        timestamp: rfc3339.parse().unwrap(),
        payload: json!({
            "schedule":"minute", "interval_ms":60_000, "sequence":1, "emitted_at":rfc3339
        }),
        kind: EventKind::Fact,
        causality: Causality {
            trace_id: uuid::Uuid::from_u128(3), caused_by: None,
            hop_count: wrath_core::DEFAULT_HOP_COUNT, visited_buses: vec![],
        },
        provenance: Provenance::from_origin(Origin::Adapter),
        emitter: principal("/adapters/clock"),
        idempotency_key: None,
    }
}

#[test]
fn the_same_local_time_reads_differently_in_two_zones_at_once() {
    let at_2200 = FilterPredicate::at_time_local(22, 0);
    let amsterdam = HomeZone::named("Europe/Amsterdam").unwrap();
    let new_york = HomeZone::named("America/New_York").unwrap();
    for (timestamp, in_amsterdam) in [
        ("2026-06-21T20:00:00Z", true),
        ("2026-06-22T02:00:00Z", false),
        ("2026-06-21T20:00:00Z", true),
    ] {
        let tick = make_tick(timestamp);
        assert_eq!(evaluate_predicate(&at_2200, &tick, &amsterdam), in_amsterdam);
        assert_eq!(evaluate_predicate(&at_2200, &tick, &new_york), !in_amsterdam);
    }
}

#[test]
fn flow_spec_validates_window_and_deadline_bounds() {
    let base_action = EmitAction::EmitFact {
        target_path: p("/alerts/out"),
        schema: schema("alert@1"),
        payload_override: None,
        idempotency_key_template: None,
    };

    let bad_zero_window = FlowSpec {
        id: "bad-w0".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::PathGlob(pg("/s/**")),
            SchemaPattern::Any,
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Debounce {
            window_ms: 0,
            key_pointer: None,
            mode: DebounceMode::Leading,
        },
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![base_action.clone()],
    };
    assert!(bad_zero_window.validate().is_err());

    let bad_huge_window = FlowSpec {
        transform: TransformSpec::Debounce {
            window_ms: MAX_DEBOUNCE_WINDOW_MS + 1,
            key_pointer: None,
            mode: DebounceMode::Trailing,
        },
        ..bad_zero_window.clone()
    };
    assert!(bad_huge_window.validate().is_err());

    let bad_zero_deadline = FlowSpec {
        id: "bad-d0".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::PathGlob(pg("/s/**")),
            SchemaPattern::Any,
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: p("/actuators/a1"),
            schema: schema("cmd@1"),
            deadline_ms: 0,
            payload_override: None,
            idempotency_key_template: None,
        }],
    };
    assert!(bad_zero_deadline.validate().is_err());

    let bad_huge_deadline = FlowSpec {
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: p("/actuators/a1"),
            schema: schema("cmd@1"),
            deadline_ms: MAX_FLOW_REQUEST_DEADLINE_MS + 1,
            payload_override: None,
            idempotency_key_template: None,
        }],
        ..bad_zero_deadline
    };
    assert!(bad_huge_deadline.validate().is_err());
}

/// Owning actuator adapter that handles `actuator.set.request@1` and emits
/// a correlated `actuator.confirmed@1` confirmation response.
struct ActuatorAdapter {
    manifest: AdapterManifest,
    thing_path: Path,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
}

impl ActuatorAdapter {
    fn new(thing_path: Path) -> Self {
        let act_p = principal("/adapters/actuator");
        let req_schema = schema("actuator.set.request@1");
        let resp_schema = schema("actuator.confirmed@1");
        let (ready_tx, ready_rx) = watch::channel(false);
        let manifest = AdapterManifest {
            name: "sample-actuator".to_string(),
            version: "0.1.0".to_string(),
            principal: act_p.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/actuators"),
            is_policy_adapter: false,
            schemas_emitted: vec![resp_schema.clone()],
            schemas_accepted: vec![req_schema.clone()],
            bus_grants: vec![
                Grant::new(
                    act_p.clone(),
                    BusAction::RegisterSchema,
                    GrantTarget::ExactPath(p("/system/bus")),
                    SchemaPattern::Exact(req_schema.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    act_p.clone(),
                    BusAction::RegisterSchema,
                    GrantTarget::ExactPath(p("/system/bus")),
                    SchemaPattern::Exact(resp_schema.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    act_p.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(pg("/actuators/**")),
                    SchemaPattern::Exact(req_schema),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    act_p,
                    BusAction::Emit,
                    GrantTarget::PathGlob(pg("/actuators/**")),
                    SchemaPattern::Exact(resp_schema),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        Self {
            manifest,
            thing_path,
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
}

#[async_trait]
impl Adapter for ActuatorAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let req_schema = schema("actuator.set.request@1");
        let resp_schema = schema("actuator.confirmed@1");
        ctx.register_schema(Schema::new(req_schema.clone(), json!({ "type": "object" })))?;
        ctx.register_schema(Schema::new(resp_schema.clone(), json!({ "type": "object" })))?;

        let tid = ctx.register_thing(
            self.thing_path.clone(),
            vec![resp_schema.clone()],
            vec![req_schema.clone()],
        )?;

        let sub = ctx.subscribe(
            RouteFilter::new(GrantTarget::Thing(tid), SchemaPattern::Exact(req_schema))
                .with_retained(false),
            DeliveryClass::Reliable { capacity: 32 },
        );
        let _ = self.ready_tx.send(true);

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                maybe_delivery = sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    let req = delivery.event;
                    let level = req.payload["level"].clone();
                    let confirmation = Event::response_to(
                        &req,
                        resp_schema.clone(),
                        json!({
                            "applied": true,
                            "level": level,
                            "source_note": req.payload["note"]
                        }),
                        ctx.principal().clone(),
                        Origin::Adapter,
                    );
                    let _ = ctx.emit(confirmation);
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn e2e_a_trigger_transform_request_confirmation_preserves_causality_and_provenance() {
    let bus = EventBus::new("bus-flow-e2e-a");
    register_schemas(&bus, &["reading@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    // Start owning actuator adapter.
    let actuator = Arc::new(ActuatorAdapter::new(p("/actuators/valve-1")));
    supervisor
        .start_root_adapter(Arc::clone(&actuator) as Arc<dyn Adapter>)
        .unwrap();
    actuator.wait_ready().await;

    let admin = principal("/principals/admin");
    allow_all_with_kind(&bus, &admin, PrincipalKind::Human, SubscriberClass::Standard);

    let ext_sensor = principal("/adapters/external-sensor");
    allow_all_with_kind(
        &bus,
        &ext_sensor,
        PrincipalKind::ExternalUntrusted,
        SubscriberClass::Standard,
    );

    // Start Flow Engine authorizing `admin` to manage flows.
    let flow_cfg = FlowEngineConfig::new()
        .with_manager(admin.clone())
        .with_flow_access(GrantTarget::PathGlob(pg("/sensors/**")), SchemaPattern::Any)
        .with_flow_access(GrantTarget::PathGlob(pg("/actuators/**")), SchemaPattern::Any);
    let flow_engine = Arc::new(FlowEngineAdapter::new(flow_cfg).unwrap());
    supervisor
        .start_root_adapter(Arc::clone(&flow_engine) as Arc<dyn Adapter>)
        .unwrap();
    flow_engine.wait_ready().await.unwrap();

    let flow_tid = bus.paths().resolve(&p("/adapters/flow")).unwrap();

    // Dynamically register flow via `flow.upsert.request@1`.
    let spec = FlowSpec {
        id: "overheat-to-valve".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::PathGlob(pg("/sensors/**")),
            SchemaPattern::Exact(schema("reading@1")),
        )),
        filter_predicates: vec![FilterPredicate::GreaterThan {
            pointer: "celsius".to_string(),
            threshold: 30.0,
        }],
        transform: TransformSpec::Pipeline {
            steps: vec![
                TransformSpec::Map {
                    mappings: vec![FieldMapping {
                        to: "level".to_string(),
                        from: Some("celsius".to_string()),
                        op: MapOp::Scale {
                            factor: 2.0,
                            offset: 0.0,
                        },
                        default: None,
                    }],
                    preserve_unmapped: false,
                },
                TransformSpec::Template {
                    template: json!({
                        "level": "{{payload.level}}",
                        "note": "triggered by {{event.path}}"
                    }),
                },
            ],
        },
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: p("/actuators/valve-1"),
            schema: schema("actuator.set.request@1"),
            deadline_ms: 2_000,
            payload_override: None,
            idempotency_key_template: None,
        }],
    };

    let upsert_req = Event::request(
        flow_tid,
        p("/adapters/flow"),
        flow_upsert_request_schema_name(),
        serde_json::to_value(FlowUpsertRequest { spec: spec.clone() }).unwrap(),
        2_000,
        admin.clone(),
        Origin::Human,
    );
    let upsert_resp = bus.request(upsert_req).await.unwrap();
    assert_eq!(upsert_resp.schema, flow_upsert_response_schema_name());
    let upsert_body: FlowUpsertResponse = serde_json::from_value(upsert_resp.payload).unwrap();
    assert!(upsert_body.ok);
    assert!(!upsert_body.replaced);
    assert_eq!(upsert_body.active_flows, 1);

    // Verify `flow.list.request@1` reports the active flow.
    let list_req = Event::request(
        flow_tid,
        p("/adapters/flow"),
        flow_list_request_schema_name(),
        json!({}),
        2_000,
        admin.clone(),
        Origin::Human,
    );
    let list_resp = bus.request(list_req).await.unwrap();
    assert_eq!(list_resp.schema, flow_list_response_schema_name());
    let list_body: FlowListResponse = serde_json::from_value(list_resp.payload).unwrap();
    assert!(list_body.ok);
    assert_eq!(list_body.flows.len(), 1);
    assert_eq!(list_body.flows[0].id, "overheat-to-valve");

    // Observe both the emitted request and the actuator's confirmation response.
    let req_obs = bus.subscribe(Route::observer(
        admin.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/actuators/valve-1")),
            SchemaPattern::Exact(schema("actuator.set.request@1")),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 16 },
    ));
    let conf_obs = bus.subscribe(Route::observer(
        admin.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/actuators/valve-1")),
            SchemaPattern::Exact(schema("actuator.confirmed@1")),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 16 },
    ));

    let sensor_tid = bus
        .paths()
        .register(p("/sensors/boiler-1"), vec![schema("reading@1")], vec![])
        .unwrap();

    // Below-threshold event must be filtered out.
    let low_ev = Event::fact(
        sensor_tid,
        p("/sensors/boiler-1"),
        schema("reading@1"),
        json!({ "celsius": 22.0 }),
        admin.clone(),
        Origin::Human,
    );
    bus.emit(low_ev).unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(req_obs.try_recv().is_none());

    // Above-threshold event from ExternalUntrusted principal with explicit hop_count=10.
    let trigger_ev = Event::fact(
        sensor_tid,
        p("/sensors/boiler-1"),
        schema("reading@1"),
        json!({ "celsius": 40.0 }),
        ext_sensor,
        Origin::ExternalUntrusted,
    )
    .with_causality(Causality::with_hops(10));
    let trigger_id = trigger_ev.id;
    let trigger_trace = trigger_ev.causality.trace_id;
    bus.emit(trigger_ev).unwrap();

    let dispatched_req = tokio::time::timeout(Duration::from_secs(2), req_obs.recv())
        .await
        .expect("expected flow to emit request")
        .unwrap()
        .event;
    let confirmation = tokio::time::timeout(Duration::from_secs(2), conf_obs.recv())
        .await
        .expect("expected actuator confirmation")
        .unwrap()
        .event;

    assert_eq!(dispatched_req.payload["level"], 80.0);
    assert_eq!(dispatched_req.payload["note"], "triggered by /sensors/boiler-1");
    assert_eq!(dispatched_req.causality.trace_id, trigger_trace);
    assert_eq!(dispatched_req.causality.caused_by, Some(trigger_id));
    assert_eq!(dispatched_req.causality.hop_count, 8);
    assert!(dispatched_req.provenance.tainted_by_external);

    assert_eq!(confirmation.payload["applied"], true);
    assert_eq!(confirmation.payload["level"], 80.0);
    assert_eq!(confirmation.causality.trace_id, trigger_trace);
    assert_eq!(confirmation.causality.caused_by, Some(dispatched_req.id));
    assert_eq!(confirmation.causality.hop_count, 7);
    assert!(confirmation.provenance.tainted_by_external);
    assert_eq!(confirmation.correlation_id(), dispatched_req.correlation_id());

    // Dynamically remove the flow via `flow.remove.request@1` and confirm it stops firing.
    let remove_req = Event::request(
        flow_tid,
        p("/adapters/flow"),
        flow_remove_request_schema_name(),
        serde_json::to_value(FlowRemoveRequest {
            id: "overheat-to-valve".to_string(),
        })
        .unwrap(),
        2_000,
        admin.clone(),
        Origin::Human,
    );
    let remove_resp = bus.request(remove_req).await.unwrap();
    assert_eq!(remove_resp.schema, flow_remove_response_schema_name());
    let remove_body: FlowRemoveResponse = serde_json::from_value(remove_resp.payload).unwrap();
    assert!(remove_body.ok);
    assert!(remove_body.removed);
    assert_eq!(remove_body.active_flows, 0);

    let after_remove = Event::fact(
        sensor_tid,
        p("/sensors/boiler-1"),
        schema("reading@1"),
        json!({ "celsius": 99.0 }),
        admin,
        Origin::Human,
    );
    bus.emit(after_remove).unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(req_obs.try_recv().is_none());

    supervisor.shutdown_all();
}

/// Poller adapter for test (b): subscribes to `clock.tick@1` and emits `reading@1`.
struct TickPoller {
    manifest: AdapterManifest,
    clock_path: Path,
    out_path: Path,
    readings: Vec<f64>,
    idx: AtomicUsize,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
}

impl TickPoller {
    fn new(clock_path: Path, out_path: Path, readings: Vec<f64>) -> Self {
        let poller_p = principal("/adapters/tick-poller");
        let (ready_tx, ready_rx) = watch::channel(false);
        let manifest = AdapterManifest {
            name: "tick-poller".to_string(),
            version: "0.1.0".to_string(),
            principal: poller_p.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/feeds/polled"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema("reading@1")],
            schemas_accepted: vec![clock_tick_schema_name()],
            bus_grants: vec![
                Grant::new(
                    poller_p.clone(),
                    BusAction::Receive,
                    GrantTarget::ExactPath(clock_path.clone()),
                    SchemaPattern::Exact(clock_tick_schema_name()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    poller_p,
                    BusAction::Emit,
                    GrantTarget::PathGlob(pg("/feeds/polled/**")),
                    SchemaPattern::Exact(schema("reading@1")),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        Self {
            manifest,
            clock_path,
            out_path,
            readings,
            idx: AtomicUsize::new(0),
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
}

#[async_trait]
impl Adapter for TickPoller {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let tid = ctx.register_thing(self.out_path.clone(), vec![schema("reading@1")], vec![])?;
        let sub = ctx.subscribe_observer(
            RouteFilter::new(
                GrantTarget::ExactPath(self.clock_path.clone()),
                SchemaPattern::Exact(clock_tick_schema_name()),
            ),
            DeliveryClass::Latest { capacity: 16 },
        );
        let _ = self.ready_tx.send(true);

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                maybe_delivery = sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    let i = self.idx.fetch_add(1, Ordering::SeqCst);
                    let val = self.readings[i % self.readings.len()];
                    let out = Event::derived_from(
                        &delivery.event,
                        tid,
                        self.out_path.clone(),
                        schema("reading@1"),
                        json!({ "value": val }),
                        EventKind::Fact,
                        ctx.principal().clone(),
                        Origin::Adapter,
                    );
                    let _ = ctx.emit(out);
                }
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn e2e_b_clock_tick_to_poller_to_flow_is_indistinguishable_from_push() {
    let bus = EventBus::new("bus-flow-e2e-b");
    register_schemas(&bus, &["reading@1", "alert@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    // Register target alert path authoritatively (C1).
    bus.paths()
        .register(p("/alerts/reading-high"), vec![schema("alert@1")], vec![])
        .unwrap();

    // 1. Start Clock Adapter with manual schedule.
    let (clock, clock_driver) =
        build_clock_adapter(ClockConfig::new(vec![TickSchedule::manual("poll-feed").unwrap()]))
            .unwrap();
    supervisor.start_root_adapter(clock).unwrap();
    clock_driver.wait_ready().await.unwrap();

    // 2. Start Poller Adapter driven by clock.tick@1.
    let poller = Arc::new(TickPoller::new(
        p("/adapters/clock/poll-feed"),
        p("/feeds/polled/node-1"),
        vec![75.0],
    ));
    supervisor
        .start_root_adapter(Arc::clone(&poller) as Arc<dyn Adapter>)
        .unwrap();
    poller.wait_ready().await;

    // 3. Start Flow Engine with a single flow listening to `/feeds/**` for `reading@1`.
    let flow = FlowSpec {
        id: "normalize-reading".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::PathGlob(pg("/feeds/**")),
            SchemaPattern::Exact(schema("reading@1")),
        )),
        filter_predicates: vec![FilterPredicate::GreaterThan {
            pointer: "value".to_string(),
            threshold: 50.0,
        }],
        transform: TransformSpec::Template {
            template: json!({
                "status": "high",
                "value": "{{payload.value}}"
            }),
        },
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/alerts/reading-high"),
            schema: schema("alert@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };

    let flow_cfg = FlowEngineConfig::new()
        .with_initial_flows(vec![flow])
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any);
    let flow_engine = Arc::new(FlowEngineAdapter::new(flow_cfg).unwrap());
    supervisor
        .start_root_adapter(Arc::clone(&flow_engine) as Arc<dyn Adapter>)
        .unwrap();
    flow_engine.wait_ready().await.unwrap();

    let observer = principal("/observers/alerts");
    allow_all(&bus, &observer);
    let alert_sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/alerts/reading-high")),
            SchemaPattern::Exact(schema("alert@1")),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));

    // Fire pulled reading via clock tick.
    clock_driver.tick("poll-feed").await.unwrap();
    let pulled_alert = tokio::time::timeout(Duration::from_secs(1), alert_sub.recv())
        .await
        .expect("expected alert from polled feed")
        .unwrap()
        .event;

    // Fire pushed reading directly onto `/feeds/pushed/node-2`.
    let pushed_tid = bus
        .paths()
        .register(p("/feeds/pushed/node-2"), vec![schema("reading@1")], vec![])
        .unwrap();
    bus.emit(Event::fact(
        pushed_tid,
        p("/feeds/pushed/node-2"),
        schema("reading@1"),
        json!({ "value": 75.0 }),
        observer,
        Origin::Adapter,
    ))
    .unwrap();
    let pushed_alert = tokio::time::timeout(Duration::from_secs(1), alert_sub.recv())
        .await
        .expect("expected alert from pushed feed")
        .unwrap()
        .event;

    // Downstream alert output is identical for push and pull!
    assert_eq!(pulled_alert.schema, pushed_alert.schema);
    assert_eq!(pulled_alert.path, pushed_alert.path);
    assert_eq!(pulled_alert.payload, json!({ "status": "high", "value": 75.0 }));
    assert_eq!(pulled_alert.payload, pushed_alert.payload);

    supervisor.shutdown_all();
}

#[tokio::test]
async fn e2e_c_flow_cycle_a_to_b_to_a_is_cleanly_terminated_by_core_hop_count() {
    let bus = EventBus::new("bus-flow-e2e-c");
    register_schemas(&bus, &["ping@1", "pong@1", "check@1", "ok@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let tid_a = bus
        .paths()
        .register(p("/cycle/a"), vec![schema("ping@1")], vec![])
        .unwrap();
    let _tid_b = bus
        .paths()
        .register(p("/cycle/b"), vec![schema("pong@1")], vec![])
        .unwrap();
    let _tid_ok = bus
        .paths()
        .register(p("/healthy/out"), vec![schema("ok@1")], vec![])
        .unwrap();

    // Flow A: /cycle/a (ping@1) -> /cycle/b (pong@1)
    let flow_a = FlowSpec {
        id: "cycle-a".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/cycle/a")),
            SchemaPattern::Exact(schema("ping@1")),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/cycle/b"),
            schema: schema("pong@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };

    // Flow B: /cycle/b (pong@1) -> /cycle/a (ping@1)
    let flow_b = FlowSpec {
        id: "cycle-b".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/cycle/b")),
            SchemaPattern::Exact(schema("pong@1")),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/cycle/a"),
            schema: schema("ping@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };

    // Unrelated healthy flow to verify the engine remains completely healthy after loop termination.
    let healthy_flow = FlowSpec {
        id: "healthy".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/healthy/in")),
            SchemaPattern::Exact(schema("check@1")),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/healthy/out"),
            schema: schema("ok@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };

    let flow_cfg = FlowEngineConfig::new()
        .with_initial_flows(vec![flow_a, flow_b, healthy_flow])
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any);
    let flow_engine = Arc::new(FlowEngineAdapter::new(flow_cfg).unwrap());
    let engine_principal = flow_engine.manifest().principal.clone();
    supervisor
        .start_root_adapter(Arc::clone(&flow_engine) as Arc<dyn Adapter>)
        .unwrap();
    flow_engine.wait_ready().await.unwrap();

    let tester = principal("/principals/tester");
    allow_all(&bus, &tester);

    let cycle_obs = bus.subscribe(Route::observer(
        tester.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(pg("/cycle/**")), SchemaPattern::Any),
        DeliveryClass::Latest { capacity: 64 },
    ));

    // Kick off the cycle with hop_count = 6.
    let seed = Event::fact(
        tid_a,
        p("/cycle/a"),
        schema("ping@1"),
        json!({ "seq": 1 }),
        tester.clone(),
        Origin::Adapter,
    )
    .with_causality(Causality::with_hops(6));
    let seed_trace = seed.causality.trace_id;
    bus.emit(seed).unwrap();

    // Wait until the engine observes the core LoopDetected termination.
    let mut terminated = false;
    for _ in 0..40 {
        if flow_engine.stats().loop_terminations > 0 {
            terminated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        terminated,
        "core hop_count must terminate the Flow A <-> Flow B cycle"
    );

    let mut hops = Vec::new();
    while let Some(d) = cycle_obs.try_recv() {
        assert_eq!(d.event.causality.trace_id, seed_trace);
        hops.push(d.event.causality.hop_count);
    }
    assert_eq!(hops, vec![5, 4, 3, 2, 1, 0]);

    assert_eq!(
        supervisor.status(&engine_principal),
        Some(AdapterStatus::Running)
    );

    // Unrelated healthy flow still fires cleanly.
    let ok_obs = bus.subscribe(Route::observer(
        tester.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/healthy/out")),
            SchemaPattern::Exact(schema("ok@1")),
        ),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let healthy_in_tid = bus
        .paths()
        .register(p("/healthy/in"), vec![schema("check@1")], vec![])
        .unwrap();
    bus.emit(Event::fact(
        healthy_in_tid,
        p("/healthy/in"),
        schema("check@1"),
        json!({ "alive": true }),
        tester,
        Origin::Adapter,
    ))
    .unwrap();
    let ok_ev = tokio::time::timeout(Duration::from_secs(1), ok_obs.recv())
        .await
        .expect("healthy flow must still operate after cycle termination")
        .unwrap()
        .event;
    assert_eq!(ok_ev.payload["alive"], true);

    supervisor.shutdown_all();
}

#[tokio::test]
async fn trailing_debounce_collapses_burst_and_preserves_latest_causality() {
    let bus = EventBus::new("bus-flow-debounce");
    register_schemas(&bus, &["reading@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    bus.paths()
        .register(p("/debounced/out"), vec![schema("reading@1")], vec![])
        .unwrap();
    let in_tid = bus
        .paths()
        .register(p("/raw/in"), vec![schema("reading@1")], vec![])
        .unwrap();

    let flow = FlowSpec {
        id: "trailing-burst".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/raw/in")),
            SchemaPattern::Exact(schema("reading@1")),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Debounce {
            window_ms: 60,
            key_pointer: None,
            mode: DebounceMode::Trailing,
        },
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/debounced/out"),
            schema: schema("reading@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };

    let flow_cfg = FlowEngineConfig::new()
        .with_initial_flows(vec![flow])
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any);
    let engine = Arc::new(FlowEngineAdapter::new(flow_cfg).unwrap());
    supervisor
        .start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>)
        .unwrap();
    engine.wait_ready().await.unwrap();

    let tester = principal("/principals/tester");
    allow_all(&bus, &tester);
    let obs = bus.subscribe(Route::observer(
        tester.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/debounced/out")),
            SchemaPattern::Exact(schema("reading@1")),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));

    let mut last_id = None;
    for i in 1..=5 {
        let ev = Event::fact(
            in_tid,
            p("/raw/in"),
            schema("reading@1"),
            json!({ "seq": i }),
            tester.clone(),
            Origin::Adapter,
        );
        last_id = Some(ev.id);
        bus.emit(ev).unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let emitted = tokio::time::timeout(Duration::from_secs(1), obs.recv())
        .await
        .expect("expected debounced emission")
        .unwrap()
        .event;
    assert_eq!(emitted.payload["seq"], 5);
    assert_eq!(emitted.causality.caused_by, last_id);

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(obs.try_recv().is_none(), "burst must emit only once");

    supervisor.shutdown_all();
}

// ============================================================================
// Fable 5.2 Security Regressions
// ============================================================================

#[tokio::test]
async fn security_fable_1_rejects_unauthorized_and_llm_upsert_and_propagates_install_provenance() {
    let bus = EventBus::new("bus-flow-fable-1");
    register_schemas(&bus, &["reading@1", "alert@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let in_tid = bus
        .paths()
        .register(p("/sandbox/in"), vec![schema("reading@1")], vec![])
        .unwrap();
    bus.paths()
        .register(p("/sandbox/out"), vec![schema("alert@1")], vec![])
        .unwrap();
    bus.paths()
        .register(p("/critical/out"), vec![schema("alert@1")], vec![])
        .unwrap();

    let unauthorized_p = principal("/adapters/rogue");
    let blocked_llm_p = principal("/agents/untrusted-llm");
    let scoped_llm_p = principal("/agents/sandbox-llm");
    let clean_emitter = principal("/adapters/clean-sensor");

    allow_all_with_kind(
        &bus,
        &unauthorized_p,
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );
    allow_all_with_kind(
        &bus,
        &blocked_llm_p,
        PrincipalKind::LlmAgent,
        SubscriberClass::Agent,
    );
    allow_all_with_kind(
        &bus,
        &scoped_llm_p,
        PrincipalKind::LlmAgent,
        SubscriberClass::Agent,
    );
    allow_all_with_kind(
        &bus,
        &clean_emitter,
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );

    // Configure FlowEngine:
    // - `blocked_llm_p` is listed as manager with default `allow_tainted_or_llm = false`
    // - `scoped_llm_p` is explicitly allowed with `allow_tainted_or_llm = true` ONLY on `/sandbox/**`
    // - `unauthorized_p` is NOT listed at all.
    let flow_cfg = FlowEngineConfig::new()
        .with_manager(blocked_llm_p.clone())
        .with_manager_policy(
            FlowManagerPolicy::allow_principal(scoped_llm_p.clone())
                .with_trigger_targets(vec![GrantTarget::PathGlob(pg("/sandbox/**"))])
                .with_emit_targets(vec![GrantTarget::PathGlob(pg("/sandbox/**"))])
                .with_allow_tainted_or_llm(true),
        )
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any);

    let engine = Arc::new(FlowEngineAdapter::new(flow_cfg).unwrap());
    supervisor
        .start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>)
        .unwrap();
    engine.wait_ready().await.unwrap();

    let flow_tid = bus.paths().resolve(&p("/adapters/flow")).unwrap();

    let sandbox_spec = FlowSpec {
        id: "llm-flow".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/sandbox/in")),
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

    // 1. Unauthorized principal is rejected.
    let r1 = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            flow_upsert_request_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                spec: sandbox_spec.clone(),
            })
            .unwrap(),
            2_000,
            unauthorized_p,
            Origin::Adapter,
        ))
        .await
        .unwrap();
    let b1: FlowUpsertResponse = serde_json::from_value(r1.payload).unwrap();
    assert!(!b1.ok);
    assert_eq!(b1.active_flows, 0);

    // 2. LLM principal without `allow_tainted_or_llm` is rejected even if listed as manager.
    let r2 = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            flow_upsert_request_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                spec: sandbox_spec.clone(),
            })
            .unwrap(),
            2_000,
            blocked_llm_p,
            Origin::LlmDerived,
        ))
        .await
        .unwrap();
    let b2: FlowUpsertResponse = serde_json::from_value(r2.payload).unwrap();
    assert!(!b2.ok);
    assert_eq!(b2.active_flows, 0);

    // 3. Scoped LLM principal attempting to target `/critical/out` outside its scope is rejected.
    let out_of_scope_spec = FlowSpec {
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/critical/out"),
            schema: schema("alert@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
        ..sandbox_spec.clone()
    };
    let r3 = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            flow_upsert_request_schema_name(),
            serde_json::to_value(FlowUpsertRequest {
                spec: out_of_scope_spec,
            })
            .unwrap(),
            2_000,
            scoped_llm_p.clone(),
            Origin::LlmDerived,
        ))
        .await
        .unwrap();
    let b3: FlowUpsertResponse = serde_json::from_value(r3.payload).unwrap();
    assert!(!b3.ok);
    assert_eq!(b3.active_flows, 0);

    // 4. Scoped LLM principal installs flow within `/sandbox/**` — succeeds, AND every
    // output emitted by this flow MUST inherit `llm_derived = true` even when triggered
    // by a completely clean Adapter event (zero provenance laundering!).
    let r4 = bus
        .request(Event::request(
            flow_tid,
            p("/adapters/flow"),
            flow_upsert_request_schema_name(),
            serde_json::to_value(FlowUpsertRequest { spec: sandbox_spec }).unwrap(),
            2_000,
            scoped_llm_p,
            Origin::LlmDerived,
        ))
        .await
        .unwrap();
    let b4: FlowUpsertResponse = serde_json::from_value(r4.payload).unwrap();
    assert!(b4.ok);
    assert_eq!(b4.active_flows, 1);

    let obs = bus.subscribe(Route::observer(
        clean_emitter.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/sandbox/out")),
            SchemaPattern::Exact(schema("alert@1")),
        ),
        DeliveryClass::Latest { capacity: 8 },
    ));

    // Trigger with a clean Adapter event (tainted_by_external=false, llm_derived=false).
    bus.emit(Event::fact(
        in_tid,
        p("/sandbox/in"),
        schema("reading@1"),
        json!({ "clean": true }),
        clean_emitter,
        Origin::Adapter,
    ))
    .unwrap();

    let emitted = tokio::time::timeout(Duration::from_secs(1), obs.recv())
        .await
        .expect("expected sandbox flow output")
        .unwrap()
        .event;
    assert!(
        emitted.provenance.llm_derived,
        "output of LLM-installed flow MUST retain llm_derived provenance (no laundering)"
    );

    supervisor.shutdown_all();
}

#[tokio::test]
async fn security_fable_2_coalesce_preserves_accumulated_taint_across_later_clean_events() {
    let bus = EventBus::new("bus-flow-fable-2");
    register_schemas(&bus, &["partial@1", "merged@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let in_tid = bus
        .paths()
        .register(p("/state/in"), vec![schema("partial@1")], vec![])
        .unwrap();
    bus.paths()
        .register(p("/state/merged"), vec![schema("merged@1")], vec![])
        .unwrap();

    let ext_p = principal("/adapters/external-feed");
    let clean_p = principal("/adapters/local-sensor");
    allow_all_with_kind(
        &bus,
        &ext_p,
        PrincipalKind::ExternalUntrusted,
        SubscriberClass::Standard,
    );
    allow_all_with_kind(
        &bus,
        &clean_p,
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );

    let flow = FlowSpec {
        id: "coalesce-taint-check".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/state/in")),
            SchemaPattern::Exact(schema("partial@1")),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Coalesce {
            key_pointer: None,
            fields: vec!["external_note".to_string(), "local_temp".to_string()],
            emit_on_change_only: false,
        },
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/state/merged"),
            schema: schema("merged@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };

    let flow_cfg = FlowEngineConfig::new()
        .with_initial_flows(vec![flow])
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any);
    let engine = Arc::new(FlowEngineAdapter::new(flow_cfg).unwrap());
    supervisor
        .start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>)
        .unwrap();
    engine.wait_ready().await.unwrap();

    let obs = bus.subscribe(Route::observer(
        clean_p.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/state/merged")),
            SchemaPattern::Exact(schema("merged@1")),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));

    // Step 1: ExternalUntrusted event writes `external_note`.
    bus.emit(Event::fact(
        in_tid,
        p("/state/in"),
        schema("partial@1"),
        json!({ "external_note": "untrusted-title" }),
        ext_p,
        Origin::ExternalUntrusted,
    ))
    .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(1), obs.recv())
        .await
        .unwrap()
        .unwrap()
        .event;
    assert!(first.provenance.tainted_by_external);

    // Step 2: Clean Adapter event writes `local_temp` to the same coalesce bucket.
    bus.emit(Event::fact(
        in_tid,
        p("/state/in"),
        schema("partial@1"),
        json!({ "local_temp": 21.5 }),
        clean_p,
        Origin::Adapter,
    ))
    .unwrap();
    let second = tokio::time::timeout(Duration::from_secs(1), obs.recv())
        .await
        .unwrap()
        .unwrap()
        .event;

    assert_eq!(second.payload["external_note"], "untrusted-title");
    assert_eq!(second.payload["local_temp"], 21.5);
    assert!(
        second.provenance.tainted_by_external,
        "coalesced output containing earlier ExternalUntrusted field MUST remain tainted"
    );

    supervisor.shutdown_all();
}

#[tokio::test]
async fn security_fable_5_unresolved_target_path_is_skipped_without_fallback() {
    let bus = EventBus::new("bus-flow-fable-5");
    register_schemas(&bus, &["reading@1", "alert@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let in_tid = bus
        .paths()
        .register(p("/sensors/s1"), vec![schema("reading@1")], vec![])
        .unwrap();

    // Target `/unmounted/ghost` is intentionally NOT registered in PathTree!
    let flow = FlowSpec {
        id: "unresolved-skip".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/sensors/s1")),
            SchemaPattern::Exact(schema("reading@1")),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/unmounted/ghost"),
            schema: schema("alert@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };

    let flow_cfg = FlowEngineConfig::new()
        .with_initial_flows(vec![flow])
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any);
    let engine = Arc::new(FlowEngineAdapter::new(flow_cfg).unwrap());
    supervisor
        .start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>)
        .unwrap();
    engine.wait_ready().await.unwrap();

    let tester = principal("/principals/tester");
    allow_all(&bus, &tester);
    bus.emit(Event::fact(
        in_tid,
        p("/sensors/s1"),
        schema("reading@1"),
        json!({ "v": 1 }),
        tester,
        Origin::Adapter,
    ))
    .unwrap();

    let mut observed = false;
    for _ in 0..30 {
        if engine.stats().unresolved_targets > 0 {
            observed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(observed, "unresolved target path must be skipped and counted");
    assert_eq!(engine.stats().facts_emitted, 0);
    assert_eq!(engine.stats().emit_errors, 0);

    supervisor.shutdown_all();
}

#[test]
fn time_of_day_predicate_supports_exact_utc_fixed_offset_and_overnight_windows() {
    // Exact 22:00 UTC schedule.
    let at_2200 = FilterPredicate::at_time_utc(22, 0);
    assert!(evaluate_predicate(&at_2200, &make_tick("2026-06-21T22:00:00Z"), &HomeZone::System));
    assert!(evaluate_predicate(&at_2200, &make_tick("2026-06-21T22:00:45Z"), &HomeZone::System));
    assert!(!evaluate_predicate(&at_2200, &make_tick("2026-06-21T21:59:59Z"), &HomeZone::System));
    assert!(!evaluate_predicate(&at_2200, &make_tick("2026-06-21T22:01:00Z"), &HomeZone::System));

    // Fixed offset: 22:00 UTC-5 == 03:00Z next day.
    let at_2200_est = FilterPredicate::at_time_offset(22, 0, -300);
    assert!(evaluate_predicate(
        &at_2200_est,
        &make_tick("2026-06-22T03:00:12Z"), &HomeZone::System
    ));
    assert!(!evaluate_predicate(
        &at_2200_est,
        &make_tick("2026-06-21T22:00:00Z"), &HomeZone::System
    ));

    // Overnight window 22:00..06:00 UTC.
    let overnight = FilterPredicate::time_window(22, 0, 6, 0, TimeZoneSpec::Utc);
    assert!(evaluate_predicate(&overnight, &make_tick("2026-06-21T22:00:00Z"), &HomeZone::System));
    assert!(evaluate_predicate(&overnight, &make_tick("2026-06-22T02:30:00Z"), &HomeZone::System));
    assert!(evaluate_predicate(&overnight, &make_tick("2026-06-22T05:59:00Z"), &HomeZone::System));
    assert!(!evaluate_predicate(&overnight, &make_tick("2026-06-22T06:00:00Z"), &HomeZone::System));
    assert!(!evaluate_predicate(&overnight, &make_tick("2026-06-21T15:00:00Z"), &HomeZone::System));

    // Daytime window 08:00..17:00 UTC.
    let daytime = FilterPredicate::time_window(8, 0, 17, 0, TimeZoneSpec::Utc);
    assert!(evaluate_predicate(&daytime, &make_tick("2026-06-21T08:00:00Z"), &HomeZone::System));
    assert!(evaluate_predicate(&daytime, &make_tick("2026-06-21T16:59:00Z"), &HomeZone::System));
    assert!(!evaluate_predicate(&daytime, &make_tick("2026-06-21T17:00:00Z"), &HomeZone::System));

    // Validation catches out-of-range hour, minute, offset, and unpaired end boundary.
    let base_flow = |pred: FilterPredicate| FlowSpec {
        id: "tod-check".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::PathGlob(pg("/adapters/clock/**")),
            SchemaPattern::Exact(clock_tick_schema_name()),
        )),
        filter_predicates: vec![pred],
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/alerts/out"),
            schema: schema("alert@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };
    assert!(base_flow(at_2200).validate().is_ok());
    assert!(base_flow(FilterPredicate::at_time_utc(24, 0)).validate().is_err());
    assert!(base_flow(FilterPredicate::at_time_utc(22, 60)).validate().is_err());
    assert!(base_flow(FilterPredicate::at_time_offset(22, 0, 900)).validate().is_err());
    assert!(base_flow(FilterPredicate::TimeOfDay {
        hour: 22,
        minute: 0,
        end_hour: Some(23),
        end_minute: None,
        timezone: TimeZoneSpec::Utc,
        timestamp_pointer: None,
    })
    .validate()
    .is_err());
}

#[tokio::test]
async fn hold_transform_fires_after_5m_and_cancels_cleanly_using_virtual_clock() {
    let bus = EventBus::new("bus-flow-hold");
    register_schemas(&bus, &["occupancy@1", "switch@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let sensor_tid = bus
        .paths()
        .register(p("/areas/garage/occupancy"), vec![schema("occupancy@1")], vec![])
        .unwrap();
    bus.paths()
        .register(
            p("/areas/garage/lights/overhead"),
            vec![schema("switch@1")],
            vec![schema("switch@1")],
        )
        .unwrap();

    let vclock = Arc::new(VirtualFlowClock::new());

    // Hold condition: occupied == false for 5 minutes (300_000 ms).
    let hold_flow = FlowSpec {
        id: "garage-vacancy-off".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/areas/garage/occupancy")),
            SchemaPattern::Exact(schema("occupancy@1")),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Pipeline {
            steps: vec![
                TransformSpec::Hold {
                    predicate: Box::new(FilterPredicate::FieldEquals {
                        pointer: "occupied".to_string(),
                        value: json!(false),
                    }),
                    duration_ms: 300_000,
                    key_pointer: None,
                    retrigger: false,
                },
                TransformSpec::Template {
                    template: json!({ "on": false }),
                },
            ],
        },
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/areas/garage/lights/overhead"),
            schema: schema("switch@1"),
            payload_override: None,
            idempotency_key_template: None,
        }],
    };
    assert!(hold_flow.validate().is_ok());

    // Validate bounds on Hold duration.
    let bad_hold = FlowSpec {
        transform: TransformSpec::Hold {
            predicate: Box::new(FilterPredicate::FieldEquals {
                pointer: "occupied".to_string(),
                value: json!(false),
            }),
            duration_ms: MAX_HOLD_DURATION_MS + 1,
            key_pointer: None,
            retrigger: false,
        },
        ..hold_flow.clone()
    };
    assert!(bad_hold.validate().is_err());

    let flow_cfg = FlowEngineConfig::new()
        .with_clock(Arc::clone(&vclock) as Arc<dyn wrath_adapter_flow::FlowClock>)
        .with_initial_flows(vec![hold_flow])
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any);
    let engine = Arc::new(FlowEngineAdapter::new(flow_cfg).unwrap());
    supervisor
        .start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>)
        .unwrap();
    engine.wait_ready().await.unwrap();

    let tester = principal("/principals/tester");
    allow_all(&bus, &tester);
    let obs = bus.subscribe(Route::observer(
        tester.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/areas/garage/lights/overhead")),
            SchemaPattern::Exact(schema("switch@1")),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 16 },
    ));

    let emit_occ = |occupied: bool| {
        bus.emit(Event::fact(
            sensor_tid,
            p("/areas/garage/occupancy"),
            schema("occupancy@1"),
            json!({ "occupied": occupied }),
            tester.clone(),
            Origin::Adapter,
        ))
        .unwrap();
    };
    let wait_received = |target: u64| {
        let eng = Arc::clone(&engine);
        async move {
            for _ in 0..100 {
                if eng.stats().events_received >= target {
                    return;
                }
                tokio::task::yield_now().await;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            panic!("flow engine did not process {target} events in time");
        }
    };

    // 1. Room becomes vacant at t = 0s -> hold timer armed for t = 300s.
    emit_occ(false);
    wait_received(1).await;

    // 2. Advance 3 minutes (180s) -> must NOT fire yet.
    vclock.advance_mins(3);
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert!(obs.try_recv().is_none(), "hold must not fire at 3 minutes");

    // 3. Motion returns at 3 minutes -> cancels the 5-minute hold timer!
    emit_occ(true);
    wait_received(2).await;

    // 4. Advance another 3 minutes (now t = 6m) -> still MUST NOT fire!
    vclock.advance_mins(3);
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert!(
        obs.try_recv().is_none(),
        "cancelled hold must not fire after original 5m mark passes"
    );

    // 5. Room becomes vacant again at t = 6m -> fresh 5-minute hold armed for t = 11m.
    emit_occ(false);
    wait_received(3).await;

    // 6. Redundant vacancy report at t = 8m must NOT reset the deadline!
    vclock.advance_mins(2);
    emit_occ(false);
    wait_received(4).await;

    // 7. Advance 2m59s (total 4m59s since re-arm) -> still not fired.
    vclock.advance_secs(179);
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert!(obs.try_recv().is_none(), "hold must not fire at 4m59s");

    // 8. Advance 1 more second (now 5m00s since re-arm) -> fires immediately!
    vclock.advance_secs(1);
    let fired = tokio::time::timeout(Duration::from_secs(1), obs.recv())
        .await
        .expect("hold must fire immediately at 5m00s")
        .unwrap()
        .event;
    assert_eq!(fired.payload, json!({ "on": false }));

    // 9. Another vacancy event while still vacant does NOT re-trigger (retrigger=false).
    emit_occ(false);
    wait_received(5).await;
    vclock.advance_mins(10);
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert!(obs.try_recv().is_none(), "retrigger=false must not repeat while condition stays true");

    supervisor.shutdown_all();
}
