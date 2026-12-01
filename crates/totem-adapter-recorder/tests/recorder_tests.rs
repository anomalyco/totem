use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use serde_json::json;
use totem_adapter_flow::{
    EmitAction, FlowEngineAdapter, FlowEngineConfig, FlowSpec, TransformSpec, TriggerRoute,
};
use totem_adapter_recorder::{
    recorder_query_request_schema_name, recorder_query_response_schema_name, start_recorder,
    QueryOrder, RecorderConfig, RecorderHandle, RecorderQueryPolicy, RecorderQueryRequest,
    RecorderQueryResponse, RecorderStorage, RecorderStore, RetentionPolicy,
};
use totem_core::{
    Adapter, BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget,
    Origin, Path, PathGlob, PrincipalId, PrincipalKind, RejectionReason, Route, RouteFilter,
    Schema, SchemaName, SchemaPattern, SubscriberClass, Supervisor,
};
use uuid::Uuid;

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

async fn wait_for_recorded(handle: &RecorderHandle, expected: u64) {
    for _ in 0..80 {
        if handle.stats().events_recorded >= expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "timed out waiting for recorder to record {expected} events (got {})",
        handle.stats().events_recorded
    );
}

async fn run_query_event(
    bus: &EventBus,
    requester: &PrincipalId,
    payload: serde_json::Value,
) -> (Event, RecorderQueryResponse) {
    let rec_tid = bus.paths().resolve(&p("/adapters/recorder")).unwrap();
    let req = Event::request(
        rec_tid,
        p("/adapters/recorder"),
        recorder_query_request_schema_name(),
        payload,
        2_000,
        requester.clone(),
        Origin::Human,
    );
    let corr_id = req.correlation_id();
    let resp = bus.request(req).await.unwrap();
    assert_eq!(resp.schema, recorder_query_response_schema_name());
    assert_eq!(resp.correlation_id(), corr_id);
    let parsed: RecorderQueryResponse = serde_json::from_value(resp.payload.clone()).unwrap();
    (resp, parsed)
}

async fn run_query(
    bus: &EventBus,
    requester: &PrincipalId,
    query: RecorderQueryRequest,
) -> RecorderQueryResponse {
    run_query_event(bus, requester, serde_json::to_value(query).unwrap())
        .await
        .1
}

#[tokio::test]
async fn queries_return_accurate_ordered_history_across_all_filters() {
    let bus = EventBus::new("bus-recorder-query");
    register_schemas(&bus, &["reading@1", "status@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let emitter = principal("/adapters/telemetry");
    allow_all(&bus, &emitter);

    let cfg = RecorderConfig::new().with_query_principal_allowed(emitter.clone());
    let handle = start_recorder(&supervisor, cfg).unwrap();
    handle.wait_ready().await.unwrap();

    let tid_a = bus
        .paths()
        .register(p("/zones/north/probe-1"), vec![schema("reading@1")], vec![])
        .unwrap();
    let tid_b = bus
        .paths()
        .register(
            p("/zones/south/probe-2"),
            vec![schema("reading@1"), schema("status@1")],
            vec![],
        )
        .unwrap();

    let mut emitted_events = Vec::new();
    for i in 1..=3 {
        let ev = Event::fact(
            tid_a,
            p("/zones/north/probe-1"),
            schema("reading@1"),
            json!({ "seq": i }),
            emitter.clone(),
            Origin::Adapter,
        );
        emitted_events.push(ev.clone());
        bus.emit(ev).unwrap();
    }
    let ev_b1 = Event::fact(
        tid_b,
        p("/zones/south/probe-2"),
        schema("reading@1"),
        json!({ "seq": 10 }),
        emitter.clone(),
        Origin::Adapter,
    );
    emitted_events.push(ev_b1.clone());
    bus.emit(ev_b1).unwrap();

    let ev_b2 = Event::fact(
        tid_b,
        p("/zones/south/probe-2"),
        schema("status@1"),
        json!({ "state": "nominal" }),
        emitter.clone(),
        Origin::Adapter,
    );
    emitted_events.push(ev_b2.clone());
    bus.emit(ev_b2).unwrap();

    wait_for_recorded(&handle, 5).await;

    // 1. Filter by thing_id (chronological Asc, SQL LIMIT fast path).
    let by_thing = run_query(
        &bus,
        &emitter,
        RecorderQueryRequest {
            thing_id: Some(tid_a),
            ..Default::default()
        },
    )
    .await;
    assert!(by_thing.ok);
    assert_eq!(by_thing.total_matched, 3);
    assert!(!by_thing.truncated);
    let seqs: Vec<i64> = by_thing
        .events
        .iter()
        .map(|e| e.payload["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(seqs, vec![1, 2, 3]);

    // 2. Reverse order + SQL LIMIT + truncation flag.
    let desc_limited = run_query(
        &bus,
        &emitter,
        RecorderQueryRequest {
            thing_id: Some(tid_a),
            order: QueryOrder::Desc,
            limit: Some(2),
            ..Default::default()
        },
    )
    .await;
    assert!(desc_limited.ok);
    assert_eq!(desc_limited.total_matched, 3);
    assert!(desc_limited.truncated);
    let desc_seqs: Vec<i64> = desc_limited
        .events
        .iter()
        .map(|e| e.payload["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(desc_seqs, vec![3, 2]);

    // 3. Filter by path + schema.
    let by_path_schema = run_query(
        &bus,
        &emitter,
        RecorderQueryRequest {
            path: Some(p("/zones/south/probe-2")),
            schema: Some(schema("status@1")),
            ..Default::default()
        },
    )
    .await;
    assert!(by_path_schema.ok);
    assert_eq!(by_path_schema.events.len(), 1);
    assert_eq!(by_path_schema.events[0].payload["state"], "nominal");

    // 4. Filter by path_glob + schema_pattern + time range.
    let from = emitted_events[1].timestamp;
    let to = emitted_events[3].timestamp;
    let by_range = run_query(
        &bus,
        &emitter,
        RecorderQueryRequest {
            path_glob: Some(pg("/zones/**")),
            schema_pattern: Some(SchemaPattern::Family("reading".to_string())),
            from: Some(from),
            to: Some(to),
            ..Default::default()
        },
    )
    .await;
    assert!(by_range.ok);
    let range_seqs: Vec<i64> = by_range
        .events
        .iter()
        .map(|e| e.payload["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(range_seqs, vec![2, 3, 10]);

    supervisor.shutdown_all();
}

#[tokio::test]
async fn retention_purge_enforces_max_events_and_max_age_using_recorded_at_ns() {
    let bus = EventBus::new("bus-recorder-retention");
    register_schemas(&bus, &["count@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let emitter = principal("/adapters/emitter");
    allow_all(&bus, &emitter);

    let policy = RetentionPolicy::default()
        .with_max_events(Some(3))
        .with_max_age(Some(Duration::from_secs(60)))
        .with_purge_interval(Duration::from_secs(60));
    let handle = start_recorder(
        &supervisor,
        RecorderConfig::new()
            .with_retention(policy)
            .with_query_principal_allowed(emitter.clone()),
    )
    .unwrap();
    handle.wait_ready().await.unwrap();

    let tid = bus
        .paths()
        .register(p("/metrics/counter"), vec![schema("count@1")], vec![])
        .unwrap();

    // Even if event 1 carries a forged far-future emitter timestamp (+10 years),
    // retention MUST ignore emitter timestamps and use recorder-stamped `recorded_at_ns`!
    let mut forged_future = Event::fact(
        tid,
        p("/metrics/counter"),
        schema("count@1"),
        json!({ "n": 1 }),
        emitter.clone(),
        Origin::Adapter,
    );
    forged_future.timestamp = Utc::now() + chrono::Duration::days(3650);
    bus.emit(forged_future).unwrap();

    for i in 2..=6 {
        bus.emit(Event::fact(
            tid,
            p("/metrics/counter"),
            schema("count@1"),
            json!({ "n": i }),
            emitter.clone(),
            Origin::Adapter,
        ))
        .unwrap();
    }

    wait_for_recorded(&handle, 6).await;

    // `max_events = 3` keeps strictly the 3 most recently recorded events (4, 5, 6),
    // evicting event 1 despite its forged +10 year emitter timestamp!
    let res = run_query(&bus, &emitter, RecorderQueryRequest::default()).await;
    assert!(res.ok);
    let kept: Vec<i64> = res
        .events
        .iter()
        .map(|e| e.payload["n"].as_i64().unwrap())
        .collect();
    assert_eq!(kept, vec![4, 5, 6]);
    assert!(handle.stats().events_purged >= 3);

    // Deterministic `max_age` purge 2 minutes in the future removes all aged events.
    let future = Utc::now() + chrono::Duration::seconds(120);
    let purged = handle.purge_at(future).unwrap();
    assert_eq!(purged, 3);
    assert_eq!(handle.recorded_count().unwrap(), 0);

    let after = run_query(&bus, &emitter, RecorderQueryRequest::default()).await;
    assert!(after.ok);
    assert!(after.events.is_empty());

    supervisor.shutdown_all();
}

#[tokio::test]
async fn ephemeral_events_are_never_persisted_and_storage_sink_never_masks_no_route() {
    let bus = EventBus::new("bus-recorder-ephemeral");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    // Register an ephemeral schema (Invariant 11), a standard schema, and an unhandled request schema.
    let pin_schema = schema("auth.pin@1");
    let audit_schema = schema("audit.note@1");
    let unhandled_req_schema = schema("unhandled.cmd@1");
    bus.schemas()
        .register(
            Schema::new(pin_schema.clone(), json!({ "type": "object" })).with_ephemeral(true),
        )
        .unwrap();
    bus.schemas()
        .register(Schema::new(audit_schema.clone(), json!({ "type": "object" })))
        .unwrap();
    bus.schemas()
        .register(Schema::new(
            unhandled_req_schema.clone(),
            json!({ "type": "object" }),
        ))
        .unwrap();

    let emitter = principal("/adapters/keypad");
    let live_standard = principal("/observers/live");
    allow_all(&bus, &emitter);
    allow_all(&bus, &live_standard);

    // Recorder sink subscribes to `/**` and `*` as `SubscriberClass::Storage`.
    let handle = start_recorder(
        &supervisor,
        RecorderConfig::new().with_query_principal_allowed(emitter.clone()),
    )
    .unwrap();
    assert_eq!(
        handle.recorder().manifest().subscriber_class,
        SubscriberClass::Storage
    );
    handle.wait_ready().await.unwrap();

    let standard_sub = bus.subscribe(Route::observer(
        live_standard,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(pin_schema.clone()),
        ),
        DeliveryClass::Latest { capacity: 8 },
    ));

    let tid = bus
        .paths()
        .register(
            p("/access/entry-1"),
            vec![pin_schema.clone(), audit_schema.clone()],
            vec![],
        )
        .unwrap();

    // Verify M4: Recorder subscribed to `/**` NEVER masks NoRoute on unhandled requests!
    let unhandled_req = Event::request(
        tid,
        p("/access/entry-1"),
        unhandled_req_schema,
        json!({}),
        5_000,
        emitter.clone(),
        Origin::Adapter,
    );
    let rej = tokio::time::timeout(Duration::from_millis(500), bus.request(unhandled_req))
        .await
        .expect("NoRoute must return immediately despite /** Storage recorder")
        .unwrap();
    assert!(matches!(
        rej.kind,
        EventKind::Rejection {
            reason: RejectionReason::NoRoute,
            ..
        }
    ));

    // Emit sensitive ephemeral PIN event followed by normal audit event.
    bus.emit(Event::fact(
        tid,
        p("/access/entry-1"),
        pin_schema.clone(),
        json!({ "code": "9876" }),
        emitter.clone(),
        Origin::Adapter,
    ))
    .unwrap();
    bus.emit(Event::fact(
        tid,
        p("/access/entry-1"),
        audit_schema.clone(),
        json!({ "message": "entry attempt" }),
        emitter.clone(),
        Origin::Adapter,
    ))
    .unwrap();

    // Standard subscriber DOES receive the ephemeral event in real-time.
    let live_pin = tokio::time::timeout(Duration::from_secs(1), standard_sub.recv())
        .await
        .expect("standard subscriber should receive ephemeral event")
        .unwrap()
        .event;
    assert_eq!(live_pin.schema, pin_schema);

    // Recorder persists ONLY the non-ephemeral audit event (plus any synthetic rejection).
    wait_for_recorded(&handle, 1).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    let all_stored = run_query(
        &bus,
        &emitter,
        RecorderQueryRequest {
            schema: Some(pin_schema.clone()),
            ..Default::default()
        },
    )
    .await;
    assert!(all_stored.ok);
    assert!(
        all_stored.events.is_empty(),
        "ephemeral events must NEVER be persisted by the recorder"
    );

    let audit_stored = run_query(
        &bus,
        &emitter,
        RecorderQueryRequest {
            schema: Some(audit_schema.clone()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(audit_stored.events.len(), 1);
    assert_eq!(audit_stored.events[0].schema, audit_schema);

    supervisor.shutdown_all();
}

#[tokio::test]
async fn principle_8_removing_recorder_leaves_core_and_flows_unaffected() {
    let bus = EventBus::new("bus-recorder-principle-8");
    register_schemas(&bus, &["reading@1", "alert@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let tester = principal("/principals/tester");
    allow_all_with_kind(&bus, &tester, PrincipalKind::Human, SubscriberClass::Standard);

    // Start Recorder (Storage sink + Query handler).
    let handle = start_recorder(
        &supervisor,
        RecorderConfig::new().with_query_principal_allowed(tester.clone()),
    )
    .unwrap();
    handle.wait_ready().await.unwrap();

    // Start Flow Engine Adapter with an active flow `/sensors/s1` -> `/alerts/s1`.
    bus.paths()
        .register(p("/alerts/s1"), vec![schema("alert@1")], vec![])
        .unwrap();
    let in_tid = bus
        .paths()
        .register(p("/sensors/s1"), vec![schema("reading@1")], vec![])
        .unwrap();

    let flow = FlowSpec {
        id: "sensor-to-alert".to_string(),
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/sensors/s1")),
            SchemaPattern::Exact(schema("reading@1")),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Template {
            template: json!({ "alert_value": "{{payload.value}}" }),
        },
        emit_actions: vec![EmitAction::EmitFact {
            target_path: p("/alerts/s1"),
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

    let alert_sub = bus.subscribe(Route::observer(
        tester.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/alerts/s1")),
            SchemaPattern::Exact(schema("alert@1")),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));

    // Phase 1: With recorder installed, flow fires AND recorder persists both events.
    bus.emit(Event::fact(
        in_tid,
        p("/sensors/s1"),
        schema("reading@1"),
        json!({ "value": 10 }),
        tester.clone(),
        Origin::Human,
    ))
    .unwrap();
    let alert_1 = tokio::time::timeout(Duration::from_secs(1), alert_sub.recv())
        .await
        .expect("expected first alert")
        .unwrap()
        .event;
    assert_eq!(alert_1.payload["alert_value"], 10);

    wait_for_recorded(&handle, 2).await;
    let hist = run_query(&bus, &tester, RecorderQueryRequest::default()).await;
    assert!(hist.ok);
    assert_eq!(hist.events.len(), 2);

    // Phase 2: Remove the recorder adapter (Principle 8: purely real-time system).
    // Stopping RecorderAdapter also cascades cleanly to its linked RecorderQueryAdapter!
    assert!(supervisor.stop_adapter(handle.recorder_principal()));
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Querying the removed recorder cleanly returns core's synthetic NoRoute rejection.
    let rec_tid = bus.paths().resolve(&p("/adapters/recorder")).unwrap();
    let query_after_removal = Event::request(
        rec_tid,
        p("/adapters/recorder"),
        recorder_query_request_schema_name(),
        json!({}),
        500,
        tester.clone(),
        Origin::Human,
    );
    let rej = bus.request(query_after_removal).await.unwrap();
    assert!(matches!(
        rej.kind,
        EventKind::Rejection {
            reason: RejectionReason::NoRoute,
            ..
        }
    ));

    // Core + Flow Engine continue operating identically without any storage adapter!
    bus.emit(Event::fact(
        in_tid,
        p("/sensors/s1"),
        schema("reading@1"),
        json!({ "value": 42 }),
        tester,
        Origin::Human,
    ))
    .unwrap();
    let alert_2 = tokio::time::timeout(Duration::from_secs(1), alert_sub.recv())
        .await
        .expect("flow must keep working after recorder removal")
        .unwrap()
        .event;
    assert_eq!(alert_2.payload["alert_value"], 42);

    supervisor.shutdown_all();
}

// ============================================================================
// Fable 5.2 Security Regressions
// ============================================================================

#[tokio::test]
async fn security_fable_3_rejects_malformed_payload_enforces_query_auth_and_propagates_taint() {
    let bus = EventBus::new("bus-recorder-fable-3");
    register_schemas(&bus, &["reading@1", "secret.note@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let root_p = PrincipalId::root();
    let unauthorized_p = principal("/adapters/nosy");
    let north_only_p = principal("/adapters/north-reader");
    let ext_emitter = principal("/adapters/external-webhook");
    let clean_emitter = principal("/adapters/local-probe");

    allow_all_with_kind(&bus, &root_p, PrincipalKind::Human, SubscriberClass::Standard);
    allow_all_with_kind(
        &bus,
        &unauthorized_p,
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );
    allow_all_with_kind(
        &bus,
        &north_only_p,
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );
    allow_all_with_kind(
        &bus,
        &ext_emitter,
        PrincipalKind::ExternalUntrusted,
        SubscriberClass::Standard,
    );
    allow_all_with_kind(
        &bus,
        &clean_emitter,
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );

    // Configure recorder: ONLY root + `north_only_p` (scoped strictly to `/zones/north/**`).
    let cfg = RecorderConfig::new().with_query_policy(RecorderQueryPolicy::scoped(
        north_only_p.clone(),
        vec![GrantTarget::PathGlob(pg("/zones/north/**"))],
        vec![SchemaPattern::Exact(schema("reading@1"))],
    ));
    let handle = start_recorder(&supervisor, cfg).unwrap();
    handle.wait_ready().await.unwrap();

    let north_tid = bus
        .paths()
        .register(p("/zones/north/s1"), vec![schema("reading@1")], vec![])
        .unwrap();
    let south_tid = bus
        .paths()
        .register(p("/zones/south/s2"), vec![schema("reading@1")], vec![])
        .unwrap();

    // Emit one clean event in /zones/north/s1 and one ExternalUntrusted event in /zones/south/s2.
    bus.emit(Event::fact(
        north_tid,
        p("/zones/north/s1"),
        schema("reading@1"),
        json!({ "zone": "north" }),
        clean_emitter,
        Origin::Adapter,
    ))
    .unwrap();
    bus.emit(Event::fact(
        south_tid,
        p("/zones/south/s2"),
        schema("reading@1"),
        json!({ "zone": "south", "untrusted": true }),
        ext_emitter,
        Origin::ExternalUntrusted,
    ))
    .unwrap();

    wait_for_recorded(&handle, 2).await;

    // 1. Unauthorized principal is explicitly rejected (zero events leaked!).
    let (_, unauth_resp) = run_query_event(&bus, &unauthorized_p, json!({})).await;
    assert!(!unauth_resp.ok);
    assert!(unauth_resp.events.is_empty());
    assert!(unauth_resp
        .error
        .as_deref()
        .is_some_and(|e| e.contains("unauthorized")));

    // 2. Malformed payloads (unknown field or wrong type) are EXPLICITLY rejected — NEVER fall back to unfiltered dump!
    let (_, unknown_field_resp) =
        run_query_event(&bus, &root_p, json!({ "path_globs": "/zones/north/**" })).await;
    assert!(!unknown_field_resp.ok);
    assert!(unknown_field_resp.events.is_empty());
    assert!(unknown_field_resp
        .error
        .as_deref()
        .is_some_and(|e| e.contains("invalid recorder.query.request@1 payload")));

    let (_, bad_type_resp) = run_query_event(&bus, &root_p, json!({ "limit": "five" })).await;
    assert!(!bad_type_resp.ok);
    assert!(bad_type_resp.events.is_empty());

    // 3. Scoped principal (`north_only_p`) issuing an unfiltered `{}` query receives ONLY `/zones/north/**`!
    let (north_ev, north_resp) = run_query_event(&bus, &north_only_p, json!({})).await;
    assert!(north_resp.ok);
    assert_eq!(north_resp.events.len(), 1);
    assert_eq!(north_resp.events[0].path, p("/zones/north/s1"));
    assert!(
        !north_ev.provenance.tainted_by_external,
        "query returning only clean events should remain untainted"
    );

    // 4. Root querying full history (which includes the ExternalUntrusted south event) receives
    // a response event whose OWN provenance carries `tainted_by_external == true`!
    let (full_ev, full_resp) = run_query_event(&bus, &root_p, json!({})).await;
    assert!(full_resp.ok);
    assert_eq!(full_resp.events.len(), 2);
    assert!(
        full_ev.provenance.tainted_by_external,
        "recorder.query.response@1 MUST OR returned events' taint into response provenance"
    );

    supervisor.shutdown_all();
}

#[test]
fn sqlite_wal_file_backend_persists_across_reopen_with_secure_delete_and_0600_perms() {
    let dir = std::env::temp_dir().join(format!("totem-recorder-test-{}", Uuid::now_v7()));
    let db_path = dir.join("events.sqlite3");
    let storage = RecorderStorage::SqliteFile(db_path.clone());
    let policy = RetentionPolicy::default();

    let ev = Event::fact(
        totem_core::ThingId::mint(),
        p("/zones/lab/sensor-1"),
        schema("reading@1"),
        json!({ "value": 123 }),
        principal("/adapters/sensor"),
        Origin::Adapter,
    );
    let ev_id = ev.id;

    {
        let store = RecorderStore::open(&storage).unwrap();
        assert!(
            store.is_secure_delete_enabled().unwrap(),
            "PRAGMA secure_delete=ON must be enabled"
        );
        store.record(&ev, &policy, Utc::now()).unwrap();
        assert_eq!(store.count().unwrap(), 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "SQLite db file must have 0600 permissions");
        }
    }

    // Reopen fresh SQLite connection and confirm durability.
    {
        let reopened = RecorderStore::open(&storage).unwrap();
        let resp = reopened.query(&RecorderQueryRequest::default()).unwrap();
        assert!(resp.ok);
        assert_eq!(resp.events.len(), 1);
        assert_eq!(resp.events[0].id, ev_id);
        assert_eq!(resp.events[0].payload["value"], 123);
    }

    let _ = std::fs::remove_dir_all(&dir);
}
