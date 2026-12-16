use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::json;
use wrath_adapter_flow::{
    EmitAction, FlowEngineAdapter, FlowEngineConfig, FlowSpec, TransformSpec, TriggerRoute,
};
use wrath_adapter_recorder::{
    recorder_query_request_schema_name, recorder_query_response_schema_name,
    recorder_stats_query_request_schema_name, recorder_stats_query_response_schema_name,
    start_recorder, QueryOrder, QueryScope, RecorderConfig, RecorderHandle, RecorderQueryPolicy,
    RecorderQueryRequest, RecorderQueryResponse, RecorderStatsQueryRequest,
    RecorderStatsQueryResponse, RecorderStorage, RecorderStore, RetentionPolicy, StatBucket,
    StatsResolution, MAX_METRICS_PER_EVENT, MAX_SERIES_PER_THING, MAX_TOTAL_SERIES,
};
use wrath_core::{
    Adapter, BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget,
    Origin, Path, PathGlob, PrincipalId, PrincipalKind, RejectionReason, Route, RouteFilter,
    Schema, SchemaName, SchemaPattern, SubscriberClass, Supervisor, ThingId,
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
    bus.grants()
        .register_principal(who.clone(), kind, sub_class);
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
        .register(Schema::new(pin_schema.clone(), json!({ "type": "object" })).with_ephemeral(true))
        .unwrap();
    bus.schemas()
        .register(Schema::new(
            audit_schema.clone(),
            json!({ "type": "object" }),
        ))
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
    allow_all_with_kind(
        &bus,
        &tester,
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );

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
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(p("/sensors/s1")),
            SchemaPattern::Exact(schema("reading@1")),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Template {
            template: json!({ "alert_value": "{{payload.value}}" }),
        },
        conditions: Vec::new(),
        condition_mode: Default::default(),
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

    // Phase 2: Remove the recorder adapter (a purely real-time system).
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

    allow_all_with_kind(
        &bus,
        &root_p,
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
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
        !north_ev.provenance().tainted_by_external,
        "query returning only clean events should remain untainted"
    );

    // 4. Root querying full history (which includes the ExternalUntrusted south event) receives
    // a response event whose OWN provenance carries `tainted_by_external == true`!
    let (full_ev, full_resp) = run_query_event(&bus, &root_p, json!({})).await;
    assert!(full_resp.ok);
    assert_eq!(full_resp.events.len(), 2);
    assert!(
        full_ev.provenance().tainted_by_external,
        "recorder.query.response@1 MUST OR returned events' taint into response provenance"
    );

    supervisor.shutdown_all();
}

#[test]
fn sqlite_wal_file_backend_persists_across_reopen_with_secure_delete_and_0600_perms() {
    let dir = std::env::temp_dir().join(format!("wrath-recorder-test-{}", Uuid::now_v7()));
    let db_path = dir.join("events.sqlite3");
    let storage = RecorderStorage::SqliteFile(db_path.clone());
    let policy = RetentionPolicy::default();

    let ev = Event::fact(
        wrath_core::ThingId::mint(),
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

// ============================================================================
// Long-Term Statistics Rollups
// ============================================================================

/// A UTC timestamp aligned exactly to 5-minute, hourly and daily boundaries.
const STATS_BASE_SECS: i64 = 1_699_920_000;

fn stats_ts(offset_secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(STATS_BASE_SECS + offset_secs, 0).expect("valid stats timestamp")
}

fn memory_store() -> RecorderStore {
    RecorderStore::open(&RecorderStorage::InMemory).unwrap()
}

fn no_purge_policy() -> RetentionPolicy {
    RetentionPolicy::default()
        .with_max_age(None)
        .with_max_events(None)
        .with_purge_interval(Duration::from_secs(3_600))
}

fn fact_at(
    thing_id: ThingId,
    path: Path,
    schema_name: SchemaName,
    payload: serde_json::Value,
    ts: DateTime<Utc>,
    emitter: &PrincipalId,
    origin: Origin,
) -> Event {
    let mut event = Event::fact(
        thing_id,
        path,
        schema_name,
        payload,
        emitter.clone(),
        origin,
    );
    event.timestamp = ts;
    event
}

async fn run_stats_query_event(
    bus: &EventBus,
    requester: &PrincipalId,
    payload: serde_json::Value,
) -> (Event, RecorderStatsQueryResponse) {
    let rec_tid = bus.paths().resolve(&p("/adapters/recorder")).unwrap();
    let req = Event::request(
        rec_tid,
        p("/adapters/recorder"),
        recorder_stats_query_request_schema_name(),
        payload,
        2_000,
        requester.clone(),
        Origin::Human,
    );
    let corr_id = req.correlation_id();
    let resp = bus.request(req).await.unwrap();
    assert_eq!(resp.schema, recorder_stats_query_response_schema_name());
    assert_eq!(resp.correlation_id(), corr_id);
    let parsed: RecorderStatsQueryResponse = serde_json::from_value(resp.payload.clone()).unwrap();
    (resp, parsed)
}

async fn run_stats(
    bus: &EventBus,
    requester: &PrincipalId,
    query: RecorderStatsQueryRequest,
) -> RecorderStatsQueryResponse {
    run_stats_query_event(bus, requester, serde_json::to_value(query).unwrap())
        .await
        .1
}

#[test]
fn statistics_rollups_aggregate_exact_utc_buckets_across_things_and_metrics() {
    assert_eq!(STATS_BASE_SECS % 86_400, 0);
    assert_eq!(STATS_BASE_SECS % 3_600, 0);
    assert_eq!(STATS_BASE_SECS % 300, 0);

    let store = memory_store();
    let policy = no_purge_policy();
    let now = stats_ts(0);
    let emitter = principal("/adapters/telemetry");
    let reading = schema("reading@1");

    let thing_a = ThingId::mint();
    let thing_b = ThingId::mint();
    let path_a = p("/zones/north/probe-1");
    let path_b = p("/zones/south/probe-2");

    let events = [
        fact_at(
            thing_a,
            path_a.clone(),
            reading.clone(),
            json!({ "value": 1 }),
            stats_ts(0),
            &emitter,
            Origin::Adapter,
        ),
        fact_at(
            thing_a,
            path_a.clone(),
            reading.clone(),
            json!({ "value": 2 }),
            stats_ts(60),
            &emitter,
            Origin::Adapter,
        ),
        fact_at(
            thing_a,
            path_a.clone(),
            reading.clone(),
            json!({ "value": 6 }),
            stats_ts(120),
            &emitter,
            Origin::Adapter,
        ),
        fact_at(
            thing_a,
            path_a.clone(),
            reading.clone(),
            json!({ "value": 10 }),
            stats_ts(300),
            &emitter,
            Origin::Adapter,
        ),
        fact_at(
            thing_b,
            path_b.clone(),
            reading.clone(),
            json!({ "temp": 100, "humidity": 50 }),
            stats_ts(240),
            &emitter,
            Origin::Adapter,
        ),
    ];
    for event in &events {
        store.record(event, &policy, now).unwrap();
    }

    // 5-minute rollup: two buckets for Thing A metric "value".
    let short = store
        .query_stats(&RecorderStatsQueryRequest {
            resolution: StatsResolution::ShortTerm,
            thing_id: Some(thing_a),
            metric_key: Some("value".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(short.total_matched, 2);
    assert!(!short.truncated);
    assert_eq!(short.buckets.len(), 2);

    let first: &StatBucket = &short.buckets[0];
    assert_eq!(first.thing_id, thing_a);
    assert_eq!(first.path, path_a);
    assert_eq!(first.schema, reading);
    assert_eq!(first.metric_key, "value");
    assert_eq!(first.bucket_start, stats_ts(0));
    assert_eq!(first.bucket_end, stats_ts(300));
    assert_eq!(first.count, 3);
    assert_eq!(first.sum, 9.0);
    assert_eq!(first.min, 1.0);
    assert_eq!(first.max, 6.0);
    assert_eq!(first.mean, 3.0);

    let second = &short.buckets[1];
    assert_eq!(second.bucket_start, stats_ts(300));
    assert_eq!(second.bucket_end, stats_ts(600));
    assert_eq!(second.count, 1);
    assert_eq!(second.sum, 10.0);
    assert_eq!(second.min, 10.0);
    assert_eq!(second.max, 10.0);
    assert_eq!(second.mean, 10.0);

    // Hourly rollup folds both 5-minute buckets into one.
    let hourly = store
        .query_stats(&RecorderStatsQueryRequest {
            resolution: StatsResolution::Hourly,
            thing_id: Some(thing_a),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(hourly.total_matched, 1);
    let hour = &hourly.buckets[0];
    assert_eq!(hour.bucket_start, stats_ts(0));
    assert_eq!(hour.bucket_end, stats_ts(3_600));
    assert_eq!(hour.count, 4);
    assert_eq!(hour.sum, 19.0);
    assert_eq!(hour.min, 1.0);
    assert_eq!(hour.max, 10.0);
    assert_eq!(hour.mean, 4.75);

    // Default resolution is hourly, and multiple metric keys per Event are each rolled up.
    let default_query = store
        .query_stats(&RecorderStatsQueryRequest {
            thing_id: Some(thing_b),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(default_query.resolution, StatsResolution::Hourly);
    assert_eq!(default_query.total_matched, 2);
    let temp = default_query
        .buckets
        .iter()
        .find(|b| b.metric_key == "temp")
        .unwrap();
    assert_eq!(temp.count, 1);
    assert_eq!(temp.sum, 100.0);
    let humidity = default_query
        .buckets
        .iter()
        .find(|b| b.metric_key == "humidity")
        .unwrap();
    assert_eq!(humidity.count, 1);
    assert_eq!(humidity.sum, 50.0);

    // Daily rollup spans every Thing and metric key of the day.
    let daily = store
        .query_stats(&RecorderStatsQueryRequest {
            resolution: StatsResolution::Daily,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(daily.total_matched, 3);
    assert!(daily
        .buckets
        .iter()
        .all(|b| b.bucket_start == stats_ts(0) && b.bucket_end == stats_ts(86_400)));
    let daily_value = daily
        .buckets
        .iter()
        .find(|b| b.thing_id == thing_a)
        .unwrap();
    assert_eq!(daily_value.count, 4);
    assert_eq!(daily_value.sum, 19.0);
    assert_eq!(daily_value.mean, 4.75);

    // Bucket counts per table.
    assert_eq!(
        store.statistics_count(StatsResolution::ShortTerm).unwrap(),
        4
    );
    assert_eq!(store.statistics_count(StatsResolution::Hourly).unwrap(), 3);
    assert_eq!(store.statistics_count(StatsResolution::Daily).unwrap(), 3);

    // Time range filtering is applied to bucket starts.
    let ranged = store
        .query_stats(&RecorderStatsQueryRequest {
            resolution: StatsResolution::ShortTerm,
            metric_key: Some("value".to_string()),
            from: Some(stats_ts(300)),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(ranged.total_matched, 1);
    assert_eq!(ranged.buckets[0].bucket_start, stats_ts(300));

    // Descending order plus limit and truncation reporting.
    let limited = store
        .query_stats(&RecorderStatsQueryRequest {
            resolution: StatsResolution::ShortTerm,
            order: QueryOrder::Desc,
            limit: Some(1),
            ..Default::default()
        })
        .unwrap();
    assert!(limited.truncated);
    assert_eq!(limited.total_matched, 4);
    assert_eq!(limited.buckets.len(), 1);
    assert_eq!(limited.buckets[0].bucket_start, stats_ts(300));
}

#[tokio::test]
async fn long_term_statistics_survive_raw_event_purges_forever() {
    let bus = EventBus::new("bus-recorder-stats-retention");
    register_schemas(&bus, &["reading@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let emitter = principal("/adapters/telemetry");
    allow_all(&bus, &emitter);

    let policy = RetentionPolicy::default()
        .with_max_age(None)
        .with_max_events(Some(0))
        .with_purge_interval(Duration::from_secs(3_600));
    let handle = start_recorder(
        &supervisor,
        RecorderConfig::new()
            .with_retention(policy)
            .with_query_principal_allowed(emitter.clone()),
    )
    .unwrap();
    handle.wait_ready().await.unwrap();

    let path = p("/zones/south/probe-2");
    let tid = bus
        .paths()
        .register(path.clone(), vec![schema("reading@1")], vec![])
        .unwrap();
    for i in 1..=3 {
        bus.emit(Event::fact(
            tid,
            path.clone(),
            schema("reading@1"),
            json!({ "value": i }),
            emitter.clone(),
            Origin::Adapter,
        ))
        .unwrap();
    }
    wait_for_recorded(&handle, 3).await;

    // `max_events = 0` already evicted every raw event row.
    assert_eq!(handle.recorded_count().unwrap(), 0);

    // A far-future sweep also empties raw history.
    let future = Utc::now() + chrono::Duration::days(3_650);
    handle.purge_at(future).unwrap();
    assert_eq!(handle.recorded_count().unwrap(), 0);

    for resolution in StatsResolution::ALL {
        let resp = run_stats(
            &bus,
            &emitter,
            RecorderStatsQueryRequest {
                resolution,
                ..Default::default()
            },
        )
        .await;
        assert!(resp.ok, "statistics query failed: {:?}", resp.error);
        assert_eq!(resp.resolution, resolution);
        assert!(
            !resp.buckets.is_empty(),
            "{resolution:?} rollups must survive raw event purges"
        );
        let total_samples: u64 = resp.buckets.iter().map(|b| b.count).sum();
        assert_eq!(
            total_samples, 3,
            "{resolution:?} rollups must retain every sample"
        );
    }

    let raw = run_query(&bus, &emitter, RecorderQueryRequest::default()).await;
    assert!(raw.ok);
    assert!(raw.events.is_empty());

    supervisor.shutdown_all();
}

#[test]
fn short_term_max_age_purges_only_short_term_buckets_while_hourly_and_daily_survive() {
    let store = memory_store();
    let policy = RetentionPolicy::default()
        .with_max_age(None)
        .with_max_events(None)
        .with_purge_interval(Duration::from_secs(3_600))
        .with_short_term_max_age(Some(Duration::from_secs(3_600)));
    let emitter = principal("/adapters/telemetry");
    let reading = schema("reading@1");
    let tid = ThingId::mint();
    let path = p("/zones/lab/probe-1");

    let now = stats_ts(2 * 86_400);
    let old = fact_at(
        tid,
        path.clone(),
        reading.clone(),
        json!({ "value": 1 }),
        stats_ts(-2 * 86_400),
        &emitter,
        Origin::Adapter,
    );
    let recent = fact_at(
        tid,
        path,
        reading,
        json!({ "value": 2 }),
        now + chrono::Duration::seconds(10),
        &emitter,
        Origin::Adapter,
    );
    // Write without any expiry so both short-term buckets exist before the sweep. Rollup
    // expiry is keyed on the recorder-stamped `recorded_at_ns` (M3), so the old sample is
    // recorded two days before the newest one.
    let write_policy = no_purge_policy();
    let old_recorded_at = now - chrono::Duration::days(2);
    store.record(&old, &write_policy, old_recorded_at).unwrap();
    store.record(&recent, &write_policy, now).unwrap();
    assert_eq!(
        store.statistics_count(StatsResolution::ShortTerm).unwrap(),
        2
    );

    store
        .purge(&policy, now + chrono::Duration::seconds(20))
        .unwrap();

    let short = store
        .query_stats(&RecorderStatsQueryRequest {
            resolution: StatsResolution::ShortTerm,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(short.total_matched, 1);
    assert_eq!(short.buckets[0].bucket_start, now);
    assert_eq!(short.buckets[0].count, 1);

    for resolution in [StatsResolution::Hourly, StatsResolution::Daily] {
        let long = store
            .query_stats(&RecorderStatsQueryRequest {
                resolution,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            long.total_matched, 2,
            "{resolution:?} buckets must survive short-term expiry"
        );
    }

    // Raw history is untouched because no raw retention limits are configured.
    assert_eq!(store.count().unwrap(), 2);

    // Even a far-future sweep only expires short-term buckets.
    store
        .purge(&policy, now + chrono::Duration::days(3_650))
        .unwrap();
    assert_eq!(
        store.statistics_count(StatsResolution::ShortTerm).unwrap(),
        0
    );
    assert_eq!(store.statistics_count(StatsResolution::Hourly).unwrap(), 2);
    assert_eq!(store.statistics_count(StatsResolution::Daily).unwrap(), 2);
    assert_eq!(store.count().unwrap(), 2);

    // Backward-compatible serde: legacy payloads omit the new field and it stays `None`.
    let legacy: RetentionPolicy = serde_json::from_value(json!({
        "max_age_ms": 1_000,
        "max_events": 10,
        "purge_interval_ms": 500
    }))
    .unwrap();
    assert_eq!(legacy.short_term_max_age_ms, None);
    let serialized = serde_json::to_value(&legacy).unwrap();
    assert!(serialized.get("short_term_max_age_ms").is_none());

    // Existing defaults are unchanged.
    let defaults = RetentionPolicy::default();
    assert_eq!(defaults.max_events, Some(100_000));
    assert_eq!(defaults.short_term_max_age_ms, None);
}

#[test]
fn recording_the_same_event_twice_never_double_counts_statistics() {
    let store = memory_store();
    let policy = no_purge_policy();
    let now = stats_ts(0);
    let emitter = principal("/adapters/telemetry");
    let tid = ThingId::mint();
    let path = p("/zones/lab/probe-1");
    let reading = schema("reading@1");

    let event = fact_at(
        tid,
        path.clone(),
        reading.clone(),
        json!({ "value": 4 }),
        stats_ts(30),
        &emitter,
        Origin::Adapter,
    );

    store.record(&event, &policy, now).unwrap();
    store.record(&event, &policy, now).unwrap();
    store
        .record(&event, &policy, now + chrono::Duration::seconds(45))
        .unwrap();

    for resolution in StatsResolution::ALL {
        let res = store
            .query_stats(&RecorderStatsQueryRequest {
                resolution,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.total_matched, 1, "{resolution:?} must hold one bucket");
        let bucket = &res.buckets[0];
        assert_eq!(bucket.count, 1);
        assert_eq!(bucket.sum, 4.0);
        assert_eq!(bucket.min, 4.0);
        assert_eq!(bucket.max, 4.0);
        assert_eq!(bucket.mean, 4.0);
    }
    assert_eq!(store.count().unwrap(), 1);

    // Requests are never rolled up: only Facts contribute samples.
    let request = Event::request(
        tid,
        path,
        reading,
        json!({ "value": 99 }),
        5_000,
        emitter,
        Origin::Human,
    );
    store.record(&request, &policy, now).unwrap();
    for resolution in StatsResolution::ALL {
        let res = store
            .query_stats(&RecorderStatsQueryRequest {
                resolution,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.total_matched, 1);
        assert_eq!(res.buckets[0].count, 1);
    }
}

#[test]
fn metric_extraction_caps_keys_and_ignores_non_numeric_values() {
    let store = memory_store();
    let policy = no_purge_policy();
    let now = stats_ts(0);
    let emitter = principal("/adapters/telemetry");
    let tid = ThingId::mint();
    let path = p("/zones/lab/probe-1");
    let reading = schema("reading@1");

    let mut payload = serde_json::Map::new();
    for i in 0..100 {
        payload.insert(format!("k{i:03}"), json!(i));
    }
    payload.insert("text".to_string(), json!("not-a-number"));
    payload.insert("flag".to_string(), json!(true));
    payload.insert("nothing".to_string(), json!(null));
    payload.insert("nested".to_string(), json!({ "inner": 7 }));
    payload.insert("list".to_string(), json!([1, 2, 3]));
    payload.insert(format!("long_{}", "x".repeat(200)), json!(1.0));

    let event = fact_at(
        tid,
        path.clone(),
        reading.clone(),
        serde_json::Value::Object(payload),
        stats_ts(45),
        &emitter,
        Origin::Adapter,
    );
    store.record(&event, &policy, now).unwrap();

    for resolution in StatsResolution::ALL {
        let res = store
            .query_stats(&RecorderStatsQueryRequest {
                resolution,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.total_matched, MAX_METRICS_PER_EVENT);
        let mut keys: Vec<&str> = res.buckets.iter().map(|b| b.metric_key.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(keys.first().copied(), Some("k000"));
        assert_eq!(keys.last().copied(), Some("k063"));
        assert!(keys.iter().all(|k| k.len() == 4 && k.starts_with('k')));
    }

    // Non-numeric top-level fields never create buckets.
    for key in ["text", "flag", "nothing", "nested", "list"] {
        let res = store
            .query_stats(&RecorderStatsQueryRequest {
                metric_key: Some(key.to_string()),
                ..Default::default()
            })
            .unwrap();
        assert!(res.buckets.is_empty(), "metric '{key}' must be ignored");
    }

    // Non-object payloads contribute nothing and never distort existing buckets.
    let array_event = fact_at(
        tid,
        path,
        reading,
        json!([1, 2, 3]),
        stats_ts(45),
        &emitter,
        Origin::Adapter,
    );
    store.record(&array_event, &policy, now).unwrap();
    for resolution in StatsResolution::ALL {
        let res = store
            .query_stats(&RecorderStatsQueryRequest {
                resolution,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.total_matched, MAX_METRICS_PER_EVENT);
    }
}

#[tokio::test]
async fn statistics_queries_enforce_auth_scope_strict_parsing_and_propagate_taint() {
    let bus = EventBus::new("bus-recorder-stats-security");
    register_schemas(&bus, &["reading@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let root_p = PrincipalId::root();
    let unauthorized_p = principal("/adapters/nosy");
    let north_only_p = principal("/adapters/north-reader");
    let ext_emitter = principal("/adapters/external-webhook");
    let clean_emitter = principal("/adapters/local-probe");

    allow_all_with_kind(
        &bus,
        &root_p,
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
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

    bus.emit(Event::fact(
        north_tid,
        p("/zones/north/s1"),
        schema("reading@1"),
        json!({ "value": 1 }),
        clean_emitter,
        Origin::Adapter,
    ))
    .unwrap();
    bus.emit(Event::fact(
        south_tid,
        p("/zones/south/s2"),
        schema("reading@1"),
        json!({ "value": 2 }),
        ext_emitter,
        Origin::ExternalUntrusted,
    ))
    .unwrap();
    wait_for_recorded(&handle, 2).await;

    // 1. Unauthorized principal is rejected with zero buckets leaked.
    let (_, unauth) =
        run_stats_query_event(&bus, &unauthorized_p, json!({ "resolution": "hourly" })).await;
    assert!(!unauth.ok);
    assert!(unauth.buckets.is_empty());
    assert!(unauth
        .error
        .as_deref()
        .is_some_and(|e| e.contains("unauthorized")));

    // 2. Malformed payloads are explicitly rejected, never downgraded to a full dump.
    for payload in [
        json!({ "metric_keys": "value" }),
        json!({ "resolution": "weekly" }),
        json!({ "limit": "five" }),
    ] {
        let (_, resp) = run_stats_query_event(&bus, &root_p, payload).await;
        assert!(!resp.ok);
        assert!(resp.buckets.is_empty());
        assert!(resp
            .error
            .as_deref()
            .is_some_and(|e| e.contains("invalid recorder.stats.query.request@1 payload")));
    }

    // 3. Scoped principal sees strictly its own Path even when asking without filters.
    let (north_ev, north_resp) =
        run_stats_query_event(&bus, &north_only_p, json!({ "resolution": "hourly" })).await;
    assert!(north_resp.ok);
    assert!(!north_resp.buckets.is_empty());
    assert!(north_resp
        .buckets
        .iter()
        .all(|b| b.path == p("/zones/north/s1")));
    assert!(!north_ev.provenance().tainted_by_external);

    // 4. Root sees every bucket and its response Event carries the merged taint.
    let (full_ev, full_resp) =
        run_stats_query_event(&bus, &root_p, json!({ "resolution": "hourly" })).await;
    assert!(full_resp.ok);
    assert!(full_resp
        .buckets
        .iter()
        .any(|b| b.path == p("/zones/south/s2")));
    assert!(
        full_ev.provenance().tainted_by_external,
        "recorder.stats.query.response@1 MUST OR bucket taint into response provenance"
    );

    // 5. Metric filters are applied inside the scope, never around it.
    let (key_ev, key_resp) = run_stats_query_event(
        &bus,
        &north_only_p,
        json!({ "resolution": "short_term", "metric_key": "value" }),
    )
    .await;
    assert!(key_resp.ok);
    assert!(!key_resp.buckets.is_empty());
    assert!(key_resp.buckets.iter().all(|b| b.metric_key == "value"));
    assert!(key_resp
        .buckets
        .iter()
        .all(|b| b.path == p("/zones/north/s1")));
    assert!(!key_ev.provenance().tainted_by_external);

    supervisor.shutdown_all();
}

// ============================================================================
// Fable 5.2 High / Medium regressions: H4, H5, M1-M5, L1, L2
// ============================================================================

/// Drains a subscription for `window`, returning the Schemas of every delivered Event.
async fn drain_schemas(sub: &mut wrath_core::Subscription, window: Duration) -> Vec<SchemaName> {
    let mut seen = Vec::new();
    loop {
        match tokio::time::timeout(window, sub.recv()).await {
            Ok(Some(delivery)) => seen.push(delivery.event.schema),
            Ok(None) => break,
            Err(_) => break,
        }
    }
    seen
}

#[tokio::test]
async fn h4_query_responses_are_ephemeral_and_never_reach_storage_or_agent_subscribers() {
    let bus = EventBus::new("bus-recorder-h4");
    register_schemas(&bus, &["reading@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    // Both query response schemas must be declared ephemeral (Invariant 11).
    for declared in wrath_adapter_recorder::recorder_schemas() {
        if declared.name == recorder_query_response_schema_name()
            || declared.name == recorder_stats_query_response_schema_name()
        {
            assert!(
                declared.ephemeral,
                "{} MUST be ephemeral so Storage/Agent can never receive it",
                declared.name
            );
        }
    }

    let root_p = PrincipalId::root();
    let emitter = principal("/adapters/telemetry");
    let agent_p = principal("/adapters/archive-agent");
    let storage_p = principal("/adapters/archive-sink");

    allow_all_with_kind(
        &bus,
        &root_p,
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    allow_all(&bus, &emitter);
    allow_all_with_kind(
        &bus,
        &agent_p,
        PrincipalKind::LlmAgent,
        SubscriberClass::Agent,
    );
    allow_all_with_kind(
        &bus,
        &storage_p,
        PrincipalKind::Adapter,
        SubscriberClass::Storage,
    );

    let handle = start_recorder(&supervisor, RecorderConfig::new()).unwrap();
    handle.wait_ready().await.unwrap();

    // Both snooping subscribers hold `Receive /**` on every schema.
    let mut agent_sub = bus.subscribe(Route::observer(
        agent_p,
        SubscriberClass::Agent,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
        DeliveryClass::Reliable { capacity: 256 },
    ));
    let mut storage_sub = bus.subscribe(Route::observer(
        storage_p,
        SubscriberClass::Storage,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
        DeliveryClass::Reliable { capacity: 256 },
    ));

    let path = p("/zones/lab/probe-1");
    let tid = bus
        .paths()
        .register(path.clone(), vec![schema("reading@1")], vec![])
        .unwrap();
    bus.emit(Event::fact(
        tid,
        path,
        schema("reading@1"),
        json!({ "value": 1 }),
        emitter.clone(),
        Origin::Adapter,
    ))
    .unwrap();
    wait_for_recorded(&handle, 1).await;

    // Root queries BOTH history and statistics; both responses are real non-empty payloads.
    let history = run_query(&bus, &root_p, RecorderQueryRequest::default()).await;
    assert!(history.ok);
    assert_eq!(history.events.len(), 1);
    let stats = run_stats(
        &bus,
        &root_p,
        RecorderStatsQueryRequest {
            resolution: StatsResolution::Hourly,
            ..Default::default()
        },
    )
    .await;
    assert!(stats.ok);
    assert!(!stats.buckets.is_empty());

    // The routes are live: both subscribers did see the ordinary reading@1 event.
    let window = Duration::from_millis(250);
    let agent_seen = drain_schemas(&mut agent_sub, window).await;
    let storage_seen = drain_schemas(&mut storage_sub, window).await;
    assert!(
        agent_seen.contains(&schema("reading@1")) || !agent_seen.is_empty(),
        "agent route under test must receive ordinary events"
    );
    assert!(
        storage_seen.contains(&schema("reading@1")) || !storage_seen.is_empty(),
        "storage route under test must receive ordinary events"
    );

    for seen in [&agent_seen, &storage_seen] {
        assert!(
            !seen.contains(&recorder_query_response_schema_name()),
            "ephemeral recorder.query.response@1 leaked to a snooping subscriber: {seen:?}"
        );
        assert!(
            !seen.contains(&recorder_stats_query_response_schema_name()),
            "ephemeral recorder.stats.query.response@1 leaked to a snooping subscriber: {seen:?}"
        );
    }

    supervisor.shutdown_all();
}

#[test]
fn h5_dynamic_metric_key_flood_is_capped_by_series_limits() {
    let store = memory_store();
    let policy = no_purge_policy();
    let now = stats_ts(0);
    let emitter = principal("/adapters/telemetry");
    let tid = ThingId::mint();
    let path = p("/zones/lab/probe-1");
    let reading = schema("reading@1");

    // 200 Events, each carrying one brand-new metric key for the same Thing.
    for i in 0..200 {
        let mut payload = serde_json::Map::new();
        payload.insert(format!("k{i:03}"), json!(1.0));
        store
            .record(
                &fact_at(
                    tid,
                    path.clone(),
                    reading.clone(),
                    serde_json::Value::Object(payload),
                    stats_ts(0),
                    &emitter,
                    Origin::Adapter,
                ),
                &policy,
                now,
            )
            .unwrap();
    }

    for resolution in StatsResolution::ALL {
        let buckets = store.statistics_count(resolution).unwrap();
        assert_eq!(
            buckets, MAX_SERIES_PER_THING,
            "{resolution:?} must hold at most MAX_SERIES_PER_THING series"
        );
        assert!(buckets <= MAX_TOTAL_SERIES);
    }
    assert!(
        store.series_dropped() >= 200 - MAX_SERIES_PER_THING as u64,
        "dropped series must be counted (got {})",
        store.series_dropped()
    );
    assert_eq!(
        store.series_count().unwrap(),
        MAX_SERIES_PER_THING,
        "the series admission table itself must stay capped"
    );

    // Existing (admitted) series keep updating after the cap is reached.
    let mut payload = serde_json::Map::new();
    payload.insert("k000".to_string(), json!(3.0));
    store
        .record(
            &fact_at(
                tid,
                path,
                reading,
                serde_json::Value::Object(payload),
                stats_ts(0),
                &emitter,
                Origin::Adapter,
            ),
            &policy,
            now,
        )
        .unwrap();

    let bucket = store
        .query_stats(&RecorderStatsQueryRequest {
            resolution: StatsResolution::ShortTerm,
            thing_id: Some(tid),
            metric_key: Some("k000".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(bucket.total_matched, 1);
    assert_eq!(bucket.buckets[0].count, 2);
    assert_eq!(bucket.buckets[0].sum, 4.0);

    // Rollup-window defaults are 365 days of backfill and 24 hours of future skew, and a
    // legacy serialized policy without the new fields picks them up.
    let defaults = RetentionPolicy::default();
    assert_eq!(
        defaults.rollup_max_backfill_ms,
        Some(365 * 24 * 60 * 60 * 1_000)
    );
    assert_eq!(
        defaults.rollup_max_future_skew_ms,
        Some(24 * 60 * 60 * 1_000)
    );
    assert_eq!(defaults.hourly_max_age_ms, None);
    assert_eq!(defaults.daily_max_age_ms, None);
    let legacy: RetentionPolicy = serde_json::from_value(json!({
        "max_age_ms": 1_000,
        "max_events": 10,
        "purge_interval_ms": 500
    }))
    .unwrap();
    assert_eq!(
        legacy.rollup_max_backfill_ms,
        Some(365 * 24 * 60 * 60 * 1_000)
    );
    assert_eq!(legacy.rollup_max_future_skew_ms, Some(24 * 60 * 60 * 1_000));
    assert_eq!(legacy.short_term_max_age_ms, None);
    assert_eq!(legacy.hourly_max_age_ms, None);
    assert_eq!(legacy.daily_max_age_ms, None);
}

#[test]
fn h5_forged_far_past_and_far_future_timestamps_record_raw_but_skip_rollups() {
    let store = memory_store();
    let policy = no_purge_policy();
    let now = stats_ts(0);
    let emitter = principal("/adapters/telemetry");
    let tid = ThingId::mint();
    let path = p("/zones/lab/probe-1");
    let reading = schema("reading@1");

    let year_1600 = DateTime::from_timestamp(-11_600_000_000, 0).expect("year 1600 valid");
    let year_2099 = DateTime::from_timestamp(4_070_908_800, 0).expect("year 2099 valid");

    for ts in [year_1600, year_2099] {
        store
            .record(
                &fact_at(
                    tid,
                    path.clone(),
                    reading.clone(),
                    json!({ "value": 7 }),
                    ts,
                    &emitter,
                    Origin::Adapter,
                ),
                &policy,
                now,
            )
            .unwrap();
    }

    // Raw history keeps both forged Facts...
    assert_eq!(store.count().unwrap(), 2);
    // ...but no rollup table was touched, so the forged timestamps cannot bloat or poison them.
    for resolution in StatsResolution::ALL {
        assert_eq!(
            store.statistics_count(resolution).unwrap(),
            0,
            "{resolution:?} must ignore out-of-window timestamps"
        );
    }
    assert_eq!(store.series_dropped(), 0);
}

#[test]
fn m2_extreme_timestamps_durations_and_magnitudes_never_panic() {
    let store = memory_store();
    let now = stats_ts(0);
    let emitter = principal("/adapters/telemetry");
    let tid = ThingId::mint();
    let path = p("/zones/lab/probe-1");
    let reading = schema("reading@1");

    // L1/M2: a huge configured age must never panic and must remove nothing.
    let huge = Duration::from_millis(u64::MAX);
    let policy = RetentionPolicy::default()
        .with_max_age(Some(huge))
        .with_max_events(None)
        .with_purge_interval(Duration::from_secs(3_600))
        .with_short_term_max_age(Some(huge))
        .with_hourly_max_age(Some(huge))
        .with_daily_max_age(Some(huge));

    // L1: a pre-1677 timestamp stores the raw event without panicking.
    let year_1600 = DateTime::from_timestamp(-11_600_000_000, 0).expect("year 1600 valid");
    store
        .record(
            &fact_at(
                tid,
                path.clone(),
                reading.clone(),
                json!({ "value": 5 }),
                year_1600,
                &emitter,
                Origin::Adapter,
            ),
            &policy,
            now,
        )
        .unwrap();
    assert_eq!(store.count().unwrap(), 1);
    for resolution in StatsResolution::ALL {
        assert_eq!(store.statistics_count(resolution).unwrap(), 0);
        // Alignment of the saturated minimum timestamp must fail cleanly, never panic/wrap.
        assert_eq!(
            resolution.align_bucket_ns(i64::MIN),
            None,
            "{resolution:?} must refuse an unalignable pre-1677 timestamp"
        );
        // Ordinary timestamps still align to the bucket floor.
        let aligned = resolution
            .align_bucket_ns(stats_ts(0).timestamp_nanos_opt().unwrap())
            .expect("ordinary timestamp aligns");
        assert_eq!(aligned % resolution.bucket_ns(), 0);
    }

    // L2: an overflowing sample is ignored and cannot saturate `sum` to `inf`/JSON null.
    for value in [1e150_f64, 1.7e308_f64, -1.7e308_f64] {
        store
            .record(
                &fact_at(
                    tid,
                    path.clone(),
                    reading.clone(),
                    json!({ "value": value }),
                    stats_ts(10),
                    &emitter,
                    Origin::Adapter,
                ),
                &policy,
                now,
            )
            .unwrap();
    }

    let res = store
        .query_stats(&RecorderStatsQueryRequest {
            resolution: StatsResolution::ShortTerm,
            thing_id: Some(tid),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(res.total_matched, 1);
    let bucket = &res.buckets[0];
    assert!(
        bucket.sum.is_finite(),
        "sum must stay finite: {}",
        bucket.sum
    );
    assert!(bucket.min.is_finite());
    assert!(bucket.max.is_finite());
    assert!(bucket.mean.is_finite());
    assert_eq!(bucket.count, 1);
    let encoded = serde_json::to_value(bucket).unwrap();
    for field in ["sum", "min", "max", "mean"] {
        assert!(
            encoded.get(field).is_some_and(|v| v.is_number()),
            "statistics bucket field '{field}' must serialize as a number, got {}",
            encoded
                .get(field)
                .cloned()
                .unwrap_or(serde_json::Value::Null)
        );
    }

    // A far-future purge with the huge ages still deletes nothing.
    store
        .purge(&policy, now + chrono::Duration::days(3_650))
        .unwrap();
}

#[test]
fn m3_short_term_purge_uses_recorder_local_recorded_at_ns() {
    let store = memory_store();
    let now = stats_ts(0);
    let emitter = principal("/adapters/telemetry");
    let tid = ThingId::mint();
    let path = p("/zones/lab/probe-1");
    let reading = schema("reading@1");

    let policy = RetentionPolicy::default()
        .with_max_age(None)
        .with_max_events(None)
        .with_purge_interval(Duration::from_secs(3_600))
        .with_short_term_max_age(Some(Duration::from_secs(1_800)));

    // Emitter timestamp 12 hours in the future (inside the 24h rollup skew) but recorded now.
    store
        .record(
            &fact_at(
                tid,
                path,
                reading,
                json!({ "value": 1 }),
                now + chrono::Duration::hours(12),
                &emitter,
                Origin::Adapter,
            ),
            &policy,
            now,
        )
        .unwrap();
    assert_eq!(
        store.statistics_count(StatsResolution::ShortTerm).unwrap(),
        1
    );

    // One hour later: the bucket start is still ~11h in the future (so a bucket_start-based
    // purge would never remove it) while its recorded_at_ns is already older than 30 minutes.
    store
        .purge(&policy, now + chrono::Duration::hours(1))
        .unwrap();
    assert_eq!(
        store.statistics_count(StatsResolution::ShortTerm).unwrap(),
        0,
        "short-term purge MUST use recorder-local recorded_at_ns"
    );
    assert_eq!(
        store.statistics_count(StatsResolution::Hourly).unwrap(),
        1,
        "hourly rollups have no configured age and must survive"
    );
    assert_eq!(
        store.statistics_count(StatsResolution::Daily).unwrap(),
        1,
        "daily rollups have no configured age and must survive"
    );
    assert_eq!(
        store.count().unwrap(),
        1,
        "raw history has no configured age"
    );

    // A configured hourly age expires hourly buckets (still on recorded_at_ns) while the
    // daily rollup, with no configured age, survives.
    let hourly_expired = RetentionPolicy::default()
        .with_max_age(None)
        .with_max_events(None)
        .with_purge_interval(Duration::from_secs(3_600))
        .with_hourly_max_age(Some(Duration::from_secs(1_800)));
    store
        .purge(&hourly_expired, now + chrono::Duration::hours(1))
        .unwrap();
    assert_eq!(
        store.statistics_count(StatsResolution::Hourly).unwrap(),
        0,
        "configured hourly age must expire hourly buckets"
    );
    assert_eq!(
        store.statistics_count(StatsResolution::Daily).unwrap(),
        1,
        "daily rollups with no configured age must survive an hourly expiry"
    );
}

#[test]
fn m4_rollup_buckets_are_separated_by_path_when_a_thing_is_renamed() {
    let store = memory_store();
    let policy = no_purge_policy();
    let now = stats_ts(0);
    let emitter = principal("/adapters/telemetry");
    let tid = ThingId::mint();
    let reading = schema("reading@1");
    let private = p("/private/x");
    let public = p("/public/x");

    for (path, value) in [(&private, 1.0), (&public, 2.0)] {
        store
            .record(
                &fact_at(
                    tid,
                    path.clone(),
                    reading.clone(),
                    json!({ "value": value }),
                    stats_ts(10),
                    &emitter,
                    Origin::Adapter,
                ),
                &policy,
                now,
            )
            .unwrap();
    }

    for resolution in StatsResolution::ALL {
        let res = store
            .query_stats(&RecorderStatsQueryRequest {
                resolution,
                thing_id: Some(tid),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            res.total_matched, 2,
            "{resolution:?} must keep one bucket per Path"
        );
        let private_bucket = res.buckets.iter().find(|b| b.path == private).unwrap();
        let public_bucket = res.buckets.iter().find(|b| b.path == public).unwrap();
        assert_eq!(private_bucket.count, 1);
        assert_eq!(private_bucket.sum, 1.0);
        assert_eq!(public_bucket.count, 1);
        assert_eq!(public_bucket.sum, 2.0);
    }

    // A Path-scoped query can never see the other Path's bucket.
    let private_only = store
        .query_stats(&RecorderStatsQueryRequest {
            resolution: StatsResolution::ShortTerm,
            path: Some(private),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(private_only.total_matched, 1);
    assert_eq!(private_only.buckets[0].sum, 1.0);
}

#[test]
fn m5_restricted_query_scope_is_fail_closed() {
    let tid = ThingId::mint();
    let path = p("/zones/north/s1");
    let reading = schema("reading@1");

    let empty = QueryScope::restricted(Vec::new(), Vec::new());
    assert!(empty.is_fail_closed());
    assert!(!empty.allows_row(tid, &path, &reading));
    assert!(!QueryScope::default().allows_row(tid, &path, &reading));

    // A scope missing either dimension denies everything.
    let no_schemas = QueryScope::restricted(vec![GrantTarget::PathGlob(pg("/**"))], Vec::new());
    assert!(no_schemas.is_fail_closed());
    assert!(!no_schemas.allows_row(tid, &path, &reading));

    let no_targets = QueryScope::restricted(Vec::new(), vec![SchemaPattern::Any]);
    assert!(no_targets.is_fail_closed());
    assert!(!no_targets.allows_row(tid, &path, &reading));

    // Only a fully populated restricted scope (or an explicit unrestricted one) allows a row.
    let scoped = QueryScope::restricted(
        vec![GrantTarget::PathGlob(pg("/zones/north/**"))],
        vec![SchemaPattern::Exact(reading.clone())],
    );
    assert!(!scoped.is_fail_closed());
    assert!(scoped.allows_row(tid, &path, &reading));
    assert!(!scoped.allows_row(tid, &p("/zones/south/s2"), &reading));
    assert!(QueryScope::unrestricted().allows_row(tid, &path, &reading));
}

#[tokio::test]
async fn m5_scoped_policy_with_empty_lists_returns_zero_events_and_zero_buckets() {
    let bus = EventBus::new("bus-recorder-m5");
    register_schemas(&bus, &["reading@1"]);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let root_p = PrincipalId::root();
    let reader = principal("/adapters/scan-reader");
    let emitter = principal("/adapters/telemetry");
    allow_all_with_kind(
        &bus,
        &root_p,
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    allow_all(&bus, &reader);
    allow_all(&bus, &emitter);

    // Fail-closed: an empty target list and an empty schema list match NOTHING.
    let handle = start_recorder(
        &supervisor,
        RecorderConfig::new().with_query_policy(RecorderQueryPolicy::scoped(
            reader.clone(),
            vec![],
            vec![],
        )),
    )
    .unwrap();
    handle.wait_ready().await.unwrap();

    let path = p("/zones/north/s1");
    let tid = bus
        .paths()
        .register(path.clone(), vec![schema("reading@1")], vec![])
        .unwrap();
    for value in [1, 2] {
        bus.emit(Event::fact(
            tid,
            path.clone(),
            schema("reading@1"),
            json!({ "value": value }),
            emitter.clone(),
            Origin::Adapter,
        ))
        .unwrap();
    }
    wait_for_recorded(&handle, 2).await;

    let history = run_query(&bus, &reader, RecorderQueryRequest::default()).await;
    assert!(history.ok, "fail-closed query must still succeed");
    assert_eq!(history.total_matched, 0);
    assert!(history.events.is_empty());
    assert!(!history.truncated);

    let stats = run_stats(&bus, &reader, RecorderStatsQueryRequest::default()).await;
    assert!(stats.ok);
    assert_eq!(stats.total_matched, 0);
    assert!(stats.buckets.is_empty());
    assert!(!stats.truncated);

    // Root still sees everything.
    let root_history = run_query(&bus, &root_p, RecorderQueryRequest::default()).await;
    assert_eq!(root_history.total_matched, 2);

    supervisor.shutdown_all();
}

#[tokio::test]
async fn capture_skips_inventory_chatter_and_keeps_device_history() {
    let bus = EventBus::new("recorder-inventory");
    let supervisor = Supervisor::new(bus.clone());
    let device = principal("/adapters/lights");
    let caller = principal("/principals/operator");
    allow_all(&bus, &device);
    allow_all(&bus, &caller);
    let names = [
        "discovery.found@1", "discovery.lost@1", "flow.list.response@1",
        "scene.list.response@1", "switch@1", "clock.tick@1", "adapter.error@1",
    ];
    register_schemas(&bus, &names);
    let path = p("/lights/lamp");
    let id = bus.paths().register(
        path.clone(), names.iter().map(|name| schema(name)).collect(), vec![schema("switch@1")],
    ).unwrap();
    let handle = start_recorder(&supervisor, RecorderConfig::new()).unwrap();
    handle.wait_ready().await.unwrap();
    let request = || Event::request(
        id, path.clone(), schema("switch@1"), json!({"on":true}), 1000, caller.clone(), Origin::Adapter,
    );
    let rejected = bus.request(request()).await.unwrap();
    assert!(matches!(rejected.kind, EventKind::Rejection { .. }));
    let sub = bus.subscribe(Route::new(
        device.clone(), SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(id), SchemaPattern::Exact(schema("switch@1"))),
        DeliveryClass::Latest { capacity: 4 },
    ));
    let command = request();
    let command_id = command.id;
    let (reply, ()) = tokio::join!(bus.request(command), async {
        let delivery = sub.recv().await.unwrap();
        bus.emit(Event::response_to(
            &delivery.event, schema("switch@1"), json!({"on":true}), device.clone(), Origin::Adapter,
        )).unwrap();
    });
    let reply = reply.unwrap();
    assert!(matches!(reply.kind, EventKind::Response { .. }));
    for name in names {
        bus.emit(Event::fact(id, path.clone(), schema(name), json!({}), device.clone(), Origin::Adapter)).unwrap();
    }
    let stopped = handle.stop_watch();
    supervisor.shutdown_all();
    stopped.wait(Duration::from_secs(3)).await.unwrap();
    let rows = handle.recorder().store().query(&RecorderQueryRequest::default()).unwrap().events;
    for event in [command_id, reply.id, rejected.id] {
        assert!(rows.iter().any(|row| row.id == event), "missing {event}");
    }
    let facts: Vec<_> = rows.iter().filter(|row| matches!(row.kind, EventKind::Fact))
        .map(|row| row.schema.to_string()).collect();
    assert_eq!(facts, ["switch@1", "clock.tick@1", "adapter.error@1"]);
}

#[test]
fn old_and_mixed_energy_buckets_keep_their_readings_without_claiming_a_counter_delta() {
    let dir = std::env::temp_dir().join(format!("wrath-meter-{}", Uuid::now_v7()));
    let db = dir.join("events.sqlite3");
    let storage = RecorderStorage::SqliteFile(db.clone());
    let thing = ThingId::mint();
    let write = |store: &RecorderStore, seconds, cumulative| {
        let event = fact_at(
            thing,
            p("/meters/grid"),
            schema("energy@1"),
            json!({"kwh": 12, "cumulative": cumulative}),
            stats_ts(seconds),
            &principal("/adapters/meter"),
            Origin::Adapter,
        );
        store
            .record(&event, &no_purge_policy(), event.timestamp)
            .unwrap();
    };
    write(&RecorderStore::open(&storage).unwrap(), 0, true);
    // Simulate a pre-flag recorder without discarding the recorded aggregates.
    let conn = rusqlite::Connection::open(db).unwrap();
    for resolution in StatsResolution::ALL {
        conn.execute_batch(&format!(
            "ALTER TABLE {} DROP COLUMN cumulative",
            resolution.table_name()
        ))
        .unwrap();
    }
    drop(conn);
    let store = RecorderStore::open(&storage).unwrap();
    write(&store, 3600, false);
    write(&store, 3610, true);
    write(&store, 7200, true);
    let rows = store
        .query_stats(&RecorderStatsQueryRequest {
            resolution: StatsResolution::Hourly,
            order: QueryOrder::Asc,
            ..Default::default()
        })
        .unwrap()
        .buckets;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].mean, 12.0);
    assert!(!rows[0].is_counter);
    assert_eq!(rows[1].count, 2);
    assert!(!rows[1].is_counter);
    assert!(rows[2].is_counter);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
