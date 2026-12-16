#![cfg(feature = "host")]

//! End-to-End Integration Test proving all 5 real-home automation patterns over
//! `wrath-adapter-sdk`'s `TestHarness` (real hardened `wrath-core` EventBus + Supervisor):
//!
//! 1. Exterior lights ON at sunset (`sun@1` -> Flow -> `switch@1` Request -> confirmed)
//! 2. Exterior lights OFF at 22:00 (`clock.tick@1` TimeOfDay -> Flow -> `switch@1` off)
//! 3. Garage overheads ON immediately on `occupancy@1` (`occupied: true`)
//! 4. Garage overheads OFF after `occupancy@1` (`occupied: false`) holds for 5 minutes
//!    (AND occupancy returning `true` at 3 minutes cancels the off timer cleanly!)
//! 5. Aladdin cloud garage `cover@1` Request from a tainted LLM Agent is BLOCKED by
//!    `wrath-core` `SafetyClass::Critical` / `deny_tainted_llm`, while a Human-approved
//!    request opens and closes the mock garage API cleanly!

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use tokio::net::TcpListener;
use wrath_adapter_aladdin::{
    build_aladdin_interpreter, CloudDoorCommandRequest, CloudDoorListResponse, CloudDoorStatus,
};
use wrath_adapter_clock::{build_clock_adapter, ClockConfig, TickSchedule};
use wrath_adapter_flow::{
    EmitAction, FilterPredicate, FlowClock, FlowEngineAdapter, FlowEngineConfig, FlowSpec,
    TransformSpec, TriggerRoute, VirtualFlowClock,
};
use wrath_adapter_sdk::wrath_core::{
    Adapter, BusAction, CoreError, EgressRule, Event, EventKind, Grant, GrantConstraints,
    GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, RouteFilter,
    SchemaPattern, SubscriberClass,
};
use wrath_adapter_sdk::{
    schemas, AdapterApp, AuthInjection, ClockTick, HandlerResponse, HostBindings, OccupancyState,
    SchemaTag, SwitchState, TestHarness, ThingKey,
};
use wrath_adapter_sun::{
    build_sun_interpreter, sun_reducer_bindings, SolarCoordinates, SunReducer,
};
use wrath_adapter_vault::{
    EgressBroker, InMemoryVault, SecretEntry, SecretKind, SecretValue, VaultStore,
};

/// Bearer token the mock cloud demands. It lives only in the host vault and in this test;
/// the Aladdin codec never sees it.
const ALADDIN_TOKEN: &str = "real-home-aladdin-token-001";

/// Opaque handle the host binds to that token.
const ALADDIN_SECRET_HANDLE: &str = "secret://aladdin_oauth";

#[derive(Clone)]
struct MockGarageApi {
    expected_token: String,
    doors: Arc<Mutex<HashMap<String, String>>>,
    command_count: Arc<AtomicUsize>,
}

async fn spawn_mock_garage_api(expected_token: &str) -> (String, MockGarageApi) {
    let mut doors = HashMap::new();
    doors.insert("bay-1".to_string(), "closed".to_string());
    let state = MockGarageApi {
        expected_token: expected_token.to_string(),
        doors: Arc::new(Mutex::new(doors)),
        command_count: Arc::new(AtomicUsize::new(0)),
    };

    let router = Router::new()
        .route("/v1/doors", get(api_list_doors))
        .route("/v1/doors/{id}/command", post(api_door_command))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), state)
}

/// Verifies the standard `Authorization: Bearer <token>` header the egress broker injects.
fn bearer_authorized(state: &MockGarageApi, headers: &HeaderMap) -> bool {
    let expected = format!("Bearer {}", state.expected_token);
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(expected.as_str())
}

async fn api_list_doors(
    State(state): State<MockGarageApi>,
    headers: HeaderMap,
) -> Result<Json<CloudDoorListResponse>, StatusCode> {
    if !bearer_authorized(&state, &headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let doors = state
        .doors
        .lock()
        .unwrap()
        .iter()
        .map(|(id, st)| CloudDoorStatus {
            id: id.clone(),
            name: Some(format!("Garage {id}")),
            state: st.clone(),
        })
        .collect();
    Ok(Json(CloudDoorListResponse { doors }))
}

async fn api_door_command(
    State(state): State<MockGarageApi>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<CloudDoorCommandRequest>,
) -> Result<Json<CloudDoorStatus>, StatusCode> {
    if !bearer_authorized(&state, &headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    state.command_count.fetch_add(1, Ordering::SeqCst);
    let next = match body.action.as_str() {
        "open" => "open",
        "close" => "closed",
        "stop" => "stopped",
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    state
        .doors
        .lock()
        .unwrap()
        .insert(id.clone(), next.to_string());
    Ok(Json(CloudDoorStatus {
        id,
        name: None,
        state: next.to_string(),
    }))
}

fn build_simulated_switch_adapter(
    name: &str,
    prefix: &str,
    thing_path: &str,
    state: Arc<AtomicBool>,
) -> Arc<AdapterApp> {
    Arc::new(
        AdapterApp::builder(name, prefix)
            .unwrap()
            .egress_none()
            .bidirectional_typed_schema::<SwitchState>()
            .mount_thing(thing_path, vec![schemas::switch()], vec![schemas::switch()])
            .unwrap()
            .on_request_typed::<SwitchState, _, _>(thing_path, move |req, desired| {
                let state = Arc::clone(&state);
                async move {
                    state.store(desired.on, Ordering::SeqCst);
                    let confirmed = SwitchState { on: desired.on };
                    req.emit_typed_fact_caused_by(&confirmed)?;
                    HandlerResponse::typed(&confirmed)
                }
            })
            .unwrap()
            .build()
            .unwrap(),
    )
}

#[tokio::test]
async fn real_home_flows_e2e_all_five_patterns() {
    let harness = TestHarness::new();

    // ------------------------------------------------------------------------
    // 1. Mount Clock Adapter (driving Sun polling via real clock.tick@1)
    // ------------------------------------------------------------------------
    let (clock_adapter, clock_driver) = build_clock_adapter(ClockConfig::new(vec![
        TickSchedule::manual("sun-poll").unwrap(),
    ]))
    .unwrap();
    harness
        .mount_adapter(clock_adapter as Arc<dyn Adapter>)
        .await
        .unwrap();
    clock_driver.wait_ready().await.unwrap();

    // Register a deterministic schedule clock path for 22:00 time-of-day ticks.
    harness
        .register_thing(
            "/adapters/clock/schedule",
            vec![schemas::clock_tick()],
            vec![],
        )
        .unwrap();

    // ------------------------------------------------------------------------
    // 2. Mount Pure-Rust NOAA Sun PureReducer (zero network, deterministic tick time)
    // ------------------------------------------------------------------------
    // Standard textbook reference coordinates (40.7128 N, 74.0060 W).
    // On 2026-06-21: midday 16:00Z is well above horizon; 01:00Z next day (21:00 EDT) is past sunset.
    let sim_sun_time = Arc::new(Mutex::new(
        Utc.with_ymd_and_hms(2026, 6, 21, 16, 0, 0).unwrap(),
    ));
    let sun_coordinates = SolarCoordinates::new(40.7128, -74.0060).unwrap();
    let sun_bindings = {
        let clock_ref = Arc::clone(&sim_sun_time);
        sun_reducer_bindings("sun", "/astronomy", "/adapters/clock/sun-poll")
            .expect("valid sun bindings")
            .with_input_mapper(move |event: &Event| {
                let mut tick: ClockTick = serde_json::from_value(event.payload.clone()).ok()?;
                tick.emitted_at = *clock_ref.lock().unwrap();
                Some(tick)
            })
    };
    let sun_interp = Arc::new(
        build_sun_interpreter(SunReducer::new(sun_coordinates), sun_bindings)
            .expect("build sun reducer"),
    );
    harness
        .mount_adapter(Arc::clone(&sun_interp) as Arc<dyn Adapter>)
        .await
        .unwrap();
    sun_interp.wait_ready().await.unwrap();

    // ------------------------------------------------------------------------
    // 3. Mount Simulated Exterior Light, Garage Overheads, and Occupancy Sensor
    // ------------------------------------------------------------------------
    let exterior_light_on = Arc::new(AtomicBool::new(false));
    let exterior_light_app = build_simulated_switch_adapter(
        "exterior-light",
        "/areas/exterior",
        "/areas/exterior/lights/main",
        Arc::clone(&exterior_light_on),
    );
    harness.mount_app(exterior_light_app).await.unwrap();

    let garage_overheads_on = Arc::new(AtomicBool::new(false));
    let garage_overheads_app = build_simulated_switch_adapter(
        "garage-overheads",
        "/areas/garage/lights",
        "/areas/garage/lights/overhead",
        Arc::clone(&garage_overheads_on),
    );
    harness.mount_app(garage_overheads_app).await.unwrap();

    // Mount Occupancy Sensor Adapter via AdapterApp.
    let occupancy_app = Arc::new(
        AdapterApp::builder("garage-occupancy", "/areas/garage/occupancy")
            .unwrap()
            .egress_none()
            .emit_typed_schema::<OccupancyState>()
            .mount_thing(
                "/areas/garage/occupancy",
                vec![schemas::occupancy()],
                vec![],
            )
            .unwrap()
            .build()
            .unwrap(),
    );
    harness.mount_app(occupancy_app).await.unwrap();

    // Invariant 1 (owner-fact rule): the occupancy Thing is owned by its adapter, so only that
    // adapter may emit facts on it. The simulated sensor therefore speaks as its own principal
    // rather than as root.
    let occupancy_principal =
        PrincipalId::new("/adapters/garage-occupancy").expect("the occupancy principal is valid");

    // ------------------------------------------------------------------------
    // 4. Mount Aladdin Cloud Garage Door Adapter (SafetyClass::Critical cover@1)
    // ------------------------------------------------------------------------
    let (mock_api_url, mock_api) = spawn_mock_garage_api(ALADDIN_TOKEN).await;

    // Register Human operator and tainted LLM Agent BEFORE mounting Aladdin so
    // non-pinned grants on Critical cover@1 cleanly enforce Ask / deny_tainted_llm.
    let human_operator = harness
        .register_principal(
            "/principals/homeowner",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .unwrap();
    harness
        .allow(
            &human_operator,
            BusAction::Request,
            "/aladdin/**",
            SchemaPattern::Exact(schemas::cover()),
        )
        .unwrap();

    let llm_agent = harness
        .register_principal(
            "/agents/home-llm",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .unwrap();
    harness
        .grant(
            Grant::new(
                llm_agent.clone(),
                BusAction::Request,
                GrantTarget::PathGlob(PathGlob::new("/aladdin/**").unwrap()),
                SchemaPattern::Exact(schemas::cover()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_constraints(GrantConstraints {
                deny_tainted_llm: true,
                ..Default::default()
            }),
        )
        .unwrap();

    // Host side owns the token: the pure Aladdin codec only names an opaque handle.
    let vault_store = Arc::new(VaultStore::with_backend(Box::new(InMemoryVault::new())));
    let aladdin_bindings = HostBindings::new(
        "aladdin",
        "/aladdin",
        mock_api_url,
        EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string()],
        },
    )
    .expect("valid aladdin host bindings")
    .with_auth(AuthInjection::BearerSecret {
        secret_handle: ALADDIN_SECRET_HANDLE.to_string(),
    })
    .with_schema(schemas::cover_schema())
    .with_command_schema(schemas::cover())
    .with_initial_thing(
        ThingKey::new("doors/bay-1").expect("valid initial door key"),
        vec![SchemaTag::new("cover@1").expect("valid initial cover tag")],
    )
    .with_poll_on_start(false);

    let aladdin_broker = Arc::new(EgressBroker::new(Arc::clone(&vault_store)));
    let aladdin_interp = Arc::new(
        build_aladdin_interpreter(aladdin_bindings, aladdin_broker)
            .expect("build aladdin interpreter"),
    );
    let aladdin_principal = aladdin_interp.manifest().principal.clone();

    // The secret is scoped to the interpreter's own principal, and only to 127.0.0.1.
    vault_store
        .put(SecretEntry::new(
            aladdin_principal.clone(),
            "aladdin_oauth",
            vec!["127.0.0.1".to_string()],
            SecretKind::CloudToken,
            SecretValue::from_utf8(ALADDIN_TOKEN),
            None,
        ))
        .expect("seal the aladdin cloud token");

    harness
        .mount_adapter(Arc::clone(&aladdin_interp) as Arc<dyn Adapter>)
        .await
        .unwrap();
    aladdin_interp.wait_ready().await.unwrap();

    // Pin adapter's own Emit/Receive + operator/root Receive on Critical cover@1;
    // keep operator's Request unpinned so actuation triggers Ask!
    for (who, action) in [
        (&aladdin_principal, BusAction::Emit),
        (&aladdin_principal, BusAction::Receive),
        (&human_operator, BusAction::Receive),
        (&PrincipalId::root(), BusAction::Receive),
    ] {
        harness
            .pin_path(
                who,
                action,
                "/aladdin/doors/bay-1",
                SchemaPattern::Exact(schemas::cover()),
            )
            .unwrap();
    }

    // ------------------------------------------------------------------------
    // 5. Mount Flow Engine Adapter with VirtualFlowClock & all 4 Home Flows
    // ------------------------------------------------------------------------
    let vclock = Arc::new(VirtualFlowClock::new());

    // Pattern 1: Exterior lights ON at sunset (sun@1 above_horizon == false -> switch@1 on).
    let flow_sunset_on = FlowSpec {
        id: "exterior-lights-on-at-sunset".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(Path::new("/astronomy/sun").unwrap()),
            SchemaPattern::Exact(schemas::sun()),
        )),
        filter_predicates: vec![FilterPredicate::FieldEquals {
            pointer: "above_horizon".to_string(),
            value: json!(false),
        }],
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: Path::new("/areas/exterior/lights/main").unwrap(),
            schema: schemas::switch(),
            deadline_ms: 2_000,
            payload_override: Some(json!({ "on": true })),
            idempotency_key_template: None,
        }],
    };

    // Pattern 2: Exterior lights OFF at 22:00 UTC (clock.tick@1 TimeOfDay -> switch@1 off).
    let flow_2200_off = FlowSpec {
        id: "exterior-lights-off-at-2200".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(Path::new("/adapters/clock/schedule").unwrap()),
            SchemaPattern::Exact(schemas::clock_tick()),
        )),
        filter_predicates: vec![FilterPredicate::at_time_utc(22, 0)],
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: Path::new("/areas/exterior/lights/main").unwrap(),
            schema: schemas::switch(),
            deadline_ms: 2_000,
            payload_override: Some(json!({ "on": false })),
            idempotency_key_template: None,
        }],
    };

    // Pattern 3: Garage overheads ON immediately on occupancy@1 occupied:true.
    let flow_garage_on = FlowSpec {
        id: "garage-overheads-on-occupancy".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(Path::new("/areas/garage/occupancy").unwrap()),
            SchemaPattern::Exact(schemas::occupancy()),
        )),
        filter_predicates: vec![FilterPredicate::FieldEquals {
            pointer: "occupied".to_string(),
            value: json!(true),
        }],
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: Path::new("/areas/garage/lights/overhead").unwrap(),
            schema: schemas::switch(),
            deadline_ms: 2_000,
            payload_override: Some(json!({ "on": true })),
            idempotency_key_template: None,
        }],
    };

    // Pattern 4: Garage overheads OFF after occupancy@1 occupied:false holds for 5 minutes.
    let flow_garage_vacancy_off = FlowSpec {
        id: "garage-overheads-off-after-5m-vacancy".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(Path::new("/areas/garage/occupancy").unwrap()),
            SchemaPattern::Exact(schemas::occupancy()),
        )),
        filter_predicates: vec![],
        transform: TransformSpec::Hold {
            predicate: Box::new(FilterPredicate::FieldEquals {
                pointer: "occupied".to_string(),
                value: json!(false),
            }),
            duration_ms: 300_000, // 5 minutes
            key_pointer: None,
            retrigger: false,
        },
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: Path::new("/areas/garage/lights/overhead").unwrap(),
            schema: schemas::switch(),
            deadline_ms: 2_000,
            payload_override: Some(json!({ "on": false })),
            idempotency_key_template: None,
        }],
    };

    let flow_cfg = FlowEngineConfig::new()
        .with_clock(Arc::clone(&vclock) as Arc<dyn FlowClock>)
        .with_initial_flows(vec![
            flow_sunset_on,
            flow_2200_off,
            flow_garage_on,
            flow_garage_vacancy_off,
        ])
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any);
    let flow_engine = Arc::new(FlowEngineAdapter::new(flow_cfg).unwrap());
    harness
        .mount_adapter(Arc::clone(&flow_engine) as Arc<dyn Adapter>)
        .await
        .unwrap();
    flow_engine.wait_ready().await.unwrap();

    // Sun and Aladdin already signalled readiness; yield once so the bus has settled.
    tokio::task::yield_now().await;

    // ========================================================================
    // PATTERN 1: Exterior lights ON at sunset (sun@1 -> Flow -> switch@1 Request -> confirmed)
    // ========================================================================
    // Midday tick: sun above horizon -> exterior lights remain OFF.
    clock_driver.tick("sun-poll").await.unwrap();
    let midday_sun = harness
        .next_fact_matching("/astronomy/sun", schemas::sun(), Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(midday_sun.payload["above_horizon"], true);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!exterior_light_on.load(Ordering::SeqCst));

    // Advance simulated solar clock past sunset (01:00Z = 21:00 EDT).
    *sim_sun_time.lock().unwrap() = Utc.with_ymd_and_hms(2026, 6, 22, 1, 0, 0).unwrap();
    clock_driver.tick("sun-poll").await.unwrap();

    let sunset_ev = harness
        .next_fact_matching("/astronomy/sun", schemas::sun(), Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(sunset_ev.payload["above_horizon"], false);

    // Flow sends switch@1 Request -> Exterior Light adapter confirms ON!
    let ext_on_fact = harness
        .next_fact_matching(
            "/areas/exterior/lights/main",
            schemas::switch(),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(ext_on_fact.payload, json!({ "on": true }));
    assert!(exterior_light_on.load(Ordering::SeqCst));
    assert!(flow_engine.stats().requests_confirmed >= 1);

    // ========================================================================
    // PATTERN 2: Exterior lights OFF at 22:00 (clock.tick@1 TimeOfDay -> Flow -> switch@1 off)
    // ========================================================================
    let emit_schedule_tick = |seq: u64, at: DateTime<Utc>| {
        let tick = ClockTick {
            schedule: "schedule".to_string(),
            interval_ms: 60_000,
            sequence: seq,
            emitted_at: at,
        };
        harness
            .emit(
                "/adapters/clock/schedule",
                schemas::clock_tick(),
                serde_json::to_value(&tick).unwrap(),
            )
            .unwrap();
    };

    // 21:59 UTC does NOT trigger the 22:00 schedule; exterior lights stay ON.
    emit_schedule_tick(1, Utc.with_ymd_and_hms(2026, 6, 21, 21, 59, 0).unwrap());
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(exterior_light_on.load(Ordering::SeqCst));

    // 22:00 UTC triggers the 22:00 schedule -> Flow sends switch@1 { "on": false } -> confirmed!
    emit_schedule_tick(2, Utc.with_ymd_and_hms(2026, 6, 21, 22, 0, 0).unwrap());
    let ext_off_fact = harness
        .next_fact_matching(
            "/areas/exterior/lights/main",
            schemas::switch(),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(ext_off_fact.payload, json!({ "on": false }));
    assert!(!exterior_light_on.load(Ordering::SeqCst));

    // ========================================================================
    // PATTERN 3: Garage overheads ON immediately on occupancy@1 occupied:true
    // ========================================================================
    harness
        .emit_as(
            &occupancy_principal,
            "/areas/garage/occupancy",
            schemas::occupancy(),
            serde_json::to_value(OccupancyState { occupied: true }).unwrap(),
        )
        .unwrap();
    let garage_on_fact = harness
        .next_fact_matching(
            "/areas/garage/lights/overhead",
            schemas::switch(),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(garage_on_fact.payload, json!({ "on": true }));
    assert!(garage_overheads_on.load(Ordering::SeqCst));

    // ========================================================================
    // PATTERN 4: Garage overheads OFF after occupancy@1 occupied:false holds 5m
    //            (AND returning true at 3m cancels the off timer cleanly!)
    // ========================================================================
    let wait_flow_received = |min_events: u64| {
        let eng = Arc::clone(&flow_engine);
        async move {
            for _ in 0..100 {
                if eng.stats().events_received >= min_events {
                    return;
                }
                tokio::task::yield_now().await;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            panic!("flow engine did not reach {min_events} received events");
        }
    };

    // Garage becomes vacant -> starts 5-minute hold timer.
    let before_vacant = flow_engine.stats().events_received;
    harness
        .emit_as(
            &occupancy_principal,
            "/areas/garage/occupancy",
            schemas::occupancy(),
            serde_json::to_value(OccupancyState { occupied: false }).unwrap(),
        )
        .unwrap();
    // Both garage flows subscribe to /areas/garage/occupancy (2 events received).
    wait_flow_received(before_vacant + 2).await;

    // Advance virtual clock 3 minutes -> lights MUST still be ON!
    vclock.advance_mins(3);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        garage_overheads_on.load(Ordering::SeqCst),
        "garage overheads must stay ON at 3 minutes"
    );

    // Motion returns at 3 minutes (`occupied: true`) -> CANCELS the 5-minute off timer!
    let before_return = flow_engine.stats().events_received;
    harness
        .emit_as(
            &occupancy_principal,
            "/areas/garage/occupancy",
            schemas::occupancy(),
            serde_json::to_value(OccupancyState { occupied: true }).unwrap(),
        )
        .unwrap();
    wait_flow_received(before_return + 2).await;
    let _ = harness
        .next_fact_matching(
            "/areas/garage/lights/overhead",
            schemas::switch(),
            Duration::from_secs(1),
        )
        .await
        .unwrap();

    // Advance another 3 minutes (past the original 5m mark!) -> lights MUST STILL BE ON!
    vclock.advance_mins(3);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        garage_overheads_on.load(Ordering::SeqCst),
        "cancelled 5m timer must not turn off garage overheads"
    );

    // Garage becomes vacant again -> fresh 5-minute hold timer starts!
    let before_vacant_2 = flow_engine.stats().events_received;
    harness
        .emit_as(
            &occupancy_principal,
            "/areas/garage/occupancy",
            schemas::occupancy(),
            serde_json::to_value(OccupancyState { occupied: false }).unwrap(),
        )
        .unwrap();
    wait_flow_received(before_vacant_2 + 2).await;

    // 4m59s: still ON.
    vclock.advance_secs(299);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(garage_overheads_on.load(Ordering::SeqCst));

    // +1s = 5m00s: Flow fires switch@1 { "on": false } -> Garage Overheads confirm OFF!
    vclock.advance_secs(1);
    let garage_off_fact = harness
        .next_fact_matching(
            "/areas/garage/lights/overhead",
            schemas::switch(),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(garage_off_fact.payload, json!({ "on": false }));
    assert!(!garage_overheads_on.load(Ordering::SeqCst));

    // ========================================================================
    // PATTERN 5: Aladdin Connect garage cover@1 SafetyClass::Critical & deny_tainted_llm
    // ========================================================================
    // 5a. Tainted LLM Agent Request is BLOCKED by wrath-core before hitting the cloud API!
    let door_path = Path::new("/aladdin/doors/bay-1").unwrap();
    let door_tid = harness.bus().paths().resolve(&door_path).unwrap();
    let mut tainted_llm_req = Event::request(
        door_tid,
        door_path,
        schemas::cover(),
        json!({ "action": "open" }),
        2_000,
        llm_agent.clone(),
        Origin::LlmDerived,
    );
    tainted_llm_req.inherit_taint(&wrath_adapter_sdk::wrath_core::Provenance::from_origin(Origin::ExternalUntrusted));

    let llm_outcome = harness.bus().request(tainted_llm_req).await;
    assert!(
        matches!(llm_outcome, Err(CoreError::Denied(_)))
            || matches!(
                llm_outcome,
                Ok(ref ev) if matches!(ev.kind, EventKind::Rejection { .. })
            ),
        "tainted LLM Agent cover@1 request MUST be blocked by wrath-core deny_tainted_llm"
    );
    assert_eq!(
        mock_api.command_count.load(Ordering::SeqCst),
        0,
        "blocked LLM Agent must NEVER trigger the mock garage API"
    );

    // 5b. Human-approved open request triggers Critical Ask -> approved -> opens garage door!
    let open_ask = harness
        .assert_ask_required(
            &human_operator,
            "/aladdin/doors/bay-1",
            schemas::cover(),
            json!({ "action": "open" }),
        )
        .await;
    let open_resp = open_ask.approve().await.unwrap();
    assert_eq!(open_resp.schema, schemas::cover());
    assert_eq!(open_resp.payload["state"], "open");
    assert_eq!(open_resp.payload["position"], 1.0);
    assert_eq!(mock_api.command_count.load(Ordering::SeqCst), 1);

    // 5c. Human-approved close request triggers Critical Ask -> approved -> closes garage door!
    let close_ask = harness
        .assert_ask_required(
            &human_operator,
            "/aladdin/doors/bay-1",
            schemas::cover(),
            json!({ "action": "close" }),
        )
        .await;
    let close_resp = close_ask.approve().await.unwrap();
    assert_eq!(close_resp.schema, schemas::cover());
    assert_eq!(close_resp.payload["state"], "closed");
    assert_eq!(close_resp.payload["position"], 0.0);
    assert_eq!(mock_api.command_count.load(Ordering::SeqCst), 2);

    harness.shutdown();
}
