//! End-to-end integration tests for `wrath-adapter-http` against a local `axum` mock server.
//!
//! Proves that push or pull does not matter AND Fable 5.2 security
//! hardening: timestamped HMAC + replay rejection, SSRF/redirect/body-size blocking,
//! manifest secret declarations, and `ExternalUntrusted` taint propagation blocking
//! downstream `deny_tainted_llm` requests.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::Redirect;
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use parking_lot::RwLock;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use wrath_adapter_http::{
    schemas, sign_hmac_sha256_timestamped, HttpAdapter, HttpPollerAdapter, HttpPollerConfig,
    HttpWebhookAdapter, HttpWebhookConfig, PayloadMapping, PollTargetConfig, UnifiedHttpConfig,
    WebhookEndpointConfig, DEFAULT_SIGNATURE_HEADER, DEFAULT_TIMESTAMP_HEADER,
};
use wrath_core::{
    Adapter, AdapterManifest, BusAction, DeliveryClass, EgressRule, Event, EventBus, EventKind,
    Flow, Grant, GrantConstraints, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, RejectionReason, Route, RouteFilter, SandboxCapability, Schema, SchemaName,
    SchemaPattern, SecretMode, SubscriberClass, Supervisor,
};

async fn spawn_mock_upstream(
    state_json: Arc<RwLock<Value>>,
    fail_mode: Arc<AtomicBool>,
    secret_hits: Arc<AtomicUsize>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = Router::new()
        .route(
            "/api/v1/weather",
            get({
                let state_json = Arc::clone(&state_json);
                let fail_mode = Arc::clone(&fail_mode);
                move || {
                    let state_json = Arc::clone(&state_json);
                    let fail_mode = Arc::clone(&fail_mode);
                    async move {
                        if fail_mode.load(Ordering::SeqCst) {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(json!({ "error": "upstream unavailable" })),
                            );
                        }
                        let body = state_json.read().clone();
                        (StatusCode::OK, Json(body))
                    }
                }
            }),
        )
        .route("/redirect", get(|| async { Redirect::temporary("/secret") }))
        .route(
            "/secret",
            get({
                let secret_hits = Arc::clone(&secret_hits);
                move || {
                    let secret_hits = Arc::clone(&secret_hits);
                    async move {
                        secret_hits.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({ "temp": 99.9 })))
                    }
                }
            }),
        )
        .route(
            "/huge",
            get(|| async {
                let padding = "x".repeat(8192);
                (StatusCode::OK, Json(json!({ "temp": 20.0, "blob": padding })))
            }),
        );

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

async fn recv_event(sub: &wrath_core::Subscription, timeout: Duration) -> Event {
    let delivery = tokio::time::timeout(timeout, sub.recv())
        .await
        .expect("timed out waiting for event")
        .expect("subscription closed");
    if let Some(ack) = delivery.ack {
        ack.ack();
    }
    delivery.event
}

#[tokio::test]
async fn principle_5_webhook_push_and_clock_poll_produce_indistinguishable_events_to_flow() {
    let bus = EventBus::new("http-principle-5-bus");
    let sup = Supervisor::new(Arc::clone(&bus));

    let sample_upstream_payload = json!({
        "reading_id": "wx-2026-12-01T10:00Z",
        "station": "roof-north",
        "current": {
            "temp_c": 26.5,
            "humidity": 52
        }
    });

    let upstream_body = Arc::new(RwLock::new(sample_upstream_payload.clone()));
    let upstream_fail = Arc::new(AtomicBool::new(false));
    let secret_hits = Arc::new(AtomicUsize::new(0));
    let (upstream_addr, upstream_handle) = spawn_mock_upstream(
        Arc::clone(&upstream_body),
        Arc::clone(&upstream_fail),
        secret_hits,
    )
    .await;

    let weather_schema = SchemaName::parse("weather.reading@1").unwrap();
    let alert_schema = SchemaName::parse("weather.alert@1").unwrap();
    bus.schemas()
        .register(Schema::new(alert_schema.clone(), json!({ "type": "object" })))
        .unwrap();

    // Exact same PayloadMapping used for BOTH push and pull.
    let mapping = PayloadMapping::new(weather_schema.clone())
        .with_field("station", "station")
        .with_field("temperature_c", "current.temp_c")
        .with_field("humidity_pct", "current.humidity")
        .with_static_field("unit", json!("C"))
        .with_idempotency_field("reading_id");

    // 1. Start Push Webhook Adapter with HMAC-SHA256 + timestamp replay-window verification.
    let webhook_secret = b"wrath-webhook-secret-key".to_vec();
    let webhook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let webhook_addr = webhook_listener.local_addr().unwrap();
    let webhook_cfg = HttpWebhookConfig::new(
        webhook_addr,
        vec![WebhookEndpointConfig::new(
            "weather",
            Path::new("/adapters/http-webhook/weather").unwrap(),
            mapping.clone(),
        )
        .with_hmac_secret(webhook_secret.clone())],
    );
    let webhook_adapter =
        Arc::new(HttpWebhookAdapter::with_listener(webhook_cfg, webhook_listener).unwrap());
    // Verify secret capability is declared in manifest!
    assert!(webhook_adapter
        .manifest()
        .sandbox
        .contains(&SandboxCapability::Secret(SecretMode::DirectLocalOnly {
            handle: "secret://webhook/weather".to_string(),
        })));
    sup.start_root_adapter(webhook_adapter).unwrap();

    // 2. Start Clock-Driven Pull Poller Adapter subscribed to `clock.tick@1`.
    let poller_cfg = HttpPollerConfig::new(vec![PollTargetConfig::new(
        "weather-poll",
        format!("http://{upstream_addr}/api/v1/weather"),
        Path::new("/adapters/http-poller/weather").unwrap(),
        mapping,
    )]);
    let poller_adapter = Arc::new(HttpPollerAdapter::new(poller_cfg));
    sup.start_root_adapter(poller_adapter).unwrap();

    // 3. Downstream Wrath `Flow` subscribing to `weather.reading@1` on `/**`
    //    (knowing NOTHING about push vs. pull) and emitting `weather.alert@1` when temp > 25C!
    let flow_principal = PrincipalId::new("/flows/heat-alert").unwrap();
    let flow_path = Path::new("/flows/heat-alert").unwrap();
    let flow_thing_id = bus
        .paths()
        .register_owned(
            flow_path.clone(),
            vec![alert_schema.clone()],
            Vec::new(),
            flow_principal.clone(),
        )
        .unwrap();

    let flow_manifest = AdapterManifest {
        name: "heat-alert-flow".to_string(),
        version: "0.1.0".to_string(),
        principal: flow_principal.clone(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: flow_path.clone(),
        is_policy_adapter: false,
        schemas_emitted: vec![alert_schema.clone()],
        schemas_accepted: vec![weather_schema.clone()],
        bus_grants: vec![
            Grant::new(
                flow_principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Exact(weather_schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                flow_principal.clone(),
                BusAction::Emit,
                GrantTarget::ExactPath(flow_path.clone()),
                SchemaPattern::Exact(alert_schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
        ],
        sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
    };

    let alert_schema_clone = alert_schema.clone();
    let flow_path_clone = flow_path.clone();
    let flow_principal_clone = flow_principal.clone();
    let flow = Arc::new(Flow::new(
        flow_manifest,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(weather_schema.clone()),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 32 },
        move |incoming: &Event| {
            let temp = incoming.payload["temperature_c"].as_f64().unwrap_or(0.0);
            if temp > 25.0 {
                vec![Event::fact(
                    flow_thing_id,
                    flow_path_clone.clone(),
                    alert_schema_clone.clone(),
                    json!({
                        "station": incoming.payload["station"],
                        "temperature_c": temp,
                        "alert": "high_temperature",
                    }),
                    flow_principal_clone.clone(),
                    Origin::Adapter,
                )]
            } else {
                Vec::new()
            }
        },
    ));
    sup.start_root_adapter(flow).unwrap();

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let readings_sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(weather_schema.clone()),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 32 },
    ));
    let alerts_sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(flow_path),
            SchemaPattern::Exact(alert_schema.clone()),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 32 },
    ));

    let clock_principal = PrincipalId::new("/adapters/clock").unwrap();
    let clock_path = Path::new("/adapters/clock/main").unwrap();
    let clock_thing_id = bus
        .paths()
        .register_owned(
            clock_path.clone(),
            vec![schemas::clock_tick()],
            Vec::new(),
            clock_principal.clone(),
        )
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            clock_principal.clone(),
            BusAction::Emit,
            GrantTarget::ExactPath(clock_path.clone()),
            SchemaPattern::Exact(schemas::clock_tick()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    tokio::time::sleep(Duration::from_millis(40)).await;

    let client = reqwest::Client::new();
    let webhook_url = format!("http://{webhook_addr}/webhooks/weather");
    let raw_bytes = serde_json::to_vec(&sample_upstream_payload).unwrap();
    let now_ts = Utc::now().timestamp();

    // A. Verify HMAC + timestamp replay-window rejections.
    let res_missing = client
        .post(&webhook_url)
        .header("content-type", "application/json")
        .body(raw_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res_missing.status(), StatusCode::UNAUTHORIZED);

    let res_missing_ts = client
        .post(&webhook_url)
        .header("content-type", "application/json")
        .header(
            DEFAULT_SIGNATURE_HEADER,
            sign_hmac_sha256_timestamped(&webhook_secret, now_ts, &raw_bytes),
        )
        .body(raw_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res_missing_ts.status(), StatusCode::UNAUTHORIZED);

    let stale_ts = now_ts - 600;
    let res_stale_ts = client
        .post(&webhook_url)
        .header("content-type", "application/json")
        .header(DEFAULT_TIMESTAMP_HEADER, stale_ts.to_string())
        .header(
            DEFAULT_SIGNATURE_HEADER,
            sign_hmac_sha256_timestamped(&webhook_secret, stale_ts, &raw_bytes),
        )
        .body(raw_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res_stale_ts.status(), StatusCode::UNAUTHORIZED);

    // B. Push via valid timestamped HMAC-SHA256 signed webhook -> 202 Accepted!
    let valid_sig = sign_hmac_sha256_timestamped(&webhook_secret, now_ts, &raw_bytes);
    let res_ok = client
        .post(&webhook_url)
        .header("content-type", "application/json")
        .header(DEFAULT_TIMESTAMP_HEADER, now_ts.to_string())
        .header(DEFAULT_SIGNATURE_HEADER, valid_sig.clone())
        .body(raw_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res_ok.status(), StatusCode::ACCEPTED);

    // Reformatting a valid signature does not create another delivery.
    let bare = valid_sig
        .strip_prefix("sha256=")
        .unwrap()
        .to_ascii_uppercase();
    for replay in [valid_sig, bare] {
        let res_replay = client
            .post(&webhook_url)
            .header("content-type", "application/json")
            .header(DEFAULT_TIMESTAMP_HEADER, now_ts.to_string())
            .header(DEFAULT_SIGNATURE_HEADER, replay)
            .body(raw_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(res_replay.status(), StatusCode::UNAUTHORIZED);
    }

    let push_event = recv_event(&readings_sub, Duration::from_secs(2)).await;
    let push_alert = recv_event(&alerts_sub, Duration::from_secs(2)).await;

    // C. Pull via emitting `clock.tick@1` on the bus -> Poller fetches mock axum server!
    let tick = Event::fact(
        clock_thing_id,
        clock_path,
        schemas::clock_tick(),
        json!({ "tick": 1 }),
        clock_principal,
        Origin::Adapter,
    );
    bus.emit(tick).unwrap();

    let pull_event = recv_event(&readings_sub, Duration::from_secs(2)).await;
    let pull_alert = recv_event(&alerts_sub, Duration::from_secs(2)).await;

    // D. Assert push equals pull AND Invariant 9:
    //    Push and Pull events are INDISTINGUISHABLE and BOTH carry ExternalUntrusted provenance!
    assert_eq!(push_event.schema, pull_event.schema);
    assert_eq!(push_event.payload, pull_event.payload);
    assert_eq!(push_event.kind, EventKind::Fact);
    assert_eq!(pull_event.kind, EventKind::Fact);
    assert_eq!(push_event.provenance(), pull_event.provenance());
    assert_eq!(push_event.provenance().origin, Origin::ExternalUntrusted);
    assert!(push_event.provenance().tainted_by_external);
    assert_eq!(push_event.idempotency_key, pull_event.idempotency_key);
    assert_eq!(
        push_event.payload,
        json!({
            "station": "roof-north",
            "temperature_c": 26.5,
            "humidity_pct": 52,
            "unit": "C"
        })
    );

    assert_eq!(push_alert.schema, pull_alert.schema);
    assert_eq!(push_alert.payload, pull_alert.payload);
    assert!(push_alert.provenance().tainted_by_external);
    assert!(pull_alert.provenance().tainted_by_external);
    assert_eq!(push_alert.causality.caused_by, Some(push_event.id));
    assert_eq!(pull_alert.causality.caused_by, Some(pull_event.id));

    sup.shutdown_all();
    upstream_handle.abort();
}

#[tokio::test]
async fn poller_blocks_redirects_ssrf_oversized_bodies_and_triggers_tainted_llm_guard() {
    let bus = EventBus::new("http-security-bus");
    let sup = Supervisor::new(Arc::clone(&bus));

    let upstream_body = Arc::new(RwLock::new(json!({ "temp": 22.0 })));
    let upstream_fail = Arc::new(AtomicBool::new(false));
    let secret_hits = Arc::new(AtomicUsize::new(0));
    let (upstream_addr, upstream_handle) = spawn_mock_upstream(
        Arc::clone(&upstream_body),
        Arc::clone(&upstream_fail),
        Arc::clone(&secret_hits),
    )
    .await;

    let sample_schema = SchemaName::parse("metric.sample@1").unwrap();
    let mapping = PayloadMapping::new(sample_schema.clone()).with_field("temp", "temp");

    // Poller #1 (LocalOnly 127.0.0.1/32): tests redirect blocking, body size cap, and valid poll tainting LLM.
    let local_poller_cfg = HttpPollerConfig::new(vec![
        PollTargetConfig::new(
            "redir-target",
            format!("http://{upstream_addr}/redirect"),
            Path::new("/adapters/http-poller/redir").unwrap(),
            mapping.clone(),
        )
        .with_secret_handle("secret://weather_api"),
        PollTargetConfig::new(
            "huge-target",
            format!("http://{upstream_addr}/huge"),
            Path::new("/adapters/http-poller/huge").unwrap(),
            mapping.clone(),
        )
        .with_max_response_bytes(512),
        PollTargetConfig::new(
            "ok-target",
            format!("http://{upstream_addr}/api/v1/weather"),
            Path::new("/adapters/http-poller/ok").unwrap(),
            mapping.clone(),
        ),
    ]);
    let local_poller = Arc::new(HttpPollerAdapter::new(local_poller_cfg));
    // Verify poller declares its OpaqueHandle secret capability!
    assert!(local_poller
        .manifest()
        .sandbox
        .contains(&SandboxCapability::Secret(SecretMode::OpaqueHandle {
            handle: "secret://weather_api".to_string(),
        })));
    sup.start_root_adapter(local_poller).unwrap();

    // Poller #2 (Internet HostPattern): targeting 127.0.0.1 MUST be blocked as SSRF!
    let mut internet_poller_cfg = HttpPollerConfig::new(vec![PollTargetConfig::new(
        "ssrf-target",
        format!("http://{upstream_addr}/secret"),
        Path::new("/adapters/http-poller-inet/ssrf").unwrap(),
        mapping,
    )]);
    internet_poller_cfg.name = "wrath-adapter-http-poller-inet".to_string();
    internet_poller_cfg.principal = PrincipalId::new("/adapters/http-poller-inet").unwrap();
    internet_poller_cfg.owned_prefix = Path::new("/adapters/http-poller-inet").unwrap();
    internet_poller_cfg.egress = EgressRule::HostPattern {
        hosts: vec!["*".to_string()],
    };
    sup.start_root_adapter(Arc::new(HttpPollerAdapter::new(internet_poller_cfg)))
        .unwrap();

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Reliable { capacity: 64 },
    ));

    let clock_principal = PrincipalId::new("/adapters/clock").unwrap();
    let clock_path = Path::new("/adapters/clock/main").unwrap();
    let clock_thing_id = bus
        .paths()
        .register_owned(
            clock_path.clone(),
            vec![schemas::clock_tick()],
            Vec::new(),
            clock_principal.clone(),
        )
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            clock_principal.clone(),
            BusAction::Emit,
            GrantTarget::ExactPath(clock_path.clone()),
            SchemaPattern::Exact(schemas::clock_tick()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    tokio::time::sleep(Duration::from_millis(40)).await;

    bus.emit(Event::fact(
        clock_thing_id,
        clock_path,
        schemas::clock_tick(),
        json!({ "tick": 1 }),
        clock_principal,
        Origin::Adapter,
    ))
    .unwrap();

    let mut saw_redirect_blocked = false;
    let mut saw_body_capped = false;
    let mut saw_ssrf_blocked = false;
    let mut ok_event: Option<Event> = None;

    for _ in 0..8 {
        let ev = recv_event(&sub, Duration::from_secs(2)).await;
        if ev.schema == schemas::availability() && ev.payload["status"] == json!("down") {
            let reason = ev.payload["reason"].as_str().unwrap_or("");
            if reason.contains("redirect blocked") {
                saw_redirect_blocked = true;
            } else if reason.contains("exceeded max") || reason.contains("exceeds max") {
                saw_body_capped = true;
            } else if reason.contains("SSRF blocked") {
                saw_ssrf_blocked = true;
            }
        } else if ev.schema == sample_schema {
            ok_event = Some(ev);
        }
        if saw_redirect_blocked && saw_body_capped && saw_ssrf_blocked && ok_event.is_some() {
            break;
        }
    }

    assert!(saw_redirect_blocked, "expected 302 redirect to be blocked");
    assert!(saw_body_capped, "expected >512 byte body to be capped");
    assert!(saw_ssrf_blocked, "expected loopback SSRF to be blocked");
    assert_eq!(
        secret_hits.load(Ordering::SeqCst),
        0,
        "neither redirect nor SSRF may ever reach /secret"
    );

    // End-to-end Invariant 9 proof: an LlmAgent request caused_by the polled event is BLOCKED!
    let polled_ev = ok_event.expect("expected valid polled event");
    assert_eq!(polled_ev.provenance().origin, Origin::ExternalUntrusted);
    assert!(polled_ev.provenance().tainted_by_external);

    let lock_schema = SchemaName::parse("lock.request@1").unwrap();
    bus.schemas()
        .register(Schema::new(lock_schema.clone(), json!({ "type": "object" })))
        .unwrap();
    let lock_path = Path::new("/zones/entry/front-door").unwrap();
    let lock_owner = PrincipalId::new("/adapters/lock").unwrap();
    let lock_tid = bus
        .paths()
        .register_owned(
            lock_path.clone(),
            Vec::new(),
            vec![lock_schema.clone()],
            lock_owner,
        )
        .unwrap();

    let llm = PrincipalId::new("/agents/assistant").unwrap();
    bus.grants()
        .register_principal(llm.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);
    bus.grants()
        .add_grant(
            Grant::new(
                llm.clone(),
                BusAction::Request,
                GrantTarget::Thing(lock_tid),
                SchemaPattern::Exact(lock_schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_constraints(GrantConstraints {
                deny_tainted_llm: true,
                ..Default::default()
            }),
        )
        .unwrap();

    let tainted_req = Event::derived_from(
        &polled_ev,
        lock_tid,
        lock_path,
        lock_schema,
        json!({ "action": "unlock" }),
        EventKind::Request {
            correlation_id: wrath_core::CorrelationId::mint(),
            deadline_ms: 1_000,
        },
        llm,
        Origin::LlmDerived,
    );
    let outcome = bus.request(tainted_req).await.unwrap();
    assert!(
        matches!(
            outcome.kind,
            EventKind::Rejection {
                reason: RejectionReason::Denied { .. },
                ..
            }
        ),
        "tainted LLM request caused by polled HTTP data MUST be rejected, got: {:?}",
        outcome.kind
    );

    sup.shutdown_all();
    upstream_handle.abort();
}

#[tokio::test]
async fn unified_http_adapter_handles_change_only_cadence_and_availability_recovery() {
    let bus = EventBus::new("http-unified-bus");
    let sup = Supervisor::new(Arc::clone(&bus));

    let upstream_body = Arc::new(RwLock::new(json!({ "temp": 20.0 })));
    let upstream_fail = Arc::new(AtomicBool::new(false));
    let secret_hits = Arc::new(AtomicUsize::new(0));
    let (upstream_addr, upstream_handle) = spawn_mock_upstream(
        Arc::clone(&upstream_body),
        Arc::clone(&upstream_fail),
        secret_hits,
    )
    .await;

    let sample_schema = SchemaName::parse("metric.sample@1").unwrap();
    let mapping = PayloadMapping::new(sample_schema.clone()).with_field("temp", "temp");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let webhook_addr = listener.local_addr().unwrap();

    let unified_cfg = UnifiedHttpConfig::new(
        Some(webhook_addr),
        vec![WebhookEndpointConfig::new(
            "push-metric",
            Path::new("/adapters/http/push-metric").unwrap(),
            mapping.clone(),
        )],
        vec![PollTargetConfig::new(
            "pull-metric",
            format!("http://{upstream_addr}/api/v1/weather"),
            Path::new("/adapters/http/pull-metric").unwrap(),
            mapping,
        )
        .with_change_only(true)],
    );
    let unified = Arc::new(HttpAdapter::with_listener(unified_cfg, listener).unwrap());
    sup.start_root_adapter(unified).unwrap();

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::new("/adapters/http/**").unwrap()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/http/**").unwrap()),
            SchemaPattern::Any,
        )
        .with_retained(false),
        DeliveryClass::Reliable { capacity: 64 },
    ));

    let clock_principal = PrincipalId::new("/adapters/clock").unwrap();
    let clock_path = Path::new("/adapters/clock/main").unwrap();
    let clock_thing_id = bus
        .paths()
        .register_owned(
            clock_path.clone(),
            vec![schemas::clock_tick()],
            Vec::new(),
            clock_principal.clone(),
        )
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            clock_principal.clone(),
            BusAction::Emit,
            GrantTarget::ExactPath(clock_path.clone()),
            SchemaPattern::Exact(schemas::clock_tick()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    tokio::time::sleep(Duration::from_millis(40)).await;

    let emit_tick = |n: u64| {
        bus.emit(Event::fact(
            clock_thing_id,
            clock_path.clone(),
            schemas::clock_tick(),
            json!({ "tick": n }),
            clock_principal.clone(),
            Origin::Adapter,
        ))
        .unwrap();
    };

    emit_tick(1);
    let ev1 = recv_event(&sub, Duration::from_secs(2)).await;
    assert_eq!(ev1.schema, sample_schema);
    assert_eq!(ev1.payload, json!({ "temp": 20.0 }));

    emit_tick(2);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(sub.try_recv().is_none(), "unchanged poll should be suppressed");

    upstream_fail.store(true, Ordering::SeqCst);
    emit_tick(3);
    let down = recv_event(&sub, Duration::from_secs(2)).await;
    assert_eq!(down.schema, schemas::availability());
    assert_eq!(down.payload["status"], json!("down"));

    *upstream_body.write() = json!({ "temp": 21.5 });
    upstream_fail.store(false, Ordering::SeqCst);
    emit_tick(4);

    let up = recv_event(&sub, Duration::from_secs(2)).await;
    assert_eq!(up.schema, schemas::availability());
    assert_eq!(up.payload["status"], json!("up"));

    let ev2 = recv_event(&sub, Duration::from_secs(2)).await;
    assert_eq!(ev2.schema, sample_schema);
    assert_eq!(ev2.payload, json!({ "temp": 21.5 }));

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{webhook_addr}/webhooks/push-metric"))
        .json(&json!({ "temp": 21.5 }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    let ev_push = recv_event(&sub, Duration::from_secs(2)).await;
    assert_eq!(ev_push.schema, ev2.schema);
    assert_eq!(ev_push.payload, ev2.payload);
    assert_eq!(ev_push.provenance(), ev2.provenance());

    sup.shutdown_all();
    upstream_handle.abort();
}
