//! End-to-end tests for the clean-room Notification Adapter.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use totem_adapter_notify::ratelimit::RateLimitConfig;
use totem_adapter_notify::schemas::{notify_delivery, notify_send_request};
use totem_adapter_notify::sinks::{
    verify_webhook_signature, MockSink, NotifySink, NtfySink, PushoverSink, SignedWebhookSink,
};
use totem_adapter_notify::{build_notify_adapter, NotifyAdapterConfig, NotifySendRequest};
use totem_adapter_sdk::totem_core::{
    Adapter, BusAction, EgressRule, EventKind, ManifestError, PrincipalKind, SandboxCapability,
    SchemaPattern, SecretMode, SubscriberClass,
};
use totem_adapter_sdk::{
    schemas, EgressPolicy, HttpClient, HttpClientConfig, SdkError, TestHarness,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

fn app_client(rule: EgressRule) -> HttpClient {
    HttpClient::new(HttpClientConfig::new(EgressPolicy::from_rule(rule)))
        .expect("hardened HTTP client builds")
}

fn loopback_egress() -> EgressRule {
    EgressRule::LocalOnly {
        cidrs: vec!["127.0.0.1/32".to_string()],
    }
}

fn host_pattern_egress() -> EgressRule {
    EgressRule::HostPattern {
        hosts: vec!["*".to_string()],
    }
}

async fn spawn_server(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

#[tokio::test]
async fn mock_sink_delivery_and_causality() {
    let sink = Arc::new(MockSink::new(8));
    let config = NotifyAdapterConfig::new(EgressRule::None)
        .with_channel("default", sink.clone())
        .expect("channel name is valid");
    let app = build_notify_adapter(config).expect("adapter builds");

    let harness = TestHarness::new();
    harness.mount_app(app).await.expect("adapter mounts");

    let payload = json!({
        "title": "Hello",
        "body": "World",
        "priority": "high",
        "tags": ["greeting"]
    });
    let response = harness
        .request("/notify/send", notify_send_request(), payload)
        .await
        .expect("request handled");

    assert_eq!(response.schema, notify_delivery());
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert!(response.correlation_id().is_some());
    assert_eq!(response.payload["delivered"], true);
    assert_eq!(response.payload["channel"], "default");
    assert_eq!(response.payload["sink"], "mock");
    assert_eq!(response.payload["priority"], "high");
    assert_eq!(response.payload["deduplicated"], false);
    assert_eq!(response.payload["message_id"], "mock-1");

    let fact = harness
        .next_fact_matching("/notify/send", notify_delivery(), REQUEST_TIMEOUT)
        .await
        .expect("delivery fact emitted");
    assert_eq!(fact.payload["delivered"], true);
    assert_eq!(fact.causality.trace_id, response.causality.trace_id);
    assert_eq!(fact.thing_id, response.thing_id);

    let records = sink.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].channel, "default");
    assert_eq!(records[0].body, "World");
    assert_eq!(records[0].title.as_deref(), Some("Hello"));
    assert_eq!(records[0].tags, vec!["greeting".to_string()]);
}

// ---------------------------------------------------------------------------
// C3: Exfiltration Triangle, manifest/egress binding, ExternalUntrusted
// ---------------------------------------------------------------------------

#[test]
fn direct_local_secret_with_internet_egress_trips_the_exfiltration_triangle() {
    let client = HttpClient::new(HttpClientConfig::new(EgressPolicy::hosts([
        "ntfy.example.invalid",
    ])))
    .expect("hardened HTTP client builds");
    let sink = Arc::new(
        NtfySink::with_direct_token(
            "https://ntfy.example.invalid",
            "totem",
            "raw-in-process-token-SECRET",
            client,
        )
        .expect("ntfy sink builds"),
    );
    let config = NotifyAdapterConfig::new(host_of("ntfy.example.invalid"))
        .with_channel("default", sink)
        .expect("channel name is valid");

    match build_notify_adapter(config) {
        Err(SdkError::Manifest(ManifestError::ExfiltrationTriangleViolation {
            secret_handle,
            ..
        })) => {
            assert!(
                secret_handle.starts_with("local://"),
                "manifest must never carry the raw token, got '{secret_handle}'"
            );
            assert!(!secret_handle.contains("raw-in-process-token-SECRET"));
        }
        other => panic!(
            "DirectLocal + HostPattern must be rejected by totem-core's Exfiltration Triangle, got {}",
            describe(&other)
        ),
    }

    // The same raw credential is fine when the adapter only ever talks to the local network.
    let local_client = app_client(loopback_egress());
    let local_sink = Arc::new(
        NtfySink::with_direct_token(
            "http://127.0.0.1:8080",
            "totem",
            "raw-in-process-token-SECRET",
            local_client,
        )
        .expect("ntfy sink builds"),
    );
    let local_config = NotifyAdapterConfig::new(loopback_egress())
        .with_channel("default", local_sink)
        .expect("channel name is valid");
    let app = build_notify_adapter(local_config).expect("local-only raw credentials are allowed");
    assert_eq!(app.manifest().principal_kind, PrincipalKind::Adapter);
    assert!(app.manifest().sandbox.contains(&SandboxCapability::Secret(
        SecretMode::DirectLocalOnly {
            handle: "local://notify/direct/ntfy".to_string()
        }
    )));
}

#[test]
fn opaque_handle_with_internet_egress_builds_and_marks_external_untrusted() {
    let client = HttpClient::new(HttpClientConfig::new(EgressPolicy::hosts([
        "ntfy.example.invalid",
    ])))
    .expect("hardened HTTP client builds");
    let sink = Arc::new(
        NtfySink::with_opaque_handle(
            "https://ntfy.example.invalid",
            "totem",
            "secret://notify_ntfy",
            client,
        )
        .expect("ntfy sink builds"),
    );
    let config = NotifyAdapterConfig::new(host_of("ntfy.example.invalid"))
        .with_channel("default", sink)
        .expect("channel name is valid");

    let app = build_notify_adapter(config).expect("opaque handles are internet-safe");
    let manifest = app.manifest();
    assert_eq!(manifest.principal_kind, PrincipalKind::ExternalUntrusted);
    assert!(manifest
        .sandbox
        .contains(&SandboxCapability::Secret(SecretMode::OpaqueHandle {
            handle: "secret://notify_ntfy".to_string()
        })));
    assert!(!manifest.sandbox.iter().any(|capability| matches!(
        capability,
        SandboxCapability::Secret(SecretMode::DirectLocalOnly { .. })
    )));
    assert!(manifest
        .sandbox
        .contains(&SandboxCapability::Egress(host_of("ntfy.example.invalid"))));
}

#[test]
fn network_sinks_require_consistent_egress() {
    let network_sink = || -> Arc<dyn NotifySink> {
        Arc::new(
            NtfySink::with_opaque_handle(
                "https://ntfy.example.invalid",
                "totem",
                "secret://notify_ntfy",
                HttpClient::new(HttpClientConfig::new(EgressPolicy::hosts([
                    "ntfy.example.invalid",
                ])))
                .expect("hardened HTTP client builds"),
            )
            .expect("ntfy sink builds"),
        )
    };

    // (c1) A network sink cannot be registered while the adapter declares no egress at all.
    let no_egress = NotifyAdapterConfig::new(EgressRule::None)
        .with_channel("default", network_sink())
        .expect("channel name is valid");
    assert!(
        matches!(
            build_notify_adapter(no_egress),
            Err(SdkError::EgressDenied(_))
        ),
        "a network sink with EgressRule::None must be rejected"
    );

    // (c2) A sink whose own policy is wider than the declared rule must be rejected.
    let wider_sink = Arc::new(
        NtfySink::with_opaque_handle(
            "https://ntfy.example.invalid",
            "totem",
            "secret://notify_ntfy",
            HttpClient::new(HttpClientConfig::new(EgressPolicy::hosts(["*"])))
                .expect("hardened HTTP client builds"),
        )
        .expect("ntfy sink builds"),
    );
    let wider = NotifyAdapterConfig::new(host_of("ntfy.example.invalid"))
        .with_channel("default", wider_sink)
        .expect("channel name is valid");
    assert!(matches!(
        build_notify_adapter(wider),
        Err(SdkError::EgressDenied(_))
    ));

    // (c3) A sink whose policy is disjoint from the declared rule can never deliver.
    let disjoint = NotifyAdapterConfig::new(host_of("other.example.invalid"))
        .with_channel("default", network_sink())
        .expect("channel name is valid");
    assert!(matches!(
        build_notify_adapter(disjoint),
        Err(SdkError::EgressDenied(_))
    ));

    // The plainly consistent configuration still builds.
    let consistent = NotifyAdapterConfig::new(host_of("ntfy.example.invalid"))
        .with_channel("default", network_sink())
        .expect("channel name is valid");
    assert!(build_notify_adapter(consistent).is_ok());
}

fn host_of(host: &str) -> EgressRule {
    EgressRule::HostPattern {
        hosts: vec![host.to_string()],
    }
}

fn describe<T>(result: &Result<T, SdkError>) -> String {
    match result {
        Ok(_) => "Ok(_)".to_string(),
        Err(err) => err.to_string(),
    }
}

// ---------------------------------------------------------------------------
// H6: dedup is only committed after a delivery succeeds
// ---------------------------------------------------------------------------

#[tokio::test]
async fn failed_delivery_refunds_rate_limit_and_allows_a_real_retry() {
    let sink = Arc::new(MockSink::new(8).with_failure("upstream unavailable"));
    let rate_limit = RateLimitConfig {
        capacity: 1,
        refill_per_sec: 0.0,
        urgent_reserve: 0,
        dedup_ttl: Duration::from_secs(60),
        ..RateLimitConfig::default()
    };
    let config = NotifyAdapterConfig::new(EgressRule::None)
        .with_channel("default", sink.clone())
        .expect("channel name is valid")
        .with_rate_limit(rate_limit);
    let adapter = build_notify_adapter(config).expect("adapter builds");

    let harness = TestHarness::new();
    harness.mount_app(adapter).await.expect("adapter mounts");

    let payload = json!({ "body": "smoke", "dedup_key": "smoke" });

    let failed = harness
        .request("/notify/send", notify_send_request(), payload.clone())
        .await
        .expect("request handled");
    assert_eq!(failed.schema, schemas::adapter_error());
    assert_eq!(failed.payload["code"], "delivery_failed");
    assert_eq!(sink.count(), 0);

    // The failure must NOT commit the dedup key, and must refund the rate limit token:
    // an identical retry right away is a real delivery attempt, not a duplicate.
    sink.clear_failure();
    let retried = harness
        .request("/notify/send", notify_send_request(), payload.clone())
        .await
        .expect("request handled");
    assert_eq!(retried.schema, notify_delivery());
    assert_eq!(retried.payload["delivered"], true);
    assert_eq!(retried.payload["deduplicated"], false);
    assert_eq!(retried.payload["message_id"], "mock-1");

    // Once a delivery really happened, the dedup key suppresses the next duplicate.
    let duplicate = harness
        .request("/notify/send", notify_send_request(), payload)
        .await
        .expect("request handled");
    assert_eq!(duplicate.schema, notify_delivery());
    assert_eq!(duplicate.payload["delivered"], false);
    assert_eq!(duplicate.payload["deduplicated"], true);
    assert_eq!(sink.count(), 1, "only the successful delivery is recorded");
}

// ---------------------------------------------------------------------------
// H7: the payload channel can never redirect a Request past a Thing grant
// ---------------------------------------------------------------------------

#[tokio::test]
async fn payload_channel_cannot_bypass_per_channel_thing_grants() {
    let default_sink = Arc::new(MockSink::new(8));
    let pager_sink = Arc::new(MockSink::new(8));
    let config = NotifyAdapterConfig::new(EgressRule::None)
        .with_channel("default", default_sink.clone())
        .expect("channel name is valid")
        .with_channel("pager", pager_sink.clone())
        .expect("channel name is valid");
    let adapter = build_notify_adapter(config).expect("adapter builds");

    let harness = TestHarness::new();
    harness.mount_app(adapter).await.expect("adapter mounts");

    // A non-root principal granted `Request` ONLY on the root dispatch Thing.
    let caller = harness
        .register_principal(
            "/principals/limited",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .expect("principal registers");
    harness
        .allow(
            &caller,
            BusAction::Request,
            "/notify/send",
            SchemaPattern::Exact(notify_send_request()),
        )
        .expect("request grant");
    harness
        .allow(
            &caller,
            BusAction::Receive,
            "/notify/send",
            SchemaPattern::Any,
        )
        .expect("receive grant");

    let escalated = harness
        .request_as(
            &caller,
            "/notify/send",
            notify_send_request(),
            json!({ "body": "page the on-call", "channel": "pager" }),
            2_000,
        )
        .await
        .expect("request handled");
    assert_eq!(escalated.schema, schemas::adapter_error());
    assert_eq!(escalated.payload["code"], "channel_mismatch");
    assert_eq!(
        pager_sink.count(),
        0,
        "a /notify/send grant must never deliver on /notify/channels/pager"
    );
    assert_eq!(default_sink.count(), 0);

    // Naming the addressed channel is allowed and still routes correctly.
    let allowed = harness
        .request_as(
            &caller,
            "/notify/send",
            notify_send_request(),
            json!({ "body": "hello", "channel": "default" }),
            2_000,
        )
        .await
        .expect("request handled");
    assert_eq!(allowed.schema, notify_delivery());
    assert_eq!(allowed.payload["delivered"], true);
    assert_eq!(allowed.payload["channel"], "default");
    assert_eq!(default_sink.count(), 1);
    assert_eq!(pager_sink.count(), 0);
}

#[tokio::test]
async fn channel_thing_rejects_a_payload_naming_another_channel() {
    let default_sink = Arc::new(MockSink::new(8));
    let pager_sink = Arc::new(MockSink::new(8));
    let config = NotifyAdapterConfig::new(EgressRule::None)
        .with_channel("default", default_sink.clone())
        .expect("channel name is valid")
        .with_channel("pager", pager_sink.clone())
        .expect("channel name is valid");
    let adapter = build_notify_adapter(config).expect("adapter builds");

    let harness = TestHarness::new();
    harness.mount_app(adapter).await.expect("adapter mounts");

    let response = harness
        .request(
            "/notify/channels/default",
            notify_send_request(),
            json!({ "body": "wrong target", "channel": "pager" }),
        )
        .await
        .expect("request handled");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], "channel_mismatch");
    assert_eq!(default_sink.count(), 0);
    assert_eq!(pager_sink.count(), 0);
}

// ---------------------------------------------------------------------------
// M9: rate limit and dedup state is per principal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn one_principal_cannot_starve_or_suppress_another() {
    let sink = Arc::new(MockSink::new(16));
    let rate_limit = RateLimitConfig {
        capacity: 1,
        refill_per_sec: 0.0,
        urgent_reserve: 0,
        dedup_ttl: Duration::from_secs(60),
        ..RateLimitConfig::default()
    };
    let config = NotifyAdapterConfig::new(EgressRule::None)
        .with_channel("default", sink.clone())
        .expect("channel name is valid")
        .with_rate_limit(rate_limit);
    let adapter = build_notify_adapter(config).expect("adapter builds");

    let harness = TestHarness::new();
    harness.mount_app(adapter).await.expect("adapter mounts");

    let noisy = harness
        .register_principal(
            "/principals/noisy",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .expect("principal registers");
    let quiet = harness
        .register_principal(
            "/principals/quiet",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .expect("principal registers");
    for principal in [&noisy, &quiet] {
        harness
            .allow(
                principal,
                BusAction::Request,
                "/notify/send",
                SchemaPattern::Exact(notify_send_request()),
            )
            .expect("request grant");
        harness
            .allow(
                principal,
                BusAction::Receive,
                "/notify/send",
                SchemaPattern::Any,
            )
            .expect("receive grant");
    }

    let first = harness
        .request_as(
            &noisy,
            "/notify/send",
            notify_send_request(),
            json!({ "body": "noisy one", "dedup_key": "shared-key" }),
            2_000,
        )
        .await
        .expect("request handled");
    assert_eq!(first.payload["delivered"], true);

    // `noisy` has now exhausted its own burst budget...
    let no_budget = harness
        .request_as(
            &noisy,
            "/notify/send",
            notify_send_request(),
            json!({ "body": "noisy two" }),
            2_000,
        )
        .await
        .expect("request handled");
    assert_eq!(no_budget.payload["code"], "rate_limited");

    // ...but `quiet` still has its own bucket and is not deduplicated by `noisy`'s key.
    let quiet_delivery = harness
        .request_as(
            &quiet,
            "/notify/send",
            notify_send_request(),
            json!({ "body": "quiet one", "dedup_key": "shared-key" }),
            2_000,
        )
        .await
        .expect("request handled");
    assert_eq!(quiet_delivery.payload["delivered"], true);
    assert_eq!(quiet_delivery.payload["deduplicated"], false);

    // And the same principal is still deduplicated by its own delivered key.
    let noisy_duplicate = harness
        .request_as(
            &noisy,
            "/notify/send",
            notify_send_request(),
            json!({ "body": "noisy one", "dedup_key": "shared-key" }),
            2_000,
        )
        .await
        .expect("request handled");
    assert_eq!(noisy_duplicate.payload["deduplicated"], true);
    assert_eq!(sink.count(), 2);
}

// ---------------------------------------------------------------------------
// Live HTTP sinks
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct NtfyCapture {
    hits: Arc<AtomicUsize>,
    last: Arc<Mutex<Option<CapturedNtfy>>>,
}

#[derive(Clone, Default)]
struct CapturedNtfy {
    authorization: Option<String>,
    secret_handle: Option<String>,
    body: Value,
}

async fn ntfy_handler(
    State(state): State<NtfyCapture>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    state.hits.fetch_add(1, Ordering::SeqCst);
    let captured = CapturedNtfy {
        authorization: header_str(&headers, "authorization"),
        secret_handle: header_str(&headers, "x-totem-secret-handle"),
        body: serde_json::from_slice(&body).expect("ntfy publish body is JSON"),
    };
    *state.last.lock() = Some(captured);
    (StatusCode::OK, Json(json!({ "id": "ntfy-msg-123" })))
}

#[tokio::test]
async fn ntfy_sink_publishes_json_to_the_server_root() {
    let capture = NtfyCapture::default();
    // The real ntfy JSON publish endpoint is `POST /`, not `POST /{topic}`.
    let app = Router::new()
        .route("/", post(ntfy_handler))
        .with_state(capture.clone());
    let base_url = spawn_server(app).await;

    let sink = Arc::new(
        NtfySink::with_direct_token(
            &base_url,
            "totem",
            "token-abc-123",
            app_client(loopback_egress()),
        )
        .expect("ntfy sink builds"),
    );
    assert!(sink.uses_direct_local_secret());

    let config = NotifyAdapterConfig::new(loopback_egress())
        .with_channel("alerts", sink)
        .expect("channel name is valid")
        .with_default_channel("alerts");
    let adapter = build_notify_adapter(config).expect("adapter builds");

    let harness = TestHarness::new();
    harness.mount_app(adapter).await.expect("adapter mounts");

    let response = harness
        .request(
            "/notify/channels/alerts",
            notify_send_request(),
            json!({
                "title": "Disk",
                "body": "Disk full",
                "priority": "high",
                "tags": ["warning", "ops"],
                "click_url": "https://example.invalid/dashboard"
            }),
        )
        .await
        .expect("request handled");

    assert_eq!(response.schema, notify_delivery());
    assert_eq!(response.payload["delivered"], true);
    assert_eq!(response.payload["channel"], "alerts");
    assert_eq!(response.payload["sink"], "ntfy");
    assert_eq!(response.payload["message_id"], "ntfy-msg-123");
    assert_eq!(capture.hits.load(Ordering::SeqCst), 1);

    let captured = capture.last.lock().clone().expect("one delivery captured");
    assert_eq!(
        captured.authorization.as_deref(),
        Some("Bearer token-abc-123")
    );
    assert_eq!(captured.secret_handle, None);
    assert_eq!(captured.body["topic"], "totem");
    assert_eq!(captured.body["message"], "Disk full");
    assert_eq!(captured.body["title"], "Disk");
    assert_eq!(captured.body["priority"], 4);
    assert_eq!(captured.body["tags"], json!(["warning", "ops"]));
    assert_eq!(captured.body["click"], "https://example.invalid/dashboard");

    let fact = harness
        .next_fact_matching(
            "/notify/channels/alerts",
            notify_delivery(),
            REQUEST_TIMEOUT,
        )
        .await
        .expect("delivery fact emitted");
    assert_eq!(fact.payload["delivered"], true);
    assert_eq!(fact.payload["message_id"], "ntfy-msg-123");
}

#[tokio::test]
async fn ntfy_sink_sends_the_opaque_handle_header_for_internet_delivery() {
    let capture = NtfyCapture::default();
    let app = Router::new()
        .route("/", post(ntfy_handler))
        .with_state(capture.clone());
    let base_url = spawn_server(app).await;

    let sink = NtfySink::with_opaque_handle(
        &base_url,
        "totem",
        "secret://notify_ntfy",
        app_client(loopback_egress()),
    )
    .expect("ntfy sink builds");
    assert!(!sink.uses_direct_local_secret());

    sink.send("alerts", &NotifySendRequest::new("via broker"))
        .await
        .expect("delivery succeeds");
    let captured = capture.last.lock().clone().expect("one delivery captured");
    assert_eq!(
        captured.secret_handle.as_deref(),
        Some("secret://notify_ntfy")
    );
    assert_eq!(
        captured.authorization, None,
        "an opaque handle must never be turned into an Authorization header"
    );
    assert_eq!(captured.body["topic"], "totem");
    assert_eq!(captured.body["message"], "via broker");
}

const PUSHOVER_APP_TOKEN: &str = "app-token-SECRET123";
const PUSHOVER_USER_KEY: &str = "user-key-SECRET456";

#[derive(Clone, Default)]
struct PushoverCapture {
    hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn pushover_handler(State(state): State<PushoverCapture>, body: Bytes) -> Response {
    let value: Value = serde_json::from_slice(&body).expect("pushover body is JSON");
    state.requests.lock().push(value.clone());
    let hit = state.hits.fetch_add(1, Ordering::SeqCst);
    if hit == 0 {
        (
            StatusCode::OK,
            Json(json!({ "status": 1, "request": "pushover-req-1" })),
        )
            .into_response()
    } else {
        // Echo the credentials in the error body, as a hostile upstream might.
        let token = value
            .get("token")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let user = value
            .get("user")
            .and_then(Value::as_str)
            .unwrap_or_default();
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("upstream rejected token={token} user={user}"),
        )
            .into_response()
    }
}

#[tokio::test]
async fn pushover_sink_live_http_and_secret_redaction() {
    let capture = PushoverCapture::default();
    let app = Router::new()
        .route("/1/messages.json", post(pushover_handler))
        .with_state(capture.clone());
    let base_url = spawn_server(app).await;

    let sink = Arc::new(
        PushoverSink::with_api_url(
            format!("{base_url}/1/messages.json"),
            PUSHOVER_APP_TOKEN,
            PUSHOVER_USER_KEY,
            Some("phone".to_string()),
            app_client(loopback_egress()),
        )
        .expect("pushover sink builds"),
    );
    assert!(sink.uses_direct_local_secret());

    let config = NotifyAdapterConfig::new(loopback_egress())
        .with_channel("push", sink)
        .expect("channel name is valid")
        .with_default_channel("push");
    let adapter = build_notify_adapter(config).expect("adapter builds");

    let harness = TestHarness::new();
    harness.mount_app(adapter).await.expect("adapter mounts");

    let channel_path = "/notify/channels/push";

    let first = harness
        .request(
            channel_path,
            notify_send_request(),
            json!({
                "title": "Leak check",
                "body": "first",
                "priority": "urgent",
                "click_url": "https://example.invalid/incident"
            }),
        )
        .await
        .expect("request handled");
    assert_eq!(first.payload["delivered"], true);
    assert_eq!(first.payload["message_id"], "pushover-req-1");
    let first_fact = harness
        .next_fact_matching(channel_path, notify_delivery(), REQUEST_TIMEOUT)
        .await
        .expect("delivery fact emitted");
    assert_eq!(first_fact.payload["delivered"], true);

    let sent = capture
        .requests
        .lock()
        .first()
        .cloned()
        .expect("one pushover payload captured");
    assert_eq!(sent["token"], PUSHOVER_APP_TOKEN);
    assert_eq!(sent["user"], PUSHOVER_USER_KEY);
    assert_eq!(sent["message"], "first");
    assert_eq!(sent["title"], "Leak check");
    assert_eq!(sent["priority"], 2);
    assert_eq!(sent["retry"], 60);
    assert_eq!(sent["expire"], 3600);
    assert_eq!(sent["url"], "https://example.invalid/incident");
    assert_eq!(sent["device"], "phone");

    let second = harness
        .request(
            channel_path,
            notify_send_request(),
            json!({ "body": "second", "priority": "low" }),
        )
        .await
        .expect("request handled");
    assert_eq!(second.schema, schemas::adapter_error());
    assert_eq!(second.payload["code"], "delivery_failed");
    let message = second.payload["message"]
        .as_str()
        .expect("error message is a string");
    assert!(!message.contains(PUSHOVER_APP_TOKEN));
    assert!(!message.contains(PUSHOVER_USER_KEY));
    // M13: the truncated upstream body preview is never echoed back to anyone.
    assert_eq!(
        message,
        "handler error (delivery_failed): upstream returned HTTP 500"
    );
    assert!(!message.contains("upstream rejected"));

    let failure_fact = harness
        .next_fact_matching(channel_path, notify_delivery(), REQUEST_TIMEOUT)
        .await
        .expect("failure delivery fact emitted");
    assert_eq!(failure_fact.payload["delivered"], false);
    assert_eq!(failure_fact.payload["status_code"], 500);
    let fact_error = failure_fact.payload["error"]
        .as_str()
        .expect("fact error is a string");
    assert_eq!(fact_error, "upstream returned HTTP 500");
    assert!(!fact_error.contains(PUSHOVER_APP_TOKEN));
    assert!(!fact_error.contains(PUSHOVER_USER_KEY));
    assert_eq!(capture.hits.load(Ordering::SeqCst), 2);
}

const WEBHOOK_SECRET: &str = "totem-webhook-test-secret";

#[derive(Clone, Default)]
struct WebhookCapture {
    hits: Arc<AtomicUsize>,
    verified: Arc<Mutex<Option<bool>>>,
    secret_handle: Arc<Mutex<Option<String>>>,
    body: Arc<Mutex<Vec<u8>>>,
    priority: Arc<Mutex<Option<String>>>,
    channel: Arc<Mutex<Option<String>>>,
}

async fn webhook_handler(
    State(state): State<WebhookCapture>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    state.hits.fetch_add(1, Ordering::SeqCst);
    *state.body.lock() = body.to_vec();
    *state.priority.lock() = header_str(&headers, "x-totem-priority");
    *state.channel.lock() = header_str(&headers, "x-totem-channel");
    *state.secret_handle.lock() = header_str(&headers, "x-totem-secret-handle");

    let timestamp =
        header_str(&headers, "x-totem-timestamp").and_then(|value| value.parse::<i64>().ok());
    let signature = header_str(&headers, "x-totem-signature");
    let verified = match (timestamp, signature.as_deref()) {
        (Some(timestamp), Some(signature)) => {
            verify_webhook_signature(WEBHOOK_SECRET.as_bytes(), timestamp, &body, signature)
        }
        _ => false,
    };
    *state.verified.lock() = Some(verified);

    if verified {
        (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
    } else {
        (StatusCode::UNAUTHORIZED, Json(json!({ "ok": false }))).into_response()
    }
}

#[tokio::test]
async fn signed_webhook_hmac_verification_live_http() {
    let capture = WebhookCapture::default();
    let app = Router::new()
        .route("/hook", post(webhook_handler))
        .with_state(capture.clone());
    let base_url = spawn_server(app).await;

    let sink = Arc::new(
        SignedWebhookSink::new(
            format!("{base_url}/hook"),
            WEBHOOK_SECRET,
            app_client(loopback_egress()),
        )
        .expect("webhook sink builds"),
    );

    let config = NotifyAdapterConfig::new(loopback_egress())
        .with_channel("hooks", sink)
        .expect("channel name is valid")
        .with_default_channel("hooks");
    let adapter = build_notify_adapter(config).expect("adapter builds");

    let harness = TestHarness::new();
    harness.mount_app(adapter).await.expect("adapter mounts");

    let response = harness
        .request(
            "/notify/channels/hooks",
            notify_send_request(),
            json!({
                "body": "signed payload",
                "priority": "high",
                "tags": ["security"]
            }),
        )
        .await
        .expect("request handled");

    assert_eq!(response.schema, notify_delivery());
    assert_eq!(response.payload["delivered"], true);
    assert_eq!(response.payload["sink"], "webhook");
    assert_eq!(capture.hits.load(Ordering::SeqCst), 1);
    assert_eq!(*capture.verified.lock(), Some(true));
    assert_eq!(capture.priority.lock().as_deref(), Some("high"));
    assert_eq!(capture.channel.lock().as_deref(), Some("hooks"));
    assert_eq!(
        capture.secret_handle.lock().clone(),
        None,
        "a DirectLocal signing key must never be turned into an opaque handle header"
    );

    let raw_body = capture.body.lock().clone();
    let parsed: Value = serde_json::from_slice(&raw_body).expect("webhook body is JSON");
    assert_eq!(parsed["schema"], "notify.send.request@1");
    assert_eq!(parsed["channel"], "hooks");
    assert_eq!(parsed["body"], "signed payload");
    assert_eq!(parsed["priority"], "high");
    assert_eq!(parsed["tags"], json!(["security"]));
}

#[tokio::test]
async fn http_status_failure_never_echoes_the_upstream_body() {
    // A hostile upstream that echoes the full request back with an error status.
    async fn noisy_handler(body: Bytes) -> Response {
        (
            StatusCode::BAD_GATEWAY,
            format!("rejected {}", String::from_utf8_lossy(&body)),
        )
            .into_response()
    }

    let app = Router::new().route("/", post(noisy_handler));
    let base_url = spawn_server(app).await;

    let sink = Arc::new(
        NtfySink::with_direct_token(
            &base_url,
            "totem",
            "token-super-secret-42",
            app_client(loopback_egress()),
        )
        .expect("ntfy sink builds"),
    );
    let config = NotifyAdapterConfig::new(loopback_egress())
        .with_channel("default", sink)
        .expect("channel name is valid");
    let adapter = build_notify_adapter(config).expect("adapter builds");

    let harness = TestHarness::new();
    harness.mount_app(adapter).await.expect("adapter mounts");

    let response = harness
        .request(
            "/notify/send",
            notify_send_request(),
            json!({ "body": "hello" }),
        )
        .await
        .expect("request handled");
    assert_eq!(response.schema, schemas::adapter_error());
    let message = response.payload["message"]
        .as_str()
        .expect("error message is a string");
    assert!(
        message.ends_with("upstream returned HTTP 502"),
        "unexpected error message: {message}"
    );
    assert!(
        !message.contains("rejected"),
        "the echoed upstream body must never be re-emitted: {message}"
    );
    assert!(!message.contains("token-super-secret"));
    assert!(!message.chars().any(char::is_control));
}

#[tokio::test]
async fn rate_limiting_urgent_reserve_and_dedup() {
    let sink = Arc::new(MockSink::new(16));
    let rate_limit = RateLimitConfig {
        capacity: 1,
        refill_per_sec: 0.0,
        urgent_reserve: 2,
        dedup_ttl: Duration::from_secs(60),
        ..RateLimitConfig::default()
    };
    let config = NotifyAdapterConfig::new(EgressRule::None)
        .with_channel("default", sink.clone())
        .expect("channel name is valid")
        .with_rate_limit(rate_limit);
    let adapter = build_notify_adapter(config).expect("adapter builds");

    let harness = TestHarness::new();
    harness.mount_app(adapter).await.expect("adapter mounts");

    let first = harness
        .request(
            "/notify/send",
            notify_send_request(),
            json!({ "body": "one", "dedup_key": "dup-1" }),
        )
        .await
        .expect("request handled");
    assert_eq!(first.payload["delivered"], true);

    let duplicate = harness
        .request(
            "/notify/send",
            notify_send_request(),
            json!({ "body": "one", "dedup_key": "dup-1" }),
        )
        .await
        .expect("request handled");
    assert_eq!(duplicate.schema, notify_delivery());
    assert_eq!(duplicate.payload["delivered"], false);
    assert_eq!(duplicate.payload["deduplicated"], true);

    let limited = harness
        .request(
            "/notify/send",
            notify_send_request(),
            json!({ "body": "two" }),
        )
        .await
        .expect("request handled");
    assert_eq!(limited.schema, schemas::adapter_error());
    assert_eq!(limited.payload["code"], "rate_limited");

    for body in ["urgent-one", "urgent-two"] {
        let urgent = harness
            .request(
                "/notify/send",
                notify_send_request(),
                json!({ "body": body, "priority": "urgent" }),
            )
            .await
            .expect("request handled");
        assert_eq!(
            urgent.payload["delivered"], true,
            "urgent reserve must allow {body}"
        );
    }

    let urgent_limited = harness
        .request(
            "/notify/send",
            notify_send_request(),
            json!({ "body": "urgent-three", "priority": "urgent" }),
        )
        .await
        .expect("request handled");
    assert_eq!(urgent_limited.schema, schemas::adapter_error());
    assert_eq!(urgent_limited.payload["code"], "rate_limited");

    assert_eq!(sink.count(), 3);
}

#[derive(Clone, Default)]
struct CanaryCapture {
    hits: Arc<AtomicUsize>,
}

async fn canary_handler(State(state): State<CanaryCapture>) -> StatusCode {
    state.hits.fetch_add(1, Ordering::SeqCst);
    StatusCode::OK
}

#[derive(Clone)]
struct RedirectTarget {
    canary_url: String,
}

async fn redirect_handler(State(state): State<RedirectTarget>) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    response.headers_mut().insert(
        axum::http::header::LOCATION,
        HeaderValue::from_str(&state.canary_url).expect("valid Location header"),
    );
    response
}

#[tokio::test]
async fn ssrf_cloud_metadata_private_ip_and_no_redirect_blocked() {
    // 1. A 302 redirect is NOT followed, so the canary endpoint is never reached.
    let canary = CanaryCapture::default();
    let canary_app = Router::new()
        .route("/canary", post(canary_handler))
        .with_state(canary.clone());
    let canary_base = spawn_server(canary_app).await;

    let redirect_app =
        Router::new()
            .route("/", post(redirect_handler))
            .with_state(RedirectTarget {
                canary_url: format!("{canary_base}/canary"),
            });
    let redirect_base = spawn_server(redirect_app).await;

    let redirect_sink = NtfySink::new(&redirect_base, "totem", None, app_client(loopback_egress()))
        .expect("ntfy sink builds");
    let redirect_result = redirect_sink
        .send("redirect", &NotifySendRequest::new("hello"))
        .await;
    match redirect_result {
        Err(SdkError::HttpStatus { status, .. }) => assert_eq!(status, 302),
        other => panic!("expected an unfollowed 302, got {other:?}"),
    }
    assert_eq!(
        canary.hits.load(Ordering::SeqCst),
        0,
        "redirect target must never be contacted"
    );

    // 2. Cloud metadata endpoints are blocked before any connection is attempted.
    let metadata_sink = NtfySink::new(
        "http://169.254.169.254",
        "metadata",
        None,
        app_client(host_pattern_egress()),
    )
    .expect("ntfy sink builds");
    let metadata_result = metadata_sink
        .send("metadata", &NotifySendRequest::new("hello"))
        .await;
    assert!(
        matches!(metadata_result, Err(SdkError::EgressDenied(_))),
        "cloud metadata must be denied, got {metadata_result:?}"
    );

    // 3. HostPattern egress still refuses private/loopback IPs.
    let loopback_sink = NtfySink::new(
        "http://127.0.0.1:1",
        "totem",
        None,
        app_client(host_pattern_egress()),
    )
    .expect("ntfy sink builds");
    let loopback_result = loopback_sink
        .send("loopback", &NotifySendRequest::new("hello"))
        .await;
    assert!(
        matches!(loopback_result, Err(SdkError::EgressDenied(_))),
        "loopback must be denied under HostPattern, got {loopback_result:?}"
    );
}

#[tokio::test]
async fn rejects_header_injection_and_invalid_click_url() {
    let sink = Arc::new(MockSink::new(8));
    let config = NotifyAdapterConfig::new(EgressRule::None)
        .with_channel("default", sink.clone())
        .expect("channel name is valid");
    let adapter = build_notify_adapter(config).expect("adapter builds");

    let harness = TestHarness::new();
    harness.mount_app(adapter).await.expect("adapter mounts");

    for title in [
        "Report\r\nX-Injected: yes",
        // L14: every ASCII control character is rejected, not just CR/LF/NUL.
        "Report\u{7}X-Injected: yes",
    ] {
        let injected_title = harness
            .request(
                "/notify/send",
                notify_send_request(),
                json!({ "title": title, "body": "hello" }),
            )
            .await
            .expect("request handled");
        assert_eq!(injected_title.schema, schemas::adapter_error());
        assert_eq!(injected_title.payload["code"], "invalid_notification");
        let title_message = injected_title.payload["message"]
            .as_str()
            .expect("error message is a string");
        assert!(!title_message.contains('\r'));
        assert!(!title_message.contains('\n'));
    }

    let script_url = harness
        .request(
            "/notify/send",
            notify_send_request(),
            json!({
                "body": "hello",
                "click_url": "javascript:alert(1)"
            }),
        )
        .await
        .expect("request handled");
    assert_eq!(script_url.schema, schemas::adapter_error());
    assert_eq!(script_url.payload["code"], "invalid_notification");

    let control_click = harness
        .request(
            "/notify/send",
            notify_send_request(),
            json!({
                "body": "hello",
                "click_url": "https://example.invalid/path\u{1}"
            }),
        )
        .await
        .expect("request handled");
    assert_eq!(control_click.schema, schemas::adapter_error());
    assert_eq!(control_click.payload["code"], "invalid_notification");

    assert_eq!(sink.count(), 0, "invalid Requests must never be delivered");
}
