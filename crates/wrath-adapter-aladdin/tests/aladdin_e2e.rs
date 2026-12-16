#![cfg(feature = "host")]

//! End-to-end proof that the pure Aladdin codec is run entirely by the host runtime.
//!
//! The codec in `src/codec.rs` never sees a token, a socket or a clock. This file runs that
//! same codec against a real local cloud that demands `Authorization: Bearer <token>`, with a
//! real vault holding the token, a real clock tick driving the poll and a real core bus
//! deciding who may command a door.
//!
//! What it proves, in order:
//!
//! 1. a clock tick triggers a poll, the vault injects the bearer token, and the closed door
//!    becomes a tainted `cover@1` Fact;
//! 2. a second, identical tick polls again but the change-only diff suppresses the duplicate;
//! 3. a tainted LLM request is denied by the core before any request reaches the cloud;
//! 4. an unpinned operator `Allow` on the critical schema is downgraded to `Ask`, approval
//!    opens the door and returns a correlated `cover@1` response;
//! 5. a second approval closes it;
//! 6. a denied `Ask` never touches the cloud.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use wrath_adapter_aladdin::{
    build_aladdin_adapter, build_aladdin_interpreter, AladdinConfig, CloudDoorCommandRequest,
    CloudDoorListResponse, CloudDoorStatus, COVER_SCHEMA_TAG, DEFAULT_CLOUD_HOST_PATTERN,
};
use wrath_adapter_sdk::wrath_core::{
    Adapter, BusAction, CoreError, EgressRule, Event, EventKind, Grant, GrantConstraints,
    GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, SafetyClass,
    SandboxCapability, SchemaPattern, SecretMode, SubscriberClass,
};
use wrath_adapter_sdk::{schemas, AuthInjection, HostBindings, SchemaTag, TestHarness, ThingKey};
use wrath_adapter_vault::{
    EgressBroker, InMemoryVault, SecretEntry, SecretKind, SecretValue, VaultStore,
};

/// The bearer token the mock cloud demands. It lives only in the host vault and in this test;
/// the codec never sees it.
const ALADDIN_TOKEN: &str = "aladdin-test-bearer-token-999";
/// The opaque handle the adapter is configured with.
const SECRET_HANDLE: &str = "secret://aladdin_oauth";
/// The one door every test uses.
const DOOR_PATH: &str = "/aladdin/doors/bay-1";

// ---------------------------------------------------------------------------------------------
// A real local cloud that only answers to a bearer token.
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct MockCloud {
    doors: Arc<Mutex<HashMap<String, String>>>,
    poll_hits: Arc<AtomicUsize>,
    command_hits: Arc<AtomicUsize>,
    last_authorization: Arc<Mutex<Option<String>>>,
}

impl MockCloud {
    fn new(initial_state: &str) -> Self {
        let mut doors = HashMap::new();
        doors.insert("bay-1".to_string(), initial_state.to_string());
        Self {
            doors: Arc::new(Mutex::new(doors)),
            poll_hits: Arc::new(AtomicUsize::new(0)),
            command_hits: Arc::new(AtomicUsize::new(0)),
            last_authorization: Arc::new(Mutex::new(None)),
        }
    }

    fn poll_hits(&self) -> usize {
        self.poll_hits.load(Ordering::SeqCst)
    }

    fn command_hits(&self) -> usize {
        self.command_hits.load(Ordering::SeqCst)
    }

    fn last_authorization(&self) -> Option<String> {
        self.last_authorization.lock().unwrap().clone()
    }

    async fn wait_for_polls(&self, expected: usize, timeout: Duration) {
        let started = tokio::time::Instant::now();
        while self.poll_hits() < expected {
            assert!(
                started.elapsed() < timeout,
                "timed out waiting for {expected} poll hits, saw {}",
                self.poll_hits()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn record_authorization(state: &MockCloud, headers: &HeaderMap) {
    let seen = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    *state.last_authorization.lock().unwrap() = seen;
}

fn authorized(headers: &HeaderMap) -> bool {
    let expected = format!("Bearer {ALADDIN_TOKEN}");
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(expected.as_str())
}

async fn list_doors(
    State(state): State<MockCloud>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    record_authorization(&state, &headers);
    if !authorized(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    state.poll_hits.fetch_add(1, Ordering::SeqCst);

    let doors: Vec<Value> = state
        .doors
        .lock()
        .unwrap()
        .iter()
        .map(|(id, door_state)| json!({ "id": id, "state": door_state }))
        .collect();
    Ok(Json(json!({ "doors": doors })))
}

async fn door_command(
    State(state): State<MockCloud>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(command): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    record_authorization(&state, &headers);
    if !authorized(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    state.command_hits.fetch_add(1, Ordering::SeqCst);

    let action = command
        .get("action")
        .and_then(Value::as_str)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let next = match action {
        "open" => "open",
        "close" => "closed",
        "stop" => "stopped",
        _ => return Err(StatusCode::BAD_REQUEST),
    };

    let mut doors = state.doors.lock().unwrap();
    if !doors.contains_key(&id) {
        return Err(StatusCode::NOT_FOUND);
    }
    doors.insert(id.clone(), next.to_string());
    drop(doors);

    Ok(Json(json!({ "id": id, "state": next })))
}

async fn spawn_mock_cloud(initial_state: &str) -> (String, MockCloud) {
    let state = MockCloud::new(initial_state);
    let app = Router::new()
        .route("/v1/doors", get(list_doors))
        .route("/v1/doors/{id}/command", post(door_command))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock cloud should bind an ephemeral loopback port");
    let addr = listener
        .local_addr()
        .expect("mock cloud should have a local address");
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("mock cloud should serve");
    });

    (format!("http://{addr}"), state)
}

// ---------------------------------------------------------------------------------------------
// 1. Configuration: no raw tokens, an opaque handle, a critical schema.
// ---------------------------------------------------------------------------------------------

#[test]
fn rejects_raw_tokens_and_declares_opaque_secret_and_critical_cover_schema() {
    let egress = EgressRule::HostPattern {
        hosts: vec![DEFAULT_CLOUD_HOST_PATTERN.to_string()],
    };

    let raw = AladdinConfig::new(
        "https://api.aladdinconnect.example.com",
        "raw-bearer-token-leaked",
        egress.clone(),
    );
    assert!(
        raw.is_err(),
        "a raw token must never be accepted as a handle"
    );

    let bare_name = AladdinConfig::new(
        "https://api.aladdinconnect.example.com",
        "aladdin_oauth",
        egress.clone(),
    );
    assert!(
        bare_name.is_err(),
        "the handle must be a secret:// reference"
    );

    let bad_url = AladdinConfig::new(
        "ftp://api.aladdinconnect.example.com",
        SECRET_HANDLE,
        egress.clone(),
    );
    assert!(bad_url.is_err(), "a non-http origin must be rejected");

    let config = AladdinConfig::new(
        "https://api.aladdinconnect.example.com",
        SECRET_HANDLE,
        egress,
    )
    .expect("a secret:// handle is accepted")
    .with_initial_doors(["bay-1"])
    .expect("a safe door id is accepted");

    let adapter = build_aladdin_adapter(config).expect("interpreter builds without I/O");
    let manifest = adapter.manifest();

    assert_eq!(manifest.principal.as_str(), "/adapters/aladdin");
    assert_eq!(manifest.owned_prefix.as_str(), "/aladdin");
    assert!(
        manifest
            .sandbox
            .contains(&SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: SECRET_HANDLE.to_string(),
            })),
        "the manifest must declare the opaque handle, never the credential"
    );
    assert!(
        manifest
            .schemas_emitted
            .iter()
            .any(|name| name.as_str() == COVER_SCHEMA_TAG),
        "the codec's schema must be advertised"
    );
    assert_eq!(
        manifest.schemas_accepted.first().map(|name| name.as_str()),
        Some(COVER_SCHEMA_TAG)
    );
    assert_eq!(schemas::cover_schema().safety, SafetyClass::Critical);
}

// ---------------------------------------------------------------------------------------------
// 2. Live: vault auth, clock poll, diffing, taint denial, critical Ask, commands.
// ---------------------------------------------------------------------------------------------

struct Fixture {
    harness: TestHarness,
    operator: PrincipalId,
    llm_agent: PrincipalId,
    cloud: MockCloud,
}

async fn boot_fixture() -> Fixture {
    let (base_url, cloud) = spawn_mock_cloud("closed").await;

    // The bus must exist before the interpreter's manifest is stamped: a manifest assembled
    // before `/system/bus` is mounted would treat the critical schema registration as a new
    // mount and downgrade it to Ask.
    let harness = TestHarness::new();

    let store = Arc::new(VaultStore::with_backend(Box::new(InMemoryVault::new())));
    let broker = Arc::new(EgressBroker::new(Arc::clone(&store)));

    let bindings = HostBindings::new(
        "aladdin",
        "/aladdin",
        base_url,
        EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string()],
        },
    )
    .expect("valid host bindings")
    .with_auth(AuthInjection::BearerSecret {
        secret_handle: SECRET_HANDLE.to_string(),
    })
    .with_initial_thing(
        ThingKey::new("doors/bay-1").expect("valid initial key"),
        vec![SchemaTag::new(COVER_SCHEMA_TAG).expect("valid initial tag")],
    )
    // Every poll in this test is driven by an explicit clock tick.
    .with_poll_on_start(false);

    let interpreter =
        Arc::new(build_aladdin_interpreter(bindings, broker).expect("interpreter should build"));
    let adapter_principal = interpreter.manifest().principal.clone();

    // The credential is sealed against the interpreter's own principal and the destination
    // host, never against a guessed name.
    store
        .put(SecretEntry::new(
            adapter_principal.clone(),
            "aladdin_oauth",
            vec!["127.0.0.1".to_string()],
            SecretKind::CloudToken,
            SecretValue::from_utf8(ALADDIN_TOKEN),
            None,
        ))
        .expect("the cloud token should be sealed in the vault");

    // Registered BEFORE the door is mounted, so the critical schema downgrades the operator's
    // path-glob Allow to Ask.
    let operator = harness
        .register_principal(
            "/principals/operator",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .expect("operator should register");
    harness
        .allow(
            &operator,
            BusAction::Request,
            "/aladdin/**",
            SchemaPattern::Exact(schemas::cover()),
        )
        .expect("operator request grant");
    harness
        .allow(
            &operator,
            BusAction::Receive,
            "/aladdin/**",
            SchemaPattern::Exact(wrath_adapter_sdk::adapter_error_name()),
        )
        .expect("operator error receive grant");

    let llm_agent = harness
        .register_principal(
            "/agents/assistant",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .expect("llm agent should register");
    harness
        .grant(
            Grant::new(
                llm_agent.clone(),
                BusAction::Request,
                GrantTarget::PathGlob(PathGlob::new("/aladdin/**").expect("valid glob")),
                SchemaPattern::Exact(schemas::cover()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_constraints(GrantConstraints {
                deny_tainted_llm: true,
                ..GrantConstraints::default()
            }),
        )
        .expect("llm request grant");

    harness
        .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
        .await
        .expect("interpreter should mount");
    interpreter
        .wait_ready()
        .await
        .expect("interpreter should become ready");

    let root = PrincipalId::root();
    for (principal, action) in [
        (&adapter_principal, BusAction::Emit),
        (&adapter_principal, BusAction::Receive),
        (&operator, BusAction::Receive),
        (&root, BusAction::Receive),
    ] {
        harness
            .pin_path(
                principal,
                action,
                DOOR_PATH,
                SchemaPattern::Exact(schemas::cover()),
            )
            .expect("pinned door grant");
    }

    Fixture {
        harness,
        operator,
        llm_agent,
        cloud,
    }
}

#[tokio::test]
async fn a_dynamically_discovered_door_emits_and_accepts_a_root_command_once_pinned() {
    let fixture = boot_fixture().await;
    let harness = &fixture.harness;
    let adapter_principal =
        PrincipalId::new("/adapters/aladdin").expect("static principal is valid");
    let root = PrincipalId::root();

    // A door the adapter was never configured with appears in the cloud's door list.
    fixture
        .cloud
        .doors
        .lock()
        .unwrap()
        .insert("bay-2".to_string(), "closed".to_string());

    harness
        .emit_clock_tick("/adapters/clock/aladdin-poll", "aladdin-poll", 1)
        .expect("clock tick 1");
    fixture
        .cloud
        .wait_for_polls(1, Duration::from_secs(5))
        .await;

    // Wait briefly for the adapter to mount the newly discovered Thing.
    let bay2_path =
        wrath_adapter_sdk::wrath_core::Path::new("/aladdin/doors/bay-2").expect("valid path");
    for _ in 0..50 {
        if harness.bus().paths().resolve(&bay2_path).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        harness.bus().paths().resolve(&bay2_path).is_some(),
        "newly discovered bay-2 door should be mounted on the path tree"
    );

    // Explicitly pin the newly discovered Critical door (SafetyClass::Critical requires
    // ThingId pinning before Emit/Request/Receive bypass Ask).
    for (principal, action) in [
        (&adapter_principal, BusAction::Emit),
        (&adapter_principal, BusAction::Receive),
        (&root, BusAction::Request),
        (&root, BusAction::Receive),
    ] {
        harness
            .pin_path(
                principal,
                action,
                "/aladdin/doors/bay-2",
                SchemaPattern::Exact(schemas::cover()),
            )
            .expect("pinned bay-2 grant");
    }

    // Trigger an observation change so the now-pinned door emits a cover fact.
    fixture
        .cloud
        .doors
        .lock()
        .unwrap()
        .insert("bay-2".to_string(), "open".to_string());
    harness
        .emit_clock_tick("/adapters/clock/aladdin-poll", "aladdin-poll", 2)
        .expect("clock tick 2");

    // The integration owns the door, so it already reported the closed state it found when it
    // mounted it; the change it observes next is the open one.
    let fact = loop {
        let fact = harness
            .next_fact_matching(
                "/aladdin/doors/bay-2",
                schemas::cover(),
                Duration::from_secs(5),
            )
            .await
            .expect("pinned critical door must emit a cover fact");
        if fact.payload["state"] == "open" {
            break fact;
        }
    };
    assert_eq!(fact.payload["state"], "open");
    assert_eq!(fact.payload["position"], 1.0);

    // Root can now command the pinned door.
    let response = harness
        .request(
            "/aladdin/doors/bay-2",
            schemas::cover(),
            json!({ "action": "close" }),
        )
        .await
        .expect("root request on the pinned door");
    assert_eq!(response.payload["state"], "closed");
    assert_eq!(response.payload["position"], 0.0);
    assert_eq!(fixture.cloud.command_hits(), 1);
}

#[tokio::test]
async fn vault_bearer_auth_poll_diff_tainted_llm_and_critical_ask_e2e() {
    let fixture = boot_fixture().await;
    let harness = &fixture.harness;

    // (a) First tick: poll -> vault injects the bearer token -> closed becomes a Fact.
    harness
        .emit_clock_tick("/adapters/clock/aladdin-poll", "aladdin-poll", 1)
        .expect("clock tick 1");
    let first = harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
        .await
        .expect("the first poll should emit a cover fact");
    assert_eq!(first.payload["state"], "closed");
    assert_eq!(first.payload["position"], 0.0);
    assert!(
        first.provenance().tainted_by_external,
        "cloud-derived facts must stay tainted"
    );
    assert_eq!(fixture.cloud.poll_hits(), 1);
    assert_eq!(
        fixture.cloud.last_authorization().as_deref(),
        Some("Bearer aladdin-test-bearer-token-999"),
        "the host must send the vault-resolved token, not a header handle"
    );

    // (b) Second identical tick: the poll happens, the diff suppresses the duplicate Fact.
    harness.drain_events();
    harness
        .emit_clock_tick("/adapters/clock/aladdin-poll", "aladdin-poll", 2)
        .expect("clock tick 2");
    fixture
        .cloud
        .wait_for_polls(2, Duration::from_secs(5))
        .await;
    assert_eq!(fixture.cloud.poll_hits(), 2);
    assert!(
        harness
            .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_millis(400))
            .await
            .is_err(),
        "an unchanged poll must not emit a duplicate cover@1 fact"
    );

    // (c) A tainted LLM request is denied inside the core, before any encoding.
    let door_path = Path::new(DOOR_PATH).expect("valid door path");
    let thing_id = harness
        .bus()
        .paths()
        .resolve(&door_path)
        .expect("the door should be mounted");
    let mut tainted = Event::request(
        thing_id,
        door_path,
        schemas::cover(),
        json!({ "action": "open" }),
        2_000,
        fixture.llm_agent.clone(),
        Origin::LlmDerived,
    );
    tainted.inherit_taint(&wrath_adapter_sdk::wrath_core::Provenance::from_origin(Origin::ExternalUntrusted));

    let tainted_result = harness.bus().request(tainted).await;
    let denied = match &tainted_result {
        Err(CoreError::Denied(_)) => true,
        Ok(event) => matches!(event.kind, EventKind::Rejection { .. }),
        Err(_) => false,
    };
    assert!(
        denied,
        "a tainted LLM request must be denied, got {tainted_result:?}"
    );
    assert_eq!(
        fixture.cloud.command_hits(),
        0,
        "a denied request must never reach the cloud"
    );

    // (d) The operator's unpinned Allow is downgraded to Ask on the critical schema.
    let pending = harness
        .assert_ask_required(
            &fixture.operator,
            DOOR_PATH,
            schemas::cover(),
            json!({ "action": "open" }),
        )
        .await;
    assert_eq!(
        fixture.cloud.command_hits(),
        0,
        "nothing may execute while the Ask is suspended"
    );

    let opened = pending.approve().await.expect("approved request response");
    assert!(matches!(opened.kind, EventKind::Response { .. }));
    assert_eq!(opened.schema, schemas::cover());
    assert!(
        opened.provenance().tainted_by_external,
        "an external command response must preserve external taint"
    );
    assert_eq!(opened.payload["state"], "open");
    assert_eq!(opened.payload["position"], 1.0);
    assert_eq!(fixture.cloud.command_hits(), 1);
    assert_eq!(
        fixture.cloud.last_authorization().as_deref(),
        Some("Bearer aladdin-test-bearer-token-999")
    );

    // (e) A second approved Ask closes the door.
    let closing = harness
        .assert_ask_required(
            &fixture.operator,
            DOOR_PATH,
            schemas::cover(),
            json!({ "action": "close" }),
        )
        .await;
    let closed = closing.approve().await.expect("approved close response");
    assert_eq!(closed.schema, schemas::cover());
    assert_eq!(closed.payload["state"], "closed");
    assert_eq!(closed.payload["position"], 0.0);
    assert_eq!(fixture.cloud.command_hits(), 2);

    // (f) A denied Ask never reaches the cloud.
    let denied_pending = harness
        .assert_ask_required(
            &fixture.operator,
            DOOR_PATH,
            schemas::cover(),
            json!({ "action": "open" }),
        )
        .await;
    let rejection = denied_pending
        .deny("operator declined")
        .await
        .expect("denied request");
    assert!(matches!(rejection.kind, EventKind::Rejection { .. }));
    assert_eq!(
        fixture.cloud.command_hits(),
        2,
        "a denied Ask must never reach the cloud"
    );
}

// ---------------------------------------------------------------------------------------------
// 3. The mock cloud is a real HTTP server, so the wire shape is the production one.
// ---------------------------------------------------------------------------------------------

#[test]
fn wire_types_round_trip_through_json() {
    let list: CloudDoorListResponse = serde_json::from_value(json!({
        "doors": [{ "id": "bay-1", "name": "Main", "state": "closed" }]
    }))
    .expect("list decodes");
    assert_eq!(list.doors.len(), 1);
    assert_eq!(list.doors[0].name.as_deref(), Some("Main"));

    let status: CloudDoorStatus =
        serde_json::from_value(json!({ "id": "bay-1", "state": "open" })).expect("status decodes");
    assert_eq!(status.name, None);

    let command = CloudDoorCommandRequest {
        action: "open".to_string(),
    };
    assert_eq!(
        serde_json::to_value(&command).expect("command encodes"),
        json!({ "action": "open" })
    );
}
