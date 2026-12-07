#![cfg(feature = "host")]

//! End-to-end proof of the Aladdin Connect mobile API Gateway surface: integer door status, a
//! numeric fault code, two credentials, and end-state confirmation before a command is answered.
//!
//! Everything runs against a local HTTP server on an ephemeral loopback port. Nothing here
//! touches a real host, account or token; the bearer token and the API key are test values sealed
//! in a real vault.
//!
//! What it proves:
//!
//! 1. `GET /devices` decodes the vendor's integer `door_status` onto `cover@1` state and
//!    position, keeps `unknown` position-free, names a non-zero `fault` code as a device fault
//!    (never as an obstruction), and reports an obstruction only on an explicit signal;
//! 2. a command is never answered from the acceptance reply: `POST /devices/<id>/door/<n>/command`
//!    with `{"command_key":"CloseDoor"}` is only answered once the device reports `door_status 4`;
//! 3. an obstruction observed while confirming aborts the command with an explicit error and
//!    emits the obstruction fact, and a fault code aborts it as `device_fault` instead;
//! 4. a device that never reaches the requested end state fails with `confirmation_timeout`
//!    instead of reporting a closed door;
//! 5. the host injects both credentials — `Authorization: Bearer …` and `x-api-key` — from two
//!    separately sealed opaque handles, and the codec never sees either value.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use totem_adapter_aladdin::codec::{
    AladdinApiMode, AladdinCodec, COVER_SCHEMA_TAG, GENIE_MOBILE_DEVICES_PATH,
};
use totem_adapter_aladdin::host::{build_aladdin_adapter_with_broker, AladdinConfig};
use totem_adapter_sdk::totem_core::{
    Adapter, BusAction, EgressRule, PrincipalId, PrincipalKind, SandboxCapability, SchemaPattern,
    SecretMode, SubscriberClass,
};
use totem_adapter_sdk::{schemas, PollAdapter, TestHarness};
use totem_adapter_vault::{
    EgressBroker, InMemoryVault, SecretEntry, SecretKind, SecretValue, VaultStore,
};

/// Bearer token the mock gateway demands. It lives only in the vault and in this test.
const BEARER_TOKEN: &str = "mobile-test-bearer-token-1";
/// Bare vault secret name behind the bearer handle.
const SECRET_NAME: &str = "aladdin_mobile_token";
/// Opaque bearer handle the adapter is configured with.
const SECRET_HANDLE: &str = "secret://aladdin_mobile_token";
/// Bare vault secret name behind the API-key handle.
const API_KEY_NAME: &str = "aladdin_mobile_api_key";
/// Opaque API-key handle the adapter is configured with.
const API_KEY_HANDLE: &str = "secret://aladdin_mobile_api_key";
/// The API key the mock gateway demands in `x-api-key`.
const API_KEY_VALUE: &str = "mobile-test-api-key";
/// The device every test uses.
const DEVICE_ID: &str = "dev-1";
/// The door on that device.
const DOOR_NUMBER: u32 = 1;
/// Key segment addressing it: `<device id>-<door number>`.
const DOOR_ID: &str = "dev-1-1";
/// Bus path of that door.
const DOOR_PATH: &str = "/aladdin/doors/dev-1-1";
/// Clock path every tick is emitted on.
const CLOCK_PATH: &str = "/adapters/clock/aladdin-mobile";
/// Path the mock gateway serves the device list on.
const DEVICES_PATH: &str = "/devices";
/// Path the mock gateway serves a door command on.
const COMMAND_PATH: &str = "/devices/dev-1/door/1/command";
/// How long the host waits between two status reads in these tests.
const CONFIRM_INTERVAL: Duration = Duration::from_millis(200);
/// How long a command may wait for its end state in these tests.
const CONFIRM_TIMEOUT: Duration = Duration::from_millis(2_000);
/// Bus deadline the confirmation tests submit their requests with.
const REQUEST_DEADLINE_MS: u64 = 20_000;

/// One `(door_status, fault, obstruction)` observation the vendor reports.
type Observation = (i64, i64, bool);

/// One simulated door: what the device list reports, and what the next reads report.
#[derive(Clone)]
struct DoorSim {
    door_status: i64,
    fault: i64,
    obstruction: bool,
    battery_level: Option<u8>,
    link_status: Option<String>,
    queue: VecDeque<Observation>,
    hold: Option<Observation>,
    close_script: Option<Vec<Observation>>,
    open_script: Option<Vec<Observation>>,
}

impl DoorSim {
    fn new(door_status: i64, fault: i64) -> Self {
        Self {
            door_status,
            fault,
            obstruction: false,
            battery_level: Some(88),
            link_status: Some("connected".to_string()),
            queue: VecDeque::new(),
            hold: None,
            close_script: None,
            open_script: None,
        }
    }

    fn next_observation(&mut self) -> Observation {
        if let Some(held) = self.hold {
            self.door_status = held.0;
            self.fault = held.1;
            self.obstruction = held.2;
            return held;
        }
        if let Some(next) = self.queue.pop_front() {
            self.door_status = next.0;
            self.fault = next.1;
            self.obstruction = next.2;
            return next;
        }
        (self.door_status, self.fault, self.obstruction)
    }

    fn accept_command(&mut self, scripted: Option<Vec<Observation>>, default: &[Observation]) {
        if let Some(words) = scripted {
            self.hold = None;
            self.queue = words.into();
        } else if self.hold.is_none() {
            self.queue = default.iter().copied().collect();
        }
    }

    fn as_json(&self, door_number: u32) -> Value {
        json!({
            "door_number": door_number,
            "door_status": self.door_status,
            "fault": self.fault,
            "obstruction": self.obstruction,
            "name": "Main",
            "link_status": self.link_status,
            "battery_level": self.battery_level,
        })
    }
}

#[derive(Clone)]
struct MockGateway {
    door: Arc<Mutex<DoorSim>>,
    poll_hits: Arc<AtomicUsize>,
    command_hits: Arc<AtomicUsize>,
    last_authorization: Arc<Mutex<Option<String>>>,
    last_api_key: Arc<Mutex<Option<String>>>,
    last_command_body: Arc<Mutex<Option<String>>>,
    requested_paths: Arc<Mutex<Vec<String>>>,
}

impl MockGateway {
    fn new(door_status: i64, fault: i64) -> Self {
        Self {
            door: Arc::new(Mutex::new(DoorSim::new(door_status, fault))),
            poll_hits: Arc::new(AtomicUsize::new(0)),
            command_hits: Arc::new(AtomicUsize::new(0)),
            last_authorization: Arc::new(Mutex::new(None)),
            last_api_key: Arc::new(Mutex::new(None)),
            last_command_body: Arc::new(Mutex::new(None)),
            requested_paths: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn with<F: FnOnce(&mut DoorSim)>(&self, edit: F) {
        let mut door = self
            .door
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        edit(&mut door);
    }

    /// Sets what the device list reports, clearing any scripted motion.
    fn set(&self, door_status: i64, fault: i64) {
        self.with(|door| {
            door.door_status = door_status;
            door.fault = fault;
            door.obstruction = false;
            door.queue.clear();
            door.hold = None;
        });
    }

    /// Scripts the observations a close command makes the door report, in order.
    fn script_close(&self, observations: &[Observation]) {
        self.with(|door| {
            door.close_script = Some(observations.to_vec());
        });
    }

    /// Makes every read report this observation, whatever command is accepted.
    fn hold(&self, observation: Observation) {
        self.with(|door| {
            door.queue.clear();
            door.hold = Some(observation);
        });
    }

    fn command_hits(&self) -> usize {
        self.command_hits.load(Ordering::SeqCst)
    }

    fn last_authorization(&self) -> Option<String> {
        self.last_authorization
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn last_api_key(&self) -> Option<String> {
        self.last_api_key
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn last_command_body(&self) -> Option<String> {
        self.last_command_body
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn requested_paths(&self) -> Vec<String> {
        self.requested_paths
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn record(&self, path: &str, headers: &HeaderMap) {
        self.requested_paths
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(path.to_string());
        *self
            .last_authorization
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        *self
            .last_api_key
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = headers
            .get("x-api-key")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
    }
}

fn authorized(headers: &HeaderMap) -> bool {
    let expected = format!("Bearer {BEARER_TOKEN}");
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(expected.as_str())
        && headers.get("x-api-key").and_then(|value| value.to_str().ok())
            == Some(API_KEY_VALUE)
}

async fn list_devices(
    State(state): State<MockGateway>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    state.record(uri.path(), &headers);
    if !authorized(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    state.poll_hits.fetch_add(1, Ordering::SeqCst);

    let mut door = state
        .door
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    door.next_observation();
    Ok(Json(json!({
        "devices": [{
            "device_id": DEVICE_ID,
            "name": "Main",
            "doors": [door.as_json(DOOR_NUMBER)],
        }]
    })))
}

async fn door_command(
    State(state): State<MockGateway>,
    AxumPath((device_id, door_number)): AxumPath<(String, u32)>,
    uri: Uri,
    headers: HeaderMap,
    body: String,
) -> Result<Json<Value>, StatusCode> {
    state.record(uri.path(), &headers);
    if !authorized(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if device_id != DEVICE_ID || door_number != DOOR_NUMBER {
        return Err(StatusCode::NOT_FOUND);
    }
    state.command_hits.fetch_add(1, Ordering::SeqCst);
    *state
        .last_command_body
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(body.clone());

    let parsed: Value = serde_json::from_str(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let command_key = parsed
        .get("command_key")
        .and_then(Value::as_str)
        .ok_or(StatusCode::BAD_REQUEST)?;

    let mut door = state
        .door
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match command_key {
        "OpenDoor" => {
            let scripted = door.open_script.clone();
            door.accept_command(scripted, &[(2, 0, false), (1, 0, false)]);
        }
        "CloseDoor" => {
            let scripted = door.close_script.clone();
            door.accept_command(scripted, &[(5, 0, false), (4, 0, false)]);
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    }

    Ok(Json(json!({ "accepted": true })))
}

async fn record_unexpected(State(state): State<MockGateway>, uri: Uri) -> StatusCode {
    state
        .requested_paths
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(uri.path().to_string());
    StatusCode::NOT_FOUND
}

async fn spawn_mock_gateway(door_status: i64, fault: i64) -> (String, MockGateway) {
    let state = MockGateway::new(door_status, fault);
    let app = Router::new()
        .route(DEVICES_PATH, get(list_devices))
        .route(
            "/devices/{device_id}/door/{door_number}/command",
            post(door_command),
        )
        .fallback(record_unexpected)
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock gateway should bind an ephemeral loopback port");
    let addr = listener
        .local_addr()
        .expect("mock gateway should have a local address");
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("mock gateway should serve");
    });

    (format!("http://{addr}"), state)
}

struct Fixture {
    harness: TestHarness,
    operator: PrincipalId,
    gateway: MockGateway,
}

async fn boot(door_status: i64, fault: i64) -> Fixture {
    let (base_url, gateway) = spawn_mock_gateway(door_status, fault).await;
    let harness = TestHarness::new();

    let store = Arc::new(VaultStore::with_backend(Box::new(InMemoryVault::new())));
    let broker = Arc::new(EgressBroker::new(Arc::clone(&store)));

    let config = AladdinConfig::new(
        base_url,
        SECRET_HANDLE,
        EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string()],
        },
    )
    .expect("a secret:// handle and a loopback origin are accepted")
    .with_api_key_secret_handle(API_KEY_HANDLE)
    .expect("an opaque API-key handle is accepted")
    .with_initial_doors([DOOR_ID])
    .expect("a safe door id is accepted")
    .with_api_mode(AladdinApiMode::GenieMobile)
    .with_confirm_poll_interval(CONFIRM_INTERVAL)
    .with_confirm_timeout(CONFIRM_TIMEOUT);

    let interpreter = Arc::new(
        build_aladdin_adapter_with_broker(config, Arc::clone(&broker))
            .expect("interpreter should build from the configuration"),
    );
    let adapter_principal = interpreter.manifest().principal.clone();

    for (name, value) in [(SECRET_NAME, BEARER_TOKEN), (API_KEY_NAME, API_KEY_VALUE)] {
        store
            .put(SecretEntry::new(
                adapter_principal.clone(),
                name,
                vec!["127.0.0.1".to_string()],
                SecretKind::CloudToken,
                SecretValue::from_utf8(value),
                None,
            ))
            .expect("the credential should seal in the vault");
    }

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
            SchemaPattern::Exact(totem_adapter_sdk::adapter_error_name()),
        )
        .expect("operator error receive grant");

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
        (&operator, BusAction::Request),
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
        gateway,
    }
}

/// Primes the door with one poll so the command route sees a mounted, active thing.
async fn prime(fixture: &Fixture) {
    fixture
        .harness
        .emit_clock_tick(CLOCK_PATH, "aladdin-mobile", 1)
        .expect("clock tick 1");
    fixture
        .harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
        .await
        .expect("the priming poll should emit a cover fact");
}

// ---------------------------------------------------------------------------------------------
// 1. The vendor's integer status and fault code reach cover state, position and fault.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn mobile_integer_status_and_fault_reach_cover_state() {
    let fixture = boot(4, 0).await;
    let harness = &fixture.harness;

    let mut sequence = 1_u64;
    for (door_status, state, position) in [
        (1_i64, "open", Some(1.0)),
        (2, "opening", Some(0.5)),
        (4, "closed", Some(0.0)),
        (5, "closing", Some(0.5)),
        (3, "open_timeout", None),
        (6, "closed_timeout", None),
        (0, "unknown", None),
    ] {
        sequence += 1;
        fixture.gateway.set(door_status, 0);
        harness
            .emit_clock_tick(CLOCK_PATH, "aladdin-mobile", sequence)
            .expect("clock tick");

        let fact = harness
            .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
            .await
            .unwrap_or_else(|err| panic!("no cover fact for door_status {door_status}: {err}"));
        assert_eq!(fact.payload["state"], state, "door_status {door_status}");
        match position {
            Some(value) => assert_eq!(fact.payload["position"], value, "door_status {door_status}"),
            None => assert!(
                fact.payload.get("position").is_none(),
                "door_status {door_status} must claim no position, got {}",
                fact.payload
            ),
        }
        assert!(
            fact.payload.get("obstruction").is_none(),
            "a zero fault code is not an obstruction: {}",
            fact.payload
        );
    }

    // `7` decodes to the same `unknown` value as `0`, so the change-only diff emits nothing: an
    // unchanged payload is never re-published as news.
    sequence += 1;
    fixture.gateway.set(7, 0);
    harness
        .emit_clock_tick(CLOCK_PATH, "aladdin-mobile", sequence)
        .expect("clock tick");
    assert!(
        harness
            .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_millis(300))
            .await
            .is_err(),
        "an unchanged payload must not be re-emitted"
    );

    // A non-zero fault code is a named device fault, whatever the status says. It is never an
    // obstruction: the code alone does not say that something is in the doorway.
    for fault in [1_i64, 3, 255] {
        sequence += 1;
        fixture.gateway.set(5, fault);
        harness
            .emit_clock_tick(CLOCK_PATH, "aladdin-mobile", sequence)
            .expect("clock tick");

        let fact = harness
            .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
            .await
            .unwrap_or_else(|err| panic!("no cover fact for fault {fault}: {err}"));
        assert!(
            fact.payload.get("obstruction").is_none(),
            "fault {fault} is not an obstruction: {}",
            fact.payload
        );
        assert_eq!(
            fact.payload["fault"],
            format!("device reported fault code {fault}"),
            "fault {fault}"
        );
        assert_eq!(fact.payload["state"], "closing", "fault {fault}");
    }

    // Both credentials were injected on every request, and only mobile paths were requested.
    assert_eq!(
        fixture.gateway.last_authorization().as_deref(),
        Some(format!("Bearer {BEARER_TOKEN}").as_str())
    );
    assert_eq!(
        fixture.gateway.last_api_key().as_deref(),
        Some(API_KEY_VALUE)
    );
    let paths = fixture.gateway.requested_paths();
    assert!(
        paths.iter().all(|path| path == DEVICES_PATH),
        "a poll must only read the device list, saw {paths:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// 2. A command is answered only by the observed end state.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_close_is_answered_only_after_the_device_reports_closed() {
    let fixture = boot(1, 0).await;
    let harness = &fixture.harness;
    prime(&fixture).await;
    harness.drain_events();

    fixture
        .gateway
        .script_close(&[(5, 0, false), (5, 0, false), (4, 0, false)]);
    let response = harness
        .request_as(
            &fixture.operator,
            DOOR_PATH,
            schemas::cover(),
            json!({ "action": "close" }),
            REQUEST_DEADLINE_MS,
        )
        .await
        .expect("close response");

    assert_eq!(response.schema, schemas::cover());
    assert_eq!(response.payload["state"], "closed");
    assert_eq!(response.payload["position"], 0.0);
    assert_eq!(response.payload["confirmed"], true);
    assert_eq!(fixture.gateway.command_hits(), 1);
    assert_eq!(
        fixture.gateway.last_command_body().as_deref(),
        Some(r#"{"command_key":"CloseDoor"}"#),
        "the vendor command key must be sent verbatim"
    );
    let paths = fixture.gateway.requested_paths();
    assert!(
        paths.iter().any(|path| path == COMMAND_PATH),
        "the command must be POSTed to the mobile command path, saw {paths:?}"
    );

    let mut seen_states = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_millis(200))
        .await
    {
        seen_states.push(fact.payload["state"].as_str().unwrap_or_default().to_string());
    }
    assert!(
        seen_states.iter().any(|state| state == "closing"),
        "the door's motion must be visible as facts, saw {seen_states:?}"
    );
    assert!(
        seen_states.iter().any(|state| state == "closed"),
        "the observed end state must be visible as a fact, saw {seen_states:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// 3. An obstruction aborts the command and surfaces an error.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_obstruction_aborts_the_command_and_surfaces_an_error() {
    let fixture = boot(1, 0).await;
    let harness = &fixture.harness;
    prime(&fixture).await;
    harness.drain_events();

    // The door starts closing and then reports an explicit obstruction.
    fixture.gateway.script_close(&[(5, 0, false), (5, 0, true)]);
    let response = harness
        .request_as(
            &fixture.operator,
            DOOR_PATH,
            schemas::cover(),
            json!({ "action": "close" }),
            REQUEST_DEADLINE_MS,
        )
        .await
        .expect("close response");

    assert_eq!(
        response.schema,
        totem_adapter_sdk::adapter_error_name(),
        "an obstructed door must be answered with an error, never with a closed door"
    );
    assert_eq!(response.payload["ok"], false);
    assert_eq!(response.payload["code"], "obstruction");

    // The obstruction itself is visible on the bus as a fact.
    let mut saw_obstruction = false;
    while let Ok(fact) = harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_millis(200))
        .await
    {
        if fact.payload["obstruction"] == serde_json::Value::Bool(true) {
            saw_obstruction = true;
        }
    }
    assert!(
        saw_obstruction,
        "the obstruction must be emitted as a fact before the command fails"
    );
    assert_eq!(
        fixture.gateway.command_hits(),
        1,
        "one command, however it ended"
    );
}

#[tokio::test]
async fn a_fault_code_aborts_the_command_as_a_device_fault_not_an_obstruction() {
    let fixture = boot(1, 0).await;
    let harness = &fixture.harness;
    prime(&fixture).await;
    harness.drain_events();

    // The door starts closing and then reports a numeric fault code with no obstruction signal.
    fixture
        .gateway
        .script_close(&[(5, 0, false), (5, 2, false)]);
    let response = harness
        .request_as(
            &fixture.operator,
            DOOR_PATH,
            schemas::cover(),
            json!({ "action": "close" }),
            REQUEST_DEADLINE_MS,
        )
        .await
        .expect("close response");

    assert_eq!(response.schema, totem_adapter_sdk::adapter_error_name());
    assert_eq!(response.payload["ok"], false);
    assert_eq!(response.payload["code"], "device_fault");

    let mut saw_fault = false;
    while let Ok(fact) = harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_millis(200))
        .await
    {
        assert!(
            fact.payload.get("obstruction").is_none(),
            "a fault code must never be reported as an obstruction: {}",
            fact.payload
        );
        if fact.payload["fault"] == "device reported fault code 2" {
            saw_fault = true;
        }
    }
    assert!(saw_fault, "the fault code must be visible as a fact");
}

// ---------------------------------------------------------------------------------------------
// 4. A device that never reaches the end state fails closed.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_close_that_never_reaches_closed_fails_with_confirmation_timeout() {
    let fixture = boot(1, 0).await;
    let harness = &fixture.harness;
    prime(&fixture).await;
    harness.drain_events();

    fixture.gateway.hold((5, 0, false));
    let response = harness
        .request_as(
            &fixture.operator,
            DOOR_PATH,
            schemas::cover(),
            json!({ "action": "close" }),
            REQUEST_DEADLINE_MS,
        )
        .await
        .expect("close response");

    assert_eq!(response.schema, totem_adapter_sdk::adapter_error_name());
    assert_eq!(response.payload["ok"], false);
    assert_eq!(response.payload["code"], "confirmation_timeout");
    assert!(
        !response.payload.to_string().contains("\"state\":\"closed\""),
        "the failure must never claim the door is closed: {}",
        response.payload
    );
}

// ---------------------------------------------------------------------------------------------
// 5. Configuration: the mobile mode, both opaque handles, the critical cover schema.
// ---------------------------------------------------------------------------------------------

#[test]
fn mobile_configuration_declares_both_opaque_handles_and_the_critical_schema() {
    let egress = EgressRule::HostPattern {
        hosts: vec!["*.aladdinconnect.example.com".to_string()],
    };

    let config = AladdinConfig::new(
        "https://api.aladdinconnect.example.com",
        SECRET_HANDLE,
        egress,
    )
    .expect("a secret:// handle is accepted")
    .with_api_key_secret_handle(API_KEY_HANDLE)
    .expect("an opaque API-key handle is accepted")
    .with_initial_doors([DOOR_ID])
    .expect("a safe door id is accepted")
    .with_api_mode(AladdinApiMode::GenieMobile);

    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    let interpreter =
        build_aladdin_adapter_with_broker(config, broker).expect("interpreter builds without I/O");
    let manifest = interpreter.manifest();

    for handle in [SECRET_HANDLE, API_KEY_HANDLE] {
        assert!(
            manifest
                .sandbox
                .contains(&SandboxCapability::Secret(SecretMode::OpaqueHandle {
                    handle: handle.to_string(),
                })),
            "the manifest must declare {handle}, never the credential"
        );
    }
    let manifest_text = serde_json::to_value(manifest)
        .expect("manifest serializes")
        .to_string();
    assert!(
        !manifest_text.contains(BEARER_TOKEN) && !manifest_text.contains(API_KEY_VALUE),
        "no credential may ever appear in the manifest"
    );
    assert_eq!(
        manifest.schemas_accepted.first().map(|name| name.as_str()),
        Some(COVER_SCHEMA_TAG)
    );

    // The codec describes the mobile surface, and the host attaches both opaque handles.
    let codec = AladdinCodec::genie_mobile();
    assert_eq!(codec.poll_spec().relative_path, GENIE_MOBILE_DEVICES_PATH);
    let poll = interpreter
        .build_egress_request(&codec.poll_spec())
        .expect("the mobile poll spec is host-safe");
    assert!(
        poll.url.ends_with(DEVICES_PATH),
        "unexpected mobile poll URL {}",
        poll.url
    );
    assert!(poll.headers.iter().any(|(name, value)| name
        .eq_ignore_ascii_case("authorization")
        && value == &format!("Bearer {SECRET_HANDLE}")));
    assert!(poll
        .headers
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("x-api-key") && value == API_KEY_HANDLE));
}
