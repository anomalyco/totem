#![cfg(feature = "host")]

//! End-to-end proof that the pure Shelly codec is run entirely by the host runtime.
//!
//! The codec in `src/codec.rs` never sees a credential, a socket or a clock. This file runs
//! that same codec against a real local Shelly Gen2/Gen3 JSON-RPC device that speaks the
//! production wire shape (`GET /rpc/Shelly.GetStatus`, `GET /rpc/Switch.Set`, ...), with a real
//! vault holding the device credential, a real clock tick driving each poll and a real core bus
//! deciding who may actuate a cover.
//!
//! What it proves, in order:
//!
//! 1. configuration rejects raw tokens, bare names, non-http origins, non-local `http://`
//!    egress and out-of-range channels, and the manifest names an opaque handle only;
//! 2. a clock tick polls the device, every family projects its state and meter things, a second
//!    identical tick polls again but the change-only diff emits no duplicate, and every fact
//!    stays tainted by the external device;
//! 3. a bus request becomes exactly one device RPC, a rejected command never reaches the device;
//! 4. a tainted LLM request on the Critical `cover@1` thing is denied inside the core, an
//!    operator's unpinned path-glob `Allow` is downgraded to `Ask`, and approval performs the
//!    device RPC while a denied `Ask` never does;
//! 5. a static credential is refused over plaintext `http://`, a configuration mutated after
//!    `new()` is re-validated before it can be mounted, and no spec the codec produces ever
//!    carries a credential, an `Authorization` header or a body;
//! 6. a Shelly RPC error body (HTTP 200 with `{"code": <int>, "message": <string>}`) is an
//!    error in both the poll and the command path, never a fact, and never repeats the
//!    device's own words on the bus;
//! 7. a hostile status document yields only safe, canonical keys.
//!
//! Every accepted command is answered with the non-retained `adapter.ack@1` schema and the
//! payload `{"ok": true}`: the device's reply body is never echoed back onto the bus.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Query, RawQuery, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use wrath_adapter_sdk::pure::{AlgebraError, HttpSpec, PollAdapter, ThingDelta, ThingKey};
use wrath_adapter_sdk::wrath_core::{
    Adapter, BusAction, CoreError, DeliveryClass, EgressRule, Event, EventKind, Grant,
    GrantConstraints, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind,
    Route, RouteFilter, SafetyClass, SandboxCapability, SchemaName, SchemaPattern, SecretMode,
    SubscriberClass,
};
use wrath_adapter_sdk::{
    adapter_ack_name, adapter_error_name, schemas, HostBindings, RuntimeError, SdkError,
    TestHarness,
};
use wrath_adapter_vault::{
    EgressBroker, InMemoryVault, SecretEntry, SecretKind, SecretValue, VaultStore,
};

use wrath_adapter_shelly::{
    build_shelly_adapter, build_shelly_interpreter, channel_key, energy_kwh_schema,
    family_command_schema, parse_channel_key, power_watts_schema, reading_key, shelly_schemas,
    ShellyChannel, ShellyCodec, ShellyCommand, ShellyConfig, ShellyFamily, ShellyReading,
    ShellyState, BRIGHTNESS_SCHEMA_TAG, COVER_SCHEMA_TAG, DEFAULT_CLOCK_GLOB, DEFAULT_DEVICE_CIDRS,
    ENERGY_SCHEMA_TAG, MAX_CHANNEL_INDEX, POWER_SCHEMA_TAG, SWITCH_SCHEMA_TAG,
    TEMPERATURE_SCHEMA_TAG,
};

/// The device credential the mock demands. Obviously fake; it lives only in the host vault and
/// in this test, never in the codec.
const DEVICE_CREDENTIAL: &str = "shelly-test-device-credential";
/// The opaque handle the adapter is configured with.
const SECRET_HANDLE: &str = "secret://shelly_device_basic";
/// The bare vault name behind [`SECRET_HANDLE`].
const SECRET_NAME: &str = "shelly_device_basic";
/// Clock schedule name used for every tick in this file.
const CLOCK_SCHEDULE: &str = "shelly-poll";

/// The message a Shelly device puts in an RPC error body. It must never reach the bus.
const RPC_ERROR_MESSAGE: &str = "Current position unknown!";
/// The code a Shelly device puts in an RPC error body.
const RPC_ERROR_CODE: i64 = -109;

/// Bus path of the one cover every Critical test drives.
const COVER_PATH: &str = "/shelly-cover/cover/0";

// ---------------------------------------------------------------------------------------------
// A real local Shelly Gen2/Gen3 device: flat "<component>:<id>" status object, GET RPC calls.
// ---------------------------------------------------------------------------------------------

/// One RPC call the mock device received, in the shape the wire carried it.
#[derive(Clone, Debug)]
struct RecordedCall {
    /// RPC method name, for example `Switch.Set`.
    method: String,
    /// The `id` query parameter.
    id: String,
    /// Every query parameter, sorted so assertions are deterministic.
    params: Vec<(String, String)>,
    /// The raw query string exactly as it arrived.
    query: Option<String>,
    /// The `Authorization` header the device saw, if any.
    authorization: Option<String>,
}

impl RecordedCall {
    fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// In-memory Shelly device behind a real HTTP server on loopback.
#[derive(Clone)]
struct MockDevice {
    status: Arc<Mutex<Value>>,
    poll_hits: Arc<AtomicUsize>,
    attempts: Arc<AtomicUsize>,
    calls: Arc<Mutex<Vec<RecordedCall>>>,
    last_authorization: Arc<Mutex<Option<String>>>,
    expected_authorization: Arc<Mutex<Option<String>>>,
    rpc_error: Arc<AtomicBool>,
}

impl MockDevice {
    fn new(status: Value) -> Self {
        Self {
            status: Arc::new(Mutex::new(status)),
            poll_hits: Arc::new(AtomicUsize::new(0)),
            attempts: Arc::new(AtomicUsize::new(0)),
            calls: Arc::new(Mutex::new(Vec::new())),
            last_authorization: Arc::new(Mutex::new(None)),
            expected_authorization: Arc::new(Mutex::new(None)),
            rpc_error: Arc::new(AtomicBool::new(false)),
        }
    }

    fn expect_authorization(&self, expected: &str) {
        *self
            .expected_authorization
            .lock()
            .expect("expected-authorization lock") = Some(expected.to_string());
    }

    /// Makes every route answer HTTP 200 with a Shelly RPC error body instead of acting.
    fn answer_rpc_error(&self, enabled: bool) {
        self.rpc_error.store(enabled, Ordering::SeqCst);
    }

    /// The RPC error body, when this device is currently answering with one.
    fn rpc_error_body(&self) -> Option<Value> {
        self.rpc_error
            .load(Ordering::SeqCst)
            .then(|| json!({ "code": RPC_ERROR_CODE, "message": RPC_ERROR_MESSAGE }))
    }

    fn poll_hits(&self) -> usize {
        self.poll_hits.load(Ordering::SeqCst)
    }

    /// Requests the device saw, including the ones its credential check refused.
    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().expect("calls lock").clone()
    }

    fn last_authorization(&self) -> Option<String> {
        self.last_authorization
            .lock()
            .expect("authorization lock")
            .clone()
    }

    fn status(&self) -> Value {
        self.status.lock().expect("status lock").clone()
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

    async fn wait_for_attempts(&self, expected: usize, timeout: Duration) {
        let started = tokio::time::Instant::now();
        while self.attempts() < expected {
            assert!(
                started.elapsed() < timeout,
                "timed out waiting for {expected} attempts, saw {}",
                self.attempts()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Records the credential the device saw and refuses the request when it is wrong.
    fn authorize(&self, headers: &HeaderMap) -> Result<(), StatusCode> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        let seen = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        *self.last_authorization.lock().expect("authorization lock") = seen.clone();

        let expected = self
            .expected_authorization
            .lock()
            .expect("expected-authorization lock")
            .clone();
        match expected {
            Some(expected) if seen.as_deref() != Some(expected.as_str()) => {
                Err(StatusCode::UNAUTHORIZED)
            }
            _ => Ok(()),
        }
    }

    fn record_call(&self, method: &str, params: &HashMap<String, String>, query: Option<String>) {
        let mut pairs: Vec<(String, String)> = params
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        pairs.sort();
        let id = params.get("id").cloned().unwrap_or_default();
        let authorization = self
            .last_authorization
            .lock()
            .expect("authorization lock")
            .clone();
        self.calls.lock().expect("calls lock").push(RecordedCall {
            method: method.to_string(),
            id,
            params: pairs,
            query,
            authorization,
        });
    }

    /// Applies one field change to a `"<component>:<id>"` entry, creating it when absent.
    fn set_field(&self, component: &str, field: &str, value: Value) {
        let mut status = self.status.lock().expect("status lock");
        if let Some(root) = status.as_object_mut() {
            let entry = root
                .entry(component.to_string())
                .or_insert_with(|| json!({}));
            if let Some(object) = entry.as_object_mut() {
                object.insert(field.to_string(), value);
            }
        }
    }
}

fn required_param(params: &HashMap<String, String>, name: &str) -> Result<String, StatusCode> {
    params.get(name).cloned().ok_or(StatusCode::BAD_REQUEST)
}

fn parse_bool(value: &str) -> Result<bool, StatusCode> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

fn parse_number(value: &str) -> Result<f64, StatusCode> {
    value.parse::<f64>().map_err(|_| StatusCode::BAD_REQUEST)
}

async fn handle_get_status(
    State(device): State<MockDevice>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    device.authorize(&headers)?;
    device.poll_hits.fetch_add(1, Ordering::SeqCst);
    if let Some(body) = device.rpc_error_body() {
        return Ok(Json(body));
    }
    Ok(Json(device.status()))
}

async fn handle_switch_set(
    State(device): State<MockDevice>,
    RawQuery(query): RawQuery,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    device.authorize(&headers)?;
    device.record_call("Switch.Set", &params, query);

    let id = required_param(&params, "id")?;
    let on = parse_bool(&required_param(&params, "on")?)?;
    if let Some(body) = device.rpc_error_body() {
        return Ok(Json(body));
    }
    device.set_field(&format!("switch:{id}"), "output", json!(on));
    // `Switch.Set` is the one RPC that answers with an object, so its reply is kept.
    Ok(Json(json!({ "was_on": !on })))
}

async fn handle_light_set(
    State(device): State<MockDevice>,
    RawQuery(query): RawQuery,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    device.authorize(&headers)?;
    device.record_call("Light.Set", &params, query);

    let id = required_param(&params, "id")?;
    let component = format!("light:{id}");
    if let Some(body) = device.rpc_error_body() {
        return Ok(Json(body));
    }
    if let Some(on) = params.get("on") {
        let on = parse_bool(on)?;
        device.set_field(&component, "output", json!(on));
    }
    if let Some(brightness) = params.get("brightness") {
        let level = parse_number(brightness)?;
        device.set_field(&component, "brightness", json!(level));
    }
    // The documented reply to `Light.Set` is a JSON `null`.
    Ok(Json(Value::Null))
}

async fn handle_cover_goto(
    State(device): State<MockDevice>,
    RawQuery(query): RawQuery,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    device.authorize(&headers)?;
    device.record_call("Cover.GoToPosition", &params, query);

    let id = required_param(&params, "id")?;
    let position = parse_number(&required_param(&params, "pos")?)?;
    if let Some(body) = device.rpc_error_body() {
        return Ok(Json(body));
    }
    let component = format!("cover:{id}");
    device.set_field(&component, "current_pos", json!(position));
    let state = if position >= 100.0 {
        "open"
    } else if position <= 0.0 {
        "closed"
    } else {
        "stopped"
    };
    device.set_field(&component, "state", json!(state));
    // The documented reply to `Cover.GoToPosition` is a JSON `null`.
    Ok(Json(Value::Null))
}

async fn handle_cover_open(
    State(device): State<MockDevice>,
    RawQuery(query): RawQuery,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    device.authorize(&headers)?;
    device.record_call("Cover.Open", &params, query);

    let id = required_param(&params, "id")?;
    if let Some(body) = device.rpc_error_body() {
        return Ok(Json(body));
    }
    let component = format!("cover:{id}");
    device.set_field(&component, "current_pos", json!(100));
    device.set_field(&component, "state", json!("open"));
    // The documented reply to `Cover.Open` is a JSON `null`.
    Ok(Json(Value::Null))
}

async fn handle_cover_close(
    State(device): State<MockDevice>,
    RawQuery(query): RawQuery,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    device.authorize(&headers)?;
    device.record_call("Cover.Close", &params, query);

    let id = required_param(&params, "id")?;
    if let Some(body) = device.rpc_error_body() {
        return Ok(Json(body));
    }
    let component = format!("cover:{id}");
    device.set_field(&component, "current_pos", json!(0));
    device.set_field(&component, "state", json!("closed"));
    // The documented reply to `Cover.Close` is a JSON `null`.
    Ok(Json(Value::Null))
}

async fn handle_cover_stop(
    State(device): State<MockDevice>,
    RawQuery(query): RawQuery,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    device.authorize(&headers)?;
    device.record_call("Cover.Stop", &params, query);

    let id = required_param(&params, "id")?;
    if let Some(body) = device.rpc_error_body() {
        return Ok(Json(body));
    }
    device.set_field(&format!("cover:{id}"), "state", json!("stopped"));
    // The documented reply to `Cover.Stop` is a JSON `null`.
    Ok(Json(Value::Null))
}

/// Boots the mock device on an ephemeral loopback port. Never a real host.
async fn spawn_mock_device(status: Value) -> (String, SocketAddr, MockDevice) {
    let device = MockDevice::new(status);
    let app = Router::new()
        .route("/rpc/Shelly.GetStatus", get(handle_get_status))
        .route("/rpc/Switch.Set", get(handle_switch_set))
        .route("/rpc/Light.Set", get(handle_light_set))
        .route("/rpc/Cover.GoToPosition", get(handle_cover_goto))
        .route("/rpc/Cover.Open", get(handle_cover_open))
        .route("/rpc/Cover.Close", get(handle_cover_close))
        .route("/rpc/Cover.Stop", get(handle_cover_stop))
        .with_state(device.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock device should bind an ephemeral loopback port");
    let addr = listener
        .local_addr()
        .expect("mock device should have a local address");
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("mock device should serve");
    });

    (format!("http://{addr}"), addr, device)
}

/// Sends a raw HTTP/1.1 GET with no credential at all, returning the raw response text.
async fn raw_get_without_authorization(addr: SocketAddr, path: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect to the mock device");
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write the raw request");

    let mut collected = String::new();
    let mut chunk = [0u8; 512];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .expect("read the raw response");
        if read == 0 {
            break;
        }
        collected.push_str(&String::from_utf8_lossy(&chunk[..read]));
        if collected.contains("\r\n\r\n") {
            break;
        }
    }
    collected
}

// ---------------------------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------------------------

fn schema(tag: &str) -> SchemaName {
    SchemaName::parse(tag).expect("static schema tag is valid")
}

/// The bus path a clock tick is published on, derived from the adapter's own clock glob.
fn clock_path() -> String {
    format!(
        "{}{CLOCK_SCHEDULE}",
        DEFAULT_CLOCK_GLOB.trim_end_matches("**")
    )
}

/// Loopback-only egress: the device defaults plus an explicit loopback CIDR.
fn local_egress() -> EgressRule {
    let mut cidrs: Vec<String> = DEFAULT_DEVICE_CIDRS
        .iter()
        .map(|cidr| cidr.to_string())
        .collect();
    cidrs.push("127.0.0.1/32".to_string());
    EgressRule::LocalOnly { cidrs }
}

fn assert_close(actual: &Value, expected: f64, context: &str) {
    let seen = actual
        .as_f64()
        .unwrap_or_else(|| panic!("{context}: expected a number, got {actual}"));
    assert!(
        (seen - expected).abs() < 1e-9,
        "{context}: expected {expected}, got {seen}"
    );
}

/// The state of the one upsert delta for `key`, or a panic naming the keys that were produced.
fn upsert_state<'a>(deltas: &'a [ThingDelta], key: &str) -> &'a Value {
    deltas
        .iter()
        .find_map(|delta| match delta {
            ThingDelta::Upsert {
                key: found, state, ..
            } if found.as_str() == key => Some(state),
            _ => None,
        })
        .unwrap_or_else(|| {
            let produced: Vec<&str> = deltas.iter().map(|delta| delta.key().as_str()).collect();
            panic!("no upsert for {key}, produced {produced:?}")
        })
}

/// A spec the codec produced may carry no body, no `Authorization` header and no credential.
fn assert_spec_carries_no_credential(spec: &HttpSpec, context: &str) {
    assert!(
        spec.body.is_none(),
        "{context}: a codec spec must never carry a body"
    );
    for (name, value) in &spec.headers {
        assert!(
            !name.eq_ignore_ascii_case("authorization"),
            "{context}: a codec spec must never set the Authorization header"
        );
        assert!(
            !value.contains(DEVICE_CREDENTIAL) && !value.contains(SECRET_HANDLE),
            "{context}: no header value may carry credential material"
        );
    }
    for (_, value) in &spec.query {
        assert!(
            !value.contains(DEVICE_CREDENTIAL) && !value.contains(SECRET_HANDLE),
            "{context}: no query value may carry credential material"
        );
    }
    assert!(
        spec.validate().is_ok(),
        "{context}: the codec must only return a validated spec"
    );
}

/// A two-channel switch device with meters plus every kind of noise key.
fn switch_status() -> Value {
    json!({
        "sys": { "uptime": 42, "name": "device" },
        "wifi": { "connected": true },
        "cloud": { "connected": false },
        "mqtt": { "connected": false },
        "ble": { "enabled": false },
        "pm1:0": { "id": 0, "apower": 10.0, "aenergy": { "total": 1.0 } },
        "switch:0": {
            "id": 0,
            "source": "init",
            "output": true,
            "apower": 12.5,
            "voltage": 230.1,
            "current": 0.054,
            "aenergy": { "total": 1234.5, "by_minute": [1, 2, 3], "minute_ts": 1_700_000_000_i64 },
            "temperature": { "tC": 34.5, "tF": 94.1 }
        },
        "switch:1": {
            "id": 1,
            "source": "init",
            "output": false,
            "apower": 0.0,
            "aenergy": { "total": 20.0 },
            "temperature": { "tC": 21.0 }
        },
        "switch:2": "not-an-object",
        "switch:00": { "output": true },
        "switch:65": { "output": true },
        "switch:abc": { "output": true },
        "switch:-1": { "output": true },
        "light:0": { "id": 0, "output": true, "brightness": 50 },
        "cover:0": { "id": 0, "state": "stopped", "current_pos": 40 }
    })
}

fn light_status() -> Value {
    json!({
        "sys": { "uptime": 7 },
        "cloud": { "connected": false },
        "switch:0": { "id": 0, "output": true, "apower": 1.0 },
        "light:0": {
            "id": 0,
            "output": true,
            "brightness": 50,
            "apower": 3.2,
            "aenergy": { "total": 10.0 },
            "temperature": { "tC": 30.0 }
        },
        "light:00": { "output": true, "brightness": 10 }
    })
}

fn cover_status() -> Value {
    json!({
        "sys": { "uptime": 11 },
        "switch:0": { "id": 0, "output": false },
        "cover:0": {
            "id": 0,
            "state": "stopped",
            "current_pos": 40,
            "apower": 0.0,
            "aenergy": { "total": 5.0 },
            "temperature": { "tC": 28.0 }
        },
        "cover:00": { "state": "open", "current_pos": 100 }
    })
}

/// A status document built to escape the adapter's owned prefix.
fn hostile_status() -> Value {
    json!({
        "sys": { "uptime": 1 },
        "wifi": { "connected": true },
        "pm1:0": { "id": 0, "apower": 10.0, "aenergy": { "total": 1.0 } },
        "switch:0": {
            "id": 0,
            "output": true,
            "apower": 12.5,
            "aenergy": { "total": 1234.5 },
            "temperature": { "tC": 34.5 }
        },
        "switch:1": { "id": 1, "output": false },
        "switch:2": "not-an-object",
        "switch:00": { "output": true },
        "switch:65": { "output": true },
        "switch:abc": { "output": true },
        "switch:-1": { "output": true },
        "switch: 1": { "output": true },
        "switch:../0": { "output": true },
        "switch:0/../1": { "output": true },
        "light:0": { "id": 0, "output": true, "brightness": 50 }
    })
}

struct Fixture {
    harness: TestHarness,
    device: MockDevice,
    addr: SocketAddr,
    operator: PrincipalId,
    llm_agent: PrincipalId,
}

/// Pins the adapter, the operator and the root observer to one already-mounted thing.
///
/// `cover@1` is `SafetyClass::Critical`, so a path-glob grant is never enough for the adapter's
/// own emit/receive or for the harness observer: each needs a `ThingId`-pinned `Allow`.
fn pin_everything(
    harness: &TestHarness,
    adapter: &PrincipalId,
    operator: &PrincipalId,
    path: &str,
    schema: &SchemaName,
) {
    let root = PrincipalId::root();
    for (principal, action) in [
        (adapter, BusAction::Emit),
        (adapter, BusAction::Receive),
        (operator, BusAction::Receive),
        (&root, BusAction::Receive),
    ] {
        harness
            .pin_path(
                principal,
                action,
                path,
                SchemaPattern::Exact(schema.clone()),
            )
            .unwrap_or_else(|err| panic!("pinned grant on {path}: {err}"));
    }
}

/// Boots a mock device, a real core bus and the host-mounted Shelly interpreter.
///
/// `device_requires_credential` makes the mock device demand the vault credential. The adapter is
/// never given an auth injection here: a static credential must never travel over plaintext
/// `http://`, so a loopback device can no longer be authenticated. The credential is still
/// sealed in the vault the broker owns, so this flag proves the adapter fails closed and never
/// fabricates, resolves or leaks a credential it was not given.
async fn boot(
    family: ShellyFamily,
    status: Value,
    device_requires_credential: bool,
    initial_channels: &[u32],
) -> Fixture {
    let (base_url, addr, device) = spawn_mock_device(status).await;
    if device_requires_credential {
        device.expect_authorization(&format!("Basic {DEVICE_CREDENTIAL}"));
    }

    // The bus must exist before the interpreter's manifest is stamped, so a Critical schema
    // registration is never mistaken for a newly mounted thing.
    let harness = TestHarness::new();

    let store = Arc::new(VaultStore::with_backend(Box::new(InMemoryVault::new())));
    let broker = Arc::new(EgressBroker::new(Arc::clone(&store)));

    let mut config = ShellyConfig::new(family, base_url.as_str(), local_egress())
        .expect("a loopback device base URL is accepted");
    if !initial_channels.is_empty() {
        config = config
            .with_initial_channels(initial_channels.iter().copied())
            .expect("declared channels are within range");
    }
    config = config
        .with_clock_glob(DEFAULT_CLOCK_GLOB)
        .with_request_timeout(Duration::from_secs(5));

    let mut bindings = config.into_host_bindings().expect("host bindings validate");
    // Every poll in this file is driven by an explicit clock tick.
    bindings.poll_on_start = false;

    let interpreter = Arc::new(
        build_shelly_interpreter(family, bindings, broker).expect("interpreter should build"),
    );
    let adapter_principal = interpreter.manifest().principal.clone();

    // The credential is sealed against the interpreter's own principal and the device host, so
    // any leak would have to travel through the adapter or the broker.
    store
        .put(SecretEntry::new(
            adapter_principal.clone(),
            SECRET_NAME,
            vec!["127.0.0.1".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8(DEVICE_CREDENTIAL),
            None,
        ))
        .expect("the device credential should be sealed in the vault");

    let prefix = format!("/shelly-{}", family.as_str());
    let glob = format!("{prefix}/**");
    let command_schema = family_command_schema(family);

    // Registered BEFORE the things are mounted, so a Critical schema downgrades the operator's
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
            &glob,
            SchemaPattern::Exact(command_schema.clone()),
        )
        .expect("operator request grant");
    harness
        .allow(
            &operator,
            BusAction::Receive,
            &glob,
            SchemaPattern::Exact(adapter_error_name()),
        )
        .expect("operator error receive grant");
    // An accepted command is answered on the non-retained `adapter.ack@1`, never on the request
    // schema, so the requester needs to be able to receive it.
    harness
        .allow(
            &operator,
            BusAction::Receive,
            &glob,
            SchemaPattern::Exact(adapter_ack_name()),
        )
        .expect("operator ack receive grant");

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
                GrantTarget::PathGlob(PathGlob::new(&glob).expect("valid glob")),
                SchemaPattern::Exact(command_schema.clone()),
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

    for index in initial_channels {
        let path = format!("{prefix}/{}/{index}", family.as_str());
        pin_everything(
            &harness,
            &adapter_principal,
            &operator,
            &path,
            &command_schema,
        );
    }

    Fixture {
        harness,
        device,
        addr,
        operator,
        llm_agent,
    }
}

// ---------------------------------------------------------------------------------------------
// 1. Configuration: no raw tokens, an opaque handle, one command schema per family.
// ---------------------------------------------------------------------------------------------

#[test]
fn configuration_rejects_unsafe_setups_and_declares_an_opaque_handle() {
    let make = || {
        ShellyConfig::new(ShellyFamily::Switch, "http://127.0.0.1:9", local_egress())
            .expect("a loopback device base URL is accepted")
    };
    let secure = || {
        ShellyConfig::new(ShellyFamily::Switch, "https://127.0.0.1:9", local_egress())
            .expect("an https device base URL is accepted")
    };

    assert!(
        secure()
            .with_authorization_secret(DEVICE_CREDENTIAL)
            .is_err(),
        "a raw credential must never be accepted as a handle"
    );
    assert!(
        secure().with_authorization_secret(SECRET_NAME).is_err(),
        "the handle must be a secret:// reference, not a bare vault name"
    );
    assert!(
        make().with_authorization_secret(SECRET_HANDLE).is_err(),
        "a static credential must never be sent over a plaintext http:// device"
    );
    assert!(
        ShellyConfig::new(
            ShellyFamily::Switch,
            "ftp://device.example.invalid",
            local_egress(),
        )
        .is_err(),
        "a non-http device base URL must be rejected"
    );
    assert!(
        ShellyConfig::new(
            ShellyFamily::Switch,
            "http://127.0.0.1:9",
            EgressRule::HostPattern {
                hosts: vec!["device.example.invalid".to_string()],
            },
        )
        .is_err(),
        "a plain-http device URL must require LocalOnly egress"
    );
    assert!(
        make()
            .with_initial_channels([MAX_CHANNEL_INDEX + 1])
            .is_err(),
        "a channel index above MAX_CHANNEL_INDEX must be rejected"
    );

    let config = secure()
        .with_authorization_secret(SECRET_HANDLE)
        .expect("an opaque handle is accepted")
        .with_initial_channels([0])
        .expect("channel 0 is accepted");
    let adapter = build_shelly_adapter(config).expect("interpreter builds without I/O");
    let manifest = adapter.manifest();

    assert_eq!(manifest.principal.as_str(), "/adapters/shelly-switch");
    assert_eq!(manifest.owned_prefix.as_str(), "/shelly-switch");
    assert!(
        manifest
            .sandbox
            .contains(&SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: SECRET_HANDLE.to_string(),
            })),
        "the manifest must declare the opaque handle, never the credential"
    );
    for capability in &manifest.sandbox {
        assert!(
            !format!("{capability:?}").contains(DEVICE_CREDENTIAL),
            "no sandbox capability may carry the credential"
        );
    }

    let expected_command = family_command_schema(ShellyFamily::Switch);
    assert_eq!(
        manifest.schemas_accepted.first(),
        Some(&expected_command),
        "a switch codec accepts exactly one command schema"
    );
    assert_eq!(manifest.schemas_accepted.len(), 1);

    for tag in [
        SWITCH_SCHEMA_TAG,
        POWER_SCHEMA_TAG,
        ENERGY_SCHEMA_TAG,
        TEMPERATURE_SCHEMA_TAG,
    ] {
        assert!(
            manifest
                .schemas_emitted
                .iter()
                .any(|name| name.as_str() == tag),
            "the switch family must advertise {tag}"
        );
    }
    for descriptor in shelly_schemas(ShellyFamily::Switch).iter() {
        assert!(
            manifest
                .schemas_emitted
                .iter()
                .any(|name| name.as_str() == descriptor.name.as_str()),
            "every declared Shelly schema must be advertised"
        );
    }

    assert_eq!(power_watts_schema().name.as_str(), POWER_SCHEMA_TAG);
    assert_eq!(energy_kwh_schema().name.as_str(), ENERGY_SCHEMA_TAG);
    assert_eq!(DEFAULT_CLOCK_GLOB, "/adapters/clock/**");
}

// ---------------------------------------------------------------------------------------------
// 2. Switch family live: discovery, meters, taint, change-only diffing.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn switch_family_discovers_channels_and_suppresses_duplicate_facts() {
    let fixture = boot(ShellyFamily::Switch, switch_status(), false, &[]).await;
    let harness = &fixture.harness;
    let device = &fixture.device;

    let baseline = device.poll_hits();
    harness
        .emit_clock_tick(clock_path(), CLOCK_SCHEDULE, 1)
        .expect("clock tick 1");
    device
        .wait_for_polls(baseline + 1, Duration::from_secs(5))
        .await;
    assert_eq!(
        device.poll_hits(),
        baseline + 1,
        "exactly one poll per tick"
    );

    for (path, expected_on) in [
        ("/shelly-switch/switch/0", true),
        ("/shelly-switch/switch/1", false),
    ] {
        let fact = harness
            .next_fact_matching(path, schemas::switch(), Duration::from_secs(5))
            .await
            .unwrap_or_else(|err| panic!("switch fact for {path}: {err}"));
        assert_eq!(fact.payload["on"], expected_on, "{path}");
        assert!(
            fact.provenance().tainted_by_external,
            "device-derived facts must stay tainted"
        );
    }

    for (path, tag, field, expected) in [
        (
            "/shelly-switch/switch/0/power",
            POWER_SCHEMA_TAG,
            "watts",
            12.5,
        ),
        (
            "/shelly-switch/switch/0/energy",
            ENERGY_SCHEMA_TAG,
            "kwh",
            1.2345,
        ),
        (
            "/shelly-switch/switch/0/temperature",
            TEMPERATURE_SCHEMA_TAG,
            "celsius",
            34.5,
        ),
        (
            "/shelly-switch/switch/1/power",
            POWER_SCHEMA_TAG,
            "watts",
            0.0,
        ),
        (
            "/shelly-switch/switch/1/energy",
            ENERGY_SCHEMA_TAG,
            "kwh",
            0.02,
        ),
        (
            "/shelly-switch/switch/1/temperature",
            TEMPERATURE_SCHEMA_TAG,
            "celsius",
            21.0,
        ),
    ] {
        let fact = harness
            .next_fact_matching(path, schema(tag), Duration::from_secs(5))
            .await
            .unwrap_or_else(|err| panic!("meter fact for {path}: {err}"));
        assert_close(&fact.payload[field], expected, path);
    }

    // Nothing outside this family, and nothing with a non-canonical index, may become a thing.
    for hostile in [
        "/shelly-switch/switch/00",
        "/shelly-switch/switch/65",
        "/shelly-switch/switch/2",
        "/shelly-switch/light/0",
    ] {
        assert!(
            harness
                .next_fact_matching(hostile, schemas::switch(), Duration::from_millis(250))
                .await
                .is_err(),
            "{hostile} must never become a thing"
        );
    }
    assert!(
        harness
            .next_fact_matching(
                "/shelly-switch/cover/0",
                schemas::cover(),
                Duration::from_millis(250)
            )
            .await
            .is_err(),
        "another family's component must never become a thing"
    );

    // A second identical tick polls again, but the change-only diff emits no duplicate.
    harness.drain_events();
    let baseline = device.poll_hits();
    harness
        .emit_clock_tick(clock_path(), CLOCK_SCHEDULE, 2)
        .expect("clock tick 2");
    device
        .wait_for_polls(baseline + 1, Duration::from_secs(5))
        .await;
    assert!(
        harness
            .next_fact_matching(
                "/shelly-switch/switch/0",
                schemas::switch(),
                Duration::from_millis(400)
            )
            .await
            .is_err(),
        "an unchanged poll must not emit a duplicate switch@1 fact"
    );
}

// ---------------------------------------------------------------------------------------------
// 3. Switch control: one RPC per accepted command, nothing for a rejected one.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn switch_command_reaches_the_device_and_rejections_never_do() {
    let fixture = boot(ShellyFamily::Switch, switch_status(), false, &[]).await;
    let harness = &fixture.harness;
    let device = &fixture.device;

    let baseline = device.poll_hits();
    harness
        .emit_clock_tick(clock_path(), CLOCK_SCHEDULE, 1)
        .expect("clock tick 1");
    device
        .wait_for_polls(baseline + 1, Duration::from_secs(5))
        .await;
    harness
        .next_fact_matching(
            "/shelly-switch/switch/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("the first poll mounts switch/0");

    let response = harness
        .request(
            "/shelly-switch/switch/0",
            schemas::switch(),
            // The fixture reports switch:0 as already on, so the command must turn it OFF to be
            // an observable transition the change-only diff will re-emit.
            json!({ "on": false }),
        )
        .await
        .expect("command response");
    assert!(
        matches!(response.kind, EventKind::Response { .. }),
        "the reply must be a correlated Response"
    );
    assert_eq!(
        response.schema,
        adapter_ack_name(),
        "an accepted command is acknowledged on the non-retained adapter.ack@1"
    );
    assert_eq!(
        response.payload,
        json!({ "ok": true }),
        "the device reply body is never echoed back onto the bus"
    );

    let calls = device.calls();
    assert_eq!(
        calls.len(),
        1,
        "exactly one device RPC per accepted command"
    );
    assert_eq!(calls[0].method, "Switch.Set");
    assert_eq!(calls[0].id, "0");
    assert_eq!(calls[0].query.as_deref(), Some("id=0&on=false"));
    assert_eq!(calls[0].param("on"), Some("false"));
    assert_eq!(
        device.status().pointer("/switch:0/output"),
        Some(&json!(false)),
        "the device applied the command"
    );

    // A field the switch family cannot express is rejected before any request exists.
    let rejected = harness
        .request(
            "/shelly-switch/switch/0",
            schemas::switch(),
            json!({ "on": true, "tilt": 0.5 }),
        )
        .await
        .expect("correlated error response");
    assert_eq!(rejected.schema, adapter_error_name());
    assert_eq!(rejected.payload["ok"], false);
    assert_eq!(rejected.payload["code"], "unsupported_command");

    // A key this codec does not own as a channel is rejected too.
    let foreign = harness
        .request(
            "/shelly-switch/switch/0/power",
            schemas::switch(),
            json!({ "on": true }),
        )
        .await
        .expect("correlated error response");
    assert_eq!(foreign.schema, adapter_error_name());
    assert_eq!(foreign.payload["code"], "unknown_thing");

    // A path for another family entirely never even routes to a device call.
    let outside = harness
        .request(
            "/shelly-switch/cover/0",
            schemas::switch(),
            json!({ "on": true }),
        )
        .await;
    match &outside {
        Ok(event) => {
            let answered_with_an_error =
                event.schema == adapter_error_name() && event.payload["ok"] == json!(false);
            let was_rejected = matches!(event.kind, EventKind::Rejection { .. });
            assert!(
                answered_with_an_error || was_rejected,
                "a foreign path must be answered with an error or rejected, got {event:?}"
            );
        }
        Err(err) => assert!(
            matches!(err, SdkError::Core(_)),
            "a foreign path must fail as a routing error, got {err:?}"
        ),
    }

    assert_eq!(
        device.calls().len(),
        1,
        "a rejected command must never reach the device"
    );

    // The next poll is the only source of truth, and it now reports the new state.
    harness.drain_events();
    let baseline = device.poll_hits();
    harness
        .emit_clock_tick(clock_path(), CLOCK_SCHEDULE, 2)
        .expect("clock tick 2");
    device
        .wait_for_polls(baseline + 1, Duration::from_secs(5))
        .await;
    let updated = harness
        .next_fact_matching(
            "/shelly-switch/switch/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("the changed state must be emitted");
    assert_eq!(updated.payload["on"], false);
}

// ---------------------------------------------------------------------------------------------
// 4. Light family live: state, brightness and a Light.Set round trip.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn light_family_projects_brightness_and_encodes_light_set() {
    let fixture = boot(ShellyFamily::Light, light_status(), false, &[]).await;
    let harness = &fixture.harness;
    let device = &fixture.device;

    assert_eq!(
        family_command_schema(ShellyFamily::Light).as_str(),
        SWITCH_SCHEMA_TAG,
        "a light is commanded on the switch schema"
    );
    assert_eq!(schemas::brightness().as_str(), BRIGHTNESS_SCHEMA_TAG);

    let baseline = device.poll_hits();
    harness
        .emit_clock_tick(clock_path(), CLOCK_SCHEDULE, 1)
        .expect("clock tick 1");
    device
        .wait_for_polls(baseline + 1, Duration::from_secs(5))
        .await;

    let state = harness
        .next_fact_matching(
            "/shelly-light/light/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("light output fact");
    assert_eq!(state.payload["on"], true);

    let level = harness
        .next_fact_matching(
            "/shelly-light/light/0/level",
            schemas::brightness(),
            Duration::from_secs(5),
        )
        .await
        .expect("brightness fact");
    assert_close(&level.payload["level"], 0.5, "light/0/level");

    let response = harness
        .request(
            "/shelly-light/light/0",
            schemas::switch(),
            json!({ "on": true, "level": 0.25 }),
        )
        .await
        .expect("command response");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(
        response.schema,
        adapter_ack_name(),
        "an accepted command is acknowledged on the non-retained adapter.ack@1"
    );
    assert_eq!(response.payload, json!({ "ok": true }));

    let calls = device.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "Light.Set");
    assert_eq!(calls[0].id, "0");
    assert_eq!(
        calls[0].query.as_deref(),
        Some("id=0&on=true&brightness=25"),
        "a normalized level becomes a 0..=100 integer brightness"
    );

    harness.drain_events();
    let baseline = device.poll_hits();
    harness
        .emit_clock_tick(clock_path(), CLOCK_SCHEDULE, 2)
        .expect("clock tick 2");
    device
        .wait_for_polls(baseline + 1, Duration::from_secs(5))
        .await;
    let updated = harness
        .next_fact_matching(
            "/shelly-light/light/0/level",
            schemas::brightness(),
            Duration::from_secs(5),
        )
        .await
        .expect("the new level must be emitted");
    assert_close(
        &updated.payload["level"],
        0.25,
        "light/0/level after command",
    );
}

// ---------------------------------------------------------------------------------------------
// 5. Cover family live: SafetyClass::Critical, tainted denial, Ask downgrade.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn cover_family_enforces_critical_ask_and_never_leaks_denied_requests() {
    assert_eq!(schemas::cover_schema().safety, SafetyClass::Critical);
    assert_eq!(schemas::cover().as_str(), COVER_SCHEMA_TAG);

    let fixture = boot(ShellyFamily::Cover, cover_status(), false, &[0]).await;
    let harness = &fixture.harness;
    let device = &fixture.device;

    let baseline = device.poll_hits();
    harness
        .emit_clock_tick(clock_path(), CLOCK_SCHEDULE, 1)
        .expect("clock tick 1");
    device
        .wait_for_polls(baseline + 1, Duration::from_secs(5))
        .await;

    let fact = harness
        .next_fact_matching(COVER_PATH, schemas::cover(), Duration::from_secs(5))
        .await
        .expect("cover fact");
    assert_eq!(
        fact.payload["state"], "stopped",
        "the cover state word is normalised to the documented allowlist"
    );
    assert_close(&fact.payload["position"], 0.4, "cover position");
    assert!(fact.provenance().tainted_by_external);

    // (a) A tainted LLM request is denied inside the core, before any encoding.
    let cover_path = Path::new(COVER_PATH).expect("valid cover path");
    let thing_id = harness
        .bus()
        .paths()
        .resolve(&cover_path)
        .expect("the cover should be mounted");
    let mut tainted = Event::request(
        thing_id,
        cover_path,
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
    assert!(
        device.calls().is_empty(),
        "a denied request must never reach the device"
    );

    // (b) The operator's unpinned Allow is downgraded to Ask on the critical schema.
    let pending = harness
        .assert_ask_required(
            &fixture.operator,
            COVER_PATH,
            schemas::cover(),
            json!({ "action": "open" }),
        )
        .await;
    assert!(
        device.calls().is_empty(),
        "nothing may execute while the Ask is suspended"
    );

    let opened = pending.approve().await.expect("approved request response");
    assert!(matches!(opened.kind, EventKind::Response { .. }));
    assert_eq!(
        opened.schema,
        adapter_ack_name(),
        "an accepted cover command is acknowledged on the non-retained adapter.ack@1"
    );
    assert_eq!(opened.payload, json!({ "ok": true }));
    assert!(
        opened.provenance().tainted_by_external,
        "an external command response must preserve external taint"
    );

    let calls = device.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "Cover.Open");
    assert_eq!(calls[0].id, "0");
    assert_eq!(calls[0].query.as_deref(), Some("id=0"));
    assert_eq!(calls[0].param("pos"), None, "Cover.Open takes no position");

    // (c) A second approved Ask closes it.
    let closing = harness
        .assert_ask_required(
            &fixture.operator,
            COVER_PATH,
            schemas::cover(),
            json!({ "action": "close" }),
        )
        .await;
    let closed = closing.approve().await.expect("approved close response");
    assert_eq!(closed.schema, adapter_ack_name());
    assert_eq!(closed.payload, json!({ "ok": true }));
    let calls = device.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].method, "Cover.Close");
    assert_eq!(calls[1].query.as_deref(), Some("id=0"));

    // (d) A position on its own is the only command that drives GoToPosition.
    let positioning = harness
        .assert_ask_required(
            &fixture.operator,
            COVER_PATH,
            schemas::cover(),
            json!({ "position": 0.7 }),
        )
        .await;
    let positioned = positioning
        .approve()
        .await
        .expect("approved position response");
    assert_eq!(positioned.schema, adapter_ack_name());
    let calls = device.calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2].method, "Cover.GoToPosition");
    assert_eq!(calls[2].id, "0");
    assert_eq!(calls[2].query.as_deref(), Some("id=0&pos=70"));
    assert_eq!(calls[2].param("pos"), Some("70"));

    // (e) An action and a position together are contradictory, so they never reach the device.
    let contradictory = harness
        .assert_ask_required(
            &fixture.operator,
            COVER_PATH,
            schemas::cover(),
            json!({ "action": "open", "position": 0.7 }),
        )
        .await;
    let refused = contradictory
        .approve()
        .await
        .expect("correlated error response");
    assert_eq!(refused.schema, adapter_error_name());
    assert_eq!(refused.payload["ok"], false);
    assert_eq!(refused.payload["code"], "unsupported_command");
    assert_eq!(
        device.calls().len(),
        3,
        "a contradictory cover command must never reach the device"
    );

    // (f) A denied Ask never reaches the device.
    let denied_pending = harness
        .assert_ask_required(
            &fixture.operator,
            COVER_PATH,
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
        device.calls().len(),
        3,
        "a denied Ask must never reach the device"
    );
}

// ---------------------------------------------------------------------------------------------
// 6. Credentials: never over plaintext, never in a codec spec, never on the bus.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_static_credential_is_refused_over_plaintext_and_never_leaves_the_vault() {
    // (a) A plaintext device refuses a static credential outright, whatever the handle.
    let refused = ShellyConfig::new(ShellyFamily::Switch, "http://127.0.0.1:9", local_egress())
        .expect("a loopback device base URL is accepted")
        .with_authorization_secret(SECRET_HANDLE)
        .expect_err("a static credential must never be sent over a plaintext device");
    assert!(
        matches!(refused, RuntimeError::InvalidBinding { .. }),
        "expected InvalidBinding, got {refused:?}"
    );

    // (b) The same opaque handle over https is accepted, and only the handle is ever declared.
    let secure = ShellyConfig::new(ShellyFamily::Switch, "https://127.0.0.1:9", local_egress())
        .expect("an https device base URL is accepted")
        .with_authorization_secret(SECRET_HANDLE)
        .expect("an opaque vault handle over https is accepted");
    let adapter = build_shelly_adapter(secure).expect("interpreter builds without I/O");
    let manifest = adapter.manifest();
    assert!(
        manifest
            .sandbox
            .contains(&SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: SECRET_HANDLE.to_string(),
            })),
        "the manifest must declare the opaque handle, never the credential"
    );
    for capability in &manifest.sandbox {
        assert!(
            !format!("{capability:?}").contains(DEVICE_CREDENTIAL),
            "no sandbox capability may carry the credential"
        );
    }

    // (c) A configuration mutated after `new()` is re-validated before it can be mounted.
    let mut mutated =
        ShellyConfig::new(ShellyFamily::Switch, "https://127.0.0.1:9", local_egress())
            .expect("an https device base URL is accepted");
    mutated.device_base_url = "http://127.0.0.1:9".to_string();
    mutated.egress_rule = EgressRule::HostPattern {
        hosts: vec!["device.example.invalid".to_string()],
    };
    let refused = mutated
        .into_host_bindings()
        .expect_err("a mutated plaintext origin with a non-local rule must not become bindings");
    assert!(
        matches!(refused, RuntimeError::InvalidBinding { .. }),
        "expected InvalidBinding, got {refused:?}"
    );

    // (d) No spec the codec produces carries a credential, an Authorization header or a body.
    let codec = ShellyCodec::switch();
    assert_spec_carries_no_credential(&codec.poll_spec(), "poll_spec");
    let body = serde_json::to_vec(&switch_status()).expect("status bytes");
    let (state, _deltas) = codec
        .decode_poll(&ShellyState::default(), 200, &body)
        .expect("a valid poll");
    let command: ShellyCommand =
        serde_json::from_value(json!({ "on": false })).expect("a valid switch command");
    let spec = codec
        .encode_command(
            &state,
            &ThingKey::new("switch/0").expect("a canonical channel key"),
            command,
        )
        .expect("a switch command encodes");
    assert_spec_carries_no_credential(&spec, "encode_command");

    // (e) With the credential sealed in the vault the broker owns, nothing on the bus carries it.
    let fixture = boot(ShellyFamily::Switch, switch_status(), false, &[]).await;
    let harness = &fixture.harness;
    let device = &fixture.device;

    let observer = harness.bus().subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Latest { capacity: 1024 },
    ));

    let baseline = device.poll_hits();
    harness
        .emit_clock_tick(clock_path(), CLOCK_SCHEDULE, 1)
        .expect("clock tick 1");
    device
        .wait_for_polls(baseline + 1, Duration::from_secs(5))
        .await;

    let fact = harness
        .next_fact_matching(
            "/shelly-switch/switch/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("poll fact");
    assert_eq!(fact.payload["on"], true);

    let response = harness
        .request(
            "/shelly-switch/switch/0",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .expect("command response");
    assert_eq!(response.schema, adapter_ack_name());

    assert_eq!(
        device.last_authorization(),
        None,
        "an adapter given no auth injection must send no credential at all"
    );
    let calls = device.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "Switch.Set");
    assert_eq!(calls[0].authorization, None);

    let mut observed = 0usize;
    while let Some(delivery) = observer.try_recv() {
        observed += 1;
        assert!(
            !delivery
                .event
                .payload
                .to_string()
                .contains(DEVICE_CREDENTIAL),
            "no event payload may carry the device credential"
        );
        assert!(
            !delivery.event.path.as_str().contains(DEVICE_CREDENTIAL),
            "no event path may carry the device credential"
        );
    }
    assert!(observed > 0, "the audit observer must actually see events");
    assert!(!fact.payload.to_string().contains(DEVICE_CREDENTIAL));
    assert!(!response.payload.to_string().contains(DEVICE_CREDENTIAL));
}

#[tokio::test]
async fn a_device_that_demands_a_credential_is_never_satisfied_by_a_fabricated_one() {
    // The adapter is given no auth injection, so the device's demand can never be met: the poll
    // is refused, no fact appears, and no credential is invented on the way out.
    let fixture = boot(ShellyFamily::Switch, switch_status(), true, &[]).await;
    let harness = &fixture.harness;
    let device = &fixture.device;

    harness
        .emit_clock_tick(clock_path(), CLOCK_SCHEDULE, 1)
        .expect("clock tick 1");
    device.wait_for_attempts(1, Duration::from_secs(5)).await;

    assert_eq!(
        device.last_authorization(),
        None,
        "the adapter must not invent a credential it was never given"
    );
    assert_eq!(
        device.poll_hits(),
        0,
        "a refused poll is not a successful poll"
    );
    assert!(
        harness
            .next_fact_matching(
                "/shelly-switch/switch/0",
                schemas::switch(),
                Duration::from_millis(400)
            )
            .await
            .is_err(),
        "a refused poll must never become a fact"
    );

    // A request without the credential is refused by the device itself.
    let raw = raw_get_without_authorization(fixture.addr, "/rpc/Shelly.GetStatus").await;
    assert!(
        raw.starts_with("HTTP/1.1 401"),
        "an unauthenticated request must be refused, got:\n{raw}"
    );
}

// ---------------------------------------------------------------------------------------------
// 7. A Shelly RPC error body is an error in both paths and never repeats the device's words.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_rpc_error_body_is_an_error_and_never_becomes_a_fact() {
    let fixture = boot(ShellyFamily::Cover, cover_status(), false, &[0]).await;
    let harness = &fixture.harness;
    let device = &fixture.device;

    // One good poll first, so the cover exists and the codec has seen it.
    let baseline = device.poll_hits();
    harness
        .emit_clock_tick(clock_path(), CLOCK_SCHEDULE, 1)
        .expect("clock tick 1");
    device
        .wait_for_polls(baseline + 1, Duration::from_secs(5))
        .await;
    harness
        .next_fact_matching(COVER_PATH, schemas::cover(), Duration::from_secs(5))
        .await
        .expect("cover fact");
    harness.drain_events();

    device.answer_rpc_error(true);

    // (a) The poll path: HTTP 200 carrying an RPC error body yields no fact at all.
    let baseline = device.poll_hits();
    harness
        .emit_clock_tick(clock_path(), CLOCK_SCHEDULE, 2)
        .expect("clock tick 2");
    device
        .wait_for_polls(baseline + 1, Duration::from_secs(5))
        .await;
    assert!(
        harness
            .next_fact_matching(COVER_PATH, schemas::cover(), Duration::from_millis(400))
            .await
            .is_err(),
        "an RPC error body must never become a fact"
    );

    // (b) The command path: a correlated error, never an ack, and never the device's own words.
    let calls_before = device.calls().len();
    let pending = harness
        .assert_ask_required(
            &fixture.operator,
            COVER_PATH,
            schemas::cover(),
            json!({ "action": "open" }),
        )
        .await;
    let response = pending.approve().await.expect("correlated error response");
    assert_eq!(response.schema, adapter_error_name());
    assert_eq!(response.payload["ok"], false);
    assert!(
        response.payload["code"]
            .as_str()
            .is_some_and(|code| !code.is_empty()),
        "a correlated error must name a machine-readable code: {}",
        response.payload
    );
    let text = response.payload.to_string();
    assert!(
        !text.contains(RPC_ERROR_MESSAGE) && !text.contains("Current position"),
        "the device's own message must never reach the bus: {text}"
    );
    assert_eq!(
        device.calls().len(),
        calls_before + 1,
        "the command reached the device, which answered with an RPC error"
    );
    assert!(
        harness
            .next_fact_matching(COVER_PATH, schemas::cover(), Duration::from_millis(400))
            .await
            .is_err(),
        "a failed command must not emit a fact"
    );
}

// ---------------------------------------------------------------------------------------------
// 8. Pure wire sanity: a hostile status document yields only safe, canonical keys.
// ---------------------------------------------------------------------------------------------

#[test]
fn hostile_status_document_yields_only_safe_canonical_keys() {
    assert_eq!(MAX_CHANNEL_INDEX, 64);
    assert_eq!(schemas::switch().as_str(), SWITCH_SCHEMA_TAG);
    assert_eq!(schemas::temperature().as_str(), TEMPERATURE_SCHEMA_TAG);

    assert_eq!(ShellyFamily::Switch.as_str(), "switch");
    assert_eq!(ShellyFamily::Light.as_str(), "light");
    assert_eq!(ShellyFamily::Cover.as_str(), "cover");
    assert_eq!(ShellyFamily::Switch.command_schema_tag(), SWITCH_SCHEMA_TAG);
    assert_eq!(ShellyFamily::Light.command_schema_tag(), SWITCH_SCHEMA_TAG);
    assert_eq!(ShellyFamily::Cover.command_schema_tag(), COVER_SCHEMA_TAG);
    assert_eq!(ShellyFamily::Light.state_schema_tag(), SWITCH_SCHEMA_TAG);
    assert_eq!(ShellyFamily::Cover.state_schema_tag(), COVER_SCHEMA_TAG);
    assert_eq!(ShellyFamily::default(), ShellyFamily::Switch);

    assert_eq!(ShellyCodec::switch().family(), ShellyFamily::Switch);
    assert_eq!(ShellyCodec::light().family(), ShellyFamily::Light);
    assert_eq!(ShellyCodec::cover().family(), ShellyFamily::Cover);
    assert_eq!(
        ShellyCodec::new(ShellyFamily::Cover).family(),
        ShellyFamily::Cover
    );

    assert_eq!(ShellyReading::Power.key_segment(), "power");
    assert_eq!(ShellyReading::Power.schema_tag(), POWER_SCHEMA_TAG);
    assert_eq!(ShellyReading::Energy.key_segment(), "energy");
    assert_eq!(ShellyReading::Energy.schema_tag(), ENERGY_SCHEMA_TAG);
    assert_eq!(ShellyReading::Temperature.key_segment(), "temperature");
    assert_eq!(
        ShellyReading::Temperature.schema_tag(),
        TEMPERATURE_SCHEMA_TAG
    );
    assert_eq!(ShellyReading::Brightness.key_segment(), "level");
    assert_eq!(
        ShellyReading::Brightness.schema_tag(),
        BRIGHTNESS_SCHEMA_TAG
    );

    let channel = ShellyChannel {
        family: ShellyFamily::Switch,
        index: 0,
    };
    assert_eq!(channel_key(channel).expect("key").as_str(), "switch/0");
    assert_eq!(
        reading_key(channel, ShellyReading::Power)
            .expect("key")
            .as_str(),
        "switch/0/power"
    );
    assert_eq!(
        reading_key(channel, ShellyReading::Energy)
            .expect("key")
            .as_str(),
        "switch/0/energy"
    );
    assert_eq!(
        reading_key(channel, ShellyReading::Temperature)
            .expect("key")
            .as_str(),
        "switch/0/temperature"
    );

    assert_eq!(
        parse_channel_key(&ThingKey::new("switch/0").expect("key")).expect("parses"),
        channel
    );
    for raw in [
        "switch/00",
        "switch/-1",
        "switch/0/power",
        "switch",
        "switch/1/2",
    ] {
        let key = ThingKey::new(raw).expect("a syntactically valid thing key");
        assert!(
            parse_channel_key(&key).is_err(),
            "{raw} is not a canonical channel key"
        );
    }

    // The command shape is closed: a typo never actuates on another field.
    assert!(serde_json::from_value::<ShellyCommand>(json!({ "on": true, "bogus": 1 })).is_err());
    assert_eq!(
        serde_json::from_value::<ShellyCommand>(json!({ "on": true }))
            .expect("deserializes")
            .on,
        Some(true)
    );

    let codec = ShellyCodec::switch();
    let body = serde_json::to_vec(&hostile_status()).expect("serializes");
    let (next, deltas) = codec
        .decode_poll(&ShellyState::default(), 200, &body)
        .expect("a hostile document is still a valid poll");

    let mut keys: Vec<String> = deltas
        .iter()
        .filter_map(|delta| match delta {
            ThingDelta::Upsert { key, .. } => Some(key.as_str().to_string()),
            _ => None,
        })
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "switch/0".to_string(),
            "switch/0/energy".to_string(),
            "switch/0/power".to_string(),
            "switch/0/temperature".to_string(),
            "switch/1".to_string(),
        ],
        "only canonical, in-family channels become upserts"
    );
    // Every key the batch mentions, upsert or removal, stays canonical and device-word free.
    let mut every_key: Vec<String> = deltas
        .iter()
        .map(|delta| delta.key().as_str().to_string())
        .collect();
    every_key.sort();
    for key in &every_key {
        assert!(
            !key.contains(".."),
            "{key} must never contain a traversal segment"
        );
        assert!(!key.contains(':'), "{key} must never carry device text");
    }
    assert_eq!(
        next.channels,
        vec![
            ShellyChannel {
                family: ShellyFamily::Switch,
                index: 0,
            },
            ShellyChannel {
                family: ShellyFamily::Switch,
                index: 1,
            },
        ],
        "the next state lists exactly the projected channels, ascending"
    );

    // A channel that disappears produces a Remove for it and for each of its readings, and a
    // reading that merely stops being reported is removed too.
    let shrinking = serde_json::to_vec(&json!({ "switch:0": { "output": true } })).expect("bytes");
    let (after, removals) = codec
        .decode_poll(&next, 200, &shrinking)
        .expect("a shrinking document is still a valid poll");
    let removed: Vec<String> = removals
        .iter()
        .filter_map(|delta| match delta {
            ThingDelta::Remove { key } => Some(key.as_str().to_string()),
            _ => None,
        })
        .collect();
    for expected in [
        "switch/1",
        "switch/1/power",
        "switch/1/energy",
        "switch/1/temperature",
        "switch/0/power",
        "switch/0/energy",
        "switch/0/temperature",
    ] {
        assert!(
            removed.iter().any(|key| key == expected),
            "{expected} must be removed when it stops being reported"
        );
    }
    assert_eq!(
        after.channels,
        vec![ShellyChannel {
            family: ShellyFamily::Switch,
            index: 0,
        }]
    );

    // Status and body contracts.
    assert!(matches!(
        codec.decode_poll(&ShellyState::default(), 500, b"{}"),
        Err(AlgebraError::UnexpectedStatus { .. })
    ));
    assert!(matches!(
        codec.decode_poll(&ShellyState::default(), 200, b"not json"),
        Err(AlgebraError::Decode { .. })
    ));
    assert!(matches!(
        codec.decode_poll(&ShellyState::default(), 200, b"[1, 2]"),
        Err(AlgebraError::Decode { .. })
    ));
}

#[test]
fn cover_state_words_are_allowlisted_and_an_unknown_word_carries_no_position() {
    let codec = ShellyCodec::cover();
    for word in [
        "open",
        "closed",
        "opening",
        "closing",
        "stopped",
        "calibrating",
    ] {
        let body =
            serde_json::to_vec(&json!({ "cover:0": { "id": 0, "state": word } })).expect("bytes");
        let (_next, deltas) = codec
            .decode_poll(&ShellyState::default(), 200, &body)
            .expect("a cover component with a state word is a valid poll");
        let state = upsert_state(&deltas, "cover/0");
        assert_eq!(
            state["state"], word,
            "{word} is on the documented allowlist"
        );
    }

    // A word this adapter does not model becomes the literal "unknown", and it never invents a
    // position the device did not report.
    let body =
        serde_json::to_vec(&json!({ "cover:0": { "id": 0, "state": "Jammed" } })).expect("bytes");
    let (_next, deltas) = codec
        .decode_poll(&ShellyState::default(), 200, &body)
        .expect("an unmodelled state word is still a valid poll");
    let state = upsert_state(&deltas, "cover/0");
    assert_eq!(
        state["state"], "unknown",
        "an unrecognised device word must become the literal unknown"
    );
    assert!(
        state.get("position").is_none(),
        "an unknown state must not carry a position: {state}"
    );
}

#[test]
fn an_rpc_error_body_is_an_error_in_both_paths_and_never_leaks_the_device_message() {
    let codec = ShellyCodec::cover();
    let status = serde_json::to_vec(&cover_status()).expect("bytes");
    let (state, _deltas) = codec
        .decode_poll(&ShellyState::default(), 200, &status)
        .expect("a valid poll");
    let key = ThingKey::new("cover/0").expect("a canonical channel key");
    let body = serde_json::to_vec(&json!({ "code": RPC_ERROR_CODE, "message": RPC_ERROR_MESSAGE }))
        .expect("bytes");

    let poll_error = codec
        .decode_poll(&state, 200, &body)
        .expect_err("an RPC error body is not a status document");
    let poll_text = poll_error.to_string();
    assert!(
        !poll_text.contains(RPC_ERROR_MESSAGE) && !poll_text.contains("Current position"),
        "the poll error must not repeat the device's own words: {poll_text}"
    );

    let command_error = codec
        .decode_command_response(&state, &key, 200, &body)
        .expect_err("an RPC error body is not a command reply");
    let command_text = command_error.to_string();
    assert!(
        !command_text.contains(RPC_ERROR_MESSAGE) && !command_text.contains("Current position"),
        "the command error must not repeat the device's own words: {command_text}"
    );
}

#[test]
fn a_command_reply_never_becomes_a_response_payload_or_a_delta() {
    let codec = ShellyCodec::switch();
    let status = serde_json::to_vec(&switch_status()).expect("bytes");
    let (state, _deltas) = codec
        .decode_poll(&ShellyState::default(), 200, &status)
        .expect("a valid poll");
    let key = ThingKey::new("switch/0").expect("a canonical channel key");

    // The documented replies: an object for `Switch.Set`, a JSON `null` for the cover and light
    // RPCs. Neither may become a response payload, so the host answers with `adapter.ack@1`.
    for reply in [br#"{"was_on":true}"#.as_slice(), b"null".as_slice()] {
        let (next, deltas, payload) = codec
            .decode_command_response(&state, &key, 200, reply)
            .expect("a 2xx reply is accepted");
        assert!(
            payload.is_none(),
            "a command reply must never become a response payload"
        );
        assert!(
            deltas.is_empty(),
            "a command reply must never become a delta"
        );
        assert_eq!(
            next.channels, state.channels,
            "the next poll is the only source of truth"
        );
    }

    assert!(
        matches!(
            codec.decode_command_response(&state, &key, 500, b""),
            Err(AlgebraError::UnexpectedStatus { .. })
        ),
        "a non-2xx reply must stay an error"
    );
    assert!(
        matches!(
            codec.decode_command_response(
                &state,
                &ThingKey::new("cover/0").expect("a canonical channel key"),
                200,
                b"null"
            ),
            Err(AlgebraError::UnknownThing { .. })
        ),
        "a key from another family must stay unknown"
    );
}

// ---------------------------------------------------------------------------------------------
// 9. Host safety branches: the interpreter refuses bindings it must never run with.
// ---------------------------------------------------------------------------------------------

#[test]
fn a_downgraded_cover_schema_is_refused_by_the_interpreter() {
    let store = Arc::new(VaultStore::with_backend(Box::new(InMemoryVault::new())));
    let broker = Arc::new(EgressBroker::new(Arc::clone(&store)));
    let mut bindings = HostBindings::new(
        "shelly-cover",
        "/shelly-cover",
        "http://127.0.0.1:9",
        local_egress(),
    )
    .expect("loopback bindings");
    // A host that declares `cover@1` as Standard must never get a cover interpreter.
    bindings.push_schema(schemas::cover_schema().with_safety(SafetyClass::Standard));

    let err = match build_shelly_interpreter(ShellyFamily::Cover, bindings, broker) {
        Ok(_) => panic!("a cover@1 downgraded to Standard must be refused"),
        Err(err) => err,
    };
    assert!(
        matches!(err, RuntimeError::InvalidBinding { .. }),
        "expected InvalidBinding, got {err:?}"
    );
}

#[test]
fn a_command_schema_from_another_family_is_refused_by_the_interpreter() {
    let store = Arc::new(VaultStore::with_backend(Box::new(InMemoryVault::new())));
    let broker = Arc::new(EgressBroker::new(Arc::clone(&store)));
    let mut bindings = HostBindings::new(
        "shelly-cover",
        "/shelly-cover",
        "http://127.0.0.1:9",
        local_egress(),
    )
    .expect("loopback bindings");
    // The cover family commands on `cover@1`; `switch@1` must be refused.
    bindings.command_schema = Some(schemas::switch());

    let err = match build_shelly_interpreter(ShellyFamily::Cover, bindings, broker) {
        Ok(_) => panic!("a cover interpreter must refuse the switch command schema"),
        Err(err) => err,
    };
    assert!(
        matches!(err, RuntimeError::InvalidBinding { .. }),
        "expected InvalidBinding, got {err:?}"
    );
}
