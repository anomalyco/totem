#![cfg(feature = "host")]

//! End-to-end proof of the Genie Partner API surface: two credentials, a real vault-brokered
//! OAuth2 refresh, and end-state confirmation before a command is answered.
//!
//! Everything here runs against local HTTP servers bound to an ephemeral loopback port. Nothing
//! in this file ever touches a real host, a real account or a real token, and the refresh
//! transport is the shipped `HttpOAuthRefresher`.
//!
//! What it proves:
//!
//! 1. a clock tick polls `GET /devices`; the vault's OAuth broker detects that the sealed
//!    access token has expired, invokes the refresher this test configured, seals the rotated
//!    tokens, and the egress broker injects the fresh token as `Authorization: Bearer …`
//!    **together with** the separately sealed partner key in `x-api-key`;
//! 2. the API mode carried by the configuration, and nothing else, puts the mount on the Partner
//!    surface: every path the mock API recorded is the device-oriented `/devices` family;
//! 3. the vendor status words map onto `cover@1` state and position, `link_status` and
//!    `battery_level` are carried through, and an `unknown` status claims no position;
//! 4. `cover@1` is `SafetyClass::Critical`: an operator's unpinned path-glob `Allow` is
//!    downgraded to `Ask`, an approval performs `POST /devices/<device>/doors/<n>/command` and the
//!    answer is only produced once the device itself reports `closed`; a denial never reaches the
//!    API. Separately, a tainted LLM request is denied by the core because this fixture's grant
//!    carries `deny_tainted_llm`, not because of the safety class;
//! 5. a command is never answered from the acceptance reply: a close that keeps reporting
//!    `closing` fails with `confirmation_timeout`, and a door that goes back to `open` fails with
//!    `door_reversed` — neither is ever reported as a closed door;
//! 6. with no OAuth credential registered the poll fails closed and the API is never reached;
//! 7. the configuration keeps the opaque `secret://` handles, never a token.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use wrath_adapter_aladdin::codec::{
    AladdinApiMode, AladdinCodec, CoverPayload, COVER_SCHEMA_TAG, GENIE_DEVICES_PATH,
};
use wrath_adapter_aladdin::host::{
    build_aladdin_adapter_with_broker, AladdinConfig, GENIE_API_HOST_PATTERN,
};
use wrath_adapter_sdk::wrath_core::{
    Adapter, BusAction, CoreError, EgressRule, Event, EventKind, Grant, GrantConstraints,
    GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, SafetyClass,
    SandboxCapability, SchemaPattern, SecretMode, SubscriberClass,
};
use wrath_adapter_sdk::{schemas, PollAdapter, TestHarness, ThingKey};
use wrath_adapter_vault::{
    EgressBroker, InMemoryVault, OAuthCredential, SecretEntry, SecretKind, SecretValue, VaultStore,
};

/// Access token sealed in the vault before the test starts. It is already expired.
const EXPIRED_ACCESS_TOKEN: &str = "genie-test-access-token-0";
/// Access token the mock token endpoint hands back, and the only one the mock API accepts.
const FRESH_ACCESS_TOKEN: &str = "genie-test-access-token-1";
/// Refresh token sealed in the vault before the test starts.
const INITIAL_REFRESH_TOKEN: &str = "genie-test-refresh-token-0";
/// Refresh token the mock token endpoint rotates to.
const ROTATED_REFRESH_TOKEN: &str = "genie-test-refresh-token-1";
/// Placeholder OAuth2 client id.
const CLIENT_ID: &str = "genie-test-client";
/// Bare vault secret name behind the bearer handle.
const SECRET_NAME: &str = "genie_oauth";
/// The opaque bearer handle the adapter is configured with. The adapter never sees a token.
const SECRET_HANDLE: &str = "secret://genie_oauth";
/// Bare vault secret name behind the partner API-key handle.
const API_KEY_NAME: &str = "genie_api_key";
/// The opaque API-key handle the adapter is configured with.
const API_KEY_HANDLE: &str = "secret://genie_api_key";
/// The partner key the mock API demands in `x-api-key`.
const API_KEY_VALUE: &str = "genie-test-partner-key";
/// Reserved vault name the OAuth broker seals the full refresh bundle under.
const OAUTH_BUNDLE_NAME: &str = "__oauth_bundle:genie_oauth";
/// The device every test uses.
const DEVICE_ID: &str = "dev-1";
/// The door on that device.
const DOOR_NUMBER: u32 = 1;
/// The key segment that addresses it: `<device id>-<door number>`.
const DOOR_ID: &str = "dev-1-1";
/// Bus path of that door.
const DOOR_PATH: &str = "/aladdin/doors/dev-1-1";
/// Clock path every tick is emitted on.
const CLOCK_PATH: &str = "/adapters/clock/aladdin-poll";
/// Path the mock API serves the device list on.
const PARTNER_DEVICES_PATH: &str = "/devices";
/// Path the mock API serves door commands on.
const PARTNER_COMMAND_PATH: &str = "/devices/dev-1/doors/1/command";
/// How long the host waits between two status reads in these tests.
const CONFIRM_INTERVAL: Duration = Duration::from_millis(200);
/// How long a command may wait for its end state in these tests.
const CONFIRM_TIMEOUT: Duration = Duration::from_millis(2_000);
/// How long a door may keep reporting its starting position in these tests.
///
/// Three of the 200 ms poll intervals, as the codec's historical default, so a scripted
/// reversal past this grace is still observed inside the two second timeout. The production
/// host default is 25 seconds; these compressed timings keep the suite fast.
const STARTUP_GRACE: Duration = Duration::from_millis(600);
/// Bus deadline the confirmation tests submit their requests with.
const REQUEST_DEADLINE_MS: u64 = 20_000;

// ---------------------------------------------------------------------------------------------
// Small pure helpers used to assert on what the vault sealed.
// ---------------------------------------------------------------------------------------------

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard, padded base64 of `input`, so a test can compare against a sealed bundle field.
fn base64_standard(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() / 3 * 4 + 4);
    for chunk in input.chunks(3) {
        let first = chunk.first().copied().unwrap_or_default();
        let second = chunk.get(1).copied().unwrap_or_default();
        let third = chunk.get(2).copied().unwrap_or_default();

        out.push(char::from(
            BASE64_ALPHABET[usize::from(first >> 2) % BASE64_ALPHABET.len()],
        ));
        out.push(char::from(
            BASE64_ALPHABET
                [usize::from(((first & 0b0000_0011) << 4) | (second >> 4)) % BASE64_ALPHABET.len()],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                BASE64_ALPHABET[usize::from(((second & 0b0000_1111) << 2) | (third >> 6))
                    % BASE64_ALPHABET.len()],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(
                BASE64_ALPHABET[usize::from(third & 0b0011_1111) % BASE64_ALPHABET.len()],
            ));
        } else {
            out.push('=');
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// (a) A mock OAuth2 token endpoint.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct MockTokenEndpoint {
    hits: Arc<AtomicUsize>,
    last_body: Arc<Mutex<Option<String>>>,
}

impl MockTokenEndpoint {
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn last_body(&self) -> Option<String> {
        self.last_body
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

async fn token_endpoint(
    State(state): State<MockTokenEndpoint>,
    body: String,
) -> Result<Json<Value>, StatusCode> {
    *state
        .last_body
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(body.clone());

    if !body.contains("grant_type=refresh_token") {
        return Err(StatusCode::BAD_REQUEST);
    }
    state.hits.fetch_add(1, Ordering::SeqCst);

    Ok(Json(json!({
        "access_token": FRESH_ACCESS_TOKEN,
        "refresh_token": ROTATED_REFRESH_TOKEN,
        "token_type": "Bearer",
        "expires_in": 3600,
    })))
}

async fn spawn_mock_token_endpoint() -> (String, MockTokenEndpoint) {
    let state = MockTokenEndpoint::default();
    let app = Router::new()
        .route("/oauth2/token", post(token_endpoint))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock token endpoint should bind an ephemeral loopback port");
    let addr = listener
        .local_addr()
        .expect("mock token endpoint should have a local address");
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("mock token endpoint should serve");
    });

    (format!("http://{addr}"), state)
}

// ---------------------------------------------------------------------------------------------
// (b) A mock Genie Partner API that demands both credentials and can script a door's status.
// ---------------------------------------------------------------------------------------------

/// One simulated door: what the list reports, and what the next status reads will report.
#[derive(Clone)]
struct DoorSim {
    status: String,
    reject_command: bool,
    link_status: Option<String>,
    battery_level: Option<u8>,
    /// Statuses the single-door status reads return, in order.
    queue: VecDeque<String>,
    /// When set, every status read reports this word and the queue is ignored.
    hold: Option<String>,
    /// Statuses a close command makes the door report, in order.
    close_script: Option<Vec<String>>,
    /// Statuses an open command makes the door report, in order.
    open_script: Option<Vec<String>>,
}

impl DoorSim {
    fn new(status: &str) -> Self {
        Self {
            status: status.to_string(),
            reject_command: false,
            link_status: Some("connected".to_string()),
            battery_level: Some(91),
            queue: VecDeque::new(),
            hold: None,
            close_script: None,
            open_script: None,
        }
    }

    /// Advances one status read and returns the word it reports.
    fn next_status(&mut self) -> String {
        if let Some(held) = self.hold.clone() {
            self.status = held.clone();
            return held;
        }
        if let Some(next) = self.queue.pop_front() {
            self.status = next.clone();
            return next;
        }
        self.status.clone()
    }

    /// Applies the transition a command starts: a scripted one when the test configured it, the
    /// hold when the test wants the door to stay put, and the ordinary motion otherwise.
    fn accept_command(&mut self, scripted: Option<Vec<String>>, default: &[&str]) {
        if let Some(words) = scripted {
            self.hold = None;
            self.queue = words.into();
        } else if self.hold.is_none() {
            self.queue = default.iter().map(|word| (*word).to_string()).collect();
        }
    }

    fn as_json(&self, door_number: u32) -> Value {
        json!({
            "index": door_number,
            "name": "Main",
            "status": self.status,
            "link_status": self.link_status,
            "batteryLevel": self.battery_level,
        })
    }
}

#[derive(Clone, Default)]
struct MockGenieApi {
    doors: Arc<Mutex<HashMap<String, DoorSim>>>,
    poll_hits: Arc<AtomicUsize>,
    status_hits: Arc<AtomicUsize>,
    command_hits: Arc<AtomicUsize>,
    last_authorization: Arc<Mutex<Option<String>>>,
    last_api_key: Arc<Mutex<Option<String>>>,
    last_command_body: Arc<Mutex<Option<String>>>,
    requested_paths: Arc<Mutex<Vec<String>>>,
}

impl MockGenieApi {
    fn with_door(status: &str) -> Self {
        let api = Self::default();
        api.doors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(door_key(), DoorSim::new(status));
        api
    }

    fn with<F: FnOnce(&mut DoorSim)>(&self, edit: F) {
        let mut doors = self
            .doors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(door) = doors.get_mut(&door_key()) {
            edit(door);
        }
    }

    fn set_status(&self, status: &str) {
        self.with(|door| {
            door.status = status.to_string();
            door.queue.clear();
            door.hold = None;
        });
    }

    /// Scripts the statuses a close command makes the door report, in order.
    fn script_close(&self, statuses: &[&str]) {
        self.with(|door| {
            door.close_script = Some(statuses.iter().map(|word| (*word).to_string()).collect());
        });
    }

    /// Makes every status read report `status`, forever, whatever command is accepted.
    fn hold(&self, status: &str) {
        self.with(|door| {
            door.queue.clear();
            door.hold = Some(status.to_string());
        });
    }

    fn poll_hits(&self) -> usize {
        self.poll_hits.load(Ordering::SeqCst)
    }

    fn status_hits(&self) -> usize {
        self.status_hits.load(Ordering::SeqCst)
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

    fn record_path(&self, path: &str) {
        self.requested_paths
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(path.to_string());
    }

    fn record_credentials(&self, headers: &HeaderMap) {
        let seen = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        *self
            .last_authorization
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = seen;
        let key = headers
            .get("x-api-key")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        *self
            .last_api_key
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = key;
    }
}

fn door_key() -> String {
    format!("{DEVICE_ID}/{DOOR_NUMBER}")
}

fn authorized(headers: &HeaderMap) -> bool {
    let expected = format!("Bearer {FRESH_ACCESS_TOKEN}");
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(expected.as_str())
        && headers
            .get("x-api-key")
            .and_then(|value| value.to_str().ok())
            == Some(API_KEY_VALUE)
}

async fn list_doors(
    State(state): State<MockGenieApi>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    state.record_path(uri.path());
    state.record_credentials(&headers);
    if !authorized(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    state.poll_hits.fetch_add(1, Ordering::SeqCst);
    state.status_hits.fetch_add(1, Ordering::SeqCst);

    let mut devices: std::collections::BTreeMap<String, Vec<Value>> =
        std::collections::BTreeMap::new();
    let mut doors = state
        .doors
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for (key, door) in doors.iter_mut() {
        let (device_id, number) = key.split_once('/').unwrap_or((DEVICE_ID, "1"));
        let door_number = number.parse().unwrap_or(DOOR_NUMBER);
    door.next_status();
        devices
            .entry(device_id.to_string())
            .or_default()
            .push(door.as_json(door_number));
    }

    let devices: Vec<Value> = devices
        .into_iter()
        .map(|(id, doors)| json!({ "id": id, "name": "Garage", "doors": doors }))
        .collect();

    Ok(Json(json!({ "devices": devices })))
}

async fn door_command(
    State(state): State<MockGenieApi>,
    AxumPath((device_id, door_number)): AxumPath<(String, u32)>,
    uri: Uri,
    headers: HeaderMap,
    body: String,
) -> Result<Json<Value>, StatusCode> {
    state.record_path(uri.path());
    state.record_credentials(&headers);
    if !authorized(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    state.command_hits.fetch_add(1, Ordering::SeqCst);
    *state
        .last_command_body
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(body.clone());

    let command: Value = serde_json::from_str(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let verb = command
        .get("command")
        .and_then(Value::as_str)
        .ok_or(StatusCode::BAD_REQUEST)?;

    let key = format!("{device_id}/{door_number}");
    let mut doors = state
        .doors
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let door = doors.get_mut(&key).ok_or(StatusCode::NOT_FOUND)?;
    if door.reject_command {
        return Err(StatusCode::BAD_REQUEST);
    }

    // The command is *accepted*: the door starts moving, and only later reaches its end state.
    match verb {
        "open" => {
            let scripted = door.open_script.clone();
            door.accept_command(scripted, &["opening", "open"]);
        }
        "close" => {
            let scripted = door.close_script.clone();
            door.accept_command(scripted, &["closing", "closed"]);
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    }

    Ok(Json(json!({})))
}

/// Records any request the adapter made that is not part of the Partner surface.
async fn record_unexpected(State(state): State<MockGenieApi>, uri: Uri) -> StatusCode {
    state.record_path(uri.path());
    StatusCode::NOT_FOUND
}

async fn spawn_mock_genie_api(initial_state: &str) -> (String, MockGenieApi) {
    let state = MockGenieApi::with_door(initial_state);
    let app = Router::new()
        .route(PARTNER_DEVICES_PATH, get(list_doors))
        .route(
            "/devices/{device_id}/doors/{door_number}/command",
            post(door_command),
        )
        .fallback(record_unexpected)
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock API should bind an ephemeral loopback port");
    let addr = listener
        .local_addr()
        .expect("mock API should have a local address");
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("mock API should serve");
    });

    (format!("http://{addr}"), state)
}

// ---------------------------------------------------------------------------------------------
// The fixture: two mock servers, a real vault + OAuth broker, a real bus.
// ---------------------------------------------------------------------------------------------

struct Fixture {
    harness: TestHarness,
    operator: PrincipalId,
    llm_agent: PrincipalId,
    api: MockGenieApi,
    token_endpoint: MockTokenEndpoint,
    store: Arc<VaultStore>,
    adapter_principal: PrincipalId,
}

async fn boot(initial_state: &str, register_credential: bool) -> Fixture {
    let (token_base_url, token_endpoint) = spawn_mock_token_endpoint().await;
    let (api_base_url, api) = spawn_mock_genie_api(initial_state).await;

    // The bus must exist before the interpreter's manifest is stamped.
    let harness = TestHarness::new();

    let store = Arc::new(VaultStore::with_backend(Box::new(InMemoryVault::new())));
    // The shipped refresh transport, wired exactly as the daemon wires it.
    let broker = Arc::new(EgressBroker::with_http_oauth(Arc::clone(&store)));
    let oauth = Arc::clone(broker.oauth());

    // The API mode, both credential handles and the confirmation timing all travel inside the
    // configuration; nothing here names a mode for the interpreter builder.
    let config = AladdinConfig::new(
        api_base_url,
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
    .with_api_mode(AladdinApiMode::GenieOAuth2)
    .with_confirm_poll_interval(CONFIRM_INTERVAL)
    .with_confirm_timeout(CONFIRM_TIMEOUT)
    .with_startup_grace(STARTUP_GRACE);

    let interpreter = Arc::new(
        build_aladdin_adapter_with_broker(config, Arc::clone(&broker))
            .expect("interpreter should build from the configuration"),
    );
    let adapter_principal = interpreter.manifest().principal.clone();

    // The partner API key is a separate sealed secret, bound to the adapter's own principal and
    // to the destination host.
    store
        .put(SecretEntry::new(
            adapter_principal.clone(),
            API_KEY_NAME,
            vec!["127.0.0.1".to_string()],
            SecretKind::CloudToken,
            SecretValue::from_utf8(API_KEY_VALUE),
            None,
        ))
        .expect("the partner API key should seal in the vault");

    if register_credential {
        oauth
            .register(
                adapter_principal.clone(),
                SECRET_NAME,
                OAuthCredential {
                    token_auth: Default::default(),
                    pkce_bootstrap: None,
                    token_url: format!("{token_base_url}/oauth2/token"),
                    client_id: CLIENT_ID.to_string(),
                    client_secret: None,
                    access_token: SecretValue::from_utf8(EXPIRED_ACCESS_TOKEN),
                    refresh_token: Some(SecretValue::from_utf8(INITIAL_REFRESH_TOKEN)),
                    scopes: vec!["doors.read".to_string(), "doors.write".to_string()],
                    allowed_hosts: vec!["127.0.0.1".to_string()],
                    expires_at: Some(Utc::now() - ChronoDuration::hours(1)),
                },
            )
            .expect("the OAuth credential should seal in the vault");
    }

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
        api,
        token_endpoint,
        store,
        adapter_principal,
    }
}

/// Pins the operator's `Request` on the mounted door so a long-deadline request needs no `Ask`.
fn pin_operator_requests(fixture: &Fixture) {
    fixture
        .harness
        .pin_path(
            &fixture.operator,
            BusAction::Request,
            DOOR_PATH,
            SchemaPattern::Exact(schemas::cover()),
        )
        .expect("pinned operator request grant");
}

/// Wait for the startup poll without queuing another read that could race the command.
async fn prime(fixture: &Fixture) {
    fixture
        .harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
        .await
        .expect("the priming poll should emit a cover fact");
}

// ---------------------------------------------------------------------------------------------
// 1. A clock tick polls the Partner surface through a freshly refreshed bearer token and a
//    separately sealed partner key.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn vault_broker_refreshes_an_expired_access_token_and_injects_both_credentials() {
    let fixture = boot("closed", true).await;
    let harness = &fixture.harness;

    // The codec in Partner mode describes the vendor surface. The paths are read from the specs
    // the codec returns, never from a path helper.
    let codec = AladdinCodec::genie_oauth2();
    assert!(matches!(codec.mode(), AladdinApiMode::GenieOAuth2));
    let poll_spec = codec.poll_spec();
    assert_eq!(poll_spec.relative_path, GENIE_DEVICES_PATH);
    assert_eq!(poll_spec.relative_path, "/devices");
    poll_spec
        .validate()
        .expect("the partner poll spec is host-safe");
    let command_spec = codec
        .encode_command(
            &Default::default(),
            &ThingKey::new(format!("doors/{DOOR_ID}")).expect("valid door key"),
            CoverPayload {
                action: Some("open".to_string()),
                ..CoverPayload::default()
            },
        )
        .expect("the partner command encodes");
    assert_eq!(command_spec.relative_path, "/devices/dev-1/doors/1/command");
    command_spec
        .validate()
        .expect("the partner command spec is host-safe");

    harness
        .emit_clock_tick(CLOCK_PATH, "aladdin-poll", 1)
        .expect("clock tick 1");

    let fact = harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
        .await
        .expect("the poll should emit a cover fact");
    assert_eq!(fact.payload["state"], "closed");
    assert_eq!(fact.payload["position"], 0.0);
    assert_eq!(fact.payload["link_status"], "connected");
    assert_eq!(fact.payload["battery_level"], 91);
    assert!(
        fact.provenance().tainted_by_external,
        "cloud-derived facts must stay tainted"
    );

    // The vault's OAuth broker detected the expired access token and invoked the refresher this
    // test configured. What that refresher sent on the wire is the test's own transport, not
    // production behaviour of this crate; what matters here is that the broker called it with
    // the sealed credential.
    assert!(
        fixture.token_endpoint.hits() >= 1,
        "the configured refresher must have been invoked"
    );
    let token_request = fixture
        .token_endpoint
        .last_body()
        .expect("the token endpoint recorded a request body");
    assert!(
        token_request.contains("grant_type=refresh_token"),
        "unexpected token request body: {token_request}"
    );
    assert!(
        token_request.contains(&format!("refresh_token={INITIAL_REFRESH_TOKEN}")),
        "the sealed refresh token must be what was presented: {token_request}"
    );

    // The broker sealed what the refresher returned: the rotated refresh token and the fresh
    // access token are both in the vault.
    let access_entry = fixture
        .store
        .get(&fixture.adapter_principal, SECRET_NAME)
        .expect("vault read should succeed")
        .expect("the access token entry should exist");
    assert_eq!(
        access_entry.value.as_str().expect("utf-8 token"),
        FRESH_ACCESS_TOKEN,
        "the broker must have replaced the expired access token"
    );

    let bundle_entry = fixture
        .store
        .get(&fixture.adapter_principal, OAUTH_BUNDLE_NAME)
        .expect("vault read should succeed")
        .expect("the sealed OAuth bundle should exist");
    let bundle: Value =
        serde_json::from_slice(bundle_entry.value.as_bytes()).expect("bundle should be JSON");
    assert_eq!(
        bundle["refresh_token_b64"],
        json!(base64_standard(ROTATED_REFRESH_TOKEN.as_bytes())),
        "the rotated refresh token must be sealed"
    );
    assert_eq!(
        bundle["access_token_b64"],
        json!(base64_standard(FRESH_ACCESS_TOKEN.as_bytes())),
    );

    // The egress broker injected both credentials: the refreshed bearer token and the sealed
    // partner key.
    let expected_authorization = format!("Bearer {FRESH_ACCESS_TOKEN}");
    assert_eq!(
        fixture.api.last_authorization().as_deref(),
        Some(expected_authorization.as_str()),
        "the host must inject the refreshed access token"
    );
    assert_eq!(
        fixture.api.last_api_key().as_deref(),
        Some(API_KEY_VALUE),
        "the host must inject the separately sealed partner key"
    );

    let paths = fixture.api.requested_paths();
    assert!(
        paths.iter().any(|path| path == PARTNER_DEVICES_PATH),
        "the poll must hit /devices, saw {paths:?}"
    );
    assert!(
        paths.iter().all(|path| !path.starts_with("/v1")),
        "no placeholder /v1 path may ever be requested, saw {paths:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// 2. The configuration alone selects the wire: the API records /devices paths only.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_configured_api_mode_puts_the_mount_on_the_partner_surface() {
    let fixture = boot("closed", true).await;
    let harness = &fixture.harness;

    // The mount polls on start, so the API is reached before any clock tick.
    fixture.api.wait_for_polls(1, Duration::from_secs(5)).await;

    harness
        .emit_clock_tick(CLOCK_PATH, "aladdin-poll", 1)
        .expect("clock tick 1");
    fixture.api.wait_for_polls(2, Duration::from_secs(5)).await;

    let paths = fixture.api.requested_paths();
    assert!(
        !paths.is_empty(),
        "the mount must have reached the mock API"
    );
    assert!(
        paths.iter().all(|path| path.starts_with("/devices")),
        "every recorded path must be on the Partner surface, saw {paths:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// 3. The vendor status words land on cover state and position; unknown claims no position.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn partner_status_words_reach_cover_state_position_link_and_battery() {
    let fixture = boot("closed", true).await;
    let harness = &fixture.harness;

    let mut sequence = 1_u64;
    for (word, position) in [
        ("open", 1.0),
        ("opening", 0.5),
        ("closed", 0.0),
        ("closing", 0.5),
    ] {
        sequence += 1;
        fixture.api.set_status(word);
        harness
            .emit_clock_tick(CLOCK_PATH, "aladdin-poll", sequence)
            .expect("clock tick");

        let fact = harness
            .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
            .await
            .unwrap_or_else(|err| panic!("no cover fact for status '{word}': {err}"));
        assert_eq!(fact.payload["state"], word, "state word for '{word}'");
        assert_eq!(fact.payload["position"], position, "position for '{word}'");
    }

    // A word outside the vendor vocabulary keeps its text and claims no position at all.
    for word in ["unknown", "jammed"] {
        sequence += 1;
        fixture.api.set_status(word);
        harness
            .emit_clock_tick(CLOCK_PATH, "aladdin-poll", sequence)
            .expect("clock tick");

        let fact = harness
            .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
            .await
            .unwrap_or_else(|err| panic!("no cover fact for status '{word}': {err}"));
        assert_eq!(fact.payload["state"], word, "state word for '{word}'");
        assert!(
            fact.payload.get("position").is_none(),
            "'{word}' must claim no position, got {}",
            fact.payload
        );
    }

    // The vendor's link word and battery reading are carried through verbatim.
    fixture.api.with(|door| {
        door.link_status = Some("not_config".to_string());
        door.battery_level = Some(12);
        door.status = "closed".to_string();
    });
    sequence += 1;
    harness
        .emit_clock_tick(CLOCK_PATH, "aladdin-poll", sequence)
        .expect("clock tick");
    let fact = harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
        .await
        .expect("cover fact for the reconfigured link");
    assert_eq!(fact.payload["link_status"], "not_config");
    assert_eq!(fact.payload["battery_level"], 12);

    let paths = fixture.api.requested_paths();
    assert!(
        paths.iter().all(|path| !path.starts_with("/v1")),
        "no placeholder /v1 path may ever be requested, saw {paths:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// 4. SafetyClass::Critical: tainted LLM denial, Ask, approval, denial — and the approval is
//    only answered once the device itself reports the requested end state.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn genie_critical_commands_ask_first_and_are_answered_only_by_the_observed_end_state() {
    let fixture = boot("closed", true).await;
    let harness = &fixture.harness;

    prime(&fixture).await;

    // (a) A tainted LLM request is denied inside the core, before any encoding.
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
        fixture.api.command_hits(),
        0,
        "a denied request must never reach the API"
    );

    // (b) The operator's unpinned Allow is downgraded to Ask on the critical schema.
    let pending = harness
        .assert_ask_required(
            &fixture.operator,
            DOOR_PATH,
            schemas::cover(),
            json!({ "action": "open" }),
        )
        .await;
    assert_eq!(
        fixture.api.command_hits(),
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
    assert_eq!(
        opened.payload["confirmed"], true,
        "the answer must say the end state was observed"
    );
    assert_eq!(fixture.api.command_hits(), 1);
    assert!(
        fixture.api.status_hits() >= 2,
        "the command must have been confirmed by reading the door status, saw {}",
        fixture.api.status_hits()
    );

    let expected_authorization = format!("Bearer {FRESH_ACCESS_TOKEN}");
    assert_eq!(
        fixture.api.last_authorization().as_deref(),
        Some(expected_authorization.as_str()),
        "the command must carry the refreshed bearer token"
    );
    assert_eq!(
        fixture.api.last_api_key().as_deref(),
        Some(API_KEY_VALUE),
        "the command must carry the sealed partner key"
    );
    assert_eq!(
        fixture.api.last_command_body().as_deref(),
        Some("{\"command\":\"open\"}"),
        "the Partner actuation endpoint takes a command verb"
    );
    let paths = fixture.api.requested_paths();
    assert!(
        paths
            .iter()
            .any(|path| path == "/devices/dev-1/doors/1/command"),
        "the command must be POSTed to the Partner open path, saw {paths:?}"
    );
    assert!(
        paths.iter().any(|path| path == PARTNER_DEVICES_PATH),
        "the confirmation must read the door status, saw {paths:?}"
    );

    // (c) A second approved Ask closes the door, and the answer waits for `closed`.
    fixture.api.script_close(&["closing", "closing", "closed"]);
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
    assert_eq!(closed.payload["confirmed"], true);
    assert_eq!(fixture.api.command_hits(), 2);
    let paths = fixture.api.requested_paths();
    assert_eq!(
        paths
            .iter()
            .filter(|path| *path == PARTNER_COMMAND_PATH)
            .count(),
        2,
        "one open and one close command share the Partner command path, saw {paths:?}"
    );
    assert_eq!(
        fixture.api.last_command_body().as_deref(),
        Some("{\"command\":\"close\"}"),
        "the second command must be a close"
    );

    // (d) A denied Ask never reaches the API.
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
        fixture.api.command_hits(),
        2,
        "a denied Ask must never reach the API"
    );
}

// ---------------------------------------------------------------------------------------------
// 5. A command is never answered from the acceptance reply: progress facts on the way, an
//    explicit error when the end state is never observed.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn genie_bad_request_checks_the_door_once_and_only_confirms_the_target() {
    for (action, cached, actual, at_target) in [
        ("open", "closed", "open", true),
        ("close", "open", "closed", true),
        ("open", "open", "open", true),
        ("close", "closed", "closed", true),
        ("open", "open", "closed", false),
        ("close", "closed", "open", false),
    ] {
        let fixture = boot(cached, true).await;
        pin_operator_requests(&fixture);
        prime(&fixture).await;
        fixture.harness.drain_events();
        fixture.api.set_status(actual);
        fixture.api.with(|door| door.reject_command = true);

        let request = fixture.harness.request_as(
            &fixture.operator,
            DOOR_PATH,
            schemas::cover(),
            json!({ "action": action }),
            REQUEST_DEADLINE_MS,
        );
        let response = tokio::time::timeout(CONFIRM_INTERVAL, request)
            .await
            .expect("a rejected command should skip the initial poll delay")
            .expect("command response");
        assert_eq!(
            fixture.api.requested_paths(),
            [
                PARTNER_DEVICES_PATH,
                PARTNER_COMMAND_PATH,
                PARTNER_DEVICES_PATH
            ]
        );
        if at_target {
            assert_eq!(response.schema, schemas::cover());
            assert_eq!(response.payload["confirmed"], true);
            assert_eq!(response.payload["state"], actual);
        } else {
            assert_eq!(response.schema, wrath_adapter_sdk::adapter_error_name());
            assert_eq!(response.payload["code"], "unexpected_status");
            assert!(response.payload["message"]
                .as_str()
                .is_some_and(|message| message.contains("400")));
            assert_eq!(response.payload["ok"], false);
            assert!(response.payload.get("confirmed").is_none());
        }
        let fact = fixture
            .harness
            .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(1))
            .await
            .expect("fresh cover fact");
        assert_eq!(fact.payload["state"], actual);
    }
}

#[tokio::test]
async fn a_close_is_answered_only_after_the_device_reports_closed() {
    let fixture = boot("open", true).await;
    let harness = &fixture.harness;
    pin_operator_requests(&fixture);
    prime(&fixture).await;
    harness.drain_events();

    fixture.api.script_close(&["closing", "closing", "closed"]);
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

    // The intermediate `closing` observations were emitted as facts on the way.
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
    assert!(
        fixture.api.status_hits() >= 3,
        "every scripted observation must have been read, saw {}",
        fixture.api.status_hits()
    );
}

#[tokio::test]
async fn a_close_that_never_reaches_closed_fails_with_confirmation_timeout() {
    let fixture = boot("open", true).await;
    let harness = &fixture.harness;
    pin_operator_requests(&fixture);
    prime(&fixture).await;
    harness.drain_events();

    // The device accepts the command and keeps moving for ever.
    fixture.api.hold("closing");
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
        wrath_adapter_sdk::adapter_error_name(),
        "an unconfirmed command must be answered with an error, never with a closed door"
    );
    assert_eq!(response.payload["ok"], false);
    assert_eq!(response.payload["code"], "confirmation_timeout");
    assert!(
        !response
            .payload
            .to_string()
            .contains("\"state\":\"closed\""),
        "the failure must never claim the door is closed: {}",
        response.payload
    );
    assert!(
        fixture.api.status_hits() >= 3,
        "the host must have kept reading the status until the wait expired, saw {}",
        fixture.api.status_hits()
    );
}

#[tokio::test]
async fn a_door_that_goes_back_to_open_fails_instead_of_claiming_closed() {
    let fixture = boot("open", true).await;
    let harness = &fixture.harness;
    pin_operator_requests(&fixture);
    prime(&fixture).await;
    harness.drain_events();

    // The door starts closing and then reports `open` again, past the startup grace period.
    fixture.api.script_close(&["closing", "closing", "closing", "open", "open", "open"]);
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

    assert_eq!(response.schema, wrath_adapter_sdk::adapter_error_name());
    assert_eq!(response.payload["ok"], false);
    assert_eq!(response.payload["code"], "door_reversed");
}

#[tokio::test]
async fn a_door_that_stops_part_way_fails_with_closed_timeout_and_no_position() {
    let fixture = boot("open", true).await;
    let harness = &fixture.harness;
    pin_operator_requests(&fixture);
    prime(&fixture).await;
    harness.drain_events();

    // The door starts closing and then the vendor reports it stopped before it finished.
    fixture.api.script_close(&[
        "closing",
        "timeout_closing",
        "timeout_closing",
        "timeout_closing",
        "timeout_closing",
        "timeout_closing",
    ]);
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

    assert_eq!(response.schema, wrath_adapter_sdk::adapter_error_name());
    assert_eq!(response.payload["ok"], false);
    assert_eq!(
        response.payload["code"], "closed_timeout",
        "a door that stopped part-way is named, not reported as a generic fault or a timeout: {}",
        response.payload
    );

    let mut saw_stopped = false;
    while let Ok(fact) = harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_millis(200))
        .await
    {
        if fact.payload["state"] == "closed_timeout" {
            saw_stopped = true;
            assert!(
                fact.payload.get("position").is_none(),
                "a stopped door claims no position: {}",
                fact.payload
            );
            assert_eq!(fact.payload["fault"], "closed_timeout");
            assert!(fact.payload.get("obstruction").is_none());
        }
    }
    assert!(saw_stopped, "the stopped state must be visible as a fact");
}

// ---------------------------------------------------------------------------------------------
// 6. Fail closed: no credential, no request.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn genie_poll_fails_closed_without_a_registered_oauth_credential() {
    let fixture = boot("closed", false).await;
    let harness = &fixture.harness;

    harness
        .emit_clock_tick(CLOCK_PATH, "aladdin-poll", 1)
        .expect("clock tick 1");

    let fact = harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(1))
        .await;
    assert!(
        fact.is_err(),
        "no sealed credential means no cover@1 fact, got {fact:?}"
    );

    assert_eq!(
        fixture.api.poll_hits(),
        0,
        "the adapter must never fall back to an unauthenticated request"
    );
    let paths = fixture.api.requested_paths();
    assert!(
        paths.is_empty(),
        "the API must never be reached without a credential, saw {paths:?}"
    );
    assert_eq!(
        fixture.token_endpoint.hits(),
        0,
        "nothing may refresh a credential that was never registered"
    );
}

// ---------------------------------------------------------------------------------------------
// 7. Configuration: two opaque handles, the critical cover schema, no raw tokens.
// ---------------------------------------------------------------------------------------------

#[test]
fn partner_configuration_keeps_opaque_handles_and_the_critical_cover_schema() {
    let egress = EgressRule::HostPattern {
        hosts: vec![GENIE_API_HOST_PATTERN.to_string()],
    };

    let raw = AladdinConfig::new(
        "https://api.aladdinconnect.example.com",
        FRESH_ACCESS_TOKEN,
        egress.clone(),
    );
    assert!(
        raw.is_err(),
        "a raw token must never be accepted as a handle"
    );

    let bare_name = AladdinConfig::new(
        "https://api.aladdinconnect.example.com",
        SECRET_NAME,
        egress.clone(),
    );
    assert!(
        bare_name.is_err(),
        "the handle must be a secret:// reference"
    );

    let genie = AladdinConfig::new(
        "https://api.aladdinconnect.example.com",
        SECRET_HANDLE,
        egress.clone(),
    )
    .expect("a secret:// handle is accepted")
    .with_api_key_secret_handle(API_KEY_HANDLE)
    .expect("an opaque API-key handle is accepted")
    .with_initial_doors([DOOR_ID])
    .expect("a safe door id is accepted")
    .with_api_mode(AladdinApiMode::GenieOAuth2);
    assert!(matches!(&genie.api_mode, AladdinApiMode::GenieOAuth2));
    assert_eq!(genie.confirm_timeout, Duration::from_millis(45_000));
    assert_eq!(genie.confirm_poll_interval, Duration::from_millis(2_000));

    // A raw API key is refused exactly like a raw bearer token.
    assert!(AladdinConfig::new(
        "https://api.aladdinconnect.example.com",
        SECRET_HANDLE,
        egress.clone(),
    )
    .expect("handle accepted")
    .with_api_key_secret_handle(API_KEY_VALUE)
    .is_err());

    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    let interpreter =
        build_aladdin_adapter_with_broker(genie, broker).expect("interpreter builds without I/O");
    let manifest = interpreter.manifest();

    assert!(
        manifest
            .sandbox
            .contains(&SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: SECRET_HANDLE.to_string(),
            })),
        "the manifest must declare the bearer handle, never the credential"
    );
    assert!(
        manifest
            .sandbox
            .contains(&SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: API_KEY_HANDLE.to_string(),
            })),
        "the manifest must declare the API-key handle too"
    );

    let manifest_json = serde_json::to_value(manifest).expect("manifest serializes");
    let manifest_text = manifest_json.to_string();
    assert!(
        !manifest_text.contains(FRESH_ACCESS_TOKEN)
            && !manifest_text.contains(EXPIRED_ACCESS_TOKEN)
            && !manifest_text.contains(API_KEY_VALUE),
        "no credential may ever appear in the manifest"
    );

    assert_eq!(
        manifest.schemas_accepted.first().map(|name| name.as_str()),
        Some(COVER_SCHEMA_TAG),
        "cover@1 must remain the only accepted command schema"
    );
    assert!(manifest
        .schemas_emitted
        .iter()
        .any(|name| name.as_str() == COVER_SCHEMA_TAG));
    assert_eq!(schemas::cover_schema().safety, SafetyClass::Critical);

    // Pre-flight only: this resolves a spec this test built, so it shows how the host turns a
    // spec into a request and that the host attaches both opaque handles rather than any token.
    let genie_poll = interpreter
        .build_egress_request(&AladdinCodec::genie_oauth2().poll_spec())
        .expect("the partner poll spec is host-safe");
    assert!(
        genie_poll.url.ends_with(PARTNER_DEVICES_PATH),
        "unexpected partner poll URL {}",
        genie_poll.url
    );
    assert!(
        !genie_poll.url.ends_with("/v1/doors"),
        "the partner poll must never reach the placeholder surface: {}",
        genie_poll.url
    );
    assert!(
        genie_poll.url.ends_with(PARTNER_DEVICES_PATH),
        "unexpected partner poll URL {}",
        genie_poll.url
    );
    let expected_header = format!("Bearer {SECRET_HANDLE}");
    assert!(
        genie_poll
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("authorization")
                && value == &expected_header),
        "the host must attach the opaque bearer handle, never a token: {:?}",
        genie_poll.headers
    );
    assert!(
        genie_poll
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("x-api-key")
                && value == API_KEY_HANDLE),
        "the host must attach the opaque API-key handle: {:?}",
        genie_poll.headers
    );

    // The placeholder mode is unchanged.
    let legacy = AladdinConfig::new(
        "https://api.aladdinconnect.example.com",
        SECRET_HANDLE,
        egress,
    )
    .expect("a secret:// handle is accepted")
    .with_api_mode(AladdinApiMode::LegacyRest);
    assert!(matches!(&legacy.api_mode, AladdinApiMode::LegacyRest));

    let legacy_interpreter = build_aladdin_adapter_with_broker(
        legacy,
        Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory()))),
    )
    .expect("interpreter builds without I/O");
    let legacy_poll = legacy_interpreter
        .build_egress_request(&AladdinCodec::new().poll_spec())
        .expect("the legacy poll spec is host-safe");
    assert!(
        legacy_poll.url.ends_with("/v1/doors"),
        "unexpected legacy poll URL {}",
        legacy_poll.url
    );
}
