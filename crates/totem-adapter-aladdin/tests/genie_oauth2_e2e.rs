#![cfg(feature = "host")]

//! End-to-end proof of the OAuth2 bearer-token plumbing around the placeholder Genie wire
//! shape.
//!
//! Everything here runs against two real local HTTP servers bound to an ephemeral loopback
//! port. Nothing in this file ever touches a real host, a real account or a real token, and
//! nothing here proves the vendor's wire shape: the mock API speaks this crate's placeholder
//! `/v2` paths and bodies, and the refresh transport is a test-local `OAuthRefresher` rather
//! than a shipped one (`totem-adapter-vault` ships only `DisabledOAuthRefresher`).
//!
//! What it proves:
//!
//! 1. a clock tick polls this crate's placeholder `GET /v2/doors`; the vault's OAuth broker
//!    detects that the sealed access token has expired, invokes the refresher this test
//!    configured, seals the rotated tokens, and the egress broker injects the fresh token so
//!    the API only ever sees `Authorization: Bearer <fresh token>`;
//! 2. the API mode carried by the configuration, and nothing else, puts the mount on the
//!    placeholder `/v2` surface: every path the mock API recorded starts with `/v2` and none
//!    starts with `/v1`;
//! 3. the status words this crate maps onto `cover@1` state and position, plus three further
//!    documented words that map to no position at all;
//! 4. `cover@1` is `SafetyClass::Critical`: an operator's unpinned path-glob `Allow` is
//!    downgraded to `Ask`, an approval performs this crate's placeholder
//!    `POST /v2/doors/<id>/command`, and a denial never reaches the API. Separately, a tainted
//!    LLM request is denied by the core because this fixture's grant carries
//!    `deny_tainted_llm`, not because of the safety class;
//! 5. with no OAuth credential registered the poll fails closed and the API is never reached;
//! 6. the configuration keeps the opaque `secret://` handle, never a token.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use totem_adapter_aladdin::codec::{
    AladdinApiMode, AladdinCodec, CoverPayload, COVER_SCHEMA_TAG, GENIE_DOORS_PATH,
};
use totem_adapter_aladdin::host::{
    build_aladdin_adapter_with_broker, build_aladdin_interpreter_with_mode, AladdinConfig,
    GENIE_API_HOST_PATTERN,
};
use totem_adapter_sdk::totem_core::{
    Adapter, BusAction, CoreError, EgressRule, Event, EventKind, Grant, GrantConstraints,
    GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, SafetyClass,
    SandboxCapability, SchemaPattern, SecretMode, SubscriberClass,
};
use totem_adapter_sdk::{schemas, PollAdapter, TestHarness, ThingKey};
use totem_adapter_vault::{
    EgressBroker, EgressBrokerConfig, InMemoryVault, OAuthBroker, OAuthCredential, OAuthRefresher,
    RefreshedToken, SecretValue, SystemDnsResolver, VaultError, VaultStore,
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
/// Bare vault secret name behind the opaque handle.
const SECRET_NAME: &str = "genie_oauth";
/// The opaque handle the adapter is configured with. The adapter never sees a token.
const SECRET_HANDLE: &str = "secret://genie_oauth";
/// Reserved vault name the OAuth broker seals the full refresh bundle under.
const OAUTH_BUNDLE_NAME: &str = "__oauth_bundle:genie_oauth";
/// The one door every test uses.
const DOOR_ID: &str = "bay-1";
/// Bus path of that door.
const DOOR_PATH: &str = "/aladdin/doors/bay-1";
/// Clock path every tick is emitted on.
const CLOCK_PATH: &str = "/adapters/clock/aladdin-poll";
/// Path the mock API serves the door list on.
const V2_DOORS_PATH: &str = "/v2/doors";
/// Path the mock API serves a door command on.
const V2_COMMAND_PATH: &str = "/v2/doors/bay-1/command";

// ---------------------------------------------------------------------------------------------
// Small pure helpers used to assert on what the vault sealed.
// ---------------------------------------------------------------------------------------------

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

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

/// Percent-encodes one `application/x-www-form-urlencoded` component.
fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(
                HEX_DIGITS[usize::from(byte >> 4) % HEX_DIGITS.len()],
            ));
            out.push(char::from(
                HEX_DIGITS[usize::from(byte & 0x0f) % HEX_DIGITS.len()],
            ));
        }
    }
    out
}

/// Builds an `application/x-www-form-urlencoded` body from ordered pairs.
fn urlencoded_form(pairs: &[(&str, String)]) -> String {
    let mut out = String::new();
    for (index, (key, value)) in pairs.iter().enumerate() {
        if index > 0 {
            out.push('&');
        }
        out.push_str(&percent_encode(key));
        out.push('=');
        out.push_str(&percent_encode(value));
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

/// Test-local OAuth2 refresh transport: it POSTs a refresh grant to the mock token endpoint.
struct MockRefresher {
    client: reqwest::Client,
}

#[async_trait]
impl OAuthRefresher for MockRefresher {
    async fn refresh(&self, credential: &OAuthCredential) -> Result<RefreshedToken, VaultError> {
        let sealed_refresh = credential
            .refresh_token
            .as_ref()
            .ok_or_else(|| VaultError::OAuthRefreshFailed {
                secret_name: SECRET_NAME.to_string(),
                reason: "no refresh token is sealed".to_string(),
            })?
            .as_str()
            .map_err(|err| VaultError::Crypto(err.to_string()))?
            .to_string();

        let form = urlencoded_form(&[
            ("grant_type", "refresh_token".to_string()),
            ("client_id", credential.client_id.clone()),
            ("refresh_token", sealed_refresh),
        ]);

        let response = self
            .client
            .post(credential.token_url.as_str())
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form)
            .send()
            .await
            .map_err(|err| VaultError::HttpTransport(err.to_string()))?;

        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(VaultError::OAuthRefreshFailed {
                secret_name: SECRET_NAME.to_string(),
                reason: format!("token endpoint answered HTTP {status}"),
            });
        }

        let payload: Value = response
            .json()
            .await
            .map_err(|err| VaultError::HttpTransport(err.to_string()))?;

        let access_token = payload
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| VaultError::OAuthRefreshFailed {
                secret_name: SECRET_NAME.to_string(),
                reason: "token response carried no access_token".to_string(),
            })?
            .to_string();

        let rotated = payload
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(|token| SecretValue::from_utf8(token.to_string()));

        let expires_in = payload
            .get("expires_in")
            .and_then(Value::as_i64)
            .unwrap_or(3_600);

        Ok(RefreshedToken {
            access_token: SecretValue::from_utf8(access_token),
            refresh_token: rotated,
            expires_at: Some(Utc::now() + ChronoDuration::seconds(expires_in)),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// (b) A mock Genie API that only answers to the refreshed bearer token.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct MockGenieApi {
    doors: Arc<Mutex<HashMap<String, String>>>,
    poll_hits: Arc<AtomicUsize>,
    command_hits: Arc<AtomicUsize>,
    last_authorization: Arc<Mutex<Option<String>>>,
    last_command_body: Arc<Mutex<Option<String>>>,
    requested_paths: Arc<Mutex<Vec<String>>>,
}

impl MockGenieApi {
    fn with_door(id: &str, state: &str) -> Self {
        let api = Self::default();
        api.set_state(id, state);
        api
    }

    fn set_state(&self, id: &str, state: &str) {
        self.doors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id.to_string(), state.to_string());
    }

    fn poll_hits(&self) -> usize {
        self.poll_hits.load(Ordering::SeqCst)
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

    fn record_authorization(&self, headers: &HeaderMap) {
        let seen = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        *self
            .last_authorization
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = seen;
    }
}

fn authorized(headers: &HeaderMap) -> bool {
    let expected = format!("Bearer {FRESH_ACCESS_TOKEN}");
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(expected.as_str())
}

async fn list_doors(
    State(state): State<MockGenieApi>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    state.record_path(uri.path());
    state.record_authorization(&headers);
    if !authorized(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    state.poll_hits.fetch_add(1, Ordering::SeqCst);

    let doors: Vec<Value> = state
        .doors
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .map(|(id, door_state)| json!({ "id": id, "state": door_state }))
        .collect();

    Ok(Json(json!({ "doors": doors })))
}

async fn door_command(
    State(state): State<MockGenieApi>,
    AxumPath(id): AxumPath<String>,
    uri: Uri,
    headers: HeaderMap,
    body: String,
) -> Result<Json<Value>, StatusCode> {
    state.record_path(uri.path());
    state.record_authorization(&headers);
    if !authorized(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    state.command_hits.fetch_add(1, Ordering::SeqCst);
    *state
        .last_command_body
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(body.clone());

    let command: Value = serde_json::from_str(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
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

    {
        let mut doors = state
            .doors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !doors.contains_key(&id) {
            return Err(StatusCode::NOT_FOUND);
        }
        doors.insert(id.clone(), next.to_string());
    }

    Ok(Json(json!({ "id": id, "state": next })))
}

/// Records any request the adapter made that is not part of the Genie v2 surface.
async fn record_unexpected(State(state): State<MockGenieApi>, uri: Uri) -> StatusCode {
    state.record_path(uri.path());
    StatusCode::NOT_FOUND
}

async fn spawn_mock_genie_api(initial_state: &str) -> (String, MockGenieApi) {
    let state = MockGenieApi::with_door(DOOR_ID, initial_state);
    let app = Router::new()
        .route(V2_DOORS_PATH, get(list_doors))
        .route("/v2/doors/{id}/command", post(door_command))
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
    boot_with(initial_state, register_credential, false).await
}

/// Boots the fixture with the mode travelling inside the configuration only: nothing here
/// hands an [`AladdinApiMode`] to the interpreter builder, so the paths the mock API records
/// are decided by `AladdinConfig::api_mode` alone.
async fn boot_from_configuration(initial_state: &str) -> Fixture {
    boot_with(initial_state, true, true).await
}

async fn boot_with(
    initial_state: &str,
    register_credential: bool,
    mode_from_configuration: bool,
) -> Fixture {
    let (token_base_url, token_endpoint) = spawn_mock_token_endpoint().await;
    let (api_base_url, api) = spawn_mock_genie_api(initial_state).await;

    // The bus must exist before the interpreter's manifest is stamped.
    let harness = TestHarness::new();

    let store = Arc::new(VaultStore::with_backend(Box::new(InMemoryVault::new())));
    let oauth = Arc::new(OAuthBroker::new(
        Arc::clone(&store),
        Arc::new(MockRefresher {
            client: reqwest::Client::new(),
        }),
    ));
    let broker = Arc::new(EgressBroker::with_components(
        Arc::clone(&store),
        Arc::clone(&oauth),
        Arc::new(SystemDnsResolver),
        EgressBrokerConfig::default(),
    ));

    let config = AladdinConfig::new(
        api_base_url,
        SECRET_HANDLE,
        EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string()],
        },
    )
    .expect("a secret:// handle and a loopback origin are accepted")
    .with_initial_doors([DOOR_ID])
    .expect("a safe door id is accepted");

    let interpreter = if mode_from_configuration {
        // The API mode is carried by the configuration; the builder reads it from there and
        // nothing in this test names a mode for the interpreter.
        Arc::new(
            build_aladdin_adapter_with_broker(
                config.with_api_mode(AladdinApiMode::GenieOAuth2),
                Arc::clone(&broker),
            )
            .expect("interpreter should build from the configuration's API mode"),
        )
    } else {
        let mut bindings = config
            .into_host_bindings()
            .expect("host bindings should validate");
        // Every poll in this file is driven by an explicit clock tick.
        bindings.poll_on_start = false;
        Arc::new(
            build_aladdin_interpreter_with_mode(
                AladdinApiMode::GenieOAuth2,
                bindings,
                Arc::clone(&broker),
            )
            .expect("interpreter should build"),
        )
    };
    let adapter_principal = interpreter.manifest().principal.clone();

    if register_credential {
        oauth
            .register(
                adapter_principal.clone(),
                SECRET_NAME,
                OAuthCredential {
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
            SchemaPattern::Exact(totem_adapter_sdk::adapter_error_name()),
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

// ---------------------------------------------------------------------------------------------
// 1. A clock tick polls the placeholder /v2 surface through a freshly refreshed bearer token.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn vault_broker_refreshes_an_expired_access_token_and_the_egress_broker_injects_it() {
    let fixture = boot("closed", true).await;
    let harness = &fixture.harness;

    // The codec in Genie mode describes this crate's placeholder /v2 surface. The paths are
    // read from the specs the codec returns, never from a path helper.
    let codec = AladdinCodec::genie_oauth2();
    assert!(matches!(codec.mode(), AladdinApiMode::GenieOAuth2));
    let poll_spec = codec.poll_spec();
    assert_eq!(poll_spec.relative_path, GENIE_DOORS_PATH);
    assert_eq!(poll_spec.relative_path, "/v2/doors");
    poll_spec
        .validate()
        .expect("the genie poll spec is host-safe");
    let command_spec = codec
        .encode_command(
            &(),
            &ThingKey::new(format!("doors/{DOOR_ID}")).expect("valid door key"),
            CoverPayload {
                action: Some("open".to_string()),
                ..CoverPayload::default()
            },
        )
        .expect("the genie command encodes");
    assert_eq!(command_spec.relative_path, "/v2/doors/bay-1/command");
    command_spec
        .validate()
        .expect("the genie command spec is host-safe");

    harness
        .emit_clock_tick(CLOCK_PATH, "aladdin-poll", 1)
        .expect("clock tick 1");

    let fact = harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
        .await
        .expect("the poll should emit a cover fact");
    assert_eq!(fact.payload["state"], "closed");
    assert_eq!(fact.payload["position"], 0.0);
    assert!(
        fact.provenance.tainted_by_external,
        "cloud-derived facts must stay tainted"
    );

    // The vault's OAuth broker detected the expired access token and invoked the refresher
    // this test configured. What that refresher sent on the wire is the test's own transport,
    // not production behaviour of this crate; what matters here is that the broker called it
    // with the sealed credential.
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

    // The egress broker injected the refreshed bearer token, on this crate's /v2 path.
    let expected_authorization = format!("Bearer {FRESH_ACCESS_TOKEN}");
    assert_eq!(
        fixture.api.last_authorization().as_deref(),
        Some(expected_authorization.as_str()),
        "the host must inject the refreshed access token"
    );
    assert_eq!(fixture.api.poll_hits(), 1);

    let paths = fixture.api.requested_paths();
    assert!(
        paths.iter().any(|path| path == V2_DOORS_PATH),
        "the poll must hit /v2/doors, saw {paths:?}"
    );
    assert!(
        paths.iter().all(|path| !path.starts_with("/v1")),
        "no /v1 path may ever be requested, saw {paths:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// 2. The configuration alone selects the wire: the API records /v2 paths and no /v1 path.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_configured_api_mode_puts_the_mount_on_the_placeholder_v2_surface() {
    // The mode travels inside the configuration; nothing passes it to the interpreter builder.
    let fixture = boot_from_configuration("closed").await;
    let harness = &fixture.harness;

    // The mount polls on start in this path, so the API is reached before any clock tick.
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
        paths.iter().all(|path| path.starts_with("/v2")),
        "every recorded path must be on this crate's placeholder /v2 surface, saw {paths:?}"
    );
    assert!(
        paths.iter().all(|path| !path.starts_with("/v1")),
        "no /v1 path may ever be requested, saw {paths:?}"
    );

    let expected_authorization = format!("Bearer {FRESH_ACCESS_TOKEN}");
    assert_eq!(
        fixture.api.last_authorization().as_deref(),
        Some(expected_authorization.as_str()),
        "the egress broker must inject the refreshed access token on this path too"
    );
}

// ---------------------------------------------------------------------------------------------
// 3. The status words this crate maps land on cover state and position; the three further
//    documented words keep their text and claim no position.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn this_crates_mapped_status_words_reach_cover_state_and_position() {
    let fixture = boot("closed", true).await;
    let harness = &fixture.harness;

    let mut sequence = 0_u64;
    for (word, position) in [
        ("open", 1.0),
        ("opening", 0.5),
        ("closed", 0.0),
        ("closing", 0.5),
        ("stopped", 0.5),
    ] {
        sequence += 1;
        fixture.api.set_state(DOOR_ID, word);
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

    // Three further words the vendor documents are outside this crate's mapping table: the
    // codec keeps the lowercased word and omits the position entirely rather than guessing one.
    for word in ["timeout_opening", "timeout_closing", "unknown"] {
        sequence += 1;
        fixture.api.set_state(DOOR_ID, word);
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

    assert!(
        fixture.api.poll_hits() >= 8,
        "one poll per status word, saw {}",
        fixture.api.poll_hits()
    );
    let paths = fixture.api.requested_paths();
    assert!(
        paths.iter().all(|path| !path.starts_with("/v1")),
        "no /v1 path may ever be requested, saw {paths:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// 4. SafetyClass::Critical: tainted LLM denial, Ask, approval, second approval, denial.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn genie_critical_commands_ask_first_and_never_reach_the_api_when_denied() {
    let fixture = boot("closed", true).await;
    let harness = &fixture.harness;

    // Prime the thing with one poll so the command route sees a mounted, active thing.
    harness
        .emit_clock_tick(CLOCK_PATH, "aladdin-poll", 1)
        .expect("clock tick 1");
    harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
        .await
        .expect("the priming poll should emit a cover fact");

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
    tainted.provenance.tainted_by_external = true;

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
        opened.provenance.tainted_by_external,
        "an external command response must preserve external taint"
    );
    assert_eq!(opened.payload["state"], "open");
    assert_eq!(opened.payload["position"], 1.0);
    assert_eq!(fixture.api.command_hits(), 1);

    let expected_authorization = format!("Bearer {FRESH_ACCESS_TOKEN}");
    assert_eq!(
        fixture.api.last_authorization().as_deref(),
        Some(expected_authorization.as_str()),
        "the command must carry the refreshed bearer token"
    );
    assert_eq!(
        fixture.api.last_command_body().as_deref(),
        Some(r#"{"action":"open"}"#),
        "the command body must be the cloud verb, nothing else"
    );
    let paths = fixture.api.requested_paths();
    assert_eq!(
        paths.last().map(String::as_str),
        Some(V2_COMMAND_PATH),
        "the command must be POSTed to the v2 command path, saw {paths:?}"
    );

    // (c) A second approved Ask closes the door.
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
    assert_eq!(fixture.api.command_hits(), 2);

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

    let paths = fixture.api.requested_paths();
    assert!(
        paths.iter().all(|path| !path.starts_with("/v1")),
        "no /v1 path may ever be requested, saw {paths:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// 5. Fail closed: no credential, no request.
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
// 6. Configuration: opaque handle, critical cover schema, no raw tokens.
// ---------------------------------------------------------------------------------------------

#[test]
fn genie_oauth2_configuration_keeps_the_opaque_handle_and_the_critical_cover_schema() {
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
    .with_initial_doors([DOOR_ID])
    .expect("a safe door id is accepted")
    .with_api_mode(AladdinApiMode::GenieOAuth2);
    assert!(matches!(&genie.api_mode, AladdinApiMode::GenieOAuth2));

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
        "the manifest must declare the opaque handle, never the credential"
    );

    let manifest_json = serde_json::to_value(manifest).expect("manifest serializes");
    let manifest_text = manifest_json.to_string();
    assert!(
        !manifest_text.contains(FRESH_ACCESS_TOKEN)
            && !manifest_text.contains(EXPIRED_ACCESS_TOKEN),
        "no token may ever appear in the manifest"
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
    // spec into a request and that the host attaches the opaque handle rather than a token.
    // Which surface the mount actually reaches is proven by the recorded paths in
    // `the_configured_api_mode_puts_the_mount_on_the_placeholder_v2_surface`.
    let genie_poll = interpreter
        .build_egress_request(&AladdinCodec::genie_oauth2().poll_spec())
        .expect("the genie poll spec is host-safe");
    assert!(
        genie_poll.url.ends_with(V2_DOORS_PATH),
        "unexpected genie poll URL {}",
        genie_poll.url
    );
    assert!(!genie_poll.url.contains("/v1/"));
    let expected_header = format!("Bearer {SECRET_HANDLE}");
    assert!(
        genie_poll
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("authorization")
                && value == &expected_header),
        "the host must attach the opaque handle, never a token: {:?}",
        genie_poll.headers
    );

    // The legacy mode is unchanged.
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
