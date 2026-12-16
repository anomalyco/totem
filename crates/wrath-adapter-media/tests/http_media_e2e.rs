#![cfg(feature = "host")]

//! End-to-end proof that generic HTTP/JSON media control happens **only** through the vault's
//! capability-gated egress broker.
//!
//! A real local axum endpoint on `127.0.0.1:0` plays the vendor cloud: it demands a bearer
//! token, answers `GET /players` with vendor-shaped objects and applies
//! `POST /players/<id>/command`. The adapter itself owns no socket and no credential — it names
//! an opaque `secret://media_token` handle, the host seals the token in an in-memory
//! [`VaultStore`] scoped to the adapter's own principal, and the [`EgressBroker`] expands the
//! handle after checking the widened manifest, the destination address and the secret's own
//! host allowlist.
//!
//! What the tests pin down:
//!
//! - a snapshot round-trips into tainted `media_player@1` facts, and a command round-trips into
//!   a correlated `adapter.ack@1`;
//! - the token is injected by the host (the endpoint sees it) and never appears in any payload
//!   the adapter emits;
//! - a hostile player id in a response never becomes a thing;
//! - a transport with no bound manifest never reaches the network at all.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use wrath_adapter_media::{
    build_media_http_adapter, build_media_interpreter_with_period, media_player_schema_name,
    media_status_schema_name, HttpJsonMediaTransport, HttpMediaAuth, MediaCommand, MediaConfig,
    MediaEgress, MediaFrame, MediaFrameTransport, MediaHttpAdapter, MediaTransport,
    MediaTransportError,
};
use wrath_adapter_sdk::wrath_core::{
    Adapter, EgressRule, Event, EventKind, Origin, Path, PrincipalId, SandboxCapability,
    SchemaName, SecretMode,
};
use wrath_adapter_sdk::{
    adapter_ack_name, adapter_error_name, FrameTransport, RuntimeError, TestHarness,
};
use wrath_adapter_vault::{EgressBroker, SecretEntry, SecretKind, SecretValue, VaultStore};

/// The bearer token the endpoint demands. It exists only in the host vault and in this test;
/// the adapter never sees it.
const MEDIA_TOKEN: &str = "example-media-token-000";

/// The opaque handle the adapter names instead of the token.
const SECRET_HANDLE: &str = "secret://media_token";

/// Snapshot interval used by the fixtures.
const SNAPSHOT_PERIOD: Duration = Duration::from_millis(50);

/// How long a test waits for a fact or a response before failing.
const AWAIT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct MockEndpoint {
    players: Arc<Mutex<HashMap<String, Value>>>,
    snapshot_hits: Arc<AtomicUsize>,
    command_hits: Arc<AtomicUsize>,
    last_authorization: Arc<Mutex<Option<String>>>,
}

impl MockEndpoint {
    fn new() -> Self {
        let mut players = HashMap::new();
        players.insert(
            "player-1".to_string(),
            json!({
                "id": "player-1",
                "dialect": "generic",
                "state": "playing",
                "volume": 0.5,
                "muted": false,
                "title": "Example Track",
                "artist": "Example Artist",
                "app": "example-app",
                "source": "line-in"
            }),
        );
        players.insert(
            "player-tv".to_string(),
            json!({
                "id": "player-tv",
                "dialect": "tv",
                "power": "on",
                "volume": 30,
                "mute": false,
                "programTitle": "Example Programme",
                "app": "live-tv",
                "inputSource": "hdmi-1"
            }),
        );
        // A hostile id in a response must never become a thing key.
        players.insert(
            "../escape".to_string(),
            json!({ "id": "../escape", "dialect": "generic", "state": "playing" }),
        );

        Self {
            players: Arc::new(Mutex::new(players)),
            snapshot_hits: Arc::new(AtomicUsize::new(0)),
            command_hits: Arc::new(AtomicUsize::new(0)),
            last_authorization: Arc::new(Mutex::new(None)),
        }
    }

    fn snapshot_hits(&self) -> usize {
        self.snapshot_hits.load(Ordering::SeqCst)
    }

    fn command_hits(&self) -> usize {
        self.command_hits.load(Ordering::SeqCst)
    }

    fn last_authorization(&self) -> Option<String> {
        self.last_authorization
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

fn record_authorization(state: &MockEndpoint, headers: &HeaderMap) {
    let seen = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    *state
        .last_authorization
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = seen;
}

fn authorized(headers: &HeaderMap) -> bool {
    let expected = format!("Bearer {MEDIA_TOKEN}");
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(expected.as_str())
}

async fn list_players(
    State(state): State<MockEndpoint>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    record_authorization(&state, &headers);
    if !authorized(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    state.snapshot_hits.fetch_add(1, Ordering::SeqCst);

    let players: Vec<Value> = state
        .players
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .values()
        .cloned()
        .collect();
    Ok(Json(json!({ "players": players })))
}

async fn player_command(
    State(state): State<MockEndpoint>,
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

    let mut players = state
        .players
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let player = players.get_mut(&id).ok_or(StatusCode::NOT_FOUND)?;
    match action {
        "play" => player["state"] = json!("playing"),
        "pause" => player["state"] = json!("paused"),
        "stop" => player["state"] = json!("idle"),
        "mute" => player["muted"] = json!(true),
        "unmute" => player["muted"] = json!(false),
        "set_volume" => {
            let volume = command
                .get("volume")
                .and_then(Value::as_f64)
                .ok_or(StatusCode::BAD_REQUEST)?;
            player["volume"] = json!(volume);
        }
        "select_source" => {
            let source = command
                .get("source")
                .and_then(Value::as_str)
                .ok_or(StatusCode::BAD_REQUEST)?;
            player["source"] = json!(source);
        }
        "next" | "previous" => {}
        _ => return Err(StatusCode::BAD_REQUEST),
    }

    Ok(Json(player.clone()))
}

async fn spawn_endpoint() -> (String, MockEndpoint) {
    let state = MockEndpoint::new();
    let app = Router::new()
        .route("/players", get(list_players))
        .route("/players/{id}/command", post(player_command))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the mock endpoint binds an ephemeral loopback port");
    let addr = listener
        .local_addr()
        .expect("the mock endpoint has a local address");
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("the mock endpoint serves");
    });

    (format!("http://{addr}"), state)
}

struct Fixture {
    harness: TestHarness,
    endpoint: MockEndpoint,
    adapter: Arc<MediaHttpAdapter>,
}

async fn boot() -> Fixture {
    let (base_url, endpoint) = spawn_endpoint().await;
    let harness = TestHarness::new();

    let store = Arc::new(VaultStore::in_memory());
    let broker = Arc::new(EgressBroker::new(Arc::clone(&store)));

    let transport = HttpJsonMediaTransport::new(base_url, broker)
        .expect("the base url is an http origin")
        .with_auth(HttpMediaAuth::Bearer {
            secret_handle: SECRET_HANDLE.to_string(),
        })
        .expect("the auth injection names an opaque handle");

    let bindings = MediaConfig::new()
        .into_stream_bindings()
        .expect("media bindings are valid");
    // One manifest for both checks: the builder widens it for the requested egress rule and
    // secret handle, installs that value in the supervisor and binds the same value into the
    // transport the egress broker checks.
    let adapter = Arc::new(
        build_media_http_adapter(
            transport,
            bindings,
            MediaEgress::new(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            })
            .with_secret_handle(SECRET_HANDLE),
            SNAPSHOT_PERIOD,
        )
        .expect("the media http adapter builds"),
    );

    // The secret is scoped to the adapter's own principal, never to a guessed name.
    store
        .put(SecretEntry::new(
            Adapter::manifest(&*adapter).principal.clone(),
            "media_token",
            vec!["127.0.0.1".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8(MEDIA_TOKEN),
            None,
        ))
        .expect("the media token seals");

    harness
        .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
        .await
        .expect("adapter mounts");
    adapter.wait_ready().await.expect("adapter is ready");

    Fixture {
        harness,
        endpoint,
        adapter,
    }
}

fn player_path(id: &str) -> String {
    format!("/media/players/{id}")
}

/// Where the adapter's own status thing lives.
const STATUS_PATH: &str = "/media/status";

/// The `media_player@1` schema name. The tag is this crate's own constant, so a parse failure
/// would be a bug in `wrath-core`'s grammar rather than in the test.
fn schema() -> SchemaName {
    media_player_schema_name().expect("media_player@1 is a valid schema tag")
}

/// The `media.status@1` schema name: the adapter's own view of its transport.
fn status_schema() -> SchemaName {
    media_status_schema_name().expect("media.status@1 is a valid schema tag")
}

async fn await_fact(fixture: &Fixture, id: &str) -> Event {
    fixture
        .harness
        .next_fact_matching(player_path(id), schema(), AWAIT)
        .await
        .unwrap_or_else(|err| panic!("a media_player@1 fact for {id} should arrive: {err}"))
}

/// Awaits the adapter's own status fact.
async fn await_status(fixture: &Fixture) -> Event {
    fixture
        .harness
        .next_fact_matching(STATUS_PATH, status_schema(), AWAIT)
        .await
        .expect("the adapter publishes its own status")
}

async fn request(fixture: &Fixture, path: &str, payload: Value) -> Event {
    let parsed = Path::new(path).expect("valid path");
    let thing_id = fixture
        .harness
        .bus()
        .paths()
        .resolve(&parsed)
        .unwrap_or_else(|| panic!("{path} should be mounted"));
    let event = Event::request(
        thing_id,
        parsed,
        schema(),
        payload,
        2_000,
        PrincipalId::root(),
        Origin::Human,
    );
    let correlation = match event.kind {
        EventKind::Request { correlation_id, .. } => correlation_id,
        ref other => panic!("a request event was built, got {other:?}"),
    };
    let response = fixture
        .harness
        .bus()
        .request(event)
        .await
        .expect("the bus answers the request");
    assert_eq!(
        response.kind,
        EventKind::Response {
            correlation_id: correlation
        },
        "the response must be correlated with its request"
    );
    response
}

fn assert_no_token(payload: &Value, what: &str) {
    let rendered = payload.to_string();
    assert!(
        !rendered.contains(MEDIA_TOKEN),
        "{what} must never carry the injected token: {rendered}"
    );
    assert!(
        !rendered.contains("secret://"),
        "{what} must never carry a vault handle either: {rendered}"
    );
}

#[tokio::test]
async fn a_snapshot_and_a_command_round_trip_through_the_egress_broker() {
    let fixture = boot().await;

    // The installed manifest is the manifest the broker checks: same egress rule, same secret
    // handle, and nothing wider.
    let installed = Adapter::manifest(&*fixture.adapter);
    assert!(installed.sandbox.iter().any(|cap| matches!(
        cap,
        SandboxCapability::Egress(EgressRule::LocalOnly { cidrs }) if cidrs == &["127.0.0.1/32".to_string()]
    )));
    assert!(installed.sandbox.iter().any(|cap| matches!(
        cap,
        SandboxCapability::Secret(SecretMode::OpaqueHandle { handle }) if handle == SECRET_HANDLE
    )));
    assert_eq!(
        fixture.adapter.bound_manifest(),
        Some(installed),
        "the manifest bound into the transport is exactly the installed manifest"
    );
    assert!(
        installed
            .schemas_emitted
            .iter()
            .any(|name| name.as_str() == "media.status@1"),
        "the HTTP path must declare the status schema too, or the status delta is refused: {:?}",
        installed.schemas_emitted
    );

    // The snapshot became facts, and the host injected the token on the way out.
    let generic = await_fact(&fixture, "player-1").await;
    assert_eq!(generic.payload["state"], "playing");
    assert_eq!(generic.payload["volume"], 0.5);
    assert_eq!(generic.payload["title"], "Example Track");
    assert_eq!(generic.payload["artist"], "Example Artist");
    assert!(
        generic.provenance().tainted_by_external,
        "HTTP-derived facts must stay tainted"
    );
    assert_no_token(&generic.payload, "a media_player@1 fact");

    let tv = await_fact(&fixture, "player-tv").await;
    assert_eq!(
        tv.payload["state"], "playing",
        "a TV reporting `on` is playing"
    );
    assert_eq!(
        tv.payload["volume"], 0.3,
        "a percentage volume is normalized"
    );
    assert_eq!(tv.payload["title"], "Example Programme");
    assert_eq!(tv.payload["source"], "hdmi-1");
    assert_no_token(&tv.payload, "a media_player@1 fact");

    assert!(fixture.endpoint.snapshot_hits() >= 1);
    assert_eq!(
        fixture.endpoint.last_authorization().as_deref(),
        Some(format!("Bearer {MEDIA_TOKEN}").as_str()),
        "the host, not the adapter, injected the credential"
    );

    // A hostile id in the response never became a thing. (`/media/players/..` is not even a
    // parseable path, which is the first line of defence.)
    assert!(Path::new("/media/players/..").is_err());
    for escape in ["/media/escape", "/media/players/escape"] {
        let parsed = Path::new(escape).expect("valid path");
        assert!(
            fixture.harness.bus().paths().resolve(&parsed).is_none(),
            "{escape} must never be mounted"
        );
    }

    // The adapter's own status is on the bus too, and it describes the transport rather than
    // any player. Nothing in it may carry a credential or a vendor string.
    let status = await_status(&fixture).await;
    assert_eq!(status.path.as_str(), STATUS_PATH);
    assert_eq!(status.schema, status_schema());
    assert_eq!(status.emitter.as_str(), "/adapters/media");
    assert!(
        status.provenance().tainted_by_external,
        "the adapter's own status is still derived from vendor data"
    );
    assert_eq!(status.payload["snapshot_players"], 3);
    assert_eq!(
        status.payload["published_players"], 2,
        "the hostile id was refused, so it was not published"
    );
    assert_eq!(status.payload["skipped_players"], 1);
    assert_eq!(status.payload["budget_exhausted"], false);
    assert_eq!(status.payload["last_snapshot_ok"], true);
    assert_eq!(status.payload["degraded"], false);
    assert_no_token(&status.payload, "a media.status@1 fact");

    // A command round-trips: correlated ack, one upstream hit, and the new state is published.
    let response = request(
        &fixture,
        &player_path("player-1"),
        json!({ "action": "pause" }),
    )
    .await;
    assert_eq!(response.schema, adapter_ack_name());
    assert_eq!(response.payload["ok"], true);
    assert!(response.provenance().tainted_by_external);
    assert_no_token(&response.payload, "an adapter.ack@1 response");
    assert_eq!(fixture.endpoint.command_hits(), 1);

    let paused = await_fact(&fixture, "player-1").await;
    assert_eq!(paused.payload["state"], "paused");
    assert_no_token(&paused.payload, "a media_player@1 fact");

    // A command the codec refuses never reaches the endpoint.
    let refused = request(
        &fixture,
        &player_path("player-1"),
        json!({ "action": "set_volume", "volume": 42.0 }),
    )
    .await;
    assert_eq!(refused.schema, adapter_error_name());
    assert_eq!(refused.payload["code"], "unsupported_command");
    assert_no_token(&refused.payload, "an adapter.error@1 response");
    assert_eq!(
        fixture.endpoint.command_hits(),
        1,
        "a rejected command must never reach the endpoint"
    );

    fixture.harness.shutdown();
}

#[tokio::test]
async fn an_unbound_transport_never_reaches_the_network() {
    let (base_url, endpoint) = spawn_endpoint().await;

    let store = Arc::new(VaultStore::in_memory());
    let broker = Arc::new(EgressBroker::new(Arc::clone(&store)));
    let unbound = || {
        HttpJsonMediaTransport::new(base_url.clone(), Arc::clone(&broker))
            .expect("the base url is an http origin")
            .with_auth(HttpMediaAuth::Bearer {
                secret_handle: SECRET_HANDLE.to_string(),
            })
            .expect("the auth injection names an opaque handle")
    };

    // The understated configuration is refused rather than merely discouraged: this transport
    // egresses, and the manifest `build_media_interpreter` installs declares no egress at all.
    // Nothing may be mounted this way, so no fact can be published from a transport that has
    // no capability to run.
    let bindings = MediaConfig::new()
        .into_stream_bindings()
        .expect("media bindings are valid");
    match build_media_interpreter_with_period(unbound(), bindings, SNAPSHOT_PERIOD) {
        Err(RuntimeError::InvalidBinding { message }) => {
            assert!(
                message.contains("build_media_http_adapter"),
                "the refusal must name the builder that declares the capability: {message}"
            );
        }
        Err(other) => panic!("an egressing transport must be refused, got {other}"),
        Ok(_) => panic!("an egressing transport must be refused, but an interpreter was built"),
    }
    assert!(
        !endpoint_has_run(&endpoint),
        "a refused build must not have touched the endpoint"
    );

    // A transport with no bound manifest still refuses every request before a socket exists,
    // and the frame transport reports that as degraded health rather than as player data.
    let transport = unbound();
    assert_eq!(
        transport.snapshot().await,
        Err(MediaTransportError::NotBound)
    );
    assert_eq!(
        transport.control("player-1", &MediaCommand::Play).await,
        Err(MediaTransportError::NotBound)
    );
    assert!(
        transport.manifest_slot().get().is_none(),
        "nothing is bound until a host binds a manifest"
    );

    let frame_transport =
        MediaFrameTransport::new(unbound(), SNAPSHOT_PERIOD).with_min_failure_window(AWAIT);
    for expected in 1..=3 {
        let frame = tokio::time::timeout(AWAIT, frame_transport.recv())
            .await
            .expect("a failed attempt is reported")
            .expect("the stream is open")
            .expect("an unbound transport is a transient failure, not a fatal one");
        match frame {
            MediaFrame::Health { health } => {
                assert_eq!(health.consecutive_failures, expected);
                assert!(health.is_degraded());
            }
            other => panic!("an unbound transport yields no player data, got {other:?}"),
        }
    }
    assert_eq!(
        endpoint.snapshot_hits(),
        0,
        "an unbound transport must never open a request"
    );
    assert_eq!(
        endpoint.command_hits(),
        0,
        "an unbound transport must never perform a command"
    );
}

/// Returns `true` when the endpoint has served anything at all.
fn endpoint_has_run(endpoint: &MockEndpoint) -> bool {
    endpoint.snapshot_hits() > 0 || endpoint.command_hits() > 0
}
