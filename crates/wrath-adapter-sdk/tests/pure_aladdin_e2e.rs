#![cfg(feature = "interpreter")]

//! End-to-end proof that a *pure* adapter codec can be run by the host runtime with every
//! effect supplied by the host.
//!
//! The file has two halves:
//!
//! 1. [`pure_aladdin`] is a ~50-line, dependency-free implementation of
//!    [`wrath_adapter_sdk::PollAdapter`]. It never touches a network, a clock, a vault, a mutex or
//!    `wrath-core`. Its only inputs are the values the trait hands it and its only outputs are
//!    values.
//! 2. The tests below drive that exact codec twice: once as a plain synchronous function, and
//!    once through `wrath_adapter_sdk::PollInterpreter` + `wrath_adapter_vault::EgressBroker` +
//!    `wrath_core::EventBus`, against a real local axum cloud that demands a bearer token.
//!
//! The second half proves the split is real: token injection, clock scheduling, change-only
//! diffing, taint blocking, `SafetyClass::Critical` `Ask`, command execution, SSRF blocking and
//! `HttpSpec` smuggling rejection all happen *outside* the codec.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use wrath_adapter_sdk::{schemas, TestHarness};
use wrath_adapter_sdk::{AlgebraError, HttpSpec, PollAdapter, SchemaTag, ThingDelta, ThingKey};
use wrath_adapter_sdk::{AuthInjection, HostBindings, PollInterpreter};
use wrath_adapter_vault::{
    EgressBroker, EgressBrokerConfig, InMemoryVault, OAuthBroker, SecretEntry, SecretKind,
    SecretValue, StaticDnsResolver, VaultError, VaultStore,
};
use wrath_core::{
    Adapter, BusAction, CoreError, EgressRule, Event, EventKind, Grant, GrantConstraints,
    GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, SchemaPattern,
    SubscriberClass,
};

/// The bearer token the mock cloud demands. It exists only in the host vault and in this
/// test; the codec never sees it.
const ALADDIN_TOKEN: &str = "super-secret-aladdin-token-999";
const SECRET_HANDLE: &str = "secret://aladdin_oauth";
const DOOR_PATH: &str = "/aladdin/doors/bay-1";

// ---------------------------------------------------------------------------------------------
// The pure half: no I/O, no runtime, no core, no vault, no clock, no mutex, no Arc.
// ---------------------------------------------------------------------------------------------

/// A ~55-line pure Aladdin cloud codec: `(state, status, bytes) -> (state, deltas)` and
/// `(state, key, command) -> HttpSpec`. Zero I/O, secrets, clocks, locks, or `wrath-core`.
mod pure_aladdin {
    use serde::{Deserialize, Serialize};
    use wrath_adapter_sdk::pure::{
        AlgebraError, HttpSpec, PollAdapter, SchemaTag, ThingDelta, ThingKey,
    };

    #[derive(Debug, Clone, Deserialize)]
    pub struct CoverCmd {
        #[serde(default)]
        pub position: Option<f64>,
        #[serde(default)]
        pub tilt: Option<f64>,
        #[serde(default)]
        pub state: Option<String>,
        #[serde(default)]
        pub action: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    struct Door {
        id: String,
        state: String,
    }
    #[derive(Debug, Deserialize)]
    struct DoorList {
        doors: Vec<Door>,
    }
    #[derive(Debug, Serialize)]
    struct DoorCmd {
        action: String,
    }

    fn safe_id(raw: &str) -> Option<&str> {
        (!raw.is_empty()
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        .then_some(raw)
    }

    fn cover_json(raw: &str) -> serde_json::Value {
        let s = raw.to_ascii_lowercase();
        let pos = match s.as_str() {
            "closed" => Some(0.0),
            "open" => Some(1.0),
            "opening" | "closing" | "stopped" => Some(0.5),
            _ => None,
        };
        serde_json::json!({ "position": pos, "state": s })
    }

    fn bad_cmd(msg: impl Into<String>) -> AlgebraError {
        AlgebraError::UnsupportedCommand {
            message: msg.into(),
        }
    }

    pub struct AladdinCodec;

    impl PollAdapter for AladdinCodec {
        type State = ();
        type Command = CoverCmd;

        fn poll_spec(&self) -> HttpSpec {
            HttpSpec::get("/v1/doors")
        }

        fn decode_poll(
            &self,
            _: &(),
            status: u16,
            body: &[u8],
        ) -> Result<((), Vec<ThingDelta>), AlgebraError> {
            if !(200..300).contains(&status) {
                return Err(AlgebraError::UnexpectedStatus {
                    status,
                    message: format!("HTTP {status}"),
                });
            }
            let list: DoorList =
                serde_json::from_slice(body).map_err(|e| AlgebraError::Decode {
                    message: e.to_string(),
                })?;
            let deltas = list
                .doors
                .into_iter()
                .filter_map(|d| {
                    Some(ThingDelta::Upsert {
                        key: ThingKey::new(format!("doors/{}", safe_id(&d.id)?)).ok()?,
                        schemas: vec![SchemaTag::new("cover@1").ok()?],
                        state: cover_json(&d.state),
                    })
                })
                .collect();
            Ok(((), deltas))
        }

        fn encode_command(
            &self,
            _: &(),
            key: &ThingKey,
            cmd: CoverCmd,
        ) -> Result<HttpSpec, AlgebraError> {
            let id = match key.segments().as_slice() {
                ["doors", id] => {
                    safe_id(id).ok_or_else(|| AlgebraError::UnknownThing { key: key.clone() })?
                }
                _ => return Err(AlgebraError::UnknownThing { key: key.clone() }),
            };
            if cmd.tilt.is_some_and(|t| !(0.0..=1.0).contains(&t)) {
                return Err(bad_cmd("tilt must be within 0.0..=1.0"));
            }
            let action = match (cmd.action.as_deref(), cmd.position) {
                (Some(a), _)
                    if matches!(a.to_ascii_lowercase().as_str(), "open" | "close" | "stop") =>
                {
                    a.to_ascii_lowercase()
                }
                (Some(other), _) => return Err(bad_cmd(format!("unsupported action '{other}'"))),
                (None, Some(p)) if p.is_finite() && (0.0..=1.0).contains(&p) => {
                    if p >= 0.5 { "open" } else { "close" }.to_string()
                }
                (None, Some(p)) => return Err(bad_cmd(format!("invalid position {p}"))),
                (None, None) => {
                    return Err(bad_cmd(format!(
                        "missing action/position (state: {:?})",
                        cmd.state
                    )))
                }
            };
            HttpSpec::post_json(format!("/v1/doors/{id}/command"), &DoorCmd { action })
        }

        fn decode_command_response(
            &self,
            _: &(),
            key: &ThingKey,
            status: u16,
            body: &[u8],
        ) -> Result<((), Vec<ThingDelta>, Option<serde_json::Value>), AlgebraError> {
            if !(200..300).contains(&status) {
                return Err(AlgebraError::UnexpectedStatus {
                    status,
                    message: format!("HTTP {status}"),
                });
            }
            let door: Door = serde_json::from_slice(body).map_err(|e| AlgebraError::Decode {
                message: e.to_string(),
            })?;
            if safe_id(&door.id)
                .and_then(|id| ThingKey::new(format!("doors/{id}")).ok())
                .as_ref()
                != Some(key)
            {
                return Err(AlgebraError::UnknownThing { key: key.clone() });
            }
            let cover = cover_json(&door.state);
            let delta = ThingDelta::Upsert {
                key: key.clone(),
                schemas: vec![SchemaTag::new("cover@1")?],
                state: cover.clone(),
            };
            Ok(((), vec![delta], Some(cover)))
        }
    }
}

use pure_aladdin::{AladdinCodec, CoverCmd};

// ---------------------------------------------------------------------------------------------
// A real local cloud.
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

    fn set_door(&self, id: &str, state: &str) {
        self.doors
            .lock()
            .unwrap()
            .insert(id.to_string(), state.to_string());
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
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    *state.last_authorization.lock().unwrap() = seen;
}

fn authorized(headers: &HeaderMap) -> bool {
    let expected = format!("Bearer {ALADDIN_TOKEN}");
    headers
        .get(axum::http::header::AUTHORIZATION)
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
// Host wiring around the *same* pure codec.
// ---------------------------------------------------------------------------------------------

struct Fixture {
    harness: TestHarness,
    operator: PrincipalId,
    llm_agent: PrincipalId,
    cloud: MockCloud,
}

async fn boot_fixture() -> Fixture {
    let (base_url, cloud) = spawn_mock_cloud("closed").await;

    // The bus (and therefore `/system/bus`) must exist before the interpreter's manifest
    // grants are stamped: a grant created before the bus mount would treat `/system/bus` as
    // newly mounted and the Critical `cover@1` RegisterSchema grant would downgrade to Ask.
    let harness = TestHarness::new();

    let store = Arc::new(VaultStore::with_backend(Box::new(InMemoryVault::new())));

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
    .with_schema(schemas::cover_schema())
    .with_command_schema(schemas::cover())
    .with_initial_thing(
        ThingKey::new("doors/bay-1").expect("valid initial key"),
        vec![SchemaTag::new("cover@1").expect("valid initial tag")],
    )
    .with_poll_on_start(false);

    let broker = Arc::new(EgressBroker::new(Arc::clone(&store)));
    let interpreter = Arc::new(
        PollInterpreter::new(AladdinCodec, bindings, broker).expect("interpreter should build"),
    );
    let adapter_principal = interpreter.manifest().principal.clone();

    // The secret is scoped to the interpreter's own principal, never to a guessed name.
    store
        .put(SecretEntry::new(
            adapter_principal.clone(),
            "aladdin_oauth",
            vec!["127.0.0.1".to_string()],
            SecretKind::CloudToken,
            SecretValue::from_utf8(ALADDIN_TOKEN),
            None,
        ))
        .expect("seal the cloud token");

    // Registered BEFORE the door is mounted, so the Critical cover@1 schema downgrades the
    // operator's path-glob Allow to Ask.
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

// ---------------------------------------------------------------------------------------------
// 1. Pure unit tests: A -> B, synchronously.
// ---------------------------------------------------------------------------------------------

fn upserts(deltas: &[ThingDelta]) -> Vec<(String, Value)> {
    deltas
        .iter()
        .filter_map(|delta| match delta {
            ThingDelta::Upsert { key, state, .. } => {
                Some((key.as_str().to_string(), state.clone()))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn pure_aladdin_codec_unit_test() {
    let codec = AladdinCodec;

    // poll_spec is a constant description, not a request.
    let spec = codec.poll_spec();
    assert_eq!(spec.relative_path, "/v1/doors");
    assert_eq!(spec.method.as_str(), "GET");
    spec.validate().expect("poll spec is safe");

    // decode_poll maps every valid door and skips malformed ids.
    let body = br#"{
        "doors": [
            {"id": "bay-1", "state": "closed"},
            {"id": "bay-2", "state": "opening"},
            {"id": "bay-3", "state": "open"},
            {"id": "../escape", "state": "open"},
            {"id": "", "state": "open"},
            {"id": "bad.id", "state": "open"}
        ]
    }"#;
    let (state, deltas) = codec.decode_poll(&(), 200, body).expect("valid poll");
    assert_eq!(state, ());
    assert_eq!(
        upserts(&deltas),
        vec![
            (
                "doors/bay-1".to_string(),
                json!({ "position": 0.0, "state": "closed" })
            ),
            (
                "doors/bay-2".to_string(),
                json!({ "position": 0.5, "state": "opening" })
            ),
            (
                "doors/bay-3".to_string(),
                json!({ "position": 1.0, "state": "open" })
            ),
        ]
    );

    // Status and body failures are values, not panics.
    assert!(matches!(
        codec.decode_poll(&(), 503, b"{}"),
        Err(AlgebraError::UnexpectedStatus { status: 503, .. })
    ));
    assert!(matches!(
        codec.decode_poll(&(), 200, b"not json"),
        Err(AlgebraError::Decode { .. })
    ));

    // encode_command turns the canonical command into a relative, safe request.
    let key = ThingKey::new("doors/bay-1").expect("valid key");
    let open = codec
        .encode_command(
            &(),
            &key,
            CoverCmd {
                position: None,
                tilt: None,
                state: None,
                action: Some("open".to_string()),
            },
        )
        .expect("action command encodes");
    assert_eq!(open.relative_path, "/v1/doors/bay-1/command");
    assert_eq!(open.method.as_str(), "POST");
    assert_eq!(
        open.body.as_deref(),
        Some(br#"{"action":"open"}"#.as_slice())
    );
    assert!(open
        .headers
        .contains(&("Content-Type".to_string(), "application/json".to_string())));
    open.validate().expect("encoded command is safe");

    // Position is normalized at the boundary: >= 0.5 opens, below closes.
    for (position, expected) in [
        (0.0, "close"),
        (0.49, "close"),
        (0.5, "open"),
        (1.0, "open"),
    ] {
        let encoded = codec
            .encode_command(
                &(),
                &key,
                CoverCmd {
                    position: Some(position),
                    tilt: None,
                    state: None,
                    action: None,
                },
            )
            .expect("position command encodes");
        let expected_body = format!(r#"{{"action":"{expected}"}}"#);
        assert_eq!(encoded.body.as_deref(), Some(expected_body.as_bytes()));
    }

    // Invalid actions and positions are rejected before any request exists.
    for action in ["explode", "", "OPEN ALL"] {
        assert!(matches!(
            codec.encode_command(
                &(),
                &key,
                CoverCmd {
                    position: None,
                    tilt: None,
                    state: None,
                    action: Some(action.to_string()),
                }
            ),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
    }
    for position in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
        assert!(matches!(
            codec.encode_command(
                &(),
                &key,
                CoverCmd {
                    position: Some(position),
                    tilt: None,
                    state: None,
                    action: None,
                }
            ),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
    }
    assert!(matches!(
        codec.encode_command(
            &(),
            &key,
            CoverCmd {
                position: None,
                tilt: Some(2.0),
                state: None,
                action: Some("open".to_string()),
            }
        ),
        Err(AlgebraError::UnsupportedCommand { .. })
    ));
    assert!(matches!(
        codec.encode_command(
            &(),
            &key,
            CoverCmd {
                position: None,
                tilt: None,
                state: None,
                action: None,
            }
        ),
        Err(AlgebraError::UnsupportedCommand { .. })
    ));

    // Keys outside `doors/{single-segment-id}` are not ours.
    for raw in ["elsewhere/bay-1", "doors/bay-1/extra", "doors/bad.id"] {
        let foreign = ThingKey::new(raw).expect("still a valid ThingKey");
        assert!(matches!(
            codec.encode_command(
                &(),
                &foreign,
                CoverCmd {
                    position: None,
                    tilt: None,
                    state: None,
                    action: Some("open".to_string()),
                }
            ),
            Err(AlgebraError::UnknownThing { .. })
        ));
    }

    // decode_command_response correlates the reply with the key and normalizes it.
    let (state, deltas, response) = codec
        .decode_command_response(&(), &key, 200, br#"{"id":"bay-1","state":"open"}"#)
        .expect("valid command response");
    assert_eq!(state, ());
    assert_eq!(
        upserts(&deltas),
        vec![(
            "doors/bay-1".to_string(),
            json!({ "position": 1.0, "state": "open" })
        )]
    );
    assert_eq!(response, Some(json!({ "position": 1.0, "state": "open" })));

    assert!(matches!(
        codec.decode_command_response(&(), &key, 500, b""),
        Err(AlgebraError::UnexpectedStatus { status: 500, .. })
    ));
    assert!(matches!(
        codec.decode_command_response(&(), &key, 200, b"<html>"),
        Err(AlgebraError::Decode { .. })
    ));
    let other = ThingKey::new("doors/bay-2").expect("valid key");
    assert!(matches!(
        codec.decode_command_response(&(), &other, 200, br#"{"id":"bay-1","state":"open"}"#),
        Err(AlgebraError::UnknownThing { .. })
    ));
}

// ---------------------------------------------------------------------------------------------
// 2. Live E2E: vault auth + clock poll + change-only diffing.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn vault_auth_clock_poll_and_change_only_diffing() {
    let fixture = boot_fixture().await;
    let harness = &fixture.harness;

    // Poll #1: the vault injects the bearer token and the closed state becomes a cover@1 Fact.
    harness
        .emit_clock_tick("/adapters/clock/aladdin-poll", "aladdin-poll", 1)
        .expect("clock tick 1");
    let first = harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
        .await
        .expect("first poll should emit a cover fact");
    assert_eq!(first.payload["state"], "closed");
    assert_eq!(first.payload["position"], 0.0);
    assert!(
        first.provenance().tainted_by_external,
        "cloud-derived facts must stay tainted"
    );
    assert_eq!(fixture.cloud.poll_hits(), 1);
    assert_eq!(
        fixture.cloud.last_authorization().as_deref(),
        Some("Bearer super-secret-aladdin-token-999")
    );

    // Poll #2: the server still says closed. The poll happens, but no duplicate Fact is emitted.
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

    // Poll #3: change the cloud state. The change-only diff emits exactly the new state.
    fixture.cloud.set_door("bay-1", "open");
    harness.drain_events();
    harness
        .emit_clock_tick("/adapters/clock/aladdin-poll", "aladdin-poll", 3)
        .expect("clock tick 3");
    let third = harness
        .next_fact_matching(DOOR_PATH, schemas::cover(), Duration::from_secs(5))
        .await
        .expect("changed poll should emit a fact");
    assert_eq!(third.payload["state"], "open");
    assert_eq!(third.payload["position"], 1.0);
    assert_eq!(fixture.cloud.poll_hits(), 3);
}

// ---------------------------------------------------------------------------------------------
// 3. Live E2E: tainted LLM denial, Critical Ask, command execution and denial.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn blocks_tainted_llm_and_enforces_critical_ask_before_commands() {
    let fixture = boot_fixture().await;
    let harness = &fixture.harness;

    // A tainted LLM Request is denied inside wrath-core, before the runtime can encode it.
    let door = Path::new(DOOR_PATH).expect("valid door path");
    let thing_id = harness
        .bus()
        .paths()
        .resolve(&door)
        .expect("door should be mounted");
    let mut tainted = Event::request(
        thing_id,
        door,
        schemas::cover(),
        json!({ "action": "open" }),
        2_000,
        fixture.llm_agent.clone(),
        Origin::LlmDerived,
    );
    tainted.inherit_taint(&wrath_core::Provenance::from_origin(wrath_core::Origin::ExternalUntrusted));

    let tainted_result = harness.bus().request(tainted).await;
    let denied = match &tainted_result {
        Err(CoreError::Denied(_)) => true,
        Ok(event) => matches!(event.kind, EventKind::Rejection { .. }),
        Err(_) => false,
    };
    assert!(
        denied,
        "tainted LLM request must be denied, got {tainted_result:?}"
    );
    assert_eq!(
        fixture.cloud.command_hits(),
        0,
        "a denied LLM request must never reach the cloud"
    );

    // The operator's unpinned Allow is downgraded to Ask by the Critical cover schema.
    let pending = harness
        .assert_ask_required(
            &fixture.operator,
            DOOR_PATH,
            schemas::cover(),
            json!({ "action": "close" }),
        )
        .await;
    assert_eq!(
        fixture.cloud.command_hits(),
        0,
        "nothing may execute while the Ask is suspended"
    );

    // Approving runs the command with the vault-injected token and returns a correlated Response.
    let response = pending.approve().await.expect("approved request response");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(response.schema, schemas::cover());
    assert!(
        response.provenance().tainted_by_external,
        "C1: external cloud command response must preserve tainted_by_external"
    );
    assert_eq!(response.payload["state"], "closed");
    assert_eq!(response.payload["position"], 0.0);
    assert_eq!(fixture.cloud.command_hits(), 1);
    assert_eq!(
        fixture.cloud.last_authorization().as_deref(),
        Some("Bearer super-secret-aladdin-token-999")
    );

    // C1 + H1: A bad command (approved through Ask) yields a tainted `adapter.error@1` response
    // without killing the interpreter or hitting the cloud.
    let bad_err = harness
        .assert_ask_required(
            &fixture.operator,
            DOOR_PATH,
            schemas::cover(),
            json!({ "action": "explode" }),
        )
        .await
        .approve()
        .await
        .expect("correlated error response");
    assert_eq!(bad_err.schema, wrath_adapter_sdk::adapter_error_name());
    assert!(
        bad_err.provenance().tainted_by_external,
        "C1: error responses from external adapters must also preserve external taint"
    );
    assert_eq!(fixture.cloud.command_hits(), 1);

    // H1: Pin root Request so a hop-exhausted request (hop_count=1 -> 0 on dispatch) actually
    // reaches PollInterpreter::handle_command, proving it executes ZERO side effects and does
    // NOT kill the interpreter!
    harness
        .pin_path(
            &PrincipalId::root(),
            BusAction::Request,
            DOOR_PATH,
            SchemaPattern::Exact(schemas::cover()),
        )
        .expect("pin root request");
    let door_path = Path::new(DOOR_PATH).expect("valid path");
    let door_tid = harness.bus().paths().resolve(&door_path).expect("mounted");
    let hop_exhausted = Event::request(
        door_tid,
        door_path,
        schemas::cover(),
        json!({ "action": "open" }),
        300,
        PrincipalId::root(),
        Origin::Human,
    )
    .with_causality(wrath_core::Causality::with_hops(1));
    let _ = harness.bus().request(hop_exhausted).await;
    assert_eq!(
        fixture.cloud.command_hits(),
        1,
        "H1: hop-exhausted request must never execute upstream side effects"
    );

    // Denying a second Ask still works (proving the interpreter survived the hop-exhausted request!).
    let pending = harness
        .assert_ask_required(
            &fixture.operator,
            DOOR_PATH,
            schemas::cover(),
            json!({ "action": "open" }),
        )
        .await;
    let rejection = pending
        .deny("operator declined")
        .await
        .expect("denied request");
    assert!(matches!(rejection.kind, EventKind::Rejection { .. }));
    assert_eq!(
        fixture.cloud.command_hits(),
        1,
        "a denied Ask must never reach the cloud"
    );
}

// ---------------------------------------------------------------------------------------------
// 4. Live E2E: SSRF blocking and HttpSpec smuggling rejection.
// ---------------------------------------------------------------------------------------------

/// A deliberately hostile pure adapter. It returns whatever unsafe `HttpSpec` it was built
/// with, which is exactly what `PollInterpreter::build_egress_request` must refuse.
struct AdversarialAladdin {
    spec: HttpSpec,
}

impl PollAdapter for AdversarialAladdin {
    type State = ();
    type Command = Value;

    fn poll_spec(&self) -> HttpSpec {
        self.spec.clone()
    }

    fn decode_poll(
        &self,
        _state: &Self::State,
        _status: u16,
        _body: &[u8],
    ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
        Ok(((), Vec::new()))
    }

    fn encode_command(
        &self,
        _state: &Self::State,
        _key: &ThingKey,
        _cmd: Self::Command,
    ) -> Result<HttpSpec, AlgebraError> {
        Err(AlgebraError::UnsupportedCommand {
            message: "adversarial adapter is read-only".to_string(),
        })
    }
}

#[tokio::test]
async fn ssrf_blocking_and_http_spec_smuggling_defense() {
    // --- Test A: a host-pattern grant cannot be used to reach cloud metadata. ---
    let store = Arc::new(VaultStore::with_backend(Box::new(InMemoryVault::new())));
    let resolver = Arc::new(StaticDnsResolver::new());
    resolver.insert(
        "api.aladdinconnect.example.com",
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    );
    let broker = Arc::new(EgressBroker::with_components(
        Arc::clone(&store),
        Arc::new(OAuthBroker::disabled(Arc::clone(&store))),
        resolver,
        EgressBrokerConfig::default(),
    ));

    let ssrf_bindings = HostBindings::new(
        "aladdin-ssrf",
        "/aladdin",
        "https://api.aladdinconnect.example.com",
        EgressRule::HostPattern {
            hosts: vec!["*.aladdinconnect.example.com".to_string()],
        },
    )
    .expect("valid host-pattern bindings")
    .with_poll_on_start(false);

    let ssrf_interpreter = PollInterpreter::new(AladdinCodec, ssrf_bindings, Arc::clone(&broker))
        .expect("ssrf interpreter should build");
    let request = ssrf_interpreter
        .build_egress_request(&HttpSpec::get("/v1/doors"))
        .expect("egress request should build");
    let error = broker
        .execute(ssrf_interpreter.manifest(), request)
        .await
        .expect_err("metadata IP must be blocked");
    assert!(
        matches!(error, VaultError::SsrfBlocked { .. }),
        "expected SsrfBlocked, got {error:?}"
    );

    // --- Test B: unsafe specs die in build_egress_request, before any socket exists. ---
    let (base_url, cloud) = spawn_mock_cloud("closed").await;
    let specs = vec![
        HttpSpec::get("/v1/doors").with_header("Authorization", "Bearer stolen"),
        HttpSpec::get("/v1/doors").with_header("X_Auth_Token", "stolen"),
        HttpSpec::get("/v1/doors").with_header("Accept-Charset", "utf-16"),
        HttpSpec::get("//evil.example.com/steal"),
        HttpSpec::get("/x/..%2f..%2fadmin"),
        HttpSpec::get("/..;/admin"),
        HttpSpec::get("/v1/doors").with_header("X-Leak", "secret://aladdin_oauth"),
    ];

    for spec in specs {
        let adapter = AdversarialAladdin { spec };
        let advertised = adapter.poll_spec();
        let bindings = HostBindings::new(
            "aladdin-smuggler",
            "/aladdin",
            base_url.clone(),
            EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            },
        )
        .expect("valid local bindings")
        .with_poll_on_start(false);
        let interpreter = PollInterpreter::new(adapter, bindings, Arc::clone(&broker))
            .expect("smuggling interpreter should build");

        assert!(
            interpreter.build_egress_request(&advertised).is_err(),
            "unsafe spec must be rejected before network I/O: {advertised:?}"
        );
    }

    assert_eq!(
        cloud.poll_hits(),
        0,
        "no smuggled poll may reach the server"
    );
    assert_eq!(
        cloud.command_hits(),
        0,
        "no smuggled command may reach the server"
    );
}
