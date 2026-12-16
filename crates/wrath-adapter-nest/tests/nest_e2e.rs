#![cfg(feature = "host")]

//! Simulated end-to-end tests for `wrath-adapter-nest`.
//!
//! Each test boots the real adapter on `wrath-adapter-sdk`'s [`TestHarness`] against an
//! in-process service that speaks the two Google surfaces byte for byte:
//!
//! 1. SDM REST (`GET /v1/enterprises/{project}/devices` and
//!    `POST .../devices/{id}:executeCommand`), and
//! 2. Cloud Pub/Sub pull (`POST /v1/{subscription}:pull` and `:acknowledge`).
//!
//! The service checks the `Authorization` header it actually receives and records every command
//! document and acknowledgement. Nothing here reaches the network beyond loopback.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{body::Bytes, Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use wrath_adapter_nest::{
    build_nest_adapter_with_broker, encode_base64, NestConfig, DOORBELL_RING_SCHEMA_TAG,
    HUMIDITY_SCHEMA_TAG, MIN_POLL_INTERVAL, TEMPERATURE_SCHEMA_TAG,
};
use wrath_adapter_sdk::schemas;
use wrath_adapter_sdk::wrath_core::{EventKind, PrincipalId, SchemaName};
use wrath_adapter_sdk::TestHarness;
use wrath_adapter_vault::{EgressBroker, OAuthCredential, SecretValue, VaultStore};

const PROJECT: &str = "test-project";
const THERMOSTAT_ID: &str = "thermo-1";
const CAMERA_ID: &str = "cam-1";
const SECRET_NAME: &str = "nest-oauth";
const ACCESS_TOKEN: &str = "test-access-token";
const REFRESHED_TOKEN: &str = "refreshed-access-token";
const WAIT: Duration = Duration::from_secs(5);
// Keep the simulated Google clock independent of the machine running the adapter.
const SDM_DATE: &str = "Fri, 02 Jan 2026 03:04:05 GMT";

/// The in-process stand-in for Google's two APIs.
struct Mock {
    devices: Mutex<Value>,
    commands: Mutex<Vec<Value>>,
    authorizations: Mutex<Vec<String>>,
    acks: Mutex<Vec<Value>>,
    pulls: AtomicUsize,
    token_hits: AtomicUsize,
    /// Pub/Sub messages the next pull delivers.
    queued: Mutex<Vec<Value>>,
    hold: Hold,
}

impl Mock {
    fn new() -> Self {
        Self {
            devices: Mutex::new(devices_document()),
            commands: Mutex::new(Vec::new()),
            authorizations: Mutex::new(Vec::new()),
            acks: Mutex::new(Vec::new()),
            pulls: AtomicUsize::new(0),
            token_hits: AtomicUsize::new(0),
            queued: Mutex::new(Vec::new()),
            hold: Hold::new(),
        }
    }

    fn record_auth(&self, headers: &HeaderMap) {
        let value = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        self.authorizations
            .lock()
            .expect("authorization lock")
            .push(value);
    }

    fn authorizations(&self) -> Vec<String> {
        self.authorizations
            .lock()
            .expect("authorization lock")
            .clone()
    }

    fn commands(&self) -> Vec<Value> {
        self.commands.lock().expect("commands lock").clone()
    }

    fn acks(&self) -> Vec<Value> {
        self.acks.lock().expect("acks lock").clone()
    }
}

fn devices_document() -> Value {
    json!({
        "devices": [
            {
                "name": format!("enterprises/{PROJECT}/devices/{THERMOSTAT_ID}"),
                "type": "sdm.devices.types.THERMOSTAT",
                "parentRelations": [{"displayName":"Hallway"}],
                "traits": {
                    "sdm.devices.traits.Connectivity": {"status": "ONLINE"},
                    "sdm.devices.traits.Temperature": {"ambientTemperatureCelsius": 21.5},
                    "sdm.devices.traits.Humidity": {"ambientHumidityPercent": 44},
                    "sdm.devices.traits.ThermostatMode": {"mode": "HEAT"},
                    "sdm.devices.traits.ThermostatTemperatureSetpoint": {"heatCelsius": 20.0},
                    "sdm.devices.traits.ThermostatHvac": {"status": "HEATING"},
                    "sdm.devices.traits.ThermostatEco": {"mode": "OFF"},
                    "sdm.devices.traits.Fan": {"timerMode": "OFF"}
                }
            },
            {
                "name": format!("enterprises/{PROJECT}/devices/{CAMERA_ID}"),
                "type": "sdm.devices.types.DOORBELL",
                "traits": {"sdm.devices.traits.Connectivity": {"status": "ONLINE"}}
            }
        ]
    })
}

async fn get_devices(State(mock): State<Arc<Mock>>, headers: HeaderMap) -> Json<Value> {
    mock.record_auth(&headers);
    // Worked out when the read arrives, so a held reply describes the devices at that moment.
    let reply = mock.devices.lock().expect("devices lock").clone();
    if mock.hold.gate(Some(HoldTarget::PollReply)).await {
        mock.hold.written();
    }
    Json(reply)
}

async fn execute_command(
    State(mock): State<Arc<Mock>>,
    Path((_project, rest)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    mock.record_auth(&headers);
    let Some((device_id, suffix)) = rest.split_once(':') else {
        return Err(StatusCode::NOT_FOUND);
    };
    if suffix != "executeCommand" {
        return Err(StatusCode::NOT_FOUND);
    }
    let document: Value = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    mock.commands
        .lock()
        .expect("commands lock")
        .push(document.clone());

    let reply = {
        let mut devices = mock.devices.lock().expect("devices lock");
        let array = devices["devices"]
            .as_array_mut()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let device = array
            .iter_mut()
            .find(|device| {
                device["name"]
                    .as_str()
                    .is_some_and(|name| name.ends_with(device_id))
            })
            .ok_or(StatusCode::NOT_FOUND)?;
        apply_command(device, &document)?;
        device.clone()
    };
    if mock.hold.gate(Some(HoldTarget::CommandReply)).await {
        mock.hold.written();
    }
    Ok(([("date", SDM_DATE)], Json(reply)))
}

fn apply_command(device: &mut Value, document: &Value) -> Result<(), StatusCode> {
    let command = document["command"]
        .as_str()
        .ok_or(StatusCode::BAD_REQUEST)?;
    let params = &document["params"];
    let traits = device["traits"]
        .as_object_mut()
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    match command {
        "sdm.devices.commands.ThermostatMode.SetMode" => {
            trait_object(traits, "sdm.devices.traits.ThermostatMode")
                .insert("mode".to_string(), params["mode"].clone());
        }
        "sdm.devices.commands.ThermostatTemperatureSetpoint.SetHeat" => {
            trait_object(traits, "sdm.devices.traits.ThermostatTemperatureSetpoint")
                .insert("heatCelsius".to_string(), params["heatCelsius"].clone());
        }
        "sdm.devices.commands.ThermostatTemperatureSetpoint.SetCool" => {
            trait_object(traits, "sdm.devices.traits.ThermostatTemperatureSetpoint")
                .insert("coolCelsius".to_string(), params["coolCelsius"].clone());
        }
        "sdm.devices.commands.ThermostatTemperatureSetpoint.SetRange" => {
            let setpoint = trait_object(traits, "sdm.devices.traits.ThermostatTemperatureSetpoint");
            setpoint.insert("heatCelsius".to_string(), params["heatCelsius"].clone());
            setpoint.insert("coolCelsius".to_string(), params["coolCelsius"].clone());
        }
        "sdm.devices.commands.ThermostatEco.SetMode" => {
            trait_object(traits, "sdm.devices.traits.ThermostatEco")
                .insert("mode".to_string(), params["mode"].clone());
        }
        "sdm.devices.commands.Fan.SetTimer" => {
            let timer = match params["timerMode"].as_str() {
                Some("ON") if params["duration"].is_string() => "ON",
                Some("OFF") if params.get("duration").is_none() => "OFF",
                _ => return Err(StatusCode::BAD_REQUEST),
            };
            trait_object(traits, "sdm.devices.traits.Fan")
                .insert("timerMode".to_string(), json!(timer));
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    }
    Ok(())
}

fn trait_object<'a>(
    traits: &'a mut serde_json::Map<String, Value>,
    key: &str,
) -> &'a mut serde_json::Map<String, Value> {
    traits
        .entry(key.to_string())
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("trait object")
}

async fn subscription(
    State(mock): State<Arc<Mock>>,
    Path((_project, rest)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, StatusCode> {
    mock.record_auth(&headers);
    if rest.ends_with(":pull") {
        let before = mock.pulls.fetch_add(1, Ordering::SeqCst);
        if before == 0 {
            return Ok(Json(pull_answer()));
        }
        let queued: Vec<Value> = std::mem::take(&mut *mock.queued.lock().expect("queue lock"));
        if !queued.is_empty() {
            return Ok(Json(json!({ "receivedMessages": queued })));
        }
        return Ok(Json(json!({})));
    }
    if rest.ends_with(":acknowledge") {
        let parsed: Value = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
        mock.acks.lock().expect("acks lock").push(parsed);
        return Ok(Json(json!({})));
    }
    Err(StatusCode::NOT_FOUND)
}

fn pull_answer() -> Value {
    let data = json!({
        "eventId": "aaaabbbb-cccc-dddd-eeee-ffff00001111",
        "timestamp": "2026-01-02T03:04:05Z",
        "resourceUpdate": {
            "name": format!("enterprises/{PROJECT}/devices/{CAMERA_ID}"),
            "events": {
                "sdm.devices.events.DoorbellChime.Chime": {
                    "eventId": "99998888-7777-6666-5555-444433332222",
                    "eventSessionId": "11112222-3333-4444-5555-666677778888"
                }
            }
        }
    })
    .to_string();
    json!({
        "receivedMessages": [{
            "ackId": "ack-1",
            "message": {
                "data": encode_base64(data.as_bytes()),
                "messageId": "1",
                "publishTime": "2026-01-02T03:04:06Z"
            }
        }]
    })
}

async fn token(State(mock): State<Arc<Mock>>, _body: Bytes) -> Json<Value> {
    mock.token_hits.fetch_add(1, Ordering::SeqCst);
    Json(json!({ "access_token": REFRESHED_TOKEN, "expires_in": 3600 }))
}

async fn spawn_mock() -> (String, Arc<Mock>) {
    let mock = Arc::new(Mock::new());
    let app = Router::new()
        .route("/v1/enterprises/{project}/devices", get(get_devices))
        .route(
            "/v1/enterprises/{project}/devices/{rest}",
            post(execute_command),
        )
        .route(
            "/v1/projects/{project}/subscriptions/{rest}",
            post(subscription),
        )
        .route("/token", post(token))
        .with_state(Arc::clone(&mock));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the local stand-in should bind an ephemeral loopback port");
    let address = listener
        .local_addr()
        .expect("the local stand-in should have an address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), mock)
}

fn config(base: &str) -> NestConfig {
    NestConfig::new(PROJECT)
        .with_secret_handle(format!("secret://{SECRET_NAME}"))
        .with_api_base_url(format!("{base}/v1"))
        .with_pubsub_base_url(format!("{base}/v1"))
        .with_pubsub_subscription(format!("projects/{PROJECT}/subscriptions/nest-events"))
        .with_poll_interval(Duration::from_secs(3_600))
        .with_pubsub_poll_interval(Duration::from_secs(1))
        .with_request_timeout(Duration::from_secs(5))
}

fn broker_with_static_token(store: &Arc<VaultStore>) -> Arc<EgressBroker> {
    let broker = Arc::new(EgressBroker::new(Arc::clone(store)));
    let principal = PrincipalId::new("/adapters/nest").expect("valid principal");
    broker
        .oauth()
        .register(
            principal,
            SECRET_NAME,
            OAuthCredential {
                token_auth: Default::default(),
                pkce_bootstrap: None,
                token_url: "https://oauth2.example.test/token".to_string(),
                client_id: String::new(),
                client_secret: None,
                access_token: SecretValue::from_utf8(ACCESS_TOKEN),
                refresh_token: None,
                scopes: vec!["https://www.googleapis.com/auth/sdm.service".to_string()],
                allowed_hosts: vec!["127.0.0.1".to_string()],
                expires_at: None,
            },
        )
        .expect("the OAuth credential should seal");
    broker
}

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name")
}

#[tokio::test]
async fn a_thermostat_polls_and_executes_a_real_command_document() {
    let (base, mock) = spawn_mock().await;
    let store = Arc::new(VaultStore::in_memory());
    let broker = broker_with_static_token(&store);
    let app = build_nest_adapter_with_broker(config(&base), broker).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let name = harness
        .next_fact_matching(THERMOSTAT_PATH, wrath_adapter_sdk::names::name(), WAIT)
        .await
        .expect("a retained name from the room");
    assert_eq!(name.payload, json!({"name":"Hallway Thermostat"}));

    let state = harness
        .next_fact_matching("/nest/thermostat/0", schemas::thermostat(), WAIT)
        .await
        .expect("a thermostat fact from the first poll");
    assert_eq!(state.payload["mode"], "heat");
    assert_eq!(state.payload["current_celsius"], 21.5);
    assert_eq!(state.payload["target_celsius"], 20.0);
    assert_eq!(state.payload["hvac_action"], "heating");

    let temperature = harness
        .next_fact_matching(
            "/nest/thermostat/0",
            schema_name(TEMPERATURE_SCHEMA_TAG),
            WAIT,
        )
        .await
        .expect("a temperature fact");
    assert_eq!(temperature.payload["celsius"], 21.5);

    let humidity = harness
        .next_fact_matching("/nest/thermostat/0", schema_name(HUMIDITY_SCHEMA_TAG), WAIT)
        .await
        .expect("a humidity fact");
    assert_eq!(humidity.payload["percent"], 44.0);

    let units = harness
        .request(
            "/nest/thermostat/0",
            schemas::thermostat(),
            json!({"display_units": "fahrenheit"}),
        )
        .await
        .expect("display preference accepted");
    assert_eq!(units.schema, schemas::thermostat());
    assert_eq!(units.payload, state.payload);
    assert!(mock.commands().is_empty());

    let response = harness
        .request(
            "/nest/thermostat/0",
            schemas::thermostat(),
            json!({"mode": "cool", "target_celsius": 23.0}),
        )
        .await
        .expect("a correlated response");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(response.schema, schemas::thermostat());
    assert_eq!(response.payload["mode"], "cool");
    assert_eq!(response.payload["target_celsius"], 23.0);

    let commands = mock.commands();
    assert!(
        commands.iter().any(|document| {
            document["command"] == "sdm.devices.commands.ThermostatMode.SetMode"
                && document["params"]["mode"] == "COOL"
        }),
        "the mock must have received ThermostatMode.SetMode: {commands:?}"
    );
    assert!(
        commands.iter().any(|document| {
            document["command"] == "sdm.devices.commands.ThermostatTemperatureSetpoint.SetCool"
                && document["params"]["coolCelsius"] == 23.0
        }),
        "the mock must have received SetCool: {commands:?}"
    );

    for (seconds, expected) in [(900, "on"), (0, "off")] {
        let response = harness
            .request(
                THERMOSTAT_PATH,
                schemas::thermostat(),
                json!({"fan_timer_seconds": seconds}),
            )
            .await
            .expect("fan timer response");
        assert_eq!(response.payload["fan_timer_mode"], expected);
    }

    let authorizations = mock.authorizations();
    assert!(
        authorizations
            .iter()
            .all(|value| value == &format!("Bearer {ACCESS_TOKEN}")),
        "every request must carry the vault-resolved token: {authorizations:?}"
    );
    assert!(!authorizations.is_empty());
    harness.shutdown();
}

#[tokio::test]
async fn a_pubsub_doorbell_ring_is_emitted_and_acknowledged() {
    let (base, mock) = spawn_mock().await;
    let store = Arc::new(VaultStore::in_memory());
    let broker = broker_with_static_token(&store);
    let app = build_nest_adapter_with_broker(config(&base), broker).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let ring = harness
        .next_fact_matching(
            "/nest/camera/1",
            schema_name(DOORBELL_RING_SCHEMA_TAG),
            WAIT,
        )
        .await
        .expect("a doorbell ring from the Pub/Sub pull");
    assert_eq!(
        ring.payload["ring_id"],
        "99998888-7777-6666-5555-444433332222"
    );
    assert_eq!(ring.payload["pressed_at"], "2026-01-02T03:04:05Z");

    let started = tokio::time::Instant::now();
    while mock.acks().is_empty() {
        assert!(
            started.elapsed() < WAIT,
            "the adapter did not acknowledge the Pub/Sub message"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let acks = mock.acks();
    assert_eq!(acks[0]["ackIds"], json!(["ack-1"]));

    let authorizations = mock.authorizations();
    assert!(
        authorizations
            .iter()
            .all(|value| value == &format!("Bearer {ACCESS_TOKEN}")),
        "every request must carry the vault-resolved token: {authorizations:?}"
    );
    harness.shutdown();
}

#[tokio::test]
async fn an_expiring_token_is_refreshed_before_the_first_poll() {
    let (base, mock) = spawn_mock().await;
    let store = Arc::new(VaultStore::in_memory());
    let broker = Arc::new(EgressBroker::with_http_oauth(Arc::clone(&store)));
    let principal = PrincipalId::new("/adapters/nest").expect("valid principal");
    broker
        .oauth()
        .register(
            principal,
            SECRET_NAME,
            OAuthCredential {
                token_auth: Default::default(),
                pkce_bootstrap: None,
                token_url: format!("{base}/token"),
                client_id: String::new(),
                client_secret: None,
                access_token: SecretValue::from_utf8("expired-access-token"),
                refresh_token: Some(SecretValue::from_utf8("sealed-refresh-token")),
                scopes: vec!["https://www.googleapis.com/auth/sdm.service".to_string()],
                allowed_hosts: vec!["127.0.0.1".to_string()],
                expires_at: Some(Utc::now() - ChronoDuration::hours(1)),
            },
        )
        .expect("the OAuth credential should seal");

    let mut config = config(&base);
    config.pubsub_subscription = None;
    let app = build_nest_adapter_with_broker(config, broker).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    let _ = harness
        .next_fact_matching("/nest/thermostat/0", schemas::thermostat(), WAIT)
        .await
        .expect("a thermostat fact from the first poll");

    assert!(
        mock.token_hits.load(Ordering::SeqCst) >= 1,
        "the vault must refresh the expired token"
    );
    let authorizations = mock.authorizations();
    assert!(
        authorizations
            .iter()
            .any(|value| value == &format!("Bearer {REFRESHED_TOKEN}")),
        "the SDM request must carry the refreshed token: {authorizations:?}"
    );
    assert!(
        authorizations
            .iter()
            .all(|value| value != &format!("Bearer {}", "expired-access-token")),
        "the expired token must never reach the API"
    );
    harness.shutdown();
}

// ---------------------------------------------------------------------------------------------
// An older answer never overwrites a newer one.
// ---------------------------------------------------------------------------------------------

/// Which reply the fake cloud holds back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldTarget {
    /// The reply to the next device list read (a poll).
    PollReply,
    /// The reply to the next command.
    CommandReply,
}

/// Where the fake cloud is in holding back one reply.
///
/// This is how a test forces an answer to reach the integration only after a later command was
/// confirmed: the cloud works out its reply when the held request arrives (so it describes
/// the cloud at that moment), keeps it, and writes it when the test calls
/// [`Hold::release`]. Ordering is decided by the cloud and the test, never by a timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldStage {
    /// Every request is answered at once.
    Idle,
    /// The next request of the target kind will be answered late.
    Armed(HoldTarget),
    /// A reply is held back.
    Holding,
    /// The held reply was written.
    Released,
}

struct Hold {
    stage: tokio::sync::watch::Sender<HoldStage>,
    release: tokio::sync::Notify,
    /// Requests received so far, and that count when the held reply was written.
    requests: tokio::sync::watch::Sender<(usize, usize)>,
}

impl Hold {
    fn new() -> Self {
        Self {
            stage: tokio::sync::watch::channel(HoldStage::Idle).0,
            release: tokio::sync::Notify::new(),
            requests: tokio::sync::watch::channel((0, 0)).0,
        }
    }

    /// Makes the cloud hold back the reply to the next request of `target`.
    fn arm(&self, target: HoldTarget) {
        self.stage.send_replace(HoldStage::Armed(target));
    }

    /// Writes the held reply now.
    fn release(&self) {
        self.release.notify_one();
    }

    /// Called by the cloud for every request, with the kind of reply it is about to write.
    /// Returns once the reply may be written; `true` means it was held.
    async fn gate(&self, kind: Option<HoldTarget>) -> bool {
        self.requests.send_modify(|(seen, _)| *seen += 1);
        let held = match kind {
            Some(kind) => self.stage.send_if_modified(|stage| {
                let armed = *stage == HoldStage::Armed(kind);
                if armed {
                    *stage = HoldStage::Holding;
                }
                armed
            }),
            None => false,
        };
        if held {
            self.release.notified().await;
        }
        held
    }

    /// Called by the cloud once a held reply is on its way.
    fn written(&self) {
        self.requests
            .send_modify(|(seen, at_release)| *at_release = *seen);
        self.stage.send_replace(HoldStage::Released);
    }

    /// Waits, bounded, until the hold reaches `stage`.
    async fn reached(&self, stage: HoldStage) {
        let mut rx = self.stage.subscribe();
        tokio::time::timeout(Duration::from_secs(45), rx.wait_for(|now| *now == stage))
            .await
            .unwrap_or_else(|_| panic!("the fake cloud never reached {stage:?}"))
            .expect("the fake cloud is running");
    }
}

const THERMOSTAT_PATH: &str = "/nest/thermostat/0";

/// A thermostat event, as Pub/Sub delivers it, that sets the heat setpoint, reported at `at`.
fn setpoint_event(ack: &str, at: chrono::DateTime<Utc>, heat: f64) -> Value {
    let stamp = at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let data = json!({
        "eventId": format!("aaaabbbb-cccc-dddd-eeee-{:012}", heat as u64),
        "timestamp": stamp,
        "resourceUpdate": {
            "name": format!("enterprises/{PROJECT}/devices/{THERMOSTAT_ID}"),
            "traits": {
                "sdm.devices.traits.ThermostatTemperatureSetpoint": { "heatCelsius": heat }
            }
        }
    })
    .to_string();
    json!({
        "ackId": ack,
        "message": {
            "data": encode_base64(data.as_bytes()),
            "messageId": ack,
            "publishTime": stamp
        }
    })
}

/// Every heat setpoint still queued for the thermostat, oldest first.
async fn queued_setpoints(harness: &TestHarness) -> Vec<Value> {
    let mut setpoints = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(THERMOSTAT_PATH, schemas::thermostat(), Duration::ZERO)
        .await
    {
        setpoints.push(fact.payload["heat_celsius"].clone());
    }
    setpoints
}

/// Boots the adapter and waits for the first thermostat fact.
async fn start(config: NestConfig) -> (TestHarness, Arc<Mock>) {
    let (base, mock) = spawn_mock().await;
    let store = Arc::new(VaultStore::in_memory());
    let broker = broker_with_static_token(&store);
    let app = build_nest_adapter_with_broker(
        config
            .with_api_base_url(format!("{base}/v1"))
            .with_pubsub_base_url(format!("{base}/v1")),
        broker,
    )
    .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    let first = harness
        .next_fact_matching(THERMOSTAT_PATH, schemas::thermostat(), WAIT)
        .await
        .expect("a thermostat fact from the first poll");
    assert_eq!(first.payload["heat_celsius"], 20.0);
    (harness, mock)
}

/// Waits until the cloud has received an acknowledgement naming `ack`. The integration
/// acknowledges a pull only after it applied what the pull delivered.
async fn acknowledged(mock: &Mock, ack: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if mock.acks().iter().any(|document| {
                document["ackIds"]
                    .as_array()
                    .is_some_and(|ids| ids.iter().any(|id| id == ack))
            }) {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the integration acknowledges the pull");
}

/// A device-list poll reads the thermostat (heat 20) before a command sets 23, and its reply
/// reaches the integration only after the command was confirmed. That reply describes the
/// thermostat before the command; publishing it would show the setpoint bouncing back.
///
/// The shortest poll interval is 30 seconds, so this test waits for one poll.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_reply_requested_before_a_command_never_overwrites_its_confirmation() {
    let (harness, mock) =
        start(config("http://127.0.0.1:1").with_poll_interval(MIN_POLL_INTERVAL)).await;

    // A second thermostat appears in the held reply: its first fact comes after the commanded
    // thermostat's in the same reply, so seeing it means the held reply was handled.
    {
        let mut devices = mock.devices.lock().expect("devices lock");
        let mut second = devices["devices"][0].clone();
        second["name"] = json!(format!("enterprises/{PROJECT}/devices/thermo-2"));
        devices["devices"]
            .as_array_mut()
            .expect("a device list")
            .push(second);
    }
    mock.hold.arm(HoldTarget::PollReply);
    mock.hold.reached(HoldStage::Holding).await;
    let response = harness
        .request(
            THERMOSTAT_PATH,
            schemas::thermostat(),
            json!({ "mode": "heat", "target_celsius": 23.0 }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(
        response.payload["target_celsius"], 23.0,
        "{}",
        response.payload
    );
    mock.hold.release();
    mock.hold.reached(HoldStage::Released).await;
    harness
        .next_fact_matching(
            "/nest/thermostat/2",
            schemas::thermostat(),
            Duration::from_secs(10),
        )
        .await
        .expect("the held reply was handled");

    // A display preference reads the cached state without another cloud command.
    let cached = harness
        .request(
            THERMOSTAT_PATH,
            schemas::thermostat(),
            json!({"display_units":"celsius"}),
        )
        .await
        .expect("read the confirmed setpoint");
    assert_eq!(cached.payload["target_celsius"], 23.0);

    let setpoints = queued_setpoints(&harness).await;
    let confirmed = setpoints
        .iter()
        .position(|heat| *heat == json!(23.0))
        .unwrap_or_else(|| panic!("the confirmation was published: {setpoints:?}"));
    assert!(
        setpoints[confirmed..]
            .iter()
            .all(|heat| *heat == json!(23.0)),
        "after the confirmed 23 the setpoint was published as {setpoints:?}"
    );
    harness.shutdown();
}

/// Two setpoint commands race: the cloud answers the newer one (24) first and the older one (22)
/// last. The thermostat is at 24; publishing the older answer last would show 22.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    let (harness, mock) = start(config("http://127.0.0.1:1")).await;

    mock.hold.arm(HoldTarget::CommandReply);
    let older = harness.request(
        THERMOSTAT_PATH,
        schemas::thermostat(),
        json!({ "mode": "heat", "target_celsius": 22.0 }),
    );
    let newer_then_release = async {
        mock.hold.reached(HoldStage::Holding).await;
        let newer = harness
            .request(
                THERMOSTAT_PATH,
                schemas::thermostat(),
                json!({ "mode": "heat", "target_celsius": 24.0 }),
            )
            .await
            .expect("the newer command is answered");
        mock.hold.release();
        newer
    };
    let (older, newer) = tokio::join!(older, newer_then_release);
    assert_eq!(newer.payload["target_celsius"], 24.0, "{}", newer.payload);
    older.expect("the older command is answered");

    let setpoints = queued_setpoints(&harness).await;
    assert_eq!(
        setpoints.last(),
        Some(&json!(24.0)),
        "the thermostat is at 24, yet the setpoints published were {setpoints:?}"
    );
    harness.shutdown();
}

/// A Pub/Sub event published before a command (heat 20) is delivered only after the command
/// set 23 and was confirmed. It describes the thermostat before the command.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_published_before_a_command_never_overwrites_its_confirmation() {
    let (harness, mock) = start(config("http://127.0.0.1:1")).await;

    let google_time = chrono::DateTime::parse_from_rfc2822(SDM_DATE)
        .unwrap()
        .with_timezone(&Utc);
    let before_command = google_time - ChronoDuration::seconds(2);
    let response = harness
        .request(
            THERMOSTAT_PATH,
            schemas::thermostat(),
            json!({ "mode": "heat", "target_celsius": 23.0 }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(
        response.payload["target_celsius"], 23.0,
        "{}",
        response.payload
    );
    mock.queued
        .lock()
        .expect("queue lock")
        .push(setpoint_event("late", before_command, 20.0));
    acknowledged(&mock, "late").await;

    let setpoints = queued_setpoints(&harness).await;
    assert_eq!(
        setpoints.last(),
        Some(&json!(23.0)),
        "after the confirmed 23 the setpoint was published as {setpoints:?}"
    );
    // The next cloud report must pass even when the host clock is far ahead.
    mock.queued.lock().expect("queue lock").push(setpoint_event(
        "after",
        google_time + ChronoDuration::seconds(1),
        24.0,
    ));
    acknowledged(&mock, "after").await;
    assert_eq!(queued_setpoints(&harness).await.last(), Some(&json!(24.0)));
    harness.shutdown();
}

/// Pub/Sub delivers two events out of order: the newer (heat 25) first, the older (heat 21)
/// last. The thermostat is at 25.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_event_delivered_after_a_newer_one_never_overwrites_it() {
    let (harness, mock) = start(config("http://127.0.0.1:1")).await;

    let now = Utc::now();
    mock.queued.lock().expect("queue lock").extend([
        setpoint_event("newer", now - ChronoDuration::seconds(1), 25.0),
        setpoint_event("older", now - ChronoDuration::seconds(3), 21.0),
    ]);
    acknowledged(&mock, "older").await;

    let setpoints = queued_setpoints(&harness).await;
    assert_eq!(
        setpoints.last(),
        Some(&json!(25.0)),
        "the thermostat is at 25, yet the setpoints published were {setpoints:?}"
    );
    harness.shutdown();
}
