#![cfg(feature = "host")]

//! Simulated end-to-end tests for `totem-adapter-nest`.
//!
//! Each test boots the real adapter on `totem-adapter-sdk`'s [`TestHarness`] against an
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

use totem_adapter_nest::{
    build_nest_adapter_with_broker, encode_base64, NestConfig, DOORBELL_RING_SCHEMA_TAG,
    HUMIDITY_SCHEMA_TAG, TEMPERATURE_SCHEMA_TAG,
};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::{EventKind, PrincipalId, SchemaName};
use totem_adapter_sdk::TestHarness;
use totem_adapter_vault::{EgressBroker, OAuthCredential, SecretValue, VaultStore};

const PROJECT: &str = "test-project";
const THERMOSTAT_ID: &str = "thermo-1";
const CAMERA_ID: &str = "cam-1";
const SECRET_NAME: &str = "nest-oauth";
const ACCESS_TOKEN: &str = "test-access-token";
const REFRESHED_TOKEN: &str = "refreshed-access-token";
const WAIT: Duration = Duration::from_secs(5);

/// The in-process stand-in for Google's two APIs.
struct Mock {
    devices: Mutex<Value>,
    commands: Mutex<Vec<Value>>,
    authorizations: Mutex<Vec<String>>,
    acks: Mutex<Vec<Value>>,
    pulls: AtomicUsize,
    token_hits: AtomicUsize,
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
    Json(mock.devices.lock().expect("devices lock").clone())
}

async fn execute_command(
    State(mock): State<Arc<Mock>>,
    Path((_project, rest)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, StatusCode> {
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
    Ok(Json(device.clone()))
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
            let timer = if params["duration"] == json!("0s") {
                "OFF"
            } else {
                "ON"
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
