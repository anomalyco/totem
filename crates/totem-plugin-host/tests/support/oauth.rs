//! One loopback service shared by the plugin-host and daemon harnesses. Each first access
//! token expires inside the broker's refresh window; the next call needs the rotated grant.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use serde_json::{json, Value};

pub const ECOBEE: &str = "https://api.ecobee.com";
pub const CAME: &str = "https://app.cameconnect.net";
type Fields = HashMap<String, String>;

#[derive(Default)]
pub struct Cloud {
    pub codes: AtomicUsize,
    pub refreshes: AtomicUsize,
    pub gate_command: AtomicUsize,
    heat: AtomicUsize,
}

fn basic(headers: HeaderMap, fields: &Fields) {
    assert_eq!(headers["authorization"], "Basic YXBwOnByaXZhdGU=");
    assert!(!fields.contains_key("client_secret"));
}

async fn code(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Form(fields): Form<Fields>,
) -> Json<Value> {
    basic(headers, &fields);
    assert_eq!(fields["username"], "tester");
    assert_eq!(fields["password"], "test-password");
    assert_eq!(fields["code_challenge_method"], "S256");
    assert_eq!(fields["redirect_uri"], "https://www.cameconnect.net/role");
    assert_eq!(cloud.codes.fetch_add(1, SeqCst), 0);
    Json(json!({"code":"test-code","state":fields["state"]}))
}

async fn token(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Form(fields): Form<Fields>,
) -> Json<Value> {
    let gate = headers.contains_key("authorization");
    if gate {
        basic(headers, &fields);
    } else {
        assert_eq!(fields["client_id"], "test-key");
    }
    match fields["grant_type"].as_str() {
        "authorization_code" if gate => {
            assert_eq!(fields["code"], "test-code");
            assert_eq!(fields["code_verifier"].len(), 43);
        }
        "refresh_token" if fields["refresh_token"] == "test-rotated" => {
            cloud.refreshes.fetch_add(1, SeqCst);
            return Json(json!({"access_token":"test-fresh","expires_in":3600}));
        }
        "refresh_token" if !gate => assert_eq!(fields["refresh_token"], "test-initial"),
        _ => panic!("unexpected token grant"),
    }
    Json(json!({"access_token":"test-access","refresh_token":"test-rotated","expires_in":1}))
}

async fn thermostat(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Query(query): Query<Fields>,
) -> Json<Value> {
    assert_eq!(query["format"], "json");
    let body: Value = serde_json::from_str(&query["body"]).unwrap();
    let selection = &body["selection"];
    assert_eq!(selection["includeSensors"], true);
    if selection["selectionType"] == "registered" {
        assert_eq!(headers["authorization"], "Bearer test-access");
    } else {
        assert_eq!(headers["authorization"], "Bearer test-fresh");
        assert_eq!(selection["selectionMatch"], "101");
    }
    // Deliberately echo the access token as the name: the codec must see only [REDACTED].
    Json(json!({"thermostatList":[{
        "identifier":"101", "name":"test-access", "settings":{"hvacMode":"heat","heatCoolMinDelta":50},
        "runtime":{"actualTemperature":701,"actualHumidity":42,"desiredHeat":cloud.heat.load(SeqCst),"desiredCool":770},
        "remoteSensors":[{"type":"ecobee3_remote_sensor","id":"rs:1","name":"Study",
          "capability":[{"type":"temperature","value":"716"},{"type":"occupancy","value":"true"}]}]
    }]}))
}

async fn hold(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_eq!(headers["authorization"], "Bearer test-fresh");
    let params = &body["functions"][0]["params"];
    assert_eq!(params["heatHoldTemp"], 707);
    assert_eq!(params["coolHoldTemp"], 770);
    cloud.heat.store(707, SeqCst);
    Json(json!({"status":{"code":0}}))
}

async fn sites(headers: HeaderMap) -> Json<Value> {
    let token = headers["authorization"]
        .to_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    assert!(matches!(token, "test-access" | "test-fresh"));
    Json(json!({"Data":[{"Devices":[{"Id":42,"Name":token,"Type":"Gate"}]}]}))
}

async fn status(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Query(query): Query<Fields>,
) -> Json<Value> {
    assert_eq!(headers["authorization"], "Bearer test-fresh");
    assert_eq!(query["devices"], "[42]");
    let status = match cloud.gate_command.load(SeqCst) {
        0 => 0,
        2 => 2,
        5 => 3,
        129 => 4,
        _ => panic!("unsupported gate command"),
    };
    Json(json!({"Data":[{"Id":42,"Online":true,"Status":status}]}))
}

async fn command(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Path(cmd): Path<usize>,
) -> Json<Value> {
    assert_eq!(headers["authorization"], "Bearer test-fresh");
    cloud.gate_command.store(cmd, SeqCst);
    Json(json!({"Success":true}))
}

pub async fn start() -> (String, Arc<Cloud>) {
    let cloud = Arc::new(Cloud::default());
    cloud.heat.store(680, SeqCst);
    let router = Router::new()
        .route("/token", post(token))
        .route("/1/thermostat", get(thermostat).post(hold))
        .route("/api/oauth/auth-code", post(code))
        .route("/api/oauth/token", post(token))
        .route("/api/sites", get(sites))
        .route("/api/devicestatus", get(status))
        .route("/api/automations/42/commands/{cmd}", post(command))
        .with_state(cloud.clone());
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", socket.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(socket, router).await.unwrap() });
    (origin, cloud)
}
