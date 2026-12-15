//! One loopback service shared by the plugin-host and daemon harnesses. Discovery accepts
//! the first access token, then a state read rejects it early and needs the rotated grant.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use serde_json::{json, Value};
use tokio::sync::Notify;

pub const ECOBEE: &str = "https://api.ecobee.com";
pub const CAME: &str = "https://app.cameconnect.net";
pub const RING_API: &str = "https://api.ring.com";
pub const RING_OAUTH: &str = "https://oauth.ring.com";
type Fields = HashMap<String, String>;

#[derive(Default)]
pub struct Cloud {
    pub codes: AtomicUsize,
    pub refreshes: AtomicUsize,
    pub gate_command: AtomicUsize,
    /// When set, the second grant rotates too: the service retires it the moment it is
    /// used, says so on `held`, and keeps its answer back until `release`.
    pub rotate_slowly: AtomicBool,
    pub held: Notify,
    pub release: Notify,
    /// Times a grant the service had already retired was offered again.
    pub retired_offered: AtomicUsize,
    /// Times the sign-in that took the first one's place (`test-second`) was used.
    pub second_sign_ins: AtomicUsize,
    /// How the gate's control board is set up: one of the `BOARD_` lists of commands.
    pub board: AtomicUsize,
    /// How many times the Ring doorbell has been pressed.
    pub ring_presses: AtomicUsize,
    /// How many times Ring's history was read.
    pub ring_reads: AtomicUsize,
    /// How many times a replaced Ring refresh token was used.
    pub ring_refreshes: AtomicUsize,
    /// When set, Ring's device list says the doorbell is offline.
    pub ring_offline: AtomicBool,
    /// When not zero, the second of 22:13 UTC at which the doorbell's presses happened;
    /// otherwise ten seconds before the hub's test clock starts.
    pub ring_pressed_at: AtomicUsize,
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
) -> (StatusCode, Json<Value>) {
    let gate = headers.contains_key("authorization");
    if gate {
        basic(headers, &fields);
    } else {
        assert_eq!(fields["client_id"], "test-key");
    }
    let granted = |body| (StatusCode::OK, Json(body));
    match fields["grant_type"].as_str() {
        "authorization_code" if gate => {
            assert_eq!(fields["code"], "test-code");
            assert_eq!(fields["code_verifier"].len(), 43);
        }
        "refresh_token" if fields["refresh_token"] == "test-rotated" => {
            let used = cloud.refreshes.fetch_add(1, SeqCst);
            if !cloud.rotate_slowly.load(SeqCst) {
                return granted(json!({"access_token":"test-fresh","expires_in":3600}));
            }
            if used > 0 {
                cloud.retired_offered.fetch_add(1, SeqCst);
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error":"invalid_grant"})),
                );
            }
            cloud.held.notify_one();
            cloud.release.notified().await;
            return granted(
                json!({"access_token":"test-fresh","refresh_token":"test-final","expires_in":3600}),
            );
        }
        "refresh_token" if !gate && fields["refresh_token"] == "test-second" => {
            cloud.second_sign_ins.fetch_add(1, SeqCst);
            return granted(
                json!({"access_token":"test-fresh","refresh_token":"test-second-rotated","expires_in":3600}),
            );
        }
        "refresh_token" if !gate => assert_eq!(fields["refresh_token"], "test-initial"),
        _ => panic!("unexpected token grant"),
    }
    granted(json!({"access_token":"test-access","refresh_token":"test-rotated","expires_in":3600}))
}

async fn thermostat(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Query(query): Query<Fields>,
) -> Result<Json<Value>, StatusCode> {
    assert_eq!(query["format"], "json");
    let body: Value = serde_json::from_str(&query["body"]).unwrap();
    let selection = &body["selection"];
    assert_eq!(selection["includeSensors"], true);
    if selection["selectionType"] == "registered" {
        // The first sign-in lists its thermostats before its grant rotates; the second after.
        let first = cloud.second_sign_ins.load(SeqCst) == 0;
        let token = if first { "test-access" } else { "test-fresh" };
        assert_eq!(headers["authorization"], format!("Bearer {token}"));
    } else {
        if headers["authorization"] == "Bearer test-access" {
            return Err(StatusCode::UNAUTHORIZED);
        }
        assert_eq!(headers["authorization"], "Bearer test-fresh");
        assert_eq!(selection["selectionMatch"], "101");
    }
    // Deliberately echo the access token as the name: the codec must see only [REDACTED].
    Ok(Json(json!({"thermostatList":[{
        "identifier":"101", "name":"test-access", "settings":{"hvacMode":"heat","heatCoolMinDelta":50},
        "runtime":{"actualTemperature":701,"actualHumidity":42,"desiredHeat":cloud.heat.load(SeqCst),"desiredCool":770},
        "remoteSensors":[{"type":"ecobee3_remote_sensor","id":"rs:1","name":"Study",
          "capability":[{"type":"temperature","value":"716"},{"type":"occupancy","value":"true"}]}]
    }]})))
}

async fn hold(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    // A command may arrive immediately after discovery. In that case its confirmation
    // is the first state read, and the request that must rotate the grant.
    assert!(matches!(headers["authorization"].to_str().unwrap(), "Bearer test-access" | "Bearer test-fresh"));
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
    // The list does not say which device is a gate: 21 is the gateway beside it.
    Json(
        json!({"Success":true,"Data":[{"Id":7,"Name":"Home","Devices":[
            {"Id":42,"Name":token},{"Id":21,"Name":"Gateway"}
        ]}]}),
    )
}

/// A board set up so that one number both opens and closes: not a list to run a gate by.
pub const BOARD_SHARES_A_NUMBER: usize = 1;
/// A board set up to open on 4.
pub const BOARD_OPENS_ON_4: usize = 2;

/// The gate's own commands. Until its board is set up again they are numbered as a ZN7 board
/// numbers them: opening is 3, not 2.
async fn commands(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Path(id): Path<usize>,
) -> (StatusCode, Json<Value>) {
    if headers["authorization"] == "Bearer test-access" {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }
    assert_eq!(headers["authorization"], "Bearer test-fresh");
    if id != 42 {
        return (StatusCode::NOT_FOUND, Json(json!({"Success":false})));
    }
    let list = match cloud.board.load(SeqCst) {
        BOARD_SHARES_A_NUMBER => json!([
            {"Id":5,"Name":"opentotal"},{"Id":5,"Name":"close"},{"Id":129,"Name":"stop"}
        ]),
        BOARD_OPENS_ON_4 => json!([
            {"Id":4,"Name":"opentotal"},{"Id":5,"Name":"close"},{"Id":129,"Name":"stop"}
        ]),
        _ => json!([
            {"Id":3,"Name":"opentotal"},{"Id":4,"Name":"openpartial"},{"Id":5,"Name":"close"},
            {"Id":8,"Name":"openclose"},{"Id":9,"Name":"sequential"},{"Id":129,"Name":"stop"}
        ]),
    };
    (
        StatusCode::OK,
        Json(json!({"Success":true,"Data":{"Commands":list}})),
    )
}

async fn status(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Query(query): Query<Fields>,
) -> Json<Value> {
    assert_eq!(headers["authorization"], "Bearer test-fresh");
    assert_eq!(query["devices"], "[42]");
    // [phase, percent], as the board reports them after each command.
    let phase = match cloud.gate_command.load(SeqCst) {
        0 => json!([17, 0]),
        3 | 4 => json!([32, 5]),
        5 => json!([33, 90]),
        129 => json!([19, 40]),
        _ => panic!("unsupported gate command"),
    };
    Json(
        json!({"Success":true,"Data":[{"Id":42,"Configured":0,"Online":true,"Limbo":false,"States":[
            {"Data":phase,"OperationId":3,"CommandId":1},
            {"Data":[0],"OperationId":3,"CommandId":3},
            {"Data":[0,0,1,44,0,0,0,9],"OperationId":3,"CommandId":18}
        ]}]}),
    )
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

// ---------------------------------------------------------------------------------------------
// Ring: a token service that replaces the refresh token at every use, and a device cloud that
// wants the hardware id on every call. Every id and name is made up.
// ---------------------------------------------------------------------------------------------

async fn ring_token(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Form(fields): Form<Fields>,
) -> (StatusCode, Json<Value>) {
    assert!(!headers.contains_key("authorization"));
    assert_eq!(fields["client_id"], "ring_official_android");
    assert_eq!(fields["grant_type"], "refresh_token");
    assert!(!fields.contains_key("client_secret"));
    let granted = |body| (StatusCode::OK, Json(body));
    match fields["refresh_token"].as_str() {
        "ring-initial" => granted(
            json!({"access_token":"ring-access","refresh_token":"ring-rotated","expires_in":3600}),
        ),
        "ring-rotated" => {
            // With `rotate_slowly` the token is replaced the moment it is used, and the answer
            // is kept back until `release`; using it again is then refused.
            let used = cloud.ring_refreshes.fetch_add(1, SeqCst);
            if cloud.rotate_slowly.load(SeqCst) {
                if used > 0 {
                    cloud.retired_offered.fetch_add(1, SeqCst);
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error":"invalid_grant"})),
                    );
                }
                cloud.held.notify_one();
                cloud.release.notified().await;
            }
            granted(json!({"access_token":"ring-fresh","refresh_token":"ring-rotated-again","expires_in":3600}))
        }
        // Another account, signed in to in place of the first.
        "ring-second" => {
            cloud.second_sign_ins.fetch_add(1, SeqCst);
            granted(json!({"access_token":"ring-fresh","refresh_token":"ring-second-rotated","expires_in":3600}))
        }
        other => panic!("a refresh token that was already replaced was offered again: {other}"),
    }
}

/// The access token of a call that carries what the plugin's manifest promises.
fn ring_caller(headers: &HeaderMap) -> &str {
    assert_eq!(headers["hardware_id"], "test-hardware");
    assert_eq!(headers["user-agent"], "android:com.ringapp");
    headers["authorization"]
        .to_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap()
}

async fn ring_devices(State(cloud): State<Arc<Cloud>>, headers: HeaderMap) -> Json<Value> {
    let token = ring_caller(&headers);
    assert!(matches!(token, "ring-access" | "ring-fresh"));
    let connection = if cloud.ring_offline.load(SeqCst) { "offline" } else { "online" };
    // Deliberately echo the access token as the name: the codec must see only [REDACTED].
    Json(json!({"doorbots":[{"id":7001,"description":token,"kind":"doorbell_v4","battery_life":"87",
        "alerts":{"connection":connection}}],"authorized_doorbots":[],"chimes":[{"id":7003}]}))
}

async fn ring_history(
    State(cloud): State<Arc<Cloud>>,
    headers: HeaderMap,
    Path(id): Path<u64>,
    Query(query): Query<Fields>,
) -> Result<Json<Value>, StatusCode> {
    let token = ring_caller(&headers);
    if token == "ring-access" {
        return Err(StatusCode::UNAUTHORIZED);
    }
    assert_eq!(token, "ring-fresh");
    assert_eq!(id, 7001);
    assert_eq!(query["limit"], "10");
    cloud.ring_reads.fetch_add(1, SeqCst);
    // Ten seconds before the hub's test clock (2023-11-14 22:13:20 UTC) unless a test says
    // when, newest first: a press stays in the history for every read that follows it.
    let second = match cloud.ring_pressed_at.load(SeqCst) {
        0 => 10,
        second => second,
    };
    let pressed = format!("2023-11-14T22:13:{second:02}.000Z");
    let presses = cloud.ring_presses.load(SeqCst);
    let events: Vec<Value> = (1..=presses)
        .rev()
        .map(|n| json!({"id":9000 + n,"created_at":pressed,"kind":"ding","answered":false}))
        .collect();
    Ok(Json(Value::Array(events)))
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
        .route("/api/automations/{id}/commands", get(commands))
        .route("/api/automations/42/commands/{cmd}", post(command))
        .route("/oauth/token", post(ring_token))
        .route("/clients_api/ring_devices", get(ring_devices))
        .route("/clients_api/doorbots/{id}/history", get(ring_history))
        .with_state(cloud.clone());
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", socket.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(socket, router).await.unwrap() });
    (origin, cloud)
}
