#![cfg(feature = "host")]

//! Simulated end-to-end tests: four fake televisions, a real Totem bus, a real adapter.
//!
//! Nothing here talks to a real household. Each dialect gets a fake that answers exactly what the
//! protocol defines — an HTTP server for Roku's External Control Protocol and Sony's JSON-RPC, a
//! WebSocket server for LG's SSAP and Samsung's remote channel, and a UDP socket for the
//! Wake-on-LAN magic packet — and the adapter is mounted on a real hardened [`TestHarness`] bus,
//! so the tests exercise the whole path: pure planning, the wire, response parsing, reduction,
//! thing mounting, grants and facts.
//!
//! What is asserted:
//!
//! - a startup poll turns into `media_player@1`, `tv@1` and `tv.status@1` facts, with exactly the
//!   fields each dialect can honestly report and no others;
//! - a `media_player@1` request becomes exactly the request the pure planner described;
//! - a `tv.request@1` request becomes the dialect's own command — a Roku key press, a Bravia
//!   volume call, a webOS toast, a Tizen key frame;
//! - a power-on request sends a 102-byte magic packet to the configured destination;
//! - the pairing handshake completes and the issued credential is written into the vault, never
//!   into a payload;
//! - a command a dialect cannot express is refused without touching the television.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::routing::{get, post};
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_tungstenite::tungstenite::Message;

use totem_adapter_sdk::testing::TestHarness;
use totem_adapter_sdk::totem_core::{Adapter, PrincipalId, SchemaName};
use totem_adapter_tv::dialect::TvDialect;
use totem_adapter_tv::host::{
    build_tv_adapter, media_player_schema_name, status_schema_name, tv_request_schema_name,
    tv_schema_name, TvAdapter, TvConfig, TvEndpoint, MIN_POLL_INTERVAL,
};
use totem_adapter_tv::vidaa;
use totem_adapter_tv::wol;
use totem_adapter_vault::{SecretEntry, SecretKind, SecretValue, VaultStore};

const TV_ID: &str = "living-room";
const TV_PATH: &str = "/tv/tvs/living-room";
const STATUS_PATH: &str = "/tv/status";
const TEST_MAC: &str = "a4:cf:12:34:56:78";
const TEST_PSK: &str = "psk-1234";
const SECRET_NAME: &str = "living-room";

/// One HTTP request a fake television received.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedHttp {
    method: String,
    path: String,
    body: String,
    psk: Option<String>,
}

impl RecordedHttp {
    fn paths(calls: &[RecordedHttp]) -> Vec<String> {
        calls.iter().map(|call| call.path.clone()).collect()
    }
}

/// Awaits facts on one path and schema until one satisfies `accept`.
///
/// A single poll round publishes several facts for one thing, so a test that wants the settled
/// picture has to look past the earlier ones.
async fn await_fact_where<F>(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    mut accept: F,
) -> Value
where
    F: FnMut(&Value) -> bool,
{
    for _ in 0..32 {
        let fact = harness
            .next_fact_matching(path, schema.clone(), Duration::from_secs(5))
            .await
            .expect("a fact arrives");
        if accept(&fact.payload) {
            return fact.payload;
        }
    }
    panic!("no fact on {path} satisfied the predicate");
}

/// A configuration every test starts from: one poll at startup, local egress only.
fn config(tvs: Vec<TvEndpoint>) -> TvConfig {
    TvConfig::new(tvs)
        .expect("configuration is valid")
        .with_poll_interval(Duration::from_secs(60))
        .with_request_timeout(Duration::from_secs(3))
        .with_egress_cidrs(["127.0.0.0/8"])
}

/// Boots the adapter against the fakes on a real bus.
async fn start_adapter(config: TvConfig) -> (TestHarness, Arc<TvAdapter>) {
    let harness = TestHarness::new();
    let adapter = Arc::new(build_tv_adapter(config).expect("adapter builds"));
    harness
        .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
        .await
        .expect("adapter mounts");
    tokio::time::timeout(Duration::from_secs(15), adapter.wait_ready())
        .await
        .expect("adapter becomes ready")
        .expect("startup succeeds");
    (harness, adapter)
}

/// Submits one request and asserts it was performed, reporting the adapter's own answer when it
/// was not.
async fn expect_ok(harness: &TestHarness, schema: SchemaName, payload: Value) {
    let response = harness
        .request(TV_PATH, schema, payload.clone())
        .await
        .expect("the request is answered");
    assert_ne!(
        response.schema.as_str(),
        "adapter.error@1",
        "the request must be performed, not refused: {payload} -> {}",
        response.payload
    );
    assert_eq!(
        response.payload["ok"], true,
        "{payload}: {}",
        response.payload
    );
}

/// Submits one request and asserts the adapter refused it without actuating anything.
async fn expect_refused(harness: &TestHarness, schema: SchemaName, payload: Value) {
    let response = harness
        .request(TV_PATH, schema, payload.clone())
        .await
        .expect("the request is answered with an error");
    assert_eq!(
        response.schema.as_str(),
        "adapter.error@1",
        "the request must be refused: {payload} -> {}",
        response.payload
    );
}

/// Waits until `check` returns `Some`.
///
/// A fake television runs in its own task, so a frame it was sent or a datagram it was sent may
/// not have been observed yet even though the adapter's call has already returned. Everything the
/// fake answers *synchronously* — an HTTP reply — needs no wait; a WebSocket frame or a UDP
/// datagram does.
async fn await_until<T, F>(what: &str, mut check: F) -> T
where
    F: FnMut() -> Option<T>,
{
    for _ in 0..300 {
        if let Some(value) = check() {
            return value;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the fake television never observed {what}");
}

/// The principal the SDK derives for an adapter named `tv`.
fn tv_principal() -> PrincipalId {
    PrincipalId::new("/adapters/tv").expect("principal")
}

/// Attaches a vault and a `secret://` handle to a configuration that has none yet.
fn with_vault(config: &mut TvConfig, vault: Arc<VaultStore>) {
    config.tvs[0].secret_handle = Some(format!("secret://{SECRET_NAME}"));
    config.vault = Some(vault);
    config.validate().expect("configuration is valid");
}

// ---------------------------------------------------------------------------------------------
// Roku: plain HTTP on one port, XML replies, empty-bodied actions.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct FakeRoku {
    calls: Mutex<Vec<RecordedHttp>>,
}

impl FakeRoku {
    fn calls(&self) -> Vec<RecordedHttp> {
        self.calls.lock().expect("call log").clone()
    }

    fn record(&self, method: &Method, uri: &Uri, body: &Bytes) {
        self.calls.lock().expect("call log").push(RecordedHttp {
            method: method.as_str().to_owned(),
            path: uri.path().to_owned(),
            body: String::from_utf8_lossy(body).to_string(),
            psk: None,
        });
    }
}

const ROKU_DEVICE_INFO: &str = r#"<?xml version="1.0"?>
<device-info>
  <friendly-name>Living Room</friendly-name>
  <model-name>Example 4K</model-name>
  <is-tv>true</is-tv>
  <power-mode>PowerOn</power-mode>
</device-info>"#;

const ROKU_APPS: &str = r#"<apps>
  <app id="12" type="appl" version="4.1">Example</app>
  <app id="13535" type="appl">Other</app>
</apps>"#;

const ROKU_ACTIVE_APP: &str = r#"<active-app><app id="12" type="appl">Example</app></active-app>"#;

const ROKU_MEDIA_PLAYER: &str = r#"<player state="play" position="1000" duration="60000"/>"#;

async fn roku_query(
    State(roku): State<Arc<FakeRoku>>,
    method: Method,
    uri: Uri,
) -> (StatusCode, String) {
    roku.record(&method, &uri, &Bytes::new());
    let body = match uri.path() {
        "/query/device-info" => ROKU_DEVICE_INFO,
        "/query/apps" => ROKU_APPS,
        "/query/active-app" => ROKU_ACTIVE_APP,
        "/query/media-player" => ROKU_MEDIA_PLAYER,
        _ => "",
    };
    (StatusCode::OK, body.to_owned())
}

async fn roku_action(
    State(roku): State<Arc<FakeRoku>>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> StatusCode {
    roku.record(&method, &uri, &body);
    StatusCode::OK
}

async fn start_fake_roku() -> (Arc<FakeRoku>, SocketAddr) {
    let roku = Arc::new(FakeRoku::default());
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("fake roku binds");
    let addr = listener.local_addr().expect("fake roku address");
    let app = Router::new()
        .route("/query/device-info", get(roku_query))
        .route("/query/apps", get(roku_query))
        .route("/query/active-app", get(roku_query))
        .route("/query/media-player", get(roku_query))
        .route("/keypress/{key}", post(roku_action))
        .route("/keydown/{key}", post(roku_action))
        .route("/keyup/{key}", post(roku_action))
        .route("/launch/{app}", post(roku_action))
        .with_state(Arc::clone(&roku));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (roku, addr)
}

fn roku_endpoint(addr: SocketAddr) -> TvEndpoint {
    TvEndpoint::new(TV_ID, TvDialect::Roku, "127.0.0.1")
        .expect("endpoint")
        .with_port(addr.port())
}

// ---------------------------------------------------------------------------------------------
// Sony Bravia: plain HTTP, JSON-RPC replies, a pre-shared key header.
// ---------------------------------------------------------------------------------------------

struct FakeBravia {
    calls: Mutex<Vec<RecordedHttp>>,
    volume: Mutex<u8>,
    power: Mutex<bool>,
    hold: Hold,
}

impl FakeBravia {
    fn calls(&self) -> Vec<RecordedHttp> {
        self.calls.lock().expect("call log").clone()
    }

    fn reply(&self, method: &str) -> Value {
        match method {
            "getPowerStatus" => json!({
                "result": [{ "status": if *self.power.lock().expect("power") { "active" } else { "standby" } }]
            }),
            "setPowerStatus" => json!({ "result": [] }),
            "getVolumeInformation" => json!({
                "result": [{
                    "target": "speaker",
                    "volume": *self.volume.lock().expect("volume"),
                    "maxVolume": 100,
                    "minVolume": 0,
                    "muted": false
                }]
            }),
            "setAudioVolume" => json!({ "result": [] }),
            "setAudioMute" => json!({ "result": [] }),
            "getContentList" => json!({
                "result": [
                    { "uri": "extInput:hdmi?port=1", "title": "HDMI 1" },
                    { "uri": "extInput:hdmi?port=2", "title": "HDMI 2" }
                ]
            }),
            "setPlayContent" => json!({ "result": [] }),
            "getSystemInformation" => json!({
                "result": [{ "name": "Living Room", "model": "XBR-1" }]
            }),
            other => json!({ "error": [3, format!("unknown method {other}")] }),
        }
    }
}

async fn bravia_rpc(
    State(bravia): State<Arc<FakeBravia>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
    let text = String::from_utf8_lossy(&body).to_string();
    let psk = headers
        .get("x-auth-psk")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    bravia.calls.lock().expect("call log").push(RecordedHttp {
        method: method.as_str().to_owned(),
        path: uri.path().to_owned(),
        body: text.clone(),
        psk,
    });

    let request: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let rpc_method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let id = request.get("id").and_then(Value::as_u64).unwrap_or(0);

    if rpc_method == "setAudioVolume" {
        if let Some(volume) = request
            .get("params")
            .and_then(Value::as_array)
            .and_then(|params| params.first())
            .and_then(|params| params.get("volume"))
            .and_then(Value::as_u64)
        {
            *bravia.volume.lock().expect("volume") = volume.min(100) as u8;
        }
    }

    let mut reply = bravia.reply(&rpc_method);
    if let Some(object) = reply.as_object_mut() {
        object.insert("id".to_owned(), json!(id));
    }
    // The reply was worked out when the request arrived, so a held reply describes the television
    // at that moment. The last call of a poll round and the volume command can be held.
    let kind = match rpc_method.as_str() {
        "getSystemInformation" => Some(HoldTarget::PollReply),
        "setAudioVolume" => Some(HoldTarget::CommandReply),
        _ => None,
    };
    if bravia.hold.gate(kind).await {
        bravia.hold.written();
    }
    (StatusCode::OK, reply.to_string())
}

async fn start_fake_bravia() -> (Arc<FakeBravia>, SocketAddr) {
    let bravia = Arc::new(FakeBravia {
        calls: Mutex::new(Vec::new()),
        volume: Mutex::new(30),
        power: Mutex::new(true),
        hold: Hold::new(),
    });
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("fake bravia binds");
    let addr = listener.local_addr().expect("fake bravia address");
    let app = Router::new()
        .route("/sony/system", post(bravia_rpc))
        .route("/sony/audio", post(bravia_rpc))
        .route("/sony/avContent", post(bravia_rpc))
        .with_state(Arc::clone(&bravia));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (bravia, addr)
}

fn bravia_endpoint(addr: SocketAddr) -> TvEndpoint {
    TvEndpoint::new(TV_ID, TvDialect::Bravia, "127.0.0.1")
        .expect("endpoint")
        .with_port(addr.port())
}

// ---------------------------------------------------------------------------------------------
// LG webOS: a WebSocket that starts with a register handshake.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct FakeWebos {
    frames: Mutex<Vec<String>>,
}

impl FakeWebos {
    fn frames(&self) -> Vec<String> {
        self.frames.lock().expect("frame log").clone()
    }

    fn reply_for(&self, uri: &str) -> Value {
        match uri {
            "ssap://audio/volume" => json!({ "volume": 20, "muted": false, "maxVolume": 100 }),
            "ssap://com.webos.applicationManager/getForegroundAppInfo" => {
                json!({ "appId": "netflix", "appName": "Netflix" })
            }
            "ssap://tv/getExternalInputList" => json!({
                "devices": [
                    { "id": "HDMI_1", "label": "HDMI 1", "connected": true, "available": true },
                    { "id": "AV_1", "label": "AV", "connected": false, "available": false }
                ]
            }),
            "ssap://system.launcher/getApps" => json!({
                "apps": [
                    { "id": "netflix", "title": "Netflix" },
                    { "id": "com.webos.app.livetv", "title": "Live TV" }
                ]
            }),
            _ => json!({}),
        }
    }
}

async fn serve_webos(stream: TcpStream, webos: Arc<FakeWebos>) {
    let Ok(channel) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    let (mut sink, mut source) = channel.split();
    while let Some(Ok(message)) = source.next().await {
        let Message::Text(text) = message else {
            continue;
        };
        webos
            .frames
            .lock()
            .expect("frame log")
            .push(text.to_string());
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let id = value
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let reply = match value.get("type").and_then(Value::as_str) {
            Some("register") => json!({
                "id": id,
                "type": "response",
                "payload": { "client-key": "issued-client-key" }
            }),
            Some("request") => {
                let uri = value.get("uri").and_then(Value::as_str).unwrap_or_default();
                json!({ "id": id, "type": "response", "payload": webos.reply_for(uri) })
            }
            _ => continue,
        };
        if sink
            .send(Message::Text(reply.to_string().into()))
            .await
            .is_err()
        {
            break;
        }
    }
}

async fn start_fake_webos() -> (Arc<FakeWebos>, SocketAddr) {
    let webos = Arc::new(FakeWebos::default());
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("fake webos binds");
    let addr = listener.local_addr().expect("fake webos address");
    let state = Arc::clone(&webos);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move { serve_webos(stream, state).await });
        }
    });
    (webos, addr)
}

fn webos_endpoint(addr: SocketAddr) -> TvEndpoint {
    TvEndpoint::new(TV_ID, TvDialect::Webos, "127.0.0.1")
        .expect("endpoint")
        .with_port(addr.port())
}

// ---------------------------------------------------------------------------------------------
// Samsung Tizen: a WebSocket that announces itself and then only accepts key frames.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct FakeTizen {
    frames: Mutex<Vec<String>>,
}

impl FakeTizen {
    fn frames(&self) -> Vec<String> {
        self.frames.lock().expect("frame log").clone()
    }
}

/// The device description an older Tizen model serves: it says the television is there, and
/// nothing about whether it is on.
const TIZEN_DEVICE_INFO: &str =
    r#"{"device":{"name":"Living Room","type":"Samsung SmartTV"},"type":"Samsung SmartTV"}"#;

/// Whether a connection asks for a WebSocket, read from its request head without consuming it.
async fn asks_for_websocket(stream: &TcpStream) -> bool {
    let mut head = vec![0u8; 4096];
    loop {
        let Ok(read) = stream.peek(&mut head).await else {
            return false;
        };
        let text = String::from_utf8_lossy(&head[..read]).to_ascii_lowercase();
        if text.contains("\r\n\r\n") || read == head.len() {
            return text.contains("upgrade: websocket");
        }
        tokio::task::yield_now().await;
    }
}

async fn serve_tizen(mut stream: TcpStream, tizen: Arc<FakeTizen>) {
    if !asks_for_websocket(&stream).await {
        // The device description, on the same port as the remote channel.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut head = vec![0u8; 4096];
        let _ = stream.read(&mut head).await;
        let reply = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{TIZEN_DEVICE_INFO}",
            TIZEN_DEVICE_INFO.len()
        );
        let _ = stream.write_all(reply.as_bytes()).await;
        let _ = stream.shutdown().await;
        return;
    }
    let Ok(channel) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    let (mut sink, mut source) = channel.split();
    let announce = json!({
        "data": { "token": "issued-token" },
        "event": "ms.channel.connect"
    });
    if sink
        .send(Message::Text(announce.to_string().into()))
        .await
        .is_err()
    {
        return;
    }
    while let Some(Ok(message)) = source.next().await {
        if let Message::Text(text) = message {
            tizen
                .frames
                .lock()
                .expect("frame log")
                .push(text.to_string());
        }
    }
}

async fn start_fake_tizen() -> (Arc<FakeTizen>, SocketAddr) {
    let tizen = Arc::new(FakeTizen::default());
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("fake tizen binds");
    let addr = listener.local_addr().expect("fake tizen address");
    let state = Arc::clone(&tizen);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move { serve_tizen(stream, state).await });
        }
    });
    (tizen, addr)
}

fn tizen_endpoint(addr: SocketAddr) -> TvEndpoint {
    TvEndpoint::new(TV_ID, TvDialect::Tizen, "127.0.0.1")
        .expect("endpoint")
        .with_port(addr.port())
}

// ---------------------------------------------------------------------------------------------
// Wake-on-LAN: a UDP socket that receives one datagram.
// ---------------------------------------------------------------------------------------------

async fn start_wol_listener() -> (Arc<Mutex<Vec<Vec<u8>>>>, u16) {
    let socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("wol listener binds");
    let port = socket.local_addr().expect("wol listener address").port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&received);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 2048];
        loop {
            let Ok((read, _)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            sink.lock()
                .expect("datagram log")
                .push(buffer[..read].to_vec());
        }
    });
    (received, port)
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_roku_startup_poll_becomes_player_tv_and_status_facts() {
    let (roku, addr) = start_fake_roku().await;
    let (harness, _adapter) = start_adapter(config(vec![roku_endpoint(addr)])).await;

    let paths = RecordedHttp::paths(&roku.calls());
    for expected in [
        "/query/device-info",
        "/query/apps",
        "/query/active-app",
        "/query/media-player",
    ] {
        assert!(
            paths.iter().any(|path| path == expected),
            "the startup poll must query {expected}: {paths:?}"
        );
    }

    let player = await_fact_where(
        &harness,
        TV_PATH,
        media_player_schema_name().expect("schema"),
        |payload| payload.get("app").is_some() && payload["state"] == "playing",
    )
    .await;
    assert_eq!(player["state"], "playing", "the media player reported play");
    assert_eq!(player["muted"], false);
    assert_eq!(player["app"], "Example");
    assert_eq!(
        player["source"], "Example",
        "a Roku application's name is also its input name"
    );
    assert!(
        player.get("volume").is_none(),
        "a Roku device reports no volume, so the fact must not claim one: {player}"
    );

    let television = await_fact_where(
        &harness,
        TV_PATH,
        tv_schema_name().expect("schema"),
        |payload| {
            payload.get("on").is_some()
                && payload["inputs"]
                    .as_array()
                    .is_some_and(|list| list.len() == 2)
        },
    )
    .await;
    assert_eq!(television["on"], true);
    assert_eq!(television["configured_name"], "Living Room");
    assert_eq!(television["dialect"], "roku");
    assert_eq!(television["observed"], true);
    assert_eq!(television["inputs"].as_array().map(Vec::len), Some(2));
    assert_eq!(television["input_source_type"], "application");
    assert_eq!(television["input_device_type"], "playback");
    assert_eq!(television["is_configured"], true);
    assert!(television["active_identifier"].as_u64().is_some());
    assert!(
        television.get("level").is_none(),
        "no volume was reported, so no level is claimed"
    );

    let status = await_fact_where(
        &harness,
        STATUS_PATH,
        status_schema_name().expect("schema"),
        |payload| payload["last_poll_ok"] == true,
    )
    .await;
    assert_eq!(status["tvs"], 1);
    assert_eq!(status["observed_tvs"], 1);
    assert_eq!(status["inputs_known"], 2);
    assert_eq!(status["degraded"], false);
}

#[tokio::test]
async fn a_roku_media_request_becomes_the_planned_keypress() {
    let (roku, addr) = start_fake_roku().await;
    let (harness, _adapter) = start_adapter(config(vec![roku_endpoint(addr)])).await;
    let before = roku.calls().len();

    expect_ok(
        &harness,
        media_player_schema_name().expect("schema"),
        json!({ "action": "pause" }),
    )
    .await;

    let calls = roku.calls();
    let new_calls = &calls[before..];
    assert_eq!(new_calls.len(), 1, "{new_calls:?}");
    assert_eq!(new_calls[0].method, "POST");
    assert_eq!(new_calls[0].path, "/keypress/Pause");
}

#[tokio::test]
async fn a_roku_tv_request_launches_an_application_and_selects_an_input() {
    let (roku, addr) = start_fake_roku().await;
    let (harness, _adapter) = start_adapter(config(vec![roku_endpoint(addr)])).await;
    // Let the startup poll land so the application list is known.
    let _ = await_fact_where(
        &harness,
        TV_PATH,
        tv_schema_name().expect("schema"),
        |payload| {
            payload["inputs"]
                .as_array()
                .is_some_and(|list| list.len() == 2)
        },
    )
    .await;

    let before = roku.calls().len();
    expect_ok(
        &harness,
        tv_request_schema_name().expect("schema"),
        json!({ "action": "launch_app", "app": "Other" }),
    )
    .await;
    let calls = roku.calls();
    assert_eq!(calls[before].path, "/launch/13535", "{:?}", calls[before]);

    // A Roku "input" is an application, so selecting one launches it.
    let before = roku.calls().len();
    expect_ok(
        &harness,
        tv_request_schema_name().expect("schema"),
        json!({ "input": "Example" }),
    )
    .await;
    let calls = roku.calls();
    assert_eq!(calls[before].path, "/launch/12", "{:?}", calls[before]);
}

#[tokio::test]
async fn a_roku_power_on_sends_a_magic_packet_and_power_off_presses_the_key() {
    let (roku, addr) = start_fake_roku().await;
    let (received, wol_port) = start_wol_listener().await;
    let endpoint = roku_endpoint(addr).with_mac(TEST_MAC).expect("mac");
    let configuration = config(vec![endpoint])
        .with_broadcast("127.0.0.1", wol_port)
        .expect("broadcast destination");
    let (harness, _adapter) = start_adapter(configuration).await;

    expect_ok(
        &harness,
        tv_request_schema_name().expect("schema"),
        json!({ "action": "power_on" }),
    )
    .await;

    let datagrams = await_until("the magic packet", || {
        let received = received.lock().expect("datagram log").clone();
        (!received.is_empty()).then_some(received)
    })
    .await;
    assert_eq!(datagrams.len(), 1, "exactly one magic packet");
    let mac = wol::parse_mac(TEST_MAC).expect("mac");
    assert_eq!(
        wol::parse_magic_packet(&datagrams[0]),
        Some(mac),
        "the datagram is a 102-byte magic packet for the configured address"
    );
    assert_eq!(datagrams[0].len(), wol::MAGIC_PACKET_LEN);

    let before = roku.calls().len();
    expect_ok(
        &harness,
        tv_request_schema_name().expect("schema"),
        json!({ "active": false }),
    )
    .await;
    let calls = roku.calls();
    assert_eq!(
        calls[before].path, "/keypress/PowerOff",
        "{:?}",
        calls[before]
    );
}

#[tokio::test]
async fn a_bravia_startup_poll_carries_the_pre_shared_key_and_becomes_facts() {
    let (bravia, addr) = start_fake_bravia().await;
    let vault = Arc::new(VaultStore::in_memory());
    vault
        .put(SecretEntry::new(
            tv_principal(),
            SECRET_NAME,
            vec!["127.0.0.1".to_owned()],
            SecretKind::StaticToken,
            SecretValue::from_utf8(TEST_PSK),
            None,
        ))
        .expect("the secret is sealed");

    let mut configuration = config(vec![bravia_endpoint(addr)]);
    with_vault(&mut configuration, Arc::clone(&vault));
    let (harness, _adapter) = start_adapter(configuration).await;

    let calls = bravia.calls();
    assert!(!calls.is_empty(), "the startup poll asked something");
    for call in &calls {
        assert_eq!(
            call.psk.as_deref(),
            Some(TEST_PSK),
            "every call carries the vault's pre-shared key: {call:?}"
        );
    }

    let player = await_fact_where(
        &harness,
        TV_PATH,
        media_player_schema_name().expect("schema"),
        |payload| payload.get("volume").is_some(),
    )
    .await;
    assert_eq!(player["volume"], 0.3);
    assert_eq!(player["muted"], false);
    assert_eq!(player["state"], "idle", "bravia reports no transport state");

    let television = await_fact_where(
        &harness,
        TV_PATH,
        tv_schema_name().expect("schema"),
        |payload| payload.get("configured_name").is_some(),
    )
    .await;
    assert_eq!(television["on"], true);
    assert_eq!(television["level"], 0.3);
    assert_eq!(television["configured_name"], "Living Room");
    assert_eq!(television["dialect"], "bravia");
    assert_eq!(television["inputs"][0]["input_source_type"], "hdmi");
    assert_eq!(television["inputs"][0]["input_id"], "extInput:hdmi?port=1");

    // No payload ever carries the key.
    let rendered = television.to_string();
    assert!(!rendered.contains(TEST_PSK), "{rendered}");
}

#[tokio::test]
async fn a_bravia_tv_request_sets_the_volume_and_switches_an_input() {
    let (bravia, addr) = start_fake_bravia().await;
    let (harness, _adapter) = start_adapter(config(vec![bravia_endpoint(addr)])).await;
    let _ = await_fact_where(
        &harness,
        TV_PATH,
        tv_schema_name().expect("schema"),
        |payload| {
            payload["inputs"]
                .as_array()
                .is_some_and(|list| list.len() == 2)
        },
    )
    .await;

    let before = bravia.calls().len();
    expect_ok(
        &harness,
        tv_request_schema_name().expect("schema"),
        json!({ "level": 0.5 }),
    )
    .await;
    let calls = bravia.calls();
    let call = &calls[before];
    assert_eq!(call.path, "/sony/audio");
    assert!(call.body.contains("setAudioVolume"), "{}", call.body);
    assert!(call.body.contains("\"volume\":50"), "{}", call.body);
    assert_eq!(*bravia.volume.lock().expect("volume"), 50);

    let before = bravia.calls().len();
    expect_ok(
        &harness,
        tv_request_schema_name().expect("schema"),
        json!({ "input": "HDMI 2" }),
    )
    .await;
    let calls = bravia.calls();
    let call = &calls[before];
    assert_eq!(call.path, "/sony/avContent");
    assert!(call.body.contains("setPlayContent"), "{}", call.body);
    assert!(
        call.body.contains("extInput:hdmi?port=2"),
        "the input name resolved to the television's own uri: {}",
        call.body
    );
}

#[tokio::test]
async fn a_webos_startup_poll_completes_the_register_handshake_and_becomes_facts() {
    let (webos, addr) = start_fake_webos().await;
    let vault = Arc::new(VaultStore::in_memory());
    let mut configuration = config(vec![webos_endpoint(addr)]);
    with_vault(&mut configuration, Arc::clone(&vault));
    let (harness, _adapter) = start_adapter(configuration).await;

    let frames = webos.frames();
    assert!(
        frames
            .iter()
            .any(|frame| frame.contains("\"type\":\"register\"")),
        "the adapter must open the channel with a register frame: {frames:?}"
    );
    assert!(
        frames
            .iter()
            .any(|frame| frame.contains("ssap://audio/volume")),
        "the poll must ask for the volume: {frames:?}"
    );

    // The issued pairing key went into the vault, not into a payload.
    let entry = vault
        .get(&tv_principal(), SECRET_NAME)
        .expect("the vault answers")
        .expect("the client key was stored");
    assert_eq!(entry.value.as_str().expect("utf-8"), "issued-client-key");

    let player = await_fact_where(
        &harness,
        TV_PATH,
        media_player_schema_name().expect("schema"),
        |payload| payload.get("volume").is_some() && payload.get("app").is_some(),
    )
    .await;
    assert_eq!(player["volume"], 0.2);
    assert_eq!(player["app"], "Netflix");
    assert_eq!(player["state"], "idle", "webos reports no transport state");

    let television = await_fact_where(
        &harness,
        TV_PATH,
        tv_schema_name().expect("schema"),
        |payload| {
            payload["paired"] == true
                && payload["inputs"]
                    .as_array()
                    .is_some_and(|list| list.len() == 2)
        },
    )
    .await;
    assert_eq!(television["dialect"], "webos");
    assert_eq!(television["inputs"].as_array().map(Vec::len), Some(2));
    assert_eq!(television["inputs"][0]["input_source_type"], "hdmi");
    assert!(
        television.get("on").is_none(),
        "webos cannot report its own power state, so none is claimed"
    );
    assert!(!television.to_string().contains("issued-client-key"));
}

#[tokio::test]
async fn a_webos_tv_request_shows_a_toast_and_switches_an_input() {
    let (webos, addr) = start_fake_webos().await;
    let (harness, _adapter) = start_adapter(config(vec![webos_endpoint(addr)])).await;
    let _ = await_fact_where(
        &harness,
        TV_PATH,
        tv_schema_name().expect("schema"),
        |payload| {
            payload["inputs"]
                .as_array()
                .is_some_and(|list| list.len() == 2)
        },
    )
    .await;

    let before = webos.frames().len();
    expect_ok(
        &harness,
        tv_request_schema_name().expect("schema"),
        json!({ "message": "Dinner is ready" }),
    )
    .await;
    let new_frames = await_until("the toast frame", || {
        let frames = webos.frames();
        let new_frames = frames[before..].to_vec();
        new_frames
            .iter()
            .any(|frame| frame.contains("createToast"))
            .then_some(new_frames)
    })
    .await;
    assert!(
        new_frames.iter().any(|frame| frame.contains("createToast")),
        "{new_frames:?}"
    );
    assert!(
        new_frames
            .iter()
            .any(|frame| frame.contains("Dinner is ready")),
        "{new_frames:?}"
    );

    let before = webos.frames().len();
    expect_ok(
        &harness,
        tv_request_schema_name().expect("schema"),
        json!({ "input": "AV" }),
    )
    .await;
    let new_frames = await_until("the input switch frame", || {
        let frames = webos.frames();
        let new_frames = frames[before..].to_vec();
        new_frames
            .iter()
            .any(|frame| frame.contains("switchInput"))
            .then_some(new_frames)
    })
    .await;
    assert!(
        new_frames.iter().any(|frame| frame.contains("switchInput")),
        "{new_frames:?}"
    );
    assert!(
        new_frames.iter().any(|frame| frame.contains("AV_1")),
        "the input name resolved to the television's own id: {new_frames:?}"
    );
}

#[tokio::test]
async fn a_tizen_television_is_configured_rather_than_observed_and_sends_key_frames() {
    let (tizen, addr) = start_fake_tizen().await;
    let vault = Arc::new(VaultStore::in_memory());
    let mut configuration = config(vec![tizen_endpoint(addr)]);
    with_vault(&mut configuration, Arc::clone(&vault));
    let (harness, _adapter) = start_adapter(configuration).await;

    // A Tizen remote channel is write-only: the thing publishes what it was told and nothing else.
    let television = await_fact_where(
        &harness,
        TV_PATH,
        tv_schema_name().expect("schema"),
        |payload| payload["dialect"] == "tizen",
    )
    .await;
    assert_eq!(television["observed"], false);
    assert_eq!(television["inputs"], json!([]));
    assert!(television.get("on").is_none());
    assert!(television.get("level").is_none());

    let player = await_fact_where(
        &harness,
        TV_PATH,
        media_player_schema_name().expect("schema"),
        |_| true,
    )
    .await;
    assert_eq!(player["state"], "idle");
    assert_eq!(player["muted"], false);
    assert!(player.get("volume").is_none());

    let before = tizen.frames().len();
    expect_ok(
        &harness,
        tv_request_schema_name().expect("schema"),
        json!({ "remote_key": 13 }),
    )
    .await;
    let new_frames = await_until("the remote key frame", || {
        let frames = tizen.frames();
        let new_frames = frames[before..].to_vec();
        (!new_frames.is_empty()).then_some(new_frames)
    })
    .await;
    assert_eq!(new_frames.len(), 1, "{new_frames:?}");
    assert!(
        new_frames[0].contains("ms.remote.control"),
        "{new_frames:?}"
    );
    assert!(new_frames[0].contains("KEY_HOME"), "{new_frames:?}");

    // A relative volume change is a bounded run of key presses.
    let before = tizen.frames().len();
    expect_ok(
        &harness,
        tv_request_schema_name().expect("schema"),
        json!({ "action": "volume_step", "steps": 3 }),
    )
    .await;
    let new_frames = await_until("three volume key frames", || {
        let frames = tizen.frames();
        let new_frames = frames[before..].to_vec();
        (new_frames.len() >= 3).then_some(new_frames)
    })
    .await;
    assert_eq!(new_frames.len(), 3, "{new_frames:?}");
    assert!(new_frames.iter().all(|frame| frame.contains("KEY_VOLUP")));

    // The token the television issued went into the vault.
    let entry = vault
        .get(&tv_principal(), SECRET_NAME)
        .expect("the vault answers")
        .expect("the token was stored");
    assert_eq!(entry.value.as_str().expect("utf-8"), "issued-token");
}

#[tokio::test]
async fn a_command_a_dialect_cannot_express_is_refused_without_touching_the_television() {
    let (roku, addr) = start_fake_roku().await;
    let (harness, _adapter) = start_adapter(config(vec![roku_endpoint(addr)])).await;
    let _ = await_fact_where(
        &harness,
        TV_PATH,
        tv_schema_name().expect("schema"),
        |payload| {
            payload["inputs"]
                .as_array()
                .is_some_and(|list| list.len() == 2)
        },
    )
    .await;
    let before = roku.calls().len();

    // A Roku device has no absolute volume and no stop key.
    for payload in [
        json!({ "action": "set_volume", "volume": 0.5 }),
        json!({ "action": "stop" }),
    ] {
        expect_refused(
            &harness,
            media_player_schema_name().expect("schema"),
            payload,
        )
        .await;
    }
    for payload in [
        json!({ "action": "set_volume", "level": 0.5 }),
        json!({ "action": "toast", "message": "hello" }),
    ] {
        expect_refused(&harness, tv_request_schema_name().expect("schema"), payload).await;
    }

    assert_eq!(
        roku.calls().len(),
        before,
        "a refused command must not reach the television"
    );
}

#[tokio::test]
async fn an_ambiguous_or_unknown_tv_request_is_refused() {
    let (roku, addr) = start_fake_roku().await;
    let (harness, _adapter) = start_adapter(config(vec![roku_endpoint(addr)])).await;
    let _ = await_fact_where(
        &harness,
        TV_PATH,
        tv_schema_name().expect("schema"),
        |payload| payload["dialect"] == "roku",
    )
    .await;
    let before = roku.calls().len();

    for payload in [
        json!({ "active": true, "level": 0.5 }),
        json!({}),
        json!({ "action": "explode" }),
        json!({ "remote_key": 99 }),
        json!({ "bogus": 1 }),
    ] {
        expect_refused(&harness, tv_request_schema_name().expect("schema"), payload).await;
    }

    assert_eq!(roku.calls().len(), before);
}

// ---------------------------------------------------------------------------------------------
// An older answer never overwrites a newer one.
// ---------------------------------------------------------------------------------------------

/// Which reply the fake television holds back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldTarget {
    /// The reply to the last call of the next poll round.
    PollReply,
    /// The reply to the next command.
    CommandReply,
}

/// Where the fake television is in holding back one reply.
///
/// This is how a test forces an answer to reach the integration only after a later command was
/// confirmed: the television works out its reply when the held request arrives (so it describes
/// the television at that moment), keeps it, and writes it when the test calls
/// [`Hold::release`]. Ordering is decided by the television and the test, never by a timer.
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

    /// Makes the television hold back the reply to the next request of `target`.
    fn arm(&self, target: HoldTarget) {
        self.stage.send_replace(HoldStage::Armed(target));
    }

    /// Writes the held reply now.
    fn release(&self) {
        self.release.notify_one();
    }

    /// Called by the television for every request, with the kind of reply it is about to write.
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

    /// Called by the television once a held reply is on its way.
    fn written(&self) {
        self.requests
            .send_modify(|(seen, at_release)| *at_release = *seen);
        self.stage.send_replace(HoldStage::Released);
    }

    /// Waits, bounded, until the hold reaches `stage`.
    async fn reached(&self, stage: HoldStage) {
        let mut rx = self.stage.subscribe();
        tokio::time::timeout(Duration::from_secs(15), rx.wait_for(|now| *now == stage))
            .await
            .unwrap_or_else(|_| panic!("the fake television never reached {stage:?}"))
            .expect("the fake television is running");
    }

    /// Waits, bounded, until the television receives a request sent after the held reply was
    /// written. The integration finishes a poll round, folding its replies, before it starts the
    /// next one, so by then the held reply has been handled.
    async fn handled(&self) {
        let mut rx = self.requests.subscribe();
        tokio::time::timeout(
            Duration::from_secs(15),
            rx.wait_for(|(seen, at_release)| seen > at_release),
        )
        .await
        .expect("the integration sends another request after the held reply")
        .expect("the fake television is running");
    }
}

/// Every `tv@1` level still queued for the television, oldest first.
async fn queued_levels(harness: &TestHarness) -> Vec<Value> {
    let mut levels = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(TV_PATH, tv_schema_name().expect("schema"), Duration::ZERO)
        .await
    {
        levels.push(fact.payload["level"].clone());
    }
    levels
}

/// A poll round asks the volume (30) before a command sets it to 50, and the round's last reply
/// reaches the integration only after the command was confirmed. The round describes the
/// television before the command; publishing it would show the volume bouncing back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_reply_requested_before_a_command_never_overwrites_its_confirmation() {
    let (bravia, addr) = start_fake_bravia().await;
    let (harness, _adapter) =
        start_adapter(config(vec![bravia_endpoint(addr)]).with_poll_interval(MIN_POLL_INTERVAL))
            .await;
    let _ = await_fact_where(
        &harness,
        TV_PATH,
        tv_schema_name().expect("schema"),
        |payload| payload.get("configured_name").is_some() && payload["level"] == 0.3,
    )
    .await;

    bravia.hold.arm(HoldTarget::PollReply);
    bravia.hold.reached(HoldStage::Holding).await;
    expect_ok(
        &harness,
        tv_request_schema_name().expect("schema"),
        json!({ "level": 0.5 }),
    )
    .await;
    bravia.hold.release();
    bravia.hold.reached(HoldStage::Released).await;
    bravia.hold.handled().await;

    let levels = queued_levels(&harness).await;
    let confirmed = levels
        .iter()
        .position(|level| *level == json!(0.5))
        .unwrap_or_else(|| panic!("the confirmation was published: {levels:?}"));
    assert!(
        levels[confirmed..].iter().all(|level| *level == json!(0.5)),
        "after the confirmed 0.5 the level was published as {levels:?}"
    );
    assert_eq!(*bravia.volume.lock().expect("volume"), 50);
}

/// Two volume commands race: the television answers the newer one (60) first and the older one
/// (20) last. The volume is 60; publishing the older answer last would show 20.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    let (bravia, addr) = start_fake_bravia().await;
    let (harness, _adapter) = start_adapter(config(vec![bravia_endpoint(addr)])).await;
    let _ = await_fact_where(
        &harness,
        TV_PATH,
        tv_schema_name().expect("schema"),
        |payload| payload.get("configured_name").is_some() && payload["level"] == 0.3,
    )
    .await;

    bravia.hold.arm(HoldTarget::CommandReply);
    let older = harness.request(
        TV_PATH,
        tv_request_schema_name().expect("schema"),
        json!({ "level": 0.2 }),
    );
    let newer_then_release = async {
        bravia.hold.reached(HoldStage::Holding).await;
        expect_ok(
            &harness,
            tv_request_schema_name().expect("schema"),
            json!({ "level": 0.6 }),
        )
        .await;
        bravia.hold.release();
    };
    let (older, ()) = tokio::join!(older, newer_then_release);
    older.expect("the older command is answered");

    let levels = queued_levels(&harness).await;
    assert_eq!(
        levels.last(),
        Some(&json!(0.6)),
        "the volume is 60, yet the levels published were {levels:?}"
    );
    assert_eq!(*bravia.volume.lock().expect("volume"), 60);
}

// ---------------------------------------------------------------------------------------------
// A television that never answers is listed as entered, with nothing said about its state.
// ---------------------------------------------------------------------------------------------

/// A local address where nothing listens: the port was free a moment ago and is closed now.
async fn a_closed_port() -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("a free port");
    let addr = listener.local_addr().expect("its address");
    drop(listener);
    addr
}

/// Whether any state is retained for the television at `path`.
fn retained_any(harness: &TestHarness, path: &str) -> bool {
    let path = totem_adapter_sdk::totem_core::Path::new(path).expect("a valid path");
    let bus = harness.bus();
    bus.paths().resolve(&path).is_some_and(|thing| {
        ["media_player@1", "tv@1", "switch@1"]
            .iter()
            .filter_map(|name| SchemaName::parse(name).ok())
            .any(|schema| bus.retained_event(thing, &schema).is_some())
    })
}

/// Whether anything is mounted at `path`.
fn mounted(harness: &TestHarness, path: &str) -> bool {
    let path = totem_adapter_sdk::totem_core::Path::new(path).expect("a valid path");
    harness.bus().paths().resolve(&path).is_some()
}

/// The integration's own `adapter.health@1` status, once it publishes one.
async fn health_status(harness: &TestHarness) -> Value {
    let fact = harness
        .next_fact_matching(
            "/tv/connection",
            SchemaName::parse("adapter.health@1").expect("schema"),
            Duration::from_secs(10),
        )
        .await
        .expect("the integration says whether its device answers");
    fact.payload["status"].clone()
}

/// A Samsung television at an address where nothing answers: the integration is not working; the
/// television the person entered is listed, with nothing said about its state, and no status
/// device is listed for nothing heard.
#[tokio::test]
async fn a_tizen_television_that_never_answers_is_not_working_and_is_listed_without_a_state() {
    let addr = a_closed_port().await;
    let (harness, _adapter) = start_adapter(config(vec![tizen_endpoint(addr)])).await;

    assert_eq!(health_status(&harness).await, "disconnected");
    assert!(mounted(&harness, TV_PATH), "the television entered is not listed");
    assert!(!retained_any(&harness, TV_PATH), "a state was told for a television nobody heard from");
    assert!(
        !mounted(&harness, STATUS_PATH),
        "a status device is listed for nothing heard"
    );
}

/// The same for a Roku television: a failing poll says so, and nothing is told of its state.
#[tokio::test]
async fn a_roku_television_that_never_answers_is_listed_without_a_state() {
    let addr = a_closed_port().await;
    let (harness, _adapter) = start_adapter(config(vec![roku_endpoint(addr)])).await;

    assert_eq!(health_status(&harness).await, "disconnected");
    assert!(mounted(&harness, TV_PATH), "the television entered is not listed");
    assert!(!retained_any(&harness, TV_PATH), "a state was told for a television nobody heard from");
    assert!(
        !mounted(&harness, STATUS_PATH),
        "a status device is listed for nothing heard"
    );
}

// ---------------------------------------------------------------------------------------------
// Vidaa: a minimal MQTT 3.1.1 broker on a loopback port, plain or TLS.
// ---------------------------------------------------------------------------------------------

const VIDAA_CODE: &str = "1234";
const VIDAA_TOKEN: &str = "issued-access-token";
const VIDAA_TLS_SECRET: &str = "living-room-tls";

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedVidaa {
    action: String,
    payload: String,
}

/// The identity one CONNECT carried.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VidaaSignIn {
    client_id: String,
    username: String,
    secret: String,
}

/// Which firmware generation a fake television imitates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VidaaFirmware {
    /// Accepts only the fixed sign-in and obeys any client.
    Older,
    /// Accepts the timestamped sign-in, pairs with a code, issues a token and obeys only a
    /// session that signed in with it.
    Current,
    /// Accepts the session and then closes it without a word.
    Dropping,
}

struct FakeVidaa {
    firmware: VidaaFirmware,
    packets: Mutex<Vec<RecordedVidaa>>,
    sign_ins: Mutex<Vec<VidaaSignIn>>,
    /// The open session of each client identifier, as a broker keeps them: one each.
    holders: Mutex<HashMap<String, Arc<tokio::sync::Notify>>>,
    /// Sessions the broker dropped, still in use, because another signed in with their
    /// client identifier.
    cut_off: AtomicUsize,
    /// For each session that asked the four snapshot reads: how long it stayed after the last
    /// was answered.
    lingered: Mutex<Vec<Duration>>,
}

impl FakeVidaa {
    fn record(&self, action: &str, payload: &[u8]) {
        self.packets
            .lock()
            .expect("packet log")
            .push(RecordedVidaa {
                action: action.to_owned(),
                payload: String::from_utf8_lossy(payload).to_string(),
            });
    }

    fn sign_ins(&self) -> Vec<VidaaSignIn> {
        self.sign_ins.lock().expect("sign-in log").clone()
    }

    fn actions(&self) -> Vec<RecordedVidaa> {
        self.packets.lock().expect("packet log").clone()
    }

    fn saw(&self, action: &str, payload: &str) -> Option<RecordedVidaa> {
        self.actions()
            .into_iter()
            .find(|packet| packet.action == action && packet.payload == payload)
    }

    fn lingered(&self) -> Vec<Duration> {
        self.lingered.lock().expect("linger log").clone()
    }

    /// Gives `client_id` to `session`. MQTT 3.1.1 lets a client identifier hold one session:
    /// the one that held it is told to go.
    fn hold(&self, client_id: &str, session: &Arc<tokio::sync::Notify>) {
        let older = self
            .holders
            .lock()
            .expect("holders")
            .insert(client_id.to_owned(), Arc::clone(session));
        if let Some(older) = older {
            older.notify_one();
        }
    }

    /// Frees `client_id` if `session` still holds it.
    fn release(&self, client_id: &str, session: &Arc<tokio::sync::Notify>) {
        let mut holders = self.holders.lock().expect("holders");
        if holders.get(client_id).is_some_and(|held| Arc::ptr_eq(held, session)) {
            holders.remove(client_id);
        }
    }
}

/// Reads one whole MQTT packet from a fake television's channel.
async fn read_mqtt<S>(stream: &mut S, buffer: &mut Vec<u8>) -> Option<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    loop {
        if let Some((_, used)) = vidaa::decode_packet(buffer).ok().flatten() {
            let packet = buffer[..used].to_vec();
            buffer.drain(..used);
            return Some(packet);
        }
        let mut chunk = [0u8; 1024];
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Reads the three identity strings out of an MQTT 3.1.1 CONNECT packet.
fn sign_in_of(packet: &[u8]) -> Option<VidaaSignIn> {
    let marker = b"MQTT";
    let at = packet.windows(marker.len()).position(|window| window == marker)? + marker.len();
    assert_eq!(packet.get(at), Some(&4), "the CONNECT must name MQTT 3.1.1");
    // level, flags and keepalive come before the length-prefixed strings.
    let mut cursor = at + 4;
    let mut next = || {
        let length = usize::from(u16::from_be_bytes([
            *packet.get(cursor)?,
            *packet.get(cursor + 1)?,
        ]));
        let text = String::from_utf8(packet.get(cursor + 2..cursor + 2 + length)?.to_vec()).ok()?;
        cursor += 2 + length;
        Some(text)
    };
    Some(VidaaSignIn {
        client_id: next()?,
        username: next()?,
        secret: next()?,
    })
}

async fn publish_vidaa<S>(stream: &mut S, topic: &str, payload: &[u8])
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let _ = stream
        .write_all(&vidaa::encode_publish(topic, payload).expect("publish"))
        .await;
}

async fn serve_fake_vidaa<S>(mut stream: S, fake: Arc<FakeVidaa>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut client_id = String::new();
    // Whether this session may command the television, not just pair with it.
    let mut obeyed = false;
    let mut buffer = Vec::new();
    let session = Arc::new(tokio::sync::Notify::new());
    // The snapshot reads still unanswered, and when the last of them was answered.
    let mut unread = vec!["gettvstate", "getvolume", "sourcelist", "applist"];
    let mut answered: Option<Instant> = None;
    loop {
        let packet = tokio::select! {
            packet = read_mqtt(&mut stream, &mut buffer) => packet,
            () = session.notified() => {
                // Another session signed in with this client identifier. A session that had
                // not yet said goodbye was cut off while its client was still using it.
                let goodbye = tokio::time::timeout(
                    Duration::from_millis(50),
                    read_mqtt(&mut stream, &mut buffer),
                )
                .await;
                let leaving = matches!(&goodbye, Ok(None))
                    || matches!(&goodbye, Ok(Some(last)) if last.first().map(|byte| byte >> 4) == Some(14));
                if !leaving {
                    fake.cut_off.fetch_add(1, Ordering::SeqCst);
                }
                return;
            }
        };
        let Some(packet) = packet else {
            break;
        };
        match packet.first().map(|byte| byte >> 4) {
            // DISCONNECT: the session is over, and its client identifier is free again.
            Some(14) => {
                if let Some(answered) = answered.take() {
                    fake.lingered.lock().expect("linger log").push(answered.elapsed());
                }
                fake.release(&client_id, &session);
            }
            Some(1) => {
                let sign_in = sign_in_of(&packet).expect("a CONNECT with three strings");
                client_id.clone_from(&sign_in.client_id);
                let fixed = sign_in.username == vidaa::STATIC_USERNAME;
                let accepted = match fake.firmware {
                    VidaaFirmware::Older => fixed,
                    VidaaFirmware::Current | VidaaFirmware::Dropping => !fixed,
                };
                obeyed = match fake.firmware {
                    VidaaFirmware::Older => fixed,
                    VidaaFirmware::Current => sign_in.secret == VIDAA_TOKEN,
                    VidaaFirmware::Dropping => false,
                };
                fake.sign_ins.lock().expect("sign-in log").push(sign_in);
                let code = if accepted { 0x00 } else { 0x05 };
                let _ = stream.write_all(&[0x20, 0x02, 0x00, code]).await;
                if !accepted || fake.firmware == VidaaFirmware::Dropping {
                    return;
                }
                fake.hold(&client_id, &session);
            }
            Some(8) => {
                let _ = stream.write_all(&[0x90, 0x04, 0x00, 0x01, 0x00, 0x00]).await;
            }
            // PINGREQ: answered once everything before it has been read, as a broker does.
            Some(12) => {
                let _ = stream.write_all(&[0xd0, 0x00]).await;
            }
            Some(3) => {
                let Some((vidaa::Packet::Publish { topic, payload }, _)) =
                    vidaa::decode_packet(&packet).ok().flatten()
                else {
                    continue;
                };
                assert!(
                    topic.contains(&format!("/{client_id}/actions/")),
                    "a command must be addressed with the identity the session signed in with: {topic}"
                );
                let action = topic.rsplit('/').next().unwrap_or("").to_owned();
                fake.record(&action, payload);
                let own = |kind: &str| format!("/remoteapp/mobile/{client_id}/ui_service/data/{kind}");
                if obeyed {
                    unread.retain(|read| *read != action);
                }
                let last_read = obeyed && unread.is_empty() && answered.is_none();

                match action.as_str() {
                    "vidaa_app_connect" => {
                        publish_vidaa(&mut stream, &own("authentication"), b"").await;
                    }
                    "authenticationcode" => {
                        let right = String::from_utf8_lossy(payload)
                            == format!(r#"{{"authNum":"{VIDAA_CODE}"}}"#);
                        if !right {
                            publish_vidaa(
                                &mut stream,
                                &own("authenticationcode"),
                                br#"{"result":100,"info":"Wrong authNum!!"}"#,
                            )
                            .await;
                            continue;
                        }
                        publish_vidaa(
                            &mut stream,
                            &own("authenticationcode"),
                            br#"{"result":1,"info":""}"#,
                        )
                        .await;
                        if fake.firmware == VidaaFirmware::Current {
                            publish_vidaa(
                                &mut stream,
                                &format!(
                                    "/remoteapp/mobile/{client_id}/platform_service/data/tokenissuance"
                                ),
                                format!(
                                    r#"{{"accesstoken":"{VIDAA_TOKEN}","accesstoken_duration_day":30,"accesstoken_time":4102444800,"refreshtoken":"issued-refresh-token","refreshtoken_duration_day":365,"refreshtoken_time":4102444800}}"#
                                )
                                .as_bytes(),
                            )
                            .await;
                        }
                    }
                    _ if !obeyed => {}
                    "gettvstate" => {
                        publish_vidaa(
                            &mut stream,
                            "/remoteapp/mobile/broadcast/ui_service/state",
                            br#"{"statetype":"sourceswitch","sourceid":"3","sourcename":"HDMI1","displayname":"HDMI 1"}"#,
                        )
                        .await;
                    }
                    "getvolume" => {
                        publish_vidaa(
                            &mut stream,
                            "/remoteapp/mobile/broadcast/platform_service/actions/volumechange",
                            br#"{"volume_type":0,"volume_value":50}"#,
                        )
                        .await;
                    }
                    "sourcelist" => {
                        publish_vidaa(
                            &mut stream,
                            &own("sourcelist"),
                            br#"[{"sourceid":"0","sourcename":"TV","displayname":"TV"},{"sourceid":"3","sourcename":"HDMI1","displayname":"HDMI 1"}]"#,
                        )
                        .await;
                    }
                    "applist" => {
                        publish_vidaa(
                            &mut stream,
                            &own("applist"),
                            br#"{"appList":[{"name":"Netflix","url":"netflix"}]}"#,
                        )
                        .await;
                    }
                    "changevolume" => {
                        let level = String::from_utf8_lossy(payload)
                            .parse::<u64>()
                            .unwrap_or(0);
                        publish_vidaa(
                            &mut stream,
                            "/remoteapp/mobile/broadcast/platform_service/actions/volumechange",
                            format!(r#"{{"volume_type":0,"volume_value":{level}}}"#).as_bytes(),
                        )
                        .await;
                    }
                    _ => {}
                }
                if last_read {
                    answered = Some(Instant::now());
                }
            }
            _ => {}
        }
    }
    fake.release(&client_id, &session);
}

/// Starts a fake television, behind `tls` when one is given.
async fn start_fake_vidaa(
    firmware: VidaaFirmware,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> (Arc<FakeVidaa>, SocketAddr) {
    let fake = Arc::new(FakeVidaa {
        firmware,
        packets: Mutex::new(Vec::new()),
        sign_ins: Mutex::new(Vec::new()),
        holders: Mutex::new(HashMap::new()),
        cut_off: AtomicUsize::new(0),
        lingered: Mutex::new(Vec::new()),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let state = Arc::clone(&fake);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            let fake = Arc::clone(&state);
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    None => serve_fake_vidaa(stream, fake).await,
                    Some(acceptor) => {
                        // A client the television's own certificate rules do not admit never
                        // reaches the broker.
                        if let Ok(stream) = acceptor.accept(stream).await {
                            serve_fake_vidaa(stream, fake).await;
                        }
                    }
                }
            });
        }
    });
    (fake, addr)
}

fn vidaa_endpoint(addr: SocketAddr) -> TvEndpoint {
    TvEndpoint::new(TV_ID, TvDialect::Vidaa, addr.ip().to_string())
        .expect("endpoint")
        .with_port(addr.port())
}

/// The power state retained for the television, if one was told.
fn told_power(harness: &TestHarness) -> Option<bool> {
    told_power_at(harness, TV_PATH)
}

/// The power state retained for the television at `path`, if one was told.
fn told_power_at(harness: &TestHarness, path: &str) -> Option<bool> {
    let path = totem_adapter_sdk::totem_core::Path::new(path).expect("a valid path");
    let bus = harness.bus();
    let thing = bus.paths().resolve(&path)?;
    let event = bus.retained_event(thing, &tv_schema_name().expect("schema"))?;
    event.payload.get("on").and_then(Value::as_bool)
}

/// Submits one request and returns the adapter's refusal.
async fn refusal(harness: &TestHarness, payload: Value) -> Value {
    let response = harness
        .request(TV_PATH, tv_request_schema_name().expect("schema"), payload.clone())
        .await
        .expect("the request is answered with an error");
    assert_eq!(
        response.schema.as_str(),
        "adapter.error@1",
        "the request must be refused: {payload} -> {}",
        response.payload
    );
    response.payload
}

/// An older television: the timestamped sign-in is refused, the fixed one is accepted, and the
/// poll and every command work without pairing.
#[tokio::test]
async fn a_vidaa_television_answers_a_poll_and_obeys_commands() {
    let (fake, addr) = start_fake_vidaa(VidaaFirmware::Older, None).await;
    let (harness, _adapter) = start_adapter(config(vec![vidaa_endpoint(addr)])).await;

    let player = await_fact_where(
        &harness,
        TV_PATH,
        media_player_schema_name().expect("schema"),
        |payload| payload["volume"] == json!(0.5),
    )
    .await;
    assert_eq!(player["state"], "idle");

    let television = await_fact_where(
        &harness,
        TV_PATH,
        tv_schema_name().expect("schema"),
        |payload| payload["on"] == json!(true) && payload["input_name"] == json!("HDMI 1"),
    )
    .await;
    assert_eq!(television["dialect"], json!("vidaa"));

    // The sign-ins were offered newest first, and the one the television accepted is the one
    // its topics were addressed with.
    let sign_ins = fake.sign_ins();
    assert!(sign_ins[0].username.starts_with("his$"), "{sign_ins:?}");
    assert!(sign_ins[0].client_id.ends_with("_vidaacommon_001"), "{sign_ins:?}");
    assert_eq!(sign_ins[1].username, vidaa::STATIC_USERNAME);

    let request = || tv_request_schema_name().expect("schema");
    expect_ok(&harness, request(), json!({ "action": "remote_key", "remote_key": "home" })).await;
    await_until("the home key", || fake.saw("sendkey", "KEY_HOME")).await;

    expect_ok(&harness, request(), json!({ "action": "set_volume", "level": 0.3 })).await;
    await_until("the volume change", || fake.saw("changevolume", "30")).await;

    expect_ok(&harness, request(), json!({ "action": "launch_app", "app": "Netflix" })).await;
    let launch = await_until("the application launch", || {
        fake.actions()
            .into_iter()
            .find(|packet| packet.action == "launchapp")
    })
    .await;
    assert!(launch.payload.contains("\"url\":\"netflix\""));

    expect_ok(&harness, request(), json!({ "action": "power_off" })).await;
    await_until("the power key", || fake.saw("sendkey", "KEY_POWER")).await;

    expect_refused(&harness, request(), json!({ "action": "toast", "message": "hello" })).await;
}

/// A current television: nothing is told of it until it is paired, a wrong code is refused and
/// keeps nothing, the right code keeps the issued token in the vault, and every later session
/// signs in with that token.
#[tokio::test]
async fn a_vidaa_television_pairs_with_the_code_on_its_screen_and_keeps_its_token() {
    let (fake, addr) = start_fake_vidaa(VidaaFirmware::Current, None).await;
    let vault = Arc::new(VaultStore::in_memory());
    let mut configuration = config(vec![vidaa_endpoint(addr)]);
    with_vault(&mut configuration, Arc::clone(&vault));
    let (harness, _adapter) = start_adapter(configuration).await;

    assert_eq!(
        told_power(&harness),
        None,
        "a power state was told for a television that is not paired"
    );
    assert!(
        !fake.actions().iter().any(|packet| packet.action == "vidaa_app_connect"),
        "a poll must never put a pairing code on the screen"
    );

    let request = || tv_request_schema_name().expect("schema");
    expect_ok(&harness, request(), json!({ "action": "pair" })).await;
    assert!(fake.actions().iter().any(|packet| packet.action == "vidaa_app_connect"));

    let refused = refusal(&harness, json!({ "action": "pair", "code": "0000" })).await;
    assert!(refused.to_string().contains("pairing_refused"), "{refused}");
    assert!(
        vault.get(&tv_principal(), SECRET_NAME).expect("vault").is_none(),
        "a refused code must keep nothing"
    );
    let malformed = refusal(&harness, json!({ "action": "pair", "code": "12a4" })).await;
    assert!(!malformed.to_string().contains("pairing_refused"), "{malformed}");

    expect_ok(&harness, request(), json!({ "action": "pair", "code": VIDAA_CODE })).await;
    let entry = vault
        .get(&tv_principal(), SECRET_NAME)
        .expect("the vault answers")
        .expect("the pairing was stored");
    let kept = vidaa::Pairing::from_secret(entry.value.as_str().expect("utf-8"))
        .expect("a vidaa pairing");
    assert_eq!(kept.access_token.as_deref(), Some(VIDAA_TOKEN));
    assert_eq!(kept.refresh_token.as_deref(), Some("issued-refresh-token"));

    // From here on the television is signed in to with the token, and obeys.
    expect_ok(&harness, request(), json!({ "action": "set_volume", "level": 0.3 })).await;
    await_until("the volume change", || fake.saw("changevolume", "30")).await;
    let last = fake.sign_ins().pop().expect("a sign-in");
    assert_eq!(last.secret, VIDAA_TOKEN);
    assert!(last.username.starts_with("his$"), "{last:?}");

    let player = await_fact_where(
        &harness,
        TV_PATH,
        media_player_schema_name().expect("schema"),
        |payload| payload["volume"] == json!(0.3),
    )
    .await;
    assert!(
        !player.to_string().contains(VIDAA_TOKEN),
        "a token must never reach a payload"
    );

    // Another brand has no code to take.
    assert!(fake.sign_ins().iter().all(|sign_in| sign_in.username != vidaa::STATIC_USERNAME));
}

/// The poll loop, commands and a pairing request all want one television at the same moment.
/// Its broker gives the television's client identifier to one session at a time and drops the
/// older when a second signs in, so they take turns: none is cut off, and every one is performed
/// inside the two seconds a request is given, because a command is answered once the television
/// has it and does not hold the next one up while it listens for what the television says.
#[tokio::test]
async fn sessions_for_one_vidaa_television_take_turns_on_its_broker() {
    let (fake, addr) = start_fake_vidaa(VidaaFirmware::Older, None).await;
    // Polled far more often than a real television would be (the builder allows no less than
    // `MIN_POLL_INTERVAL`), so a poll is always due while a command's session is listening.
    let mut configuration = config(vec![vidaa_endpoint(addr)]);
    configuration.poll_interval = Duration::from_millis(50);
    let (harness, _adapter) = start_adapter(configuration).await;

    let asks = [
        json!({ "action": "remote_key", "remote_key": "home" }),
        json!({ "action": "set_volume", "level": 0.3 }),
        json!({ "action": "pair" }),
        json!({ "action": "remote_key", "remote_key": "back" }),
        json!({ "action": "set_volume", "level": 0.4 }),
    ];
    let answers = futures_util::future::join_all(asks.iter().map(|payload| {
        harness.request(TV_PATH, tv_request_schema_name().expect("schema"), payload.clone())
    }))
    .await;
    for (payload, answer) in asks.iter().zip(answers) {
        let response = answer.expect("the request is answered");
        // A request that ran out of time is answered too, with a rejection: only the adapter's
        // own word that it was performed counts.
        assert_eq!(
            response.payload["ok"], true,
            "{payload} was cut off, refused or not performed in time: {} {}",
            response.schema, response.payload
        );
    }
    assert!(fake.saw("sendkey", "KEY_HOME").is_some());
    assert!(fake.saw("changevolume", "30").is_some() && fake.saw("changevolume", "40").is_some());
    assert!(fake.actions().iter().any(|packet| packet.action == "vidaa_app_connect"));
    // The poll that came due meanwhile waited its turn, got it, and was not cut off either.
    let polls = || fake.actions().iter().filter(|packet| packet.action == "applist").count();
    await_until("the poll that waited its turn", || (polls() >= 3).then_some(())).await;
    assert_eq!(
        fake.cut_off.load(Ordering::SeqCst),
        0,
        "a session signed in while another was still using the television's client identifier"
    );
    assert_eq!(told_power(&harness), Some(true));
}

/// A poll is over as soon as its four reads are answered, not when its two seconds run out.
/// Five televisions that all answer are therefore read, one after another, well inside the ten
/// seconds the hub gives an integration to start.
#[tokio::test]
async fn five_vidaa_televisions_that_answer_are_all_read_well_inside_the_time_to_start() {
    let mut fakes = Vec::new();
    let mut endpoints = Vec::new();
    for n in 1..=5 {
        let (fake, addr) = start_fake_vidaa(VidaaFirmware::Older, None).await;
        endpoints.push(
            TvEndpoint::new(format!("den-{n}"), TvDialect::Vidaa, addr.ip().to_string())
                .expect("endpoint")
                .with_port(addr.port()),
        );
        fakes.push(fake);
    }
    let started = Instant::now();
    let (harness, _adapter) = start_adapter(config(endpoints)).await;
    let took = started.elapsed();
    // Waiting out every poll would take ten seconds: two for each television.
    assert!(took < Duration::from_secs(5), "five televisions took {took:?} to start");

    for (n, fake) in fakes.iter().enumerate() {
        let path = format!("/tv/tvs/den-{}", n + 1);
        assert_eq!(told_power_at(&harness, &path), Some(true), "{path} was not read at startup");
        let asked: Vec<String> = fake.actions().into_iter().map(|packet| packet.action).collect();
        assert_eq!(asked, ["gettvstate", "getvolume", "sourcelist", "applist"], "{path}");
        // The session said goodbye once the last read was answered, not two seconds later.
        let lingered = await_until("the end of the poll", || fake.lingered().first().copied()).await;
        assert!(lingered < Duration::from_secs(1), "{path} was listened to for {lingered:?} after its last answer");
    }
}

/// Five current televisions, none paired yet: each accepts the session and answers no read, so
/// each read ends only when its two seconds run out. They are read at once, not one after
/// another, so the adapter is ready well inside the ten seconds the hub gives an integration to
/// start, and a request to pair is taken at once.
#[tokio::test]
async fn five_unpaired_vidaa_televisions_do_not_hold_up_the_start_and_can_then_be_paired() {
    let mut fakes = Vec::new();
    let mut endpoints = Vec::new();
    for n in 1..=5 {
        let (fake, addr) = start_fake_vidaa(VidaaFirmware::Current, None).await;
        endpoints.push(
            TvEndpoint::new(format!("den-{n}"), TvDialect::Vidaa, addr.ip().to_string())
                .expect("endpoint")
                .with_port(addr.port()),
        );
        fakes.push(fake);
    }
    let started = Instant::now();
    let (harness, _adapter) = start_adapter(config(endpoints)).await;
    let took = started.elapsed();
    // One after another they would take ten seconds: two for each television.
    assert!(took < Duration::from_secs(5), "five unpaired televisions took {took:?} to start");

    for (n, fake) in fakes.iter().enumerate() {
        let path = format!("/tv/tvs/den-{}", n + 1);
        assert!(mounted(&harness, &path), "{path} is not listed");
        assert_eq!(told_power_at(&harness, &path), None, "{path} is not paired");
        let asked: Vec<String> = fake.actions().into_iter().map(|packet| packet.action).collect();
        assert_eq!(asked, ["gettvstate", "getvolume", "sourcelist", "applist"], "{path}");

        let response = harness
            .request(&path, tv_request_schema_name().expect("schema"), json!({ "action": "pair" }))
            .await
            .expect("the request is answered");
        assert_eq!(response.payload["ok"], true, "{path}: {} {}", response.schema, response.payload);
        assert!(fake.actions().iter().any(|packet| packet.action == "vidaa_app_connect"), "{path}");
    }
}

/// A current television that is not paired, polled so often that its lane is always busy: each
/// poll listens for the whole of `listening` before it gives up.
async fn start_busy_vidaa(
    listening: Duration,
) -> (Arc<FakeVidaa>, Arc<VaultStore>, TestHarness, Arc<TvAdapter>) {
    let (fake, addr) = start_fake_vidaa(VidaaFirmware::Current, None).await;
    let vault = Arc::new(VaultStore::in_memory());
    let mut configuration = config(vec![vidaa_endpoint(addr)]);
    configuration.poll_interval = Duration::from_millis(50);
    configuration.request_timeout = listening;
    with_vault(&mut configuration, Arc::clone(&vault));
    let (harness, adapter) = start_adapter(configuration).await;
    (fake, vault, harness, adapter)
}

/// Waits until the television's lane has just begun a poll, which it will listen to for the
/// whole of the configured request timeout.
async fn a_poll_just_begun(fake: &FakeVidaa) {
    let polls = |fake: &FakeVidaa| {
        fake.actions().iter().filter(|packet| packet.action == "gettvstate").count()
    };
    let before = polls(fake);
    await_until("the next poll", || (polls(fake) > before).then_some(())).await;
}

/// Submits one `tv.request@1` with its own deadline.
async fn ask_within(harness: &TestHarness, payload: Value, deadline_ms: u64) -> (String, Value) {
    let response = harness
        .request_as(
            &PrincipalId::root(),
            TV_PATH,
            tv_request_schema_name().expect("schema"),
            payload,
            deadline_ms,
        )
        .await
        .expect("the request is answered");
    (response.schema.as_str().to_owned(), response.payload)
}

/// A command waits its turn behind a session in progress. When its request runs out of time
/// first, its asker has been told it was not performed, so the television is never sent it:
/// not when its turn comes, and not before a later command that was still wanted.
#[tokio::test]
async fn a_vidaa_command_whose_request_ran_out_of_time_is_never_sent() {
    let (fake, _vault, harness, _adapter) = start_busy_vidaa(Duration::from_millis(800)).await;

    a_poll_just_begun(&fake).await;
    let (schema, answer) =
        ask_within(&harness, json!({ "action": "remote_key", "remote_key": "home" }), 150).await;
    assert_eq!(schema, "request.rejected@1", "{answer}");
    assert_eq!(answer["reason"]["code"], "timeout", "{answer}");

    // The next command is still wanted when its turn comes, after the one that was not.
    let (schema, answer) =
        ask_within(&harness, json!({ "action": "set_volume", "level": 0.3 }), 5_000).await;
    assert_eq!(answer["ok"], true, "{schema} {answer}");
    assert!(fake.saw("changevolume", "30").is_some());
    assert_eq!(
        fake.saw("sendkey", "KEY_HOME"),
        None,
        "a command was sent to the television after its request had run out of time"
    );
}

/// The integration is turned off or removed while a command and the answer to a pairing code
/// wait their turn. Neither reaches the television afterwards, and no pairing is kept for an
/// integration that is gone.
#[tokio::test]
async fn nothing_waiting_for_a_vidaa_television_is_done_after_the_adapter_stops() {
    let listening = Duration::from_millis(800);
    let (fake, vault, harness, _adapter) = start_busy_vidaa(listening).await;
    let harness = Arc::new(harness);
    let (schema, shown) = ask_within(&harness, json!({ "action": "pair" }), 5_000).await;
    assert_eq!(shown["ok"], true, "{schema} {shown}");

    a_poll_just_begun(&fake).await;
    let waiting: Vec<_> = [
        json!({ "action": "pair", "code": VIDAA_CODE }),
        json!({ "action": "remote_key", "remote_key": "home" }),
    ]
    .into_iter()
    .map(|payload| {
        let harness = Arc::clone(&harness);
        tokio::spawn(async move { ask_within(&harness, payload, 5_000).await })
    })
    .collect();
    // Both are in the lane, behind the poll, before the adapter is stopped.
    tokio::time::sleep(listening / 4).await;
    let sessions = fake.sign_ins().len();
    harness.shutdown();
    for asked in waiting {
        let (schema, answer) = asked.await.expect("the request task");
        assert_ne!(answer["ok"], true, "performed after the adapter stopped: {schema} {answer}");
    }

    // Long enough for the poll to have ended and both to have had their turn.
    tokio::time::sleep(listening * 2).await;
    assert_eq!(
        fake.saw("sendkey", "KEY_HOME"),
        None,
        "a command was sent to the television after its adapter had stopped"
    );
    assert!(
        !fake.actions().iter().any(|packet| packet.action == "authenticationcode"),
        "a pairing code was answered after the adapter had stopped"
    );
    assert!(
        vault.get(&tv_principal(), SECRET_NAME).expect("vault").is_none(),
        "a pairing was kept for an adapter that had stopped"
    );
    assert_eq!(
        fake.sign_ins().len(),
        sessions,
        "a session was opened after the adapter had stopped"
    );
}

/// A television that accepts the session and then drops it: the integration is not working, and
/// the television is listed with nothing said about its state.
#[tokio::test]
async fn a_vidaa_television_that_drops_the_session_is_listed_without_a_state() {
    let (fake, addr) = start_fake_vidaa(VidaaFirmware::Dropping, None).await;
    let (harness, _adapter) = start_adapter(config(vec![vidaa_endpoint(addr)])).await;

    assert_eq!(health_status(&harness).await, "disconnected");
    assert!(mounted(&harness, TV_PATH), "the television entered is not listed");
    assert_eq!(
        told_power(&harness),
        None,
        "a power state was told for a television whose session dropped"
    );
    assert!(!fake.sign_ins().is_empty());

    let refused = refusal(&harness, json!({ "action": "remote_key", "remote_key": "home" })).await;
    assert!(!refused.to_string().contains("\"ok\":true"), "{refused}");
    assert!(fake.actions().is_empty(), "nothing can have reached a dropped session");
}

/// One self-signed certificate and its key, in PEM.
fn vidaa_certificate(name: &str) -> (rcgen::Certificate, rcgen::KeyPair) {
    let key = rcgen::KeyPair::generate().expect("key");
    let params = rcgen::CertificateParams::new(vec![name.to_owned()]).expect("params");
    (params.self_signed(&key).expect("certificate"), key)
}

/// A TLS acceptor that presents `server` and admits only a client `authority` issued a
/// certificate to.
fn vidaa_acceptor(
    server: &(rcgen::Certificate, rcgen::KeyPair),
    authority: &rcgen::Certificate,
) -> tokio_rustls::TlsAcceptor {
    use tokio_rustls::rustls;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut admitted = rustls::RootCertStore::empty();
    admitted.add(authority.der().clone()).expect("client authority");
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(admitted),
        Arc::clone(&provider),
    )
    .build()
    .expect("client verifier");
    let key = rustls::pki_types::PrivateKeyDer::try_from(server.1.serialize_der()).expect("key");
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![server.0.der().clone()], key)
        .expect("server certificate");
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

/// Starts the adapter against a secure television with `bundle` sealed as its TLS secret.
async fn start_secure_vidaa(addr: SocketAddr, bundle: Value) -> TestHarness {
    let vault = Arc::new(VaultStore::in_memory());
    vault
        .put(SecretEntry::new(
            tv_principal(),
            VIDAA_TLS_SECRET,
            vec!["127.0.0.1".to_owned()],
            SecretKind::StaticToken,
            SecretValue::from_utf8(bundle.to_string()),
            None,
        ))
        .expect("the bundle is sealed");
    let mut configuration = config(vec![vidaa_endpoint(addr)]);
    configuration.tvs[0].secure = true;
    configuration.tvs[0].tls_secret_handle = Some(format!("secret://{VIDAA_TLS_SECRET}"));
    with_vault(&mut configuration, vault);
    start_adapter(configuration).await.0
}

/// A secure television is reached with the saved certificate and the owner's client
/// certificate, and with nothing else: a different saved certificate never reaches the broker.
#[tokio::test]
async fn a_secure_vidaa_television_is_reached_only_through_its_saved_certificate() {
    let server = vidaa_certificate("vidaa.test");
    // The fake admits a client whose certificate was issued by this authority, as a television
    // admits the remote controls its maker issued certificates to.
    let authority_key = rcgen::KeyPair::generate().expect("key");
    let mut authority_params =
        rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    authority_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let authority = authority_params.self_signed(&authority_key).expect("authority");
    let client_key = rcgen::KeyPair::generate().expect("key");
    let mut client_params =
        rcgen::CertificateParams::new(vec!["remote.test".to_owned()]).expect("params");
    client_params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let client = client_params
        .signed_by(&client_key, &authority, &authority_key)
        .expect("client certificate");
    let acceptor = vidaa_acceptor(&server, &authority);

    let (fake, addr) = start_fake_vidaa(VidaaFirmware::Older, Some(acceptor.clone())).await;
    let harness = start_secure_vidaa(
        addr,
        json!({
            "server_cert_pem": server.0.pem(),
            "client_cert_pem": client.pem(),
            "client_key_pem": client_key.serialize_pem(),
        }),
    )
    .await;
    await_fact_where(
        &harness,
        TV_PATH,
        media_player_schema_name().expect("schema"),
        |payload| payload["volume"] == json!(0.5),
    )
    .await;
    assert!(!fake.sign_ins().is_empty());

    // The same television, but the certificate saved for it is another one.
    let (fake, addr) = start_fake_vidaa(VidaaFirmware::Older, Some(acceptor)).await;
    let other = vidaa_certificate("vidaa.test");
    let harness = start_secure_vidaa(
        addr,
        json!({
            "server_cert_pem": other.0.pem(),
            "client_cert_pem": client.pem(),
            "client_key_pem": client_key.serialize_pem(),
        }),
    )
    .await;
    assert_eq!(health_status(&harness).await, "disconnected");
    assert!(!retained_any(&harness, TV_PATH));
    assert_eq!(told_power(&harness), None);
    assert!(
        fake.sign_ins().is_empty(),
        "no sign-in may be sent to a television showing an unsaved certificate"
    );
}

/// A secure television with no saved certificate is refused before anything starts.
#[test]
fn a_secure_vidaa_television_needs_its_certificate_saved() {
    let endpoint = TvEndpoint::new(TV_ID, TvDialect::Vidaa, "127.0.0.1")
        .expect("endpoint")
        .with_secure(true);
    let err = TvConfig::new(vec![endpoint])
        .and_then(|config| config.validate())
        .expect_err("a secure vidaa television without a certificate is refused");
    assert!(err.to_string().contains("tls_secret_handle"), "{err}");
}