#![cfg(feature = "host")]

//! Simulated end-to-end tests: a fake Cast receiver, a real Totem bus, a real adapter.
//!
//! Nothing here talks to a real household. A local TCP server plays the part of a receiver — it
//! speaks the same length-prefixed protobuf envelope the adapter does, using this crate's own
//! pure codec, answers the messages the adapter plans and records everything it was asked — and
//! the adapter is mounted on a real hardened [`TestHarness`] bus, so the tests exercise the whole
//! path: pure planning, framing, decoding, reduction, thing mounting, grants and facts.
//!
//! What is asserted:
//!
//! - a connection handshake turns into `media_player@1` and `cast.status@1` facts;
//! - a `media_player@1` request becomes exactly the Cast message the pure planner described;
//! - a `cast.control@1` request is refused when no media session is running;
//! - a `cast.announce@1` request sets the chime volume, launches the receiver's own media
//!   player, loads the announcement URI, holds, and then stops the application and restores the
//!   volume — in that order;
//! - a frame whose envelope cannot be decoded is counted and the connection survives;
//! - an announcement URI outside the local network is refused without actuating anything.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use totem_adapter_cast::frame::{self, CastMessage};
use totem_adapter_cast::host::{
    announce_schema_name, build_cast_adapter, cast_schemas, control_schema_name,
    media_player_schema_name, status_schema_name, CastAdapter, CastConfig, CastDeviceEndpoint,
};
use totem_adapter_cast::namespace::{
    CONNECTION_NAMESPACE, HEARTBEAT_NAMESPACE, MEDIA_NAMESPACE, RECEIVER_NAMESPACE,
};
use totem_adapter_sdk::testing::TestHarness;
use totem_adapter_sdk::totem_core::{Adapter, BusAction, PrincipalId, SchemaName, SchemaPattern};

const DEVICE_ID: &str = "abc123";
const DEVICE_PATH: &str = "/cast/devices/abc123";
const STATUS_PATH: &str = "/cast/status";
const SESSION_TRANSPORT: &str = "web-1";
const SESSION_ID: &str = "s-1";
const ANNOUNCE_URI: &str = "http://127.0.0.1:9/announce.wav";

/// One thing the fake receiver sends back: a real message, or raw bytes it should never send.
enum Outgoing {
    Message(CastMessage),
    Raw(Vec<u8>),
}

/// A fake Cast receiver: enough state to answer a handshake, and a log of everything it received.
struct FakeReceiver {
    received: Mutex<Vec<CastMessage>>,
    volume: Mutex<(f64, bool)>,
    launched: Mutex<bool>,
    player_state: Mutex<String>,
    content_id: Mutex<String>,
    poison: AtomicBool,
    poisoned: AtomicBool,
}

impl FakeReceiver {
    fn new(poison: bool) -> Self {
        Self {
            received: Mutex::new(Vec::new()),
            volume: Mutex::new((0.25, false)),
            launched: Mutex::new(false),
            player_state: Mutex::new("IDLE".to_owned()),
            content_id: Mutex::new(String::new()),
            poison: AtomicBool::new(poison),
            poisoned: AtomicBool::new(false),
        }
    }

    fn record(&self, message: CastMessage) {
        self.received.lock().expect("received log").push(message);
    }

    fn received(&self) -> Vec<CastMessage> {
        self.received.lock().expect("received log").clone()
    }

    /// The `type` word of every message the receiver was sent, in order.
    fn types(&self) -> Vec<String> {
        self.received()
            .iter()
            .filter_map(|message| message.payload_text())
            .filter_map(|text| serde_json::from_str::<Value>(text).ok())
            .filter_map(|value| value.get("type").and_then(Value::as_str).map(str::to_owned))
            .collect()
    }

    /// The payloads of every message of one type.
    fn payloads_of(&self, wanted: &str) -> Vec<Value> {
        self.received()
            .iter()
            .filter_map(|message| message.payload_text())
            .filter_map(|text| serde_json::from_str::<Value>(text).ok())
            .filter(|value| value.get("type").and_then(Value::as_str) == Some(wanted))
            .collect()
    }

    fn volume(&self) -> (f64, bool) {
        *self.volume.lock().expect("volume")
    }

    fn is_launched(&self) -> bool {
        *self.launched.lock().expect("launched")
    }

    fn receiver_status(&self, request_id: u64) -> Value {
        let (level, muted) = self.volume();
        let applications = if self.is_launched() {
            json!([{
                "appId": "CC1AD845",
                "displayName": "Default Media Receiver",
                "transportId": SESSION_TRANSPORT,
                "sessionId": SESSION_ID,
                "statusText": "Ready To Cast",
                "namespaces": [{ "name": MEDIA_NAMESPACE }]
            }])
        } else {
            json!([])
        };
        json!({
            "type": "RECEIVER_STATUS",
            "requestId": request_id,
            "status": {
                "volume": { "level": level, "muted": muted },
                "applications": applications
            }
        })
    }

    fn media_status(&self, request_id: u64) -> Value {
        json!({
            "type": "MEDIA_STATUS",
            "requestId": request_id,
            "status": [{
                "mediaSessionId": 1,
                "playerState": self.player_state.lock().expect("player state").clone(),
                "currentTime": 0.0,
                "media": {
                    "contentId": self.content_id.lock().expect("content id").clone(),
                    "contentType": "audio/mpeg",
                    "metadata": { "title": "Example Track", "artist": "Example Artist" }
                }
            }]
        })
    }

    /// Answers one message the adapter sent.
    fn handle(&self, message: &CastMessage) -> Vec<Outgoing> {
        let Some(text) = message.payload_text() else {
            return Vec::new();
        };
        let Ok(value) = serde_json::from_str::<Value>(text) else {
            return Vec::new();
        };
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let request_id = value.get("requestId").and_then(Value::as_u64).unwrap_or(0);

        let mut out: Vec<Outgoing> = Vec::new();
        match message.namespace.as_str() {
            HEARTBEAT_NAMESPACE => {
                if kind == "PING" {
                    out.push(Outgoing::Message(reply(
                        message,
                        HEARTBEAT_NAMESPACE,
                        json!({ "type": "PONG" }),
                    )));
                }
            }
            CONNECTION_NAMESPACE => {}
            RECEIVER_NAMESPACE => match kind.as_str() {
                "GET_STATUS" | "SET_VOLUME" | "LAUNCH" | "STOP" => {
                    if kind == "SET_VOLUME" {
                        if let Some(volume) = value.get("volume") {
                            let mut guard = self.volume.lock().expect("volume");
                            if let Some(level) = volume.get("level").and_then(Value::as_f64) {
                                guard.0 = level;
                            }
                            if let Some(muted) = volume.get("muted").and_then(Value::as_bool) {
                                guard.1 = muted;
                            }
                        }
                    }
                    if kind == "LAUNCH" {
                        *self.launched.lock().expect("launched") = true;
                    }
                    if kind == "STOP" {
                        *self.launched.lock().expect("launched") = false;
                        *self.player_state.lock().expect("player state") = "IDLE".to_owned();
                    }
                    out.push(Outgoing::Message(reply(
                        message,
                        RECEIVER_NAMESPACE,
                        self.receiver_status(request_id),
                    )));

                    // A frame whose envelope is not decodable at all, once, on request.
                    if self.poison.load(Ordering::SeqCst)
                        && !self.poisoned.swap(true, Ordering::SeqCst)
                    {
                        out.push(Outgoing::Raw(vec![0, 0, 0, 4, 0xff, 0xff, 0xff, 0xff]));
                    }
                }
                _ => {}
            },
            MEDIA_NAMESPACE => match kind.as_str() {
                "GET_STATUS" | "PLAY" | "PAUSE" | "STOP" | "SEEK" | "LOAD" => {
                    let next_state: String = match kind.as_str() {
                        "LOAD" | "PLAY" => "PLAYING".to_owned(),
                        "PAUSE" => "PAUSED".to_owned(),
                        "STOP" => "IDLE".to_owned(),
                        _ => self.player_state.lock().expect("player state").clone(),
                    };
                    *self.player_state.lock().expect("player state") = next_state;
                    if kind == "LOAD" {
                        let content_id = value
                            .get("media")
                            .and_then(|media| media.get("contentId"))
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        *self.content_id.lock().expect("content id") = content_id;
                    }
                    out.push(Outgoing::Message(reply(
                        message,
                        MEDIA_NAMESPACE,
                        self.media_status(request_id),
                    )));
                }
                _ => {}
            },
            _ => {}
        }
        out
    }
}

/// Builds one reply on the namespace the request arrived on.
fn reply(request: &CastMessage, namespace: &str, payload: Value) -> CastMessage {
    let source = if namespace == MEDIA_NAMESPACE {
        SESSION_TRANSPORT
    } else {
        "receiver-0"
    };
    CastMessage::json(source, &request.source_id, namespace, &payload).expect("reply builds")
}

/// Boots the fake receiver and returns it with its port.
async fn start_fake_receiver(poison: bool) -> (Arc<FakeReceiver>, u16) {
    let receiver = Arc::new(FakeReceiver::new(poison));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fake receiver binds");
    let port = listener.local_addr().expect("fake receiver address").port();

    let served = Arc::clone(&receiver);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let receiver = Arc::clone(&served);
            tokio::spawn(async move {
                let (mut reader, mut writer) = tokio::io::split(stream);
                let mut buffer: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    let read = match reader.read(&mut chunk).await {
                        Ok(0) => break,
                        Ok(read) => read,
                        Err(_) => break,
                    };
                    buffer.extend_from_slice(&chunk[..read]);

                    loop {
                        match frame::split_frame(&buffer, frame::MAX_FRAME_BYTES) {
                            Ok(None) => break,
                            Ok(Some((body, consumed))) => {
                                buffer.drain(..consumed);
                                let Ok(message) = frame::decode_message(&body) else {
                                    continue;
                                };
                                receiver.record(message.clone());
                                for outgoing in receiver.handle(&message) {
                                    let bytes = match outgoing {
                                        Outgoing::Message(message) => {
                                            match frame::encode_framed(&message) {
                                                Ok(bytes) => bytes,
                                                Err(_) => continue,
                                            }
                                        }
                                        Outgoing::Raw(bytes) => bytes,
                                    };
                                    if writer.write_all(&bytes).await.is_err() {
                                        return;
                                    }
                                }
                                let _ = writer.flush().await;
                            }
                            Err(_) => return,
                        }
                    }
                }
            });
        }
    });

    (receiver, port)
}

/// Boots the adapter against the fake receiver on a real bus.
async fn start_adapter(port: u16) -> (TestHarness, Arc<CastAdapter>) {
    // The bus must exist before the adapter's manifest is stamped, so registering the Critical
    // `cast.announce@1` schema is never mistaken for a newly mounted thing.
    let harness = TestHarness::new();

    let config =
        CastConfig::new([CastDeviceEndpoint::plain(DEVICE_ID, "127.0.0.1").with_port(port)])
            .expect("configuration is valid")
            .with_heartbeat_interval(Duration::from_secs(30))
            .with_connect_timeout(Duration::from_secs(2))
            .with_backoff(Duration::from_millis(50), Duration::from_millis(200))
            .with_egress_cidrs(["127.0.0.0/8"]);

    let adapter = Arc::new(build_cast_adapter(config).expect("adapter builds"));
    harness
        .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
        .await
        .expect("adapter mounts");
    tokio::time::timeout(Duration::from_secs(10), adapter.wait_ready())
        .await
        .expect("adapter becomes ready")
        .expect("startup succeeds");

    (harness, adapter)
}

/// Awaits facts on one path and schema until one satisfies `accept`.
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

/// Waits until the fake receiver has reached one observable state.
///
/// Writing a frame and the receiver *processing* it are two different events: the adapter's write
/// is acknowledged by the kernel long before the peer has read and applied it, so an assertion
/// about the receiver's state has to wait for that state rather than assume it.
async fn await_receiver<F>(label: &str, mut done: F)
where
    F: FnMut() -> bool,
{
    for _ in 0..250 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the fake receiver never satisfied: {label}");
}

/// Waits until the adapter has connected to the receiver and read at least one frame from it.
async fn await_connected(harness: &TestHarness) -> Value {
    await_fact_where(
        harness,
        STATUS_PATH,
        status_schema_name().expect("schema name"),
        |payload| {
            payload["connected_devices"] == 1
                && payload["frames_decoded"].as_u64().unwrap_or(0) >= 1
        },
    )
    .await
}

/// Pins the Critical announcement thing so a request may reach it.
fn pin_announce(harness: &TestHarness, adapter: &CastAdapter) -> SchemaName {
    let principal = adapter.manifest().principal.clone();
    let announce = announce_schema_name().expect("schema name");
    harness
        .pin_adapter_critical_thing(&principal, DEVICE_PATH, announce.clone())
        .expect("the adapter is pinned");
    harness
        .pin_path(
            &PrincipalId::root(),
            BusAction::Request,
            DEVICE_PATH,
            SchemaPattern::Exact(announce.clone()),
        )
        .expect("the requester is pinned");
    harness
        .pin_path(
            &PrincipalId::root(),
            BusAction::Approve,
            DEVICE_PATH,
            SchemaPattern::Exact(announce.clone()),
        )
        .expect("the approver is pinned");
    announce
}

#[tokio::test]
async fn a_connection_becomes_player_and_status_facts() {
    let (receiver, port) = start_fake_receiver(false).await;
    let (harness, _adapter) = start_adapter(port).await;

    let player = await_fact_where(
        &harness,
        DEVICE_PATH,
        media_player_schema_name().expect("schema name"),
        |payload| payload.get("volume").is_some(),
    )
    .await;
    assert_eq!(player["state"], "idle");
    assert_eq!(player["volume"], 0.25);
    assert_eq!(player["muted"], false);

    // The handshake opened both virtual connections and asked for the receiver's status.
    await_receiver("the handshake", || {
        receiver.types().iter().any(|kind| kind == "GET_STATUS")
    })
    .await;
    let types = receiver.types();
    for expected in ["CONNECT", "GET_STATUS"] {
        assert!(
            types.iter().any(|kind| kind == expected),
            "the handshake must send {expected}: {types:?}"
        );
    }

    let status = await_connected(&harness).await;
    assert_eq!(status["devices"], 1);
    assert_eq!(status["sessions"], 0);
    assert_eq!(status["degraded"], false);
    assert_eq!(status["last_connect_ok"], true);
    assert!(status["frames_decoded"].as_u64().expect("a count") >= 1);

    // Every schema this adapter registers is registered, including the shared player vocabulary.
    assert_eq!(cast_schemas().expect("schemas").len(), 4);
}

#[tokio::test]
async fn a_media_request_becomes_the_planned_cast_message() {
    let (receiver, port) = start_fake_receiver(false).await;
    let (harness, _adapter) = start_adapter(port).await;
    await_connected(&harness).await;

    let response = harness
        .request(
            DEVICE_PATH,
            media_player_schema_name().expect("schema name"),
            json!({ "action": "set_volume", "volume": 0.5 }),
        )
        .await
        .expect("the request is answered");

    assert_eq!(response.payload["ok"], true);
    assert_eq!(response.payload["device"], DEVICE_ID);
    assert_eq!(response.payload["messages"], 1);

    await_receiver("the volume change", || receiver.volume().0 == 0.5).await;
    let volumes = receiver.payloads_of("SET_VOLUME");
    assert_eq!(volumes.len(), 1, "{volumes:?}");
    assert_eq!(volumes[0]["volume"]["level"], 0.5);

    let sent = receiver.received();
    let volume_message = sent
        .iter()
        .find(|message| {
            message.namespace == RECEIVER_NAMESPACE
                && message
                    .payload_text()
                    .is_some_and(|text| text.contains("SET_VOLUME"))
        })
        .expect("a receiver-namespace message was sent");
    assert_eq!(volume_message.source_id, "sender-0");
    assert_eq!(volume_message.destination_id, "receiver-0");

    let player = await_fact_where(
        &harness,
        DEVICE_PATH,
        media_player_schema_name().expect("schema name"),
        |payload| payload.get("volume") == Some(&json!(0.5)),
    )
    .await;
    assert_eq!(player["volume"], 0.5);

    // A transport command with no media session running never reaches the receiver.
    let refused = harness
        .request(
            DEVICE_PATH,
            media_player_schema_name().expect("schema name"),
            json!({ "action": "play" }),
        )
        .await
        .expect("the request is answered with an error");
    assert_eq!(refused.schema.as_str(), "adapter.error@1");
    assert!(
        receiver.payloads_of("PLAY").is_empty(),
        "a refused command must not actuate anything"
    );
}

#[tokio::test]
async fn a_control_request_is_refused_without_a_session_and_launching_one_works() {
    let (receiver, port) = start_fake_receiver(false).await;
    let (harness, _adapter) = start_adapter(port).await;
    await_connected(&harness).await;
    let control = control_schema_name().expect("schema name");

    let refused = harness
        .request(
            DEVICE_PATH,
            control.clone(),
            json!({ "action": "seek", "position_secs": 30.0 }),
        )
        .await
        .expect("the request is answered with an error");
    assert_eq!(refused.schema.as_str(), "adapter.error@1");
    assert!(receiver.payloads_of("SEEK").is_empty());

    let launched = harness
        .request(
            DEVICE_PATH,
            control.clone(),
            json!({ "action": "launch_app", "app_id": "CC1AD845" }),
        )
        .await
        .expect("the request is answered");
    assert_eq!(launched.payload["ok"], true);
    await_receiver("the launch", || receiver.is_launched()).await;

    // The receiver answered with a media session, so a seek now has somewhere to go.
    let status = await_fact_where(
        &harness,
        STATUS_PATH,
        status_schema_name().expect("schema name"),
        |payload| payload["sessions"] == 1,
    )
    .await;
    assert_eq!(status["sessions"], 1);

    let seek = harness
        .request(
            DEVICE_PATH,
            control,
            json!({ "action": "seek", "position_secs": 30.0 }),
        )
        .await
        .expect("the request is answered");
    assert_eq!(seek.payload["ok"], true);

    await_receiver("the seek", || !receiver.payloads_of("SEEK").is_empty()).await;
    let sent = receiver.received();
    let seek_message = sent
        .iter()
        .find(|message| {
            message.namespace == MEDIA_NAMESPACE
                && message
                    .payload_text()
                    .is_some_and(|text| text.contains("SEEK"))
        })
        .expect("a media message was sent");
    assert_eq!(seek_message.destination_id, SESSION_TRANSPORT);
    let payload: Value =
        serde_json::from_str(seek_message.payload_text().expect("a payload")).expect("json");
    assert_eq!(payload["type"], "SEEK");
    assert_eq!(payload["currentTime"], 30.0);
}

#[tokio::test]
async fn an_announcement_prepares_loads_holds_and_restores() {
    let (receiver, port) = start_fake_receiver(false).await;
    let (harness, adapter) = start_adapter(port).await;
    await_connected(&harness).await;
    let announce = pin_announce(&harness, &adapter);
    let before = receiver.received().len();

    let response = harness
        .request_as(
            &PrincipalId::root(),
            DEVICE_PATH,
            announce.clone(),
            json!({
                "action": "announce",
                "uri": ANNOUNCE_URI,
                "kind": "doorbell",
                "volume": 0.8,
                "duration_ms": 500
            }),
            20_000,
        )
        .await
        .expect("the announcement is answered");

    assert_eq!(response.payload["ok"], true, "{:?}", response.payload);
    assert_eq!(response.payload["kind"], "doorbell");
    assert_eq!(response.payload["volume"], 0.8);
    assert_eq!(response.payload["restored"], true);

    // The announcement launched the session itself, so restoring stops the application again and
    // puts the volume back. Waiting for that state is what proves the whole sequence arrived.
    await_receiver("the restore", || {
        !receiver.is_launched()
            && receiver.volume().0 == 0.25
            && receiver.payloads_of("STOP").len() == 1
    })
    .await;

    let sent = receiver.received();
    let performed: Vec<String> = sent[before..]
        .iter()
        .filter_map(|message| message.payload_text())
        .filter_map(|text| serde_json::from_str::<Value>(text).ok())
        .filter_map(|value| value.get("type").and_then(Value::as_str).map(str::to_owned))
        .collect();

    let position = |wanted: &str| -> usize {
        performed
            .iter()
            .position(|kind| kind == wanted)
            .unwrap_or_else(|| panic!("the announcement must send {wanted}: {performed:?}"))
    };
    let volume = position("SET_VOLUME");
    let launch = position("LAUNCH");
    let load = position("LOAD");
    assert!(
        volume < launch,
        "the chime volume comes first: {performed:?}"
    );
    assert!(
        launch < load,
        "the session is launched before loading: {performed:?}"
    );

    let loads = receiver.payloads_of("LOAD");
    assert_eq!(loads.len(), 1);
    assert_eq!(loads[0]["media"]["contentId"], ANNOUNCE_URI);

    let stops = receiver.payloads_of("STOP");
    assert_eq!(stops.len(), 1, "{stops:?}");
    assert_eq!(stops[0]["sessionId"], SESSION_ID);

    // Both lifecycle facts reached the bus.
    let started = harness
        .next_fact_matching(DEVICE_PATH, announce.clone(), Duration::from_secs(5))
        .await
        .expect("the started fact arrives");
    assert_eq!(started.payload["phase"], "started");
    assert_eq!(started.payload["kind"], "doorbell");

    let finished = harness
        .next_fact_matching(DEVICE_PATH, announce, Duration::from_secs(5))
        .await
        .expect("the finished fact arrives");
    assert_eq!(finished.payload["phase"], "finished");
    assert_eq!(finished.payload["restored"], true);
}

#[tokio::test]
async fn an_announcement_uri_outside_the_local_network_is_refused() {
    let (receiver, port) = start_fake_receiver(false).await;
    let (harness, adapter) = start_adapter(port).await;
    await_connected(&harness).await;
    let announce = pin_announce(&harness, &adapter);

    let refused = harness
        .request_as(
            &PrincipalId::root(),
            DEVICE_PATH,
            announce,
            json!({
                "action": "announce",
                "uri": "http://169.254.169.254/latest/meta-data",
                "duration_ms": 500
            }),
            10_000,
        )
        .await
        .expect("the request is answered with an error");

    assert_eq!(refused.schema.as_str(), "adapter.error@1");
    for kind in ["SET_VOLUME", "LAUNCH", "LOAD"] {
        assert!(
            receiver.payloads_of(kind).is_empty(),
            "a refused announcement must not actuate anything: {kind}"
        );
    }
}

#[tokio::test]
async fn an_undecodable_frame_is_counted_and_the_connection_survives() {
    let (receiver, port) = start_fake_receiver(true).await;
    let (harness, _adapter) = start_adapter(port).await;

    let status = await_fact_where(
        &harness,
        STATUS_PATH,
        status_schema_name().expect("schema name"),
        |payload| payload["frames_rejected"].as_u64().unwrap_or(0) >= 1,
    )
    .await;
    assert_eq!(status["frames_rejected"], 1);
    assert_eq!(
        status["connected_devices"], 1,
        "the connection is still open"
    );

    // The connection really is usable afterwards.
    let response = harness
        .request(
            DEVICE_PATH,
            media_player_schema_name().expect("schema name"),
            json!({ "action": "set_volume", "volume": 0.75 }),
        )
        .await
        .expect("the request is answered");
    assert_eq!(response.payload["ok"], true);
    await_receiver("the volume change", || receiver.volume().0 == 0.75).await;
}
