#![cfg(feature = "host")]

//! Simulated end-to-end tests: a fake Apple TV, a real Wrath bus, a real adapter.
//!
//! Nothing here talks to a real household. A local HTTP server plays the part of the AirPlay
//! endpoint and a local TCP listener plays the part of the Companion Link endpoint — together
//! they answer what the adapter plans and record everything they were asked — and the adapter is
//! mounted on a real hardened [`TestHarness`] bus, so the tests exercise the whole path: pure
//! planning, HTTP and TCP, reply parsing, reduction, thing mounting, grants and facts.
//!
//! What is asserted:
//!
//! - a startup poll turns into `media_player@1` and `appletv.status@1` facts, from an `/info`
//!   reply and a Companion Link now-playing frame;
//! - a `media_player@1` request becomes exactly the AirPlay request the pure planner described;
//! - an `appletv.remote@1` request becomes exactly the Companion Link frame the pure planner
//!   described, and a reply the device sends afterwards updates the bus;
//! - a command this transport cannot perform, or a device that is not paired, is refused without
//!   touching the device at all;
//! - every fact is stamped as externally tainted, because a device writes the text in it: the
//!   bus stamps `Origin` from the adapter's registered principal kind, and this adapter's
//!   `Origin::ExternalUntrusted` request survives as `provenance.tainted_by_external`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use wrath_adapter_appletv::airplay::ScrubPosition;
use wrath_adapter_appletv::bplist::{self, Value as PlistValue};
use wrath_adapter_appletv::codec::PlannedCall;
use wrath_adapter_appletv::companion::{CompanionFrame, CompanionMessage, RemoteKey, WireIds};
use wrath_adapter_appletv::host::{
    build_appletv_adapter, media_player_schema_name, remote_schema_name, status_schema_name,
    AppleTvAdapter, AppleTvConfig, AppleTvEndpoint, MIN_POLL_INTERVAL,
};
use wrath_adapter_appletv::pairing::PairingHandle;
use wrath_adapter_sdk::testing::TestHarness;
use wrath_adapter_sdk::wrath_core::{Adapter, Event, SchemaName};

const DEVICE_ID: &str = "AABBCCDDEEFF";
const DEVICE_PATH: &str = "/appletv/devices/AABBCCDDEEFF";
const STATUS_PATH: &str = "/appletv/status";

/// One AirPlay request the fake device received.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedRequest {
    method: String,
    path: String,
    query: Option<String>,
    body: String,
    session: String,
}

/// The fake AirPlay endpoint: enough state to answer a poll, and a log of everything it was asked.
struct FakeAirPlay {
    requests: Mutex<Vec<RecordedRequest>>,
}

impl FakeAirPlay {
    fn new() -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, request: RecordedRequest) {
        self.requests.lock().expect("request log").push(request);
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().expect("request log").clone()
    }
}

/// Answers one AirPlay request and records it.
async fn airplay_handler(
    State(state): State<Arc<FakeAirPlay>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    state.record(RecordedRequest {
        method: method.as_str().to_owned(),
        path: uri.path().to_owned(),
        query: uri.query().map(str::to_owned),
        body: String::from_utf8_lossy(&body).to_string(),
        session: headers
            .get("X-Apple-Session-ID")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
    });

    match uri.path() {
        "/info" => {
            let document = PlistValue::dict([
                ("deviceID", PlistValue::string(DEVICE_ID)),
                ("model", PlistValue::string("AppleTV6,2")),
                ("name", PlistValue::string("Living Room")),
                ("features", PlistValue::Integer(0x38F)),
                ("statusFlags", PlistValue::Integer(0x204)),
                ("volume", PlistValue::Real(0.5)),
                ("sourceVersion", PlistValue::string("377.40.00")),
            ]);
            let encoded = bplist::encode(&document).expect("info encodes");
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/x-apple-binary-plist")],
                encoded,
            )
                .into_response()
        }
        "/scrub" => (StatusCode::OK, "duration: 201.0\nposition: 12.5\n").into_response(),
        _ => StatusCode::OK.into_response(),
    }
}

/// Boots the fake AirPlay endpoint and returns it with its address.
async fn start_fake_airplay() -> (Arc<FakeAirPlay>, SocketAddr) {
    let device = Arc::new(FakeAirPlay::new());
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("fake airplay binds");
    let addr = listener.local_addr().expect("fake airplay address");
    let app = Router::new()
        .route("/info", any(airplay_handler))
        .route("/play", any(airplay_handler))
        .route("/scrub", any(airplay_handler))
        .route("/rate", any(airplay_handler))
        .route("/stop", any(airplay_handler))
        .with_state(Arc::clone(&device));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (device, addr)
}

/// Boots a fake Companion Link endpoint that answers every exchange with one frame.
async fn start_fake_companion(
    reply: CompanionFrame,
) -> (Arc<Mutex<Vec<CompanionFrame>>>, SocketAddr) {
    let ids = WireIds::default();
    let reply_bytes = reply.encode(&ids).expect("reply encodes");
    let log: Arc<Mutex<Vec<CompanionFrame>>> = Arc::new(Mutex::new(Vec::new()));

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("fake companion binds");
    let addr = listener.local_addr().expect("fake companion address");

    let accept_log = Arc::clone(&log);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let log = Arc::clone(&accept_log);
            let reply_bytes = reply_bytes.clone();
            let ids = ids.clone();
            tokio::spawn(async move {
                let mut buffer: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk))
                        .await
                    {
                        Ok(Ok(0)) => break,
                        Ok(Ok(read)) => {
                            buffer.extend_from_slice(&chunk[..read]);
                            let decoded =
                                wrath_adapter_appletv::companion::decode_frames(&ids, &buffer);
                            if let Ok((frames, _)) = decoded {
                                if !frames.is_empty() {
                                    log.lock().expect("frame log").extend(frames);
                                    let _ = stream.write_all(&reply_bytes).await;
                                    let _ = stream.flush().await;
                                    break;
                                }
                            }
                        }
                        _ => break,
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    (log, addr)
}

/// One now-playing frame, as a device would push it.
fn now_playing_frame() -> CompanionFrame {
    CompanionFrame::control(
        &WireIds::default(),
        100,
        CompanionMessage::NowPlaying {
            title: Some("Example Title".to_owned()),
            artist: Some("Example Artist".to_owned()),
            app: Some("Example App".to_owned()),
            state: Some("playing".to_owned()),
            volume: Some(0.25),
            muted: Some(false),
        },
    )
}

/// Boots the adapter against the fake device on a real bus.
async fn start_adapter(
    airplay_addr: SocketAddr,
    companion_addr: SocketAddr,
    paired: bool,
) -> (TestHarness, Arc<AppleTvAdapter>) {
    let harness = TestHarness::new();

    let mut device = AppleTvEndpoint::new(DEVICE_ID, "127.0.0.1")
        .with_airplay_port(airplay_addr.port())
        .with_companion_port(companion_addr.port());
    if paired {
        device = device
            .with_credential(PairingHandle::parse("appletv-test").expect("credential handle"));
    }

    let config = AppleTvConfig::new([device])
        .expect("configuration is valid")
        .with_poll_interval(Duration::from_secs(60))
        .with_request_timeout(Duration::from_secs(2))
        .with_companion_read_window(Duration::from_millis(500))
        .with_session_id("e2e-session")
        .with_egress_cidrs(["127.0.0.0/8"]);

    let adapter = Arc::new(build_appletv_adapter(config).expect("adapter builds"));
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
) -> Event
where
    F: FnMut(&Value) -> bool,
{
    for _ in 0..32 {
        let fact = harness
            .next_fact_matching(path, schema.clone(), Duration::from_secs(5))
            .await
            .expect("a fact arrives");
        if accept(&fact.payload) {
            return fact;
        }
    }
    panic!("no fact on {path} satisfied the predicate");
}

#[tokio::test]
async fn a_startup_poll_becomes_player_and_status_facts() {
    let (airplay, airplay_addr) = start_fake_airplay().await;
    let (frames, companion_addr) = start_fake_companion(now_playing_frame()).await;
    let (harness, _adapter) = start_adapter(airplay_addr, companion_addr, true).await;

    // The startup poll asked for exactly what a paired device needs: its description and a
    // keepalive on the Companion Link connection.
    let requests = airplay.requests();
    assert!(
        requests.iter().any(|request| request.path == "/info"),
        "the startup poll must read /info: {requests:?}"
    );
    assert_eq!(requests[0].session, "e2e-session");
    let recorded = frames.lock().expect("frame log").clone();
    assert!(
        recorded
            .iter()
            .any(|frame| frame.message == CompanionMessage::Ping),
        "a paired device is sent a keepalive: {recorded:?}"
    );

    let player = await_fact_where(
        &harness,
        DEVICE_PATH,
        media_player_schema_name().expect("schema name"),
        |payload| payload.get("title").is_some(),
    )
    .await;
    assert_eq!(player.payload["state"], "playing");
    assert_eq!(player.payload["volume"], 0.25);
    assert_eq!(player.payload["muted"], false);
    assert_eq!(player.payload["title"], "Example Title");
    assert_eq!(player.payload["artist"], "Example Artist");
    assert_eq!(player.payload["app"], "Example App");
    assert!(
        player.payload.get("source").is_none(),
        "an Apple TV has no input source"
    );
    assert!(
        player.provenance().tainted_by_external,
        "a device writes the text in this fact, so the taint must survive the bus"
    );

    let status = await_fact_where(
        &harness,
        STATUS_PATH,
        status_schema_name().expect("schema name"),
        |payload| payload["last_poll_ok"] == true,
    )
    .await;
    assert_eq!(status.payload["devices"], 1);
    assert_eq!(status.payload["paired_devices"], 1);
    assert_eq!(status.payload["reachable_devices"], 1);
    assert_eq!(status.payload["consecutive_failures"], 0);
    assert_eq!(status.payload["degraded"], false);
}

#[tokio::test]
async fn a_media_request_becomes_the_planned_airplay_request() {
    let (airplay, airplay_addr) = start_fake_airplay().await;
    let (_frames, companion_addr) = start_fake_companion(now_playing_frame()).await;
    let (harness, _adapter) = start_adapter(airplay_addr, companion_addr, true).await;
    let before = airplay.requests().len();

    let response = harness
        .request(
            DEVICE_PATH,
            media_player_schema_name().expect("schema name"),
            json!({ "action": "play" }),
        )
        .await
        .expect("the request is answered");

    assert_eq!(response.payload["ok"], true);
    assert_eq!(response.payload["device"], DEVICE_ID);
    assert_eq!(response.payload["calls"], 1);

    let requests = airplay.requests();
    let new_requests = &requests[before..];
    assert_eq!(new_requests.len(), 1, "{new_requests:?}");
    assert_eq!(new_requests[0].method, "POST");
    assert_eq!(new_requests[0].path, "/rate");
    assert_eq!(new_requests[0].query.as_deref(), Some("value=1"));
    assert_eq!(new_requests[0].session, "e2e-session");

    // A command this transport cannot perform is refused without touching the device.
    let refused = harness
        .request(
            DEVICE_PATH,
            media_player_schema_name().expect("schema name"),
            json!({ "action": "set_volume", "volume": 0.5 }),
        )
        .await
        .expect("the request is answered with an error");
    assert_eq!(refused.schema.as_str(), "adapter.error@1");
    assert_eq!(
        airplay.requests().len(),
        before + 1,
        "nothing was actuated by the refused command"
    );
}

#[tokio::test]
async fn a_remote_request_becomes_the_planned_companion_frame() {
    let (_airplay, airplay_addr) = start_fake_airplay().await;
    let (frames, companion_addr) = start_fake_companion(CompanionFrame::control(
        &WireIds::default(),
        200,
        CompanionMessage::Power { on: true },
    ))
    .await;
    let (harness, _adapter) = start_adapter(airplay_addr, companion_addr, true).await;

    let before = frames.lock().expect("frame log").len();
    let response = harness
        .request(
            DEVICE_PATH,
            remote_schema_name().expect("schema name"),
            json!({ "action": "press", "key": "select" }),
        )
        .await
        .expect("the request is answered");
    assert_eq!(response.payload["ok"], true);
    assert_eq!(response.payload["device"], DEVICE_ID);

    let recorded = frames.lock().expect("frame log").clone();
    let new_frames = &recorded[before..];
    assert_eq!(new_frames.len(), 1, "{new_frames:?}");
    assert_eq!(
        new_frames[0].message,
        CompanionMessage::RemoteKey {
            key: RemoteKey::Select
        }
    );

    // A launch request carries the validated bundle identifier.
    let before = frames.lock().expect("frame log").len();
    let response = harness
        .request(
            DEVICE_PATH,
            remote_schema_name().expect("schema name"),
            json!({ "action": "launch_app", "bundle_id": "com.example.player" }),
        )
        .await
        .expect("the request is answered");
    assert_eq!(response.payload["ok"], true);
    let recorded = frames.lock().expect("frame log").clone();
    assert_eq!(
        recorded[before].message,
        CompanionMessage::LaunchApp {
            bundle_id: "com.example.player".to_owned()
        }
    );

    // A bundle identifier that is not reverse-DNS shaped never reaches the device.
    let before = frames.lock().expect("frame log").len();
    let refused = harness
        .request(
            DEVICE_PATH,
            remote_schema_name().expect("schema name"),
            json!({ "action": "launch_app", "bundle_id": "../etc" }),
        )
        .await
        .expect("the request is answered with an error");
    assert_eq!(refused.schema.as_str(), "adapter.error@1");
    assert_eq!(
        frames.lock().expect("frame log").len(),
        before,
        "nothing was actuated"
    );
}

#[tokio::test]
async fn a_malformed_remote_payload_never_reaches_the_device() {
    let (_airplay, airplay_addr) = start_fake_airplay().await;
    let (frames, companion_addr) = start_fake_companion(now_playing_frame()).await;
    let (harness, _adapter) = start_adapter(airplay_addr, companion_addr, true).await;

    let before = frames.lock().expect("frame log").len();
    for payload in [
        json!({ "action": "press" }),
        json!({ "action": "press", "key": "teleport" }),
        json!({ "action": "wake", "key": "up" }),
        json!({ "action": "teleport" }),
        json!({ "action": "press", "key": "up", "bogus": 1 }),
    ] {
        let refused = harness
            .request(
                DEVICE_PATH,
                remote_schema_name().expect("schema name"),
                payload.clone(),
            )
            .await
            .expect("the request is answered with an error");
        assert_eq!(
            refused.schema.as_str(),
            "adapter.error@1",
            "{payload} must be refused"
        );
    }
    assert_eq!(
        frames.lock().expect("frame log").len(),
        before,
        "no malformed payload actuated anything"
    );
}

#[tokio::test]
async fn an_unpaired_device_is_polled_but_never_actuated() {
    let (airplay, airplay_addr) = start_fake_airplay().await;
    let (frames, companion_addr) = start_fake_companion(now_playing_frame()).await;
    let (harness, _adapter) = start_adapter(airplay_addr, companion_addr, false).await;

    // Without a credential handle the adapter still describes the device over AirPlay.
    let player = await_fact_where(
        &harness,
        DEVICE_PATH,
        media_player_schema_name().expect("schema name"),
        |payload| payload.get("volume").is_some(),
    )
    .await;
    assert_eq!(player.payload["volume"], 0.5);
    assert_eq!(player.payload["state"], "idle");
    assert!(
        frames.lock().expect("frame log").is_empty(),
        "an unpaired device is never contacted over Companion Link"
    );

    let before_airplay = airplay.requests().len();
    let refused = harness
        .request(
            DEVICE_PATH,
            remote_schema_name().expect("schema name"),
            json!({ "action": "wake" }),
        )
        .await
        .expect("the request is answered with an error");
    assert_eq!(refused.schema.as_str(), "adapter.error@1");
    assert!(frames.lock().expect("frame log").is_empty());

    let refused = harness
        .request(
            DEVICE_PATH,
            media_player_schema_name().expect("schema name"),
            json!({ "action": "play" }),
        )
        .await
        .expect("the request is answered with an error");
    assert_eq!(refused.schema.as_str(), "adapter.error@1");
    assert_eq!(
        airplay.requests().len(),
        before_airplay,
        "an unpaired device is not sent a transport command either"
    );
}

#[tokio::test]
async fn a_scrub_reply_folds_a_position_into_the_next_fact() {
    let (_airplay, airplay_addr) = start_fake_airplay().await;
    let (_frames, companion_addr) = start_fake_companion(now_playing_frame()).await;
    let (harness, adapter) = start_adapter(airplay_addr, companion_addr, true).await;

    // The pure parser and the shell agree about what a scrub reply means.
    let parsed =
        wrath_adapter_appletv::airplay::parse_scrub_response(b"duration: 201.0\nposition: 12.5\n")
            .expect("scrub reply parses");
    assert_eq!(
        parsed,
        ScrubPosition {
            position: 12.5,
            duration: Some(201.0)
        }
    );

    let devices = adapter.known_devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].id, DEVICE_ID);
    assert!(devices[0].paired);
    assert!(devices[0].reachable);

    // The status thing exists too, so a consumer can see the adapter's own health.
    let status = harness
        .next_fact_matching(
            STATUS_PATH,
            status_schema_name().expect("schema name"),
            Duration::from_secs(5),
        )
        .await
        .expect("a status fact arrives");
    assert_eq!(status.payload["devices"], 1);
}

#[tokio::test]
async fn a_planned_call_is_a_value_before_it_is_a_request() {
    // The planner's output is inspectable without a device: this is what makes the shell thin.
    let plan = wrath_adapter_appletv::codec::PlanContext::new(WireIds::default(), "e2e-session", 1);
    let calls = wrath_adapter_appletv::codec::plan_poll(true, &plan).expect("plan");
    assert_eq!(calls.len(), 2);
    let PlannedCall::AirPlay(request) = &calls[0] else {
        panic!("the first call is the device description");
    };
    assert_eq!(request.target, "/info");
    let PlannedCall::Companion(frame) = &calls[1] else {
        panic!("the second call is the keepalive");
    };
    assert_eq!(frame.message, CompanionMessage::Ping);
}

// ---------------------------------------------------------------------------------------------
// An older answer never overwrites a newer one.
// ---------------------------------------------------------------------------------------------

/// Which reply the fake device holds back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldTarget {
    /// The reply to the next poll round's Companion Link exchange.
    PollReply,
    /// The reply to the next command.
    CommandReply,
}

/// Where the fake device is in holding back one reply.
///
/// This is how a test forces an answer to reach the integration only after a later command was
/// confirmed: the device works out its reply when the held request arrives (so it describes
/// the device at that moment), keeps it, and writes it when the test calls
/// [`Hold::release`]. Ordering is decided by the device and the test, never by a timer.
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

    /// Makes the device hold back the reply to the next request of `target`.
    fn arm(&self, target: HoldTarget) {
        self.stage.send_replace(HoldStage::Armed(target));
    }

    /// Writes the held reply now.
    fn release(&self) {
        self.release.notify_one();
    }

    /// Called by the device for every request, with the kind of reply it is about to write.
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

    /// Called by the device once a held reply is on its way.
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
            .unwrap_or_else(|_| panic!("the fake device never reached {stage:?}"))
            .expect("the fake device is running");
    }

    /// Waits, bounded, until the device receives a request sent after the held reply was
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
        .expect("the fake device is running");
    }
}

/// A fake Companion Link endpoint with one piece of state, the application in the foreground: a
/// launch frame changes it, and every exchange (a poll's keepalive or a launch) is answered with a
/// now-playing frame naming it.
async fn start_stateful_companion(hold: Arc<Hold>) -> (Arc<Mutex<String>>, SocketAddr) {
    let ids = WireIds::default();
    let app = Arc::new(Mutex::new("com.example.first".to_owned()));
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("fake companion binds");
    let addr = listener.local_addr().expect("fake companion address");
    let task_app = Arc::clone(&app);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let (app, hold, ids) = (Arc::clone(&task_app), Arc::clone(&hold), ids.clone());
            tokio::spawn(async move {
                let mut buffer: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 4096];
                let frame = loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    }
                    let decoded = wrath_adapter_appletv::companion::decode_frames(&ids, &buffer);
                    if let Ok((mut frames, _)) = decoded {
                        if !frames.is_empty() {
                            break frames.remove(0);
                        }
                    }
                };
                // The reply is worked out when the frame arrives, so a held reply describes the
                // device at that moment.
                let (kind, now) = {
                    let mut app = app.lock().expect("app");
                    match &frame.message {
                        CompanionMessage::LaunchApp { bundle_id } => {
                            *app = bundle_id.clone();
                            (Some(HoldTarget::CommandReply), app.clone())
                        }
                        _ => (Some(HoldTarget::PollReply), app.clone()),
                    }
                };
                let reply = CompanionFrame::control(
                    &ids,
                    frame.transaction,
                    CompanionMessage::NowPlaying {
                        title: None,
                        artist: None,
                        app: Some(now),
                        state: None,
                        volume: None,
                        muted: None,
                    },
                )
                .encode(&ids)
                .expect("reply encodes");
                let held = hold.gate(kind).await;
                let _ = stream.write_all(&reply).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
                if held {
                    hold.written();
                }
            });
        }
    });
    (app, addr)
}

/// Every application name still queued for the device, oldest first.
async fn queued_apps(harness: &TestHarness) -> Vec<Value> {
    let mut apps = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(
            DEVICE_PATH,
            media_player_schema_name().expect("schema name"),
            Duration::ZERO,
        )
        .await
    {
        apps.push(fact.payload["app"].clone());
    }
    apps
}

/// Boots the adapter against a stateful Companion Link endpoint, polling every second.
async fn start_stateful(
    poll_interval: Duration,
) -> (
    TestHarness,
    Arc<AppleTvAdapter>,
    Arc<Hold>,
    Arc<Mutex<String>>,
) {
    let (_airplay, airplay_addr) = start_fake_airplay().await;
    let hold = Arc::new(Hold::new());
    let (app, companion_addr) = start_stateful_companion(Arc::clone(&hold)).await;
    let device = AppleTvEndpoint::new(DEVICE_ID, "127.0.0.1")
        .with_airplay_port(airplay_addr.port())
        .with_companion_port(companion_addr.port())
        .with_credential(PairingHandle::parse("appletv-test").expect("credential handle"));
    let config = AppleTvConfig::new([device])
        .expect("configuration is valid")
        .with_poll_interval(poll_interval)
        .with_request_timeout(Duration::from_secs(2))
        .with_companion_read_window(Duration::from_secs(2))
        .with_session_id("e2e-session")
        .with_egress_cidrs(["127.0.0.0/8"]);
    let adapter = Arc::new(build_appletv_adapter(config).expect("adapter builds"));
    let harness = TestHarness::new();
    harness
        .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
        .await
        .expect("adapter mounts");
    tokio::time::timeout(Duration::from_secs(10), adapter.wait_ready())
        .await
        .expect("adapter becomes ready")
        .expect("startup succeeds");
    let _ = await_fact_where(
        &harness,
        DEVICE_PATH,
        media_player_schema_name().expect("schema name"),
        |payload| payload["app"] == "com.example.first",
    )
    .await;
    (harness, adapter, hold, app)
}

/// A poll's Companion Link exchange reads the application (`first`) before a launch command
/// switches to `second`, and its reply reaches the integration only after the launch was
/// confirmed. That reply describes the device before the command; publishing it would show the
/// application switching back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_reply_requested_before_a_command_never_overwrites_its_confirmation() {
    let (harness, _adapter, hold, app) = start_stateful(MIN_POLL_INTERVAL).await;

    hold.arm(HoldTarget::PollReply);
    hold.reached(HoldStage::Holding).await;
    let response = harness
        .request(
            DEVICE_PATH,
            remote_schema_name().expect("schema name"),
            json!({ "action": "launch_app", "bundle_id": "com.example.second" }),
        )
        .await
        .expect("the request is answered");
    assert_eq!(response.payload["ok"], true, "{}", response.payload);
    hold.release();
    hold.reached(HoldStage::Released).await;
    hold.handled().await;

    let apps = queued_apps(&harness).await;
    let confirmed = apps
        .iter()
        .position(|app| *app == json!("com.example.second"))
        .unwrap_or_else(|| panic!("the confirmation was published: {apps:?}"));
    assert!(
        apps[confirmed..]
            .iter()
            .all(|app| *app == json!("com.example.second")),
        "after the confirmed launch the application was published as {apps:?}"
    );
    assert_eq!(*app.lock().expect("app"), "com.example.second");
}

/// Two launch commands race: the device answers the newer one (`third`) first and the older one
/// (`second`) last. The device shows `third`; publishing the older answer last would show
/// `second`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    let (harness, _adapter, hold, app) = start_stateful(Duration::from_secs(600)).await;

    hold.arm(HoldTarget::CommandReply);
    let older = harness.request(
        DEVICE_PATH,
        remote_schema_name().expect("schema name"),
        json!({ "action": "launch_app", "bundle_id": "com.example.second" }),
    );
    let newer_then_release = async {
        hold.reached(HoldStage::Holding).await;
        let newer = harness
            .request(
                DEVICE_PATH,
                remote_schema_name().expect("schema name"),
                json!({ "action": "launch_app", "bundle_id": "com.example.third" }),
            )
            .await
            .expect("the newer command is answered");
        hold.release();
        newer
    };
    let (older, newer) = tokio::join!(older, newer_then_release);
    assert_eq!(newer.payload["ok"], true, "{}", newer.payload);
    older.expect("the older command is answered");

    let apps = queued_apps(&harness).await;
    assert_eq!(
        apps.last(),
        Some(&json!("com.example.third")),
        "the device shows third, yet the applications published were {apps:?}"
    );
    assert_eq!(*app.lock().expect("app"), "com.example.third");
}
