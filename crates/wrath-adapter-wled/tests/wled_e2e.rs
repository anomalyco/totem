#![cfg(feature = "host")]

//! End-to-end proof that the pure WLED codec is run entirely by the host runtime.
//!
//! The codec in `src/codec.rs` never sees a credential, a socket or a clock. This file runs
//! that same codec against a simulated WLED controller that speaks the production wire shape
//! (`GET /json/state`, `GET /json/info`, `GET /json/effects`, `GET /json/palettes`,
//! `POST /json/state` and a `/ws` push channel), with a real core bus deciding who may
//! actuate.
//!
//! What it proves, in order:
//!
//! 1. the configuration refuses a non-local origin, a public CIDR and an out-of-range segment,
//!    and the manifest it builds declares strictly local egress, the five schemas and an
//!    external-untrusted principal;
//! 2. the first poll projects the master strip and every segment, and every fact stays tainted
//!    by the external device;
//! 3. a bus request becomes exactly one `POST /json/state`, the reply is folded back into
//!    state, and the acknowledgement is the non-retained `adapter.ack@1` `{"ok":true}` rather
//!    than the device's own JSON;
//! 4. a rejected command never reaches the device, and an effect index the device does not
//!    have is refused because the capability sync read its effect list;
//! 5. a pushed frame updates the bus, and the adapter reconnects after the device drops its
//!    push channel;
//! 6. a hostile state document yields only safe, canonical keys.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio_tungstenite::tungstenite::Message;

use wrath_adapter_sdk::wrath_core::{
    Adapter, EgressRule, Event, EventKind, PrincipalKind, SandboxCapability, SchemaName,
};
use wrath_adapter_sdk::{adapter_ack_name, adapter_error_name, schemas, TestHarness};

use wrath_adapter_wled::{
    build_wled_adapter, color, wled_effect, WledConfig, BRIGHTNESS_SCHEMA_TAG, COLOR_SCHEMA_TAG,
    COLOR_TEMP_SCHEMA_TAG, EFFECT_SCHEMA_TAG, STATE_FIXTURE, SWITCH_SCHEMA_TAG,
};

/// Frame the mock pushes to make it drop its current WebSocket connection.
const CLOSE_SENTINEL: &str = "__close__";

/// How long a test waits for a fact or a reconnect before failing.
const WAIT: Duration = Duration::from_secs(10);

/// Largest request head the mock will buffer before dropping a connection.
const MAX_HEAD_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------------------------
// A simulated WLED controller: one state document, an HTTP API and a `/ws` push channel.
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct MockDevice {
    state: Arc<Mutex<Value>>,
    posts: Arc<Mutex<Vec<Value>>>,
    state_hits: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
    frames: broadcast::Sender<String>,
    hold: Arc<Hold>,
}
/// Which reply the fake device holds back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldTarget {
    /// The reply to the next status read (a poll).
    PollReply,
    /// The reply to the next command.
    CommandReply,
}

/// Where the fake device is in holding back one reply.
///
/// This is how a test forces an answer to reach the integration only after a later command was
/// confirmed: the device works out its reply when the held request arrives (so it describes the
/// device at that moment), keeps it, and writes it when the test calls [`Hold::release`].
/// Ordering is decided by the device and the test, never by a timer.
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

    /// Called by the device once a held reply has been written.
    fn written(&self) {
        self.requests
            .send_modify(|(seen, at_release)| *at_release = *seen);
        self.stage.send_replace(HoldStage::Released);
    }

    /// Waits, bounded, until the hold reaches `stage`.
    async fn reached(&self, stage: HoldStage) {
        let mut rx = self.stage.subscribe();
        tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|now| *now == stage))
            .await
            .unwrap_or_else(|_| panic!("the fake device never reached {stage:?}"))
            .expect("the fake device is running");
    }

    /// Waits, bounded, until the device receives a request sent after the held reply was
    /// written. The integration reads and handles one reply before it sends its next poll
    /// request, so by then the held reply has been handled.
    async fn handled(&self) {
        let mut rx = self.requests.subscribe();
        tokio::time::timeout(
            Duration::from_secs(10),
            rx.wait_for(|(seen, at_release)| seen > at_release),
        )
        .await
        .expect("the integration sends another request after the held reply")
        .expect("the fake device is running");
    }
}

impl MockDevice {
    fn new(state: Value) -> Self {
        let (frames, _) = broadcast::channel(32);
        Self {
            state: Arc::new(Mutex::new(state)),
            posts: Arc::new(Mutex::new(Vec::new())),
            state_hits: Arc::new(AtomicUsize::new(0)),
            connections: Arc::new(AtomicUsize::new(0)),
            frames,
            hold: Arc::new(Hold::new()),
        }
    }

    fn state(&self) -> Value {
        self.state.lock().expect("state lock").clone()
    }

    fn posts(&self) -> Vec<Value> {
        self.posts.lock().expect("posts lock").clone()
    }

    fn state_hits(&self) -> usize {
        self.state_hits.load(Ordering::SeqCst)
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Replaces one top-level field of the state document.
    fn set_field(&self, field: &str, value: Value) {
        let mut guard = self.state.lock().expect("state lock");
        if let Some(root) = guard.as_object_mut() {
            root.insert(field.to_string(), value);
        }
    }

    /// Pushes one frame to every connected push client.
    fn push(&self, frame: &str) {
        let _ = self.frames.send(frame.to_string());
    }

    /// Applies a partial state object the way a controller merges `POST /json/state`.
    fn apply(&self, patch: &Value) -> Value {
        let mut guard = self.state.lock().expect("state lock");
        let mut state = guard.clone();
        if let (Some(root), Some(patch)) = (state.as_object_mut(), patch.as_object()) {
            for (key, value) in patch {
                if key != "seg" {
                    root.insert(key.clone(), value.clone());
                }
            }
            if let (Some(Value::Array(entries)), Some(Value::Array(segments))) =
                (patch.get("seg"), root.get_mut("seg"))
            {
                for entry in entries {
                    let Some(entry) = entry.as_object() else {
                        continue;
                    };
                    let Some(id) = entry.get("id").and_then(Value::as_u64) else {
                        continue;
                    };
                    let Some(segment) = segments
                        .iter_mut()
                        .find(|candidate| candidate.get("id").and_then(Value::as_u64) == Some(id))
                    else {
                        continue;
                    };
                    if let Some(segment) = segment.as_object_mut() {
                        for (key, value) in entry {
                            if key != "id" {
                                segment.insert(key.clone(), value.clone());
                            }
                        }
                    }
                }
            }
        }
        *guard = state.clone();
        state
    }
}

fn handle_state(device: &MockDevice) -> (u16, Value) {
    device.state_hits.fetch_add(1, Ordering::SeqCst);
    (200, device.state())
}

fn handle_info() -> (u16, Value) {
    (
        200,
        json!({
            "ver": "0.14.0",
            "name": "simulated-wled",
            "mac": "aabbccddeeff",
            "leds": { "count": 60, "maxseg": 32 },
            "fxcount": 118,
            "palcount": 71
        }),
    )
}

fn handle_effects() -> (u16, Value) {
    (
        200,
        json!([
            "Solid",
            "Blink",
            "Breath",
            "Wipe",
            "Scan",
            "Dual Scan",
            "Fade",
            "Chase",
            "Rainbow",
            "Chase 2",
            "Sparkle",
            "Strobe"
        ]),
    )
}

fn handle_palettes() -> (u16, Value) {
    (
        200,
        json!([
            "Default",
            "Random Cycle",
            "Primary Color",
            "Party",
            "Cloud",
            "Lava"
        ]),
    )
}

/// A stream whose first bytes were already read off the socket, so a WebSocket handshake can
/// still be completed after the mock inspected the request head.
struct Prefixed {
    prefix: Vec<u8>,
    position: usize,
    inner: TcpStream,
}

impl AsyncRead for Prefixed {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.position < this.prefix.len() {
            let remaining = &this.prefix[this.position..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            this.position += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The end of the request head, if it has arrived.
fn head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

/// Boots the mock controller: one loopback port serving both the JSON API and `/ws`, exactly
/// as a real WLED device does. Never a real host.
async fn spawn_device(device: MockDevice) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the mock device binds an ephemeral loopback port");
    let addr = listener
        .local_addr()
        .expect("the mock device has a local address");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let device = device.clone();
            tokio::spawn(async move {
                serve_connection(stream, device).await;
            });
        }
    });

    addr
}

/// Serves one connection: either a JSON API request or a push-channel upgrade.
async fn serve_connection(mut stream: TcpStream, device: MockDevice) {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        let Ok(read) = stream.read(&mut chunk).await else {
            return;
        };
        if read == 0 {
            return;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(end) = head_end(&buffer) {
            break end;
        }
        if buffer.len() > MAX_HEAD_BYTES {
            return;
        }
    };

    let head = String::from_utf8_lossy(&buffer[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();

    let mut content_length = 0usize;
    let mut wants_websocket = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            content_length = value.parse().unwrap_or(0);
        }
        if name == "upgrade" && value.to_ascii_lowercase().contains("websocket") {
            wants_websocket = true;
        }
    }

    if wants_websocket {
        let prefixed = Prefixed {
            prefix: buffer,
            position: 0,
            inner: stream,
        };
        if let Ok(socket) = tokio_tungstenite::accept_async(prefixed).await {
            pump_frames(socket, device).await;
        }
        return;
    }

    // Read whatever of the body has not arrived yet.
    let mut body = buffer[head_end..].to_vec();
    while body.len() < content_length {
        let Ok(read) = stream.read(&mut chunk).await else {
            break;
        };
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }

    let (status, payload) = match (method.as_str(), path.as_str()) {
        ("GET", "/json/state") => handle_state(&device),
        ("GET", "/json/info") => handle_info(),
        ("GET", "/json/effects") => handle_effects(),
        ("GET", "/json/palettes") => handle_palettes(),
        ("POST", "/json/state") => {
            let patch: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let next = device.apply(&patch);
            device.posts.lock().expect("posts lock").push(patch);
            (200, next)
        }
        _ => (404, json!({ "error": "not found" })),
    };

    let body = payload.to_string();
    let reason = if status == 200 { "OK" } else { "Not Found" };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let kind = match (method.as_str(), path.as_str()) {
        ("GET", "/json/state") => Some(HoldTarget::PollReply),
        ("POST", "/json/state") => Some(HoldTarget::CommandReply),
        _ => None,
    };
    let held = device.hold.gate(kind).await;
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
    if held {
        device.hold.written();
    }
}

/// Forwards pushed frames to one connected push client until it goes away.
async fn pump_frames(mut socket: tokio_tungstenite::WebSocketStream<Prefixed>, device: MockDevice) {
    device.connections.fetch_add(1, Ordering::SeqCst);
    let mut frames = device.frames.subscribe();
    loop {
        tokio::select! {
            frame = frames.recv() => {
                let Ok(frame) = frame else { break };
                if frame == CLOSE_SENTINEL {
                    let _ = socket.close(None).await;
                    break;
                }
                if socket.send(Message::Text(frame.into())).await.is_err() {
                    break;
                }
            }
            inbound = socket.next() => {
                match inbound {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

struct Fixture {
    harness: TestHarness,
    device: MockDevice,
}

fn schema(tag: &str) -> SchemaName {
    SchemaName::parse(tag).expect("static schema tag is valid")
}

fn fixture_state() -> Value {
    serde_json::from_slice(STATE_FIXTURE).expect("the shared fixture is JSON")
}

/// A state document built to escape the adapter's owned prefix or poison a retained payload.
fn hostile_state() -> Value {
    json!({
        "on": true,
        "bri": 200,
        "mainseg": 0,
        "seg": [
            { "id": 0, "on": true, "bri": 10, "col": [[1, 2, 3]], "cct": 10, "fx": 1, "pal": 1 },
            { "id": 64, "on": true },
            { "id": -1, "on": true },
            { "id": "1", "on": true },
            { "id": 1.5, "on": true },
            { "id": null, "on": true },
            { "on": true },
            "not-an-object",
            { "id": 1, "on": true, "col": "red", "cct": "warm", "fx": "rainbow", "pal": -3 }
        ]
    })
}

async fn boot(state: Value, websocket: bool, initial_segments: Vec<u32>) -> Fixture {
    let device = MockDevice::new(state);
    let addr = spawn_device(device.clone()).await;
    let base_url = format!("http://{addr}");

    let harness = TestHarness::new();

    let config = WledConfig::new(base_url.clone())
        .expect("a loopback origin is accepted")
        .with_egress_cidrs(["127.0.0.1/32"])
        .with_websocket(websocket)
        .with_initial_segments(initial_segments)
        .expect("declared segments are in range")
        .with_backoff(Duration::from_millis(100), Duration::from_secs(1))
        .with_poll_interval(Duration::from_secs(30))
        .with_idle_timeout(Duration::from_secs(30))
        .with_request_timeout(Duration::from_secs(5));

    let app = Arc::new(build_wled_adapter(config).expect("the adapter builds"));
    harness
        .mount_app(Arc::clone(&app))
        .await
        .expect("the adapter mounts and becomes ready");

    Fixture { harness, device }
}

async fn fact(harness: &TestHarness, path: &str, tag: SchemaName) -> Event {
    harness
        .next_fact_matching(path, tag, WAIT)
        .await
        .unwrap_or_else(|err| panic!("no fact for {path}: {err}"))
}

/// Pushes the device's current state until the bus reports it.
///
/// A frame pushed before the adapter has finished (re)subscribing is lost, and an unchanged
/// state is suppressed by the change-only diff, so the push is repeated until the fact lands.
async fn wait_for_pushed_fact(
    harness: &TestHarness,
    device: &MockDevice,
    path: &str,
    tag: SchemaName,
) -> Event {
    for _ in 0..40 {
        device.push(&device.state().to_string());
        if let Ok(event) = harness
            .next_fact_matching(path, tag.clone(), Duration::from_millis(500))
            .await
        {
            return event;
        }
    }
    panic!("no fact for {path} after repeated pushes");
}

async fn wait_for_connections(device: &MockDevice, expected: usize) {
    let started = std::time::Instant::now();
    while device.connections() < expected {
        assert!(
            started.elapsed() < WAIT,
            "timed out waiting for {expected} push connections, saw {}",
            device.connections()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn assert_close(actual: &Value, expected: f64, context: &str) {
    let seen = actual
        .as_f64()
        .unwrap_or_else(|| panic!("{context}: expected a number, got {actual}"));
    assert!(
        (seen - expected).abs() < 1e-9,
        "{context}: expected {expected}, got {seen}"
    );
}

// ---------------------------------------------------------------------------------------------
// 1. Configuration and manifest
// ---------------------------------------------------------------------------------------------

#[test]
fn configuration_refuses_unsafe_setups_and_the_manifest_declares_local_egress() {
    assert!(
        WledConfig::new("ftp://192.168.0.10").is_err(),
        "a non-http origin must be refused"
    );
    assert!(
        WledConfig::new("http://user:secret@192.168.0.10").is_err(),
        "an origin with credentials must be refused"
    );
    assert!(
        WledConfig::new("http://192.168.0.10")
            .expect("a private origin is accepted")
            .with_egress_cidrs(["192.0.2.0/24"])
            .validate()
            .is_err(),
        "a public egress CIDR must be refused"
    );

    let config = WledConfig::new("http://127.0.0.1:9")
        .expect("a loopback origin is accepted")
        .with_egress_cidrs(["127.0.0.1/32"])
        .with_initial_segments([0])
        .expect("segment 0 is in range");
    let app = build_wled_adapter(config).expect("the adapter builds without I/O");
    let manifest = app.manifest();

    assert_eq!(manifest.principal.as_str(), "/adapters/wled");
    assert_eq!(manifest.owned_prefix.as_str(), "/wled");
    assert_eq!(
        manifest.principal_kind,
        PrincipalKind::ExternalUntrusted,
        "device-derived facts must stay tainted by the external device"
    );
    assert!(
        manifest.sandbox.iter().any(|capability| matches!(
            capability,
            SandboxCapability::Egress(EgressRule::LocalOnly { .. })
        )),
        "the manifest must declare strictly local egress"
    );
    for tag in [
        SWITCH_SCHEMA_TAG,
        BRIGHTNESS_SCHEMA_TAG,
        COLOR_SCHEMA_TAG,
        COLOR_TEMP_SCHEMA_TAG,
        EFFECT_SCHEMA_TAG,
    ] {
        assert!(
            manifest
                .schemas_emitted
                .iter()
                .any(|name| name.as_str() == tag),
            "the manifest must emit {tag}"
        );
        assert!(
            manifest
                .schemas_accepted
                .iter()
                .any(|name| name.as_str() == tag),
            "the manifest must accept {tag}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// 2. The first poll projects the master strip and every segment
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_first_poll_projects_the_master_and_every_segment() {
    let fixture = boot(fixture_state(), false, Vec::new()).await;
    let harness = &fixture.harness;

    assert!(
        fixture.device.state_hits() >= 1,
        "the adapter polled the device before becoming ready"
    );

    let master = fact(harness, "/wled/strip", schemas::switch()).await;
    assert_eq!(master.payload["on"], json!(true));
    assert!(
        master.provenance().tainted_by_external,
        "device-derived facts must stay tainted"
    );

    let brightness = fact(harness, "/wled/strip", schemas::brightness()).await;
    assert_close(
        &brightness.payload["level"],
        128.0 / 255.0,
        "strip brightness",
    );

    let colour = fact(harness, "/wled/strip", color()).await;
    assert_eq!(colour.payload["r"], json!(255));
    assert_eq!(colour.payload["g"], json!(160));
    assert_eq!(colour.payload["b"], json!(0));

    let temperature = fact(harness, "/wled/strip", schemas::color_temp()).await;
    assert_eq!(temperature.payload["kelvin"], json!(4241));

    // The strip's preset is part of its effect.
    let effect = fact(harness, "/wled/strip", wled_effect()).await;
    assert_eq!(effect.payload, json!({ "effect": 0, "palette": 0, "preset": 3 }));

    for (path, tag) in [
        ("/wled/seg/0", schemas::switch()),
        ("/wled/seg/0", schemas::brightness()),
        ("/wled/seg/0", color()),
        ("/wled/seg/0", schemas::color_temp()),
        ("/wled/seg/0", wled_effect()),
        ("/wled/seg/1", schemas::switch()),
        ("/wled/seg/1", schemas::brightness()),
        ("/wled/seg/1", color()),
        ("/wled/seg/1", schemas::color_temp()),
        ("/wled/seg/1", wled_effect()),
    ] {
        let event = fact(harness, path, tag).await;
        assert!(
            event.provenance().tainted_by_external,
            "{path} must stay tainted"
        );
    }

    // Each segment has a name of its own; the strip keeps the one it was given.
    let mut names = Vec::new();
    for path in ["/wled/seg/0", "/wled/seg/1"] {
        let named = fact(harness, path, wrath_adapter_sdk::names::name()).await;
        names.push(named.payload["name"].as_str().unwrap_or_default().to_string());
    }
    assert_eq!(names, vec!["Wled segment 1".to_string(), "Wled segment 2".to_string()]);

    // An unchanged second poll emits no duplicate.
    harness.drain_events();
    assert!(
        harness
            .next_fact_matching("/wled/strip", schemas::switch(), Duration::from_millis(300))
            .await
            .is_err(),
        "an unchanged device must not emit a duplicate switch@1 fact"
    );
}

// ---------------------------------------------------------------------------------------------
// 3. A command reaches the device exactly once and is acknowledged without device JSON
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_command_reaches_the_device_and_the_reply_is_folded_back() {
    let fixture = boot(fixture_state(), false, Vec::new()).await;
    let harness = &fixture.harness;
    let device = &fixture.device;

    fact(harness, "/wled/strip", schemas::switch()).await;
    harness.drain_events();

    let response = harness
        .request("/wled/strip", schemas::switch(), json!({ "on": false }))
        .await
        .expect("a command response");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(
        response.schema,
        adapter_ack_name(),
        "an accepted command is acknowledged on the non-retained adapter.ack@1"
    );
    assert_eq!(
        response.payload,
        json!({ "ok": true }),
        "the device's reply body is never echoed back onto the bus"
    );
    assert!(
        response.provenance().tainted_by_external,
        "an external command response must preserve external taint"
    );

    let posts = device.posts();
    assert_eq!(posts.len(), 1, "exactly one POST per accepted command");
    assert_eq!(posts[0], json!({ "on": false }));

    // The reply is a state document, so the bus learns the new state without waiting for a
    // push or a poll.
    let updated = fact(harness, "/wled/strip", schemas::switch()).await;
    assert_eq!(updated.payload["on"], json!(false));
}

#[tokio::test]
async fn a_segment_colour_command_becomes_a_segment_patch() {
    let fixture = boot(fixture_state(), false, Vec::new()).await;
    let harness = &fixture.harness;
    let device = &fixture.device;

    fact(harness, "/wled/seg/1", color()).await;
    harness.drain_events();

    let response = harness
        .request(
            "/wled/seg/1",
            color(),
            json!({ "r": 10, "g": 20, "b": 30 }),
        )
        .await
        .expect("a command response");
    assert_eq!(response.schema, adapter_ack_name());

    let posts = device.posts();
    assert_eq!(posts.len(), 1);
    assert_eq!(
        posts[0],
        json!({ "seg": [{ "id": 1, "col": [[10, 20, 30]] }] })
    );

    let updated = fact(harness, "/wled/seg/1", color()).await;
    assert_eq!(updated.payload["r"], json!(10));
    assert_eq!(updated.payload["g"], json!(20));
    assert_eq!(updated.payload["b"], json!(30));
}

// ---------------------------------------------------------------------------------------------
// 4. A rejected command never reaches the device
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_rejected_command_never_reaches_the_device() {
    let fixture = boot(fixture_state(), false, Vec::new()).await;
    let harness = &fixture.harness;
    let device = &fixture.device;

    fact(harness, "/wled/strip", schemas::switch()).await;

    // A field that belongs to another control of the strip.
    let mismatched = harness
        .request(
            "/wled/strip",
            schemas::brightness(),
            json!({ "on": true }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(mismatched.schema, adapter_error_name());
    assert_eq!(mismatched.payload["ok"], json!(false));
    assert_eq!(mismatched.payload["code"], json!("unsupported_command"));

    // A field the aspect does not accept.
    let foreign_field = harness
        .request(
            "/wled/strip",
            schemas::switch(),
            json!({ "on": true, "level": 0.5 }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(foreign_field.schema, adapter_error_name());

    // An effect index the device does not have: the capability sync read its effect list.
    let unknown_effect = harness
        .request(
            "/wled/seg/0",
            wled_effect(),
            json!({ "effect": 999 }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(unknown_effect.schema, adapter_error_name());
    assert_eq!(unknown_effect.payload["code"], json!("unsupported_command"));

    // A path that was never mounted.
    let unmounted = harness
        .request("/wled/seg/9", schemas::switch(), json!({ "on": true }))
        .await;
    assert!(
        unmounted.is_err(),
        "a path that is not mounted must never reach a handler"
    );

    assert!(
        device.posts().is_empty(),
        "a rejected command must never reach the device"
    );
}

// ---------------------------------------------------------------------------------------------
// 5. The push channel
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_pushed_frame_updates_the_bus() {
    let fixture = boot(fixture_state(), true, Vec::new()).await;
    let harness = &fixture.harness;
    let device = &fixture.device;

    fact(harness, "/wled/strip", schemas::brightness()).await;
    wait_for_connections(device, 1).await;
    // The adapter resynchronises with one poll on every connect; an unchanged poll must not
    // emit a duplicate.
    tokio::time::sleep(Duration::from_millis(300)).await;
    harness.drain_events();
    assert!(
        harness
            .next_fact_matching("/wled/strip", schemas::switch(), Duration::from_millis(300))
            .await
            .is_err(),
        "an unchanged resync poll must not emit a duplicate switch@1 fact"
    );

    device.set_field("bri", json!(200));
    let pushed = wait_for_pushed_fact(
        harness,
        device,
        "/wled/strip",
        schemas::brightness(),
    )
    .await;
    assert_close(&pushed.payload["level"], 200.0 / 255.0, "pushed brightness");
    assert!(pushed.provenance().tainted_by_external);
}

#[tokio::test]
async fn the_adapter_reconnects_after_the_device_drops_its_push_channel() {
    let fixture = boot(fixture_state(), true, Vec::new()).await;
    let harness = &fixture.harness;
    let device = &fixture.device;

    fact(harness, "/wled/strip", schemas::switch()).await;
    wait_for_connections(device, 1).await;
    harness.drain_events();

    device.push(CLOSE_SENTINEL);
    wait_for_connections(device, 2).await;

    // Whether the new state arrives through the resync poll the adapter performs on connect or
    // through a frame pushed afterwards, it proves the push loop is alive again.
    device.set_field("bri", json!(64));
    let updated = wait_for_pushed_fact(
        harness,
        device,
        "/wled/strip",
        schemas::brightness(),
    )
    .await;
    assert_close(
        &updated.payload["level"],
        64.0 / 255.0,
        "brightness after reconnect",
    );
}

// ---------------------------------------------------------------------------------------------
// 6. A hostile document
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_hostile_state_document_yields_only_canonical_keys() {
    let fixture = boot(hostile_state(), false, Vec::new()).await;
    let harness = &fixture.harness;

    // The one usable segment is projected.
    let segment = fact(harness, "/wled/seg/0", schemas::switch()).await;
    assert_eq!(segment.payload["on"], json!(true));
    let colour = fact(harness, "/wled/seg/0", color()).await;
    assert_eq!(colour.payload["r"], json!(1));

    // Nothing hostile becomes a thing.
    for hostile in [
        "/wled/seg/64",
        "/wled/seg/-1",
        "/wled/seg/1.5",
        "/wled/seg/null",
        "/wled/seg/0/extra",
        "/wled/strip/colour",
    ] {
        for tag in [
            schemas::switch(),
            schemas::brightness(),
            color(),
            schemas::color_temp(),
            wled_effect(),
        ] {
            assert!(
                harness
                    .next_fact_matching(hostile, tag.clone(), Duration::from_millis(150))
                    .await
                    .is_err(),
                "{hostile} must never become a thing"
            );
        }
    }

    // The segment whose colour, colour temperature and effect were device strings carries none
    // of them.
    for tag in [COLOR_SCHEMA_TAG, COLOR_TEMP_SCHEMA_TAG, EFFECT_SCHEMA_TAG] {
        assert!(
            harness
                .next_fact_matching("/wled/seg/1", schema(tag), Duration::from_millis(150))
                .await
                .is_err(),
            "a device string must never become a {tag} payload"
        );
    }
}

const STRIP_PATH: &str = "/wled/strip";

/// Boots against a polled (not pushing) controller and waits for its start-up switch state.
async fn boot_polled(poll_interval: Duration) -> Fixture {
    let device = MockDevice::new(fixture_state());
    let addr = spawn_device(device.clone()).await;
    let harness = TestHarness::new();
    let config = WledConfig::new(format!("http://{addr}"))
        .expect("a loopback origin is accepted")
        .with_egress_cidrs(["127.0.0.1/32"])
        .with_websocket(false)
        .with_poll_interval(poll_interval)
        .with_request_timeout(Duration::from_secs(5));
    let app = Arc::new(build_wled_adapter(config).expect("the adapter builds"));
    harness
        .mount_app(Arc::clone(&app))
        .await
        .expect("the adapter mounts and becomes ready");
    let start_up = fact(&harness, STRIP_PATH, schemas::switch()).await;
    assert_eq!(start_up.payload["on"], json!(true));
    Fixture { harness, device }
}

/// Every switch fact still queued for the strip, oldest first.
async fn queued_switch_facts(harness: &TestHarness) -> Vec<Value> {
    let mut published = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(STRIP_PATH, schemas::switch(), Duration::ZERO)
        .await
    {
        published.push(fact.payload["on"].clone());
    }
    published
}

/// A poll read goes out before a command, and its reply (still `on`) reaches the integration
/// only after the command's reply said `off`. That reply describes the strip before the command;
/// publishing it would show the strip bouncing back on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_reply_requested_before_a_command_never_overwrites_its_confirmation() {
    let fixture = boot_polled(Duration::from_millis(100)).await;
    let (harness, device) = (&fixture.harness, &fixture.device);

    device.hold.arm(HoldTarget::PollReply);
    device.hold.reached(HoldStage::Holding).await;
    harness
        .request(STRIP_PATH, schemas::switch(), json!({ "on": false }))
        .await
        .expect("a command response");
    device.hold.release();
    device.hold.reached(HoldStage::Released).await;
    device.hold.handled().await;

    let published = queued_switch_facts(harness).await;
    assert!(!published.is_empty(), "the confirmation was published");
    assert!(
        published.iter().all(|on| *on == json!(false)),
        "after the confirmed off the strip was published as {published:?}"
    );
    assert_eq!(device.state()["on"], json!(false));
}

/// Two switch commands race: the controller answers the newer one (`on`) first and the older
/// one (`off`) last. The strip is on; publishing the older answer last would show it off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    let fixture = boot_polled(Duration::from_secs(600)).await;
    let (harness, device) = (&fixture.harness, &fixture.device);

    device.hold.arm(HoldTarget::CommandReply);
    let older = harness.request(STRIP_PATH, schemas::switch(), json!({ "on": false }));
    let newer_then_release = async {
        device.hold.reached(HoldStage::Holding).await;
        let newer = harness
            .request(STRIP_PATH, schemas::switch(), json!({ "on": true }))
            .await
            .expect("the newer command is answered");
        device.hold.release();
        newer
    };
    let (older, _newer) = tokio::join!(older, newer_then_release);
    older.expect("the older command is answered");

    // The strip was on before both commands, so nothing needs publishing, and `off` never may.
    let published = queued_switch_facts(harness).await;
    assert!(
        published.iter().all(|on| *on == json!(true)),
        "the strip is on, yet the switch facts published were {published:?}"
    );
    assert_eq!(device.state()["on"], json!(true));
}

/// A command goes out while the strip has two segments, and its reply (naming those two) is held.
/// Meanwhile the strip gains a third segment and pushes its new state, which the integration
/// learns. The held reply then arrives: it is older than the push, and folding it in over what
/// the push taught would forget the third segment, so a command to it would be refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_reply_older_than_a_push_never_undoes_what_the_push_taught() {
    let fixture = boot(fixture_state(), true, Vec::new()).await;
    let (harness, device) = (&fixture.harness, &fixture.device);
    fact(harness, "/wled/strip", schemas::switch()).await;
    wait_for_connections(device, 1).await;

    device.hold.arm(HoldTarget::CommandReply);
    let held = harness.request(STRIP_PATH, schemas::switch(), json!({ "on": false }));
    let grow_then_release = async {
        device.hold.reached(HoldStage::Holding).await;
        {
            let mut state = device.state.lock().expect("state lock");
            state["seg"].as_array_mut().expect("segments").push(
                json!({ "id": 2, "start": 60, "stop": 90, "len": 30, "on": true, "bri": 32 }),
            );
        }
        wait_for_pushed_fact(harness, device, "/wled/seg/2", schemas::switch()).await;
        device.hold.release();
    };
    let (held, ()) = tokio::join!(held, grow_then_release);
    held.expect("the held command is answered");

    let response = harness
        .request("/wled/seg/2", schemas::switch(), json!({ "on": false }))
        .await
        .expect("a command response");
    assert_ne!(
        response.schema.as_str(),
        "adapter.error@1",
        "the third segment was forgotten: {}",
        response.payload
    );
    assert_eq!(device.state()["seg"][2]["on"], json!(false));
}
