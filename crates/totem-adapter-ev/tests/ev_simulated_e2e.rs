//! Simulated end-to-end tests for `totem-adapter-ev`.
//!
//! Each test boots the real adapter on `totem-adapter-sdk`'s [`TestHarness`] against an in-process
//! charger that speaks one of the two local protocols byte for byte:
//!
//! 1. a fake **OCPP 1.6J charge point** that dials the adapter's listener, performs a real RFC 6455
//!    handshake, masks every frame it sends and answers the calls the adapter makes; and
//! 2. a fake **OpenEVSE** unit that serves `/status`, `/override` and `/rapi` over HTTP, optionally
//!    behind a Basic credential and optionally without `/override`.
//!
//! The tests assert the whole path: the WebSocket handshake and frames, the HTTP requests, the
//! Totem Things that get mounted, the Facts that get emitted, and the correlated Response a caller
//! receives. Nothing here reaches the network beyond loopback.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_adapter_ev::{
    base64, build_ev_adapter, ocpp, ws, EvConfig, OpenEvseCredentials, MIN_POLL_INTERVAL,
};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::{EventKind, SchemaName};
use totem_adapter_sdk::TestHarness;

const CLIENT_MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
const WAIT: Duration = Duration::from_secs(5);

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name")
}

/// Registers the connector thing directly, for tests where the charger never reports anything.
fn register_connector_thing(harness: &TestHarness) {
    let tags = vec![schema_name("ev_charger@1"), schemas::switch()];
    harness
        .register_thing("/ev-sim/charger/1", tags.clone(), tags)
        .expect("register the connector thing");
}

/// Reads Facts until one satisfies `wanted`, so an earlier buffered Fact cannot be mistaken for the
/// one under test.
async fn await_fact_where(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    wanted: impl Fn(&Value) -> bool,
) -> Value {
    for _ in 0..12 {
        let event = harness
            .next_fact_matching(path, schema.clone(), WAIT)
            .await
            .expect("a fact");
        if wanted(&event.payload) {
            return event.payload;
        }
    }
    panic!("no fact on {path} satisfied the expectation");
}

async fn free_port() -> u16 {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind an ephemeral port");
    let port = listener.local_addr().expect("a local address").port();
    drop(listener);
    port
}

async fn connect_with_retry(port: u16) -> TcpStream {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    for _ in 0..100 {
        if let Ok(stream) = TcpStream::connect(addr).await {
            return stream;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the adapter never accepted a connection on port {port}");
}

/// A fake charge point: a WebSocket client that speaks OCPP-J.
struct FakeChargePoint {
    stream: TcpStream,
    buffer: Vec<u8>,
    seen: Vec<Value>,
}

impl FakeChargePoint {
    async fn connect(port: u16, identity: &str) -> (Self, String) {
        let mut stream = connect_with_retry(port).await;
        let key = base64::encode(&[7u8; 16]);
        let request = format!(
            "GET /{identity} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: ocpp1.6\r\n\r\n"
        );
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write the handshake");
        stream.flush().await.expect("flush the handshake");

        let mut buffer = Vec::new();
        let head = loop {
            if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buffer[..end]).to_string();
                buffer.drain(..end + 4);
                break head;
            }
            let mut chunk = [0u8; 1024];
            let read = stream
                .read(&mut chunk)
                .await
                .expect("read the handshake reply");
            assert!(read > 0, "the adapter closed during the handshake");
            buffer.extend_from_slice(&chunk[..read]);
        };

        (
            Self {
                stream,
                buffer,
                seen: Vec::new(),
            },
            head,
        )
    }

    async fn send_text(&mut self, text: &str) {
        let frame = ws::Frame::text(text);
        let bytes = ws::encode_frame(&frame, Some(CLIENT_MASK)).expect("encode a client frame");
        self.stream.write_all(&bytes).await.expect("write a frame");
        self.stream.flush().await.expect("flush a frame");
    }

    async fn send_call(&mut self, id: &str, action: &str, payload: Value) {
        let text = ocpp::encode_frame(&ocpp::call(id, action, payload));
        self.send_text(&text).await;
    }

    async fn send_result(&mut self, id: &str, payload: Value) {
        let text = ocpp::encode_frame(&ocpp::call_result(id, payload));
        self.send_text(&text).await;
    }

    async fn next_frame(&mut self) -> Option<ws::Frame> {
        loop {
            match ws::decode_server_frame(&self.buffer) {
                Ok(Some((frame, consumed))) => {
                    self.buffer.drain(..consumed);
                    return Some(frame);
                }
                Ok(None) => {}
                Err(err) => panic!("the adapter sent an undecodable frame: {err}"),
            }
            let mut chunk = [0u8; 4096];
            let read = self.stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    /// The next text frame, parsed as an OCPP-J frame. Non-text frames are skipped.
    async fn next_ocpp(&mut self) -> Option<ocpp::OcppFrame> {
        loop {
            let frame = self.next_frame().await?;
            if frame.opcode != ws::Opcode::Text {
                continue;
            }
            let text = frame.as_text().expect("a UTF-8 text frame");
            let parsed = ocpp::parse_frame(&text).expect("a valid OCPP-J frame");
            self.seen.push(json!(text));
            return Some(parsed);
        }
    }

    /// Waits for the CALLRESULT that answers `id`.
    async fn expect_result(&mut self, id: &str) -> Value {
        let frame = tokio::time::timeout(WAIT, self.next_ocpp())
            .await
            .expect("an answer in time")
            .expect("a frame");
        match frame {
            ocpp::OcppFrame::CallResult { id: got, payload } => {
                assert_eq!(got, id, "the answer must carry the call's id");
                payload
            }
            other => panic!("expected a CALLRESULT for {id}, got {other:?}"),
        }
    }

    /// Waits for the adapter to make a CALL with `action`, returning its id and payload.
    async fn wait_for_call(&mut self, action: &str) -> (String, Value) {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let frame = tokio::time::timeout_at(deadline, self.next_ocpp())
                .await
                .unwrap_or_else(|_| panic!("the adapter never sent {action}"))
                .expect("a frame");
            if let ocpp::OcppFrame::Call {
                id,
                action: got,
                payload,
            } = frame
            {
                if got == action {
                    return (id, payload);
                }
            }
        }
    }

    fn seen(&self) -> &[Value] {
        &self.seen
    }
}

fn ocpp_config(port: u16) -> EvConfig {
    EvConfig::ocpp("127.0.0.1")
        .expect("loopback is a LAN bind address")
        .with_port(port)
        .with_name("ev-sim")
        .with_owned_prefix("/ev-sim")
        .with_charge_point_id("CP-001")
        .with_amp_bounds(6, 32)
        .with_request_timeout(Duration::from_secs(5))
}

// --- A fake OpenEVSE unit ----------------------------------------------------------------------

#[derive(Clone)]
struct FakeOpenEvse {
    port: u16,
    state: Arc<Mutex<FakeOpenEvseState>>,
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

/// One request the fake unit received: method, target, headers, body.
type RecordedRequest = (String, String, Vec<(String, String)>, Vec<u8>);

struct FakeOpenEvseState {
    status: Value,
    requests: Vec<RecordedRequest>,
    override_supported: bool,
    auth_required: bool,
    rapi_ok: bool,
}

impl FakeOpenEvse {
    async fn spawn(override_supported: bool, auth_required: bool) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake unit");
        let port = listener.local_addr().expect("a local address").port();
        let state = Arc::new(Mutex::new(FakeOpenEvseState {
            status: json!({
                "state": 3,
                "status": "active",
                "vehicle": 1,
                "amp": 16000,
                "voltage": 230,
                "pilot": 32,
                "max_current": 32,
                "session_energy": 25034,
                "total_energy": 998,
                "power": 3686,
                "manual_override": 0
            }),
            requests: Vec::new(),
            override_supported,
            auth_required,
            rapi_ok: true,
        }));

        let hold = Arc::new(Hold::new());
        let task_state = Arc::clone(&state);
        let task_hold = Arc::clone(&hold);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = Arc::clone(&task_state);
                let hold = Arc::clone(&task_hold);
                tokio::spawn(async move { serve_openevse(&mut stream, state, &hold).await });
            }
        });

        Self { port, state, hold }
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().expect("state lock").requests.clone()
    }

    fn targets(&self) -> Vec<String> {
        self.requests()
            .into_iter()
            .map(|(_, target, _, _)| target)
            .collect()
    }

    fn charging_enabled(&self) -> bool {
        let code = self.state.lock().expect("state lock").status["state"].clone();
        code != json!(254) && code != json!(255)
    }

    fn set_state(&self, code: u16) {
        let mut guard = self.state.lock().expect("state lock");
        guard.status["state"] = json!(code);
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn read_http_request(stream: &mut TcpStream) -> Option<RecordedRequest> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = find_subslice(&buffer, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..end]).to_string();
            let mut lines = head.split("\r\n");
            let request_line = lines.next()?;
            let mut parts = request_line.split_whitespace();
            let method = parts.next()?.to_string();
            let target = parts.next()?.to_string();
            let mut headers = Vec::new();
            let mut length = 0usize;
            for line in lines {
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().ok()?;
                    }
                    headers.push((name.trim().to_string(), value.trim().to_string()));
                }
            }
            let body_start = end + 4;
            while buffer.len() < body_start + length {
                let read = stream.read(&mut chunk).await.ok()?;
                if read == 0 {
                    return None;
                }
                buffer.extend_from_slice(&chunk[..read]);
            }
            return Some((
                method,
                target,
                headers,
                buffer[body_start..body_start + length].to_vec(),
            ));
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

async fn write_http_response(stream: &mut TcpStream, status: u16, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

async fn serve_openevse(stream: &mut TcpStream, state: Arc<Mutex<FakeOpenEvseState>>, hold: &Hold) {
    while let Some((method, target, headers, body)) = read_http_request(stream).await {
        let (status_document, override_supported, auth_required, rapi_ok) = {
            let mut guard = state.lock().expect("state lock");
            guard.requests.push((
                method.clone(),
                target.clone(),
                headers.clone(),
                body.clone(),
            ));
            (
                guard.status.clone(),
                guard.override_supported,
                guard.auth_required,
                guard.rapi_ok,
            )
        };

        let authorized = headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("authorization"));
        if auth_required && !authorized {
            write_http_response(stream, 401, br#"{"msg":"auth"}"#).await;
            continue;
        }

        if target.starts_with("/status") {
            let document = status_document.to_string();
            let held = hold.gate(Some(HoldTarget::PollReply)).await;
            write_http_response(stream, 200, document.as_bytes()).await;
            if held {
                hold.written();
            }
        } else if target.starts_with("/override") {
            if override_supported {
                // The unit pauses (255, disabled) or resumes (3, charging) as asked.
                let asked = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
                let code = match asked["state"].as_str() {
                    Some("disabled") => Some(255),
                    Some("active") => Some(3),
                    _ => None,
                };
                if let Some(code) = code {
                    state.lock().expect("state lock").status["state"] = json!(code);
                }
                let held = hold.gate(Some(HoldTarget::CommandReply)).await;
                write_http_response(stream, 200, br#"{"msg":"Updated"}"#).await;
                if held {
                    hold.written();
                }
            } else {
                write_http_response(stream, 404, b"").await;
            }
        } else if target.starts_with("/rapi") {
            let ret = if rapi_ok { "$OK" } else { "$NK" };
            let document = json!({ "cmd": target, "ret": ret }).to_string();
            write_http_response(stream, 200, document.as_bytes()).await;
        } else {
            write_http_response(stream, 404, b"").await;
        }
    }
}

const CHARGER_PATH: &str = "/ev-sim/charger/1";

fn openevse_config(port: u16) -> EvConfig {
    EvConfig::openevse("127.0.0.1")
        .expect("loopback is a LAN host")
        .with_port(port)
        .with_name("ev-sim")
        .with_owned_prefix("/ev-sim")
        .with_amp_bounds(6, 32)
        .with_poll_interval(Duration::from_secs(60))
        .with_request_timeout(Duration::from_secs(5))
}

// --- Tests -------------------------------------------------------------------------------------

#[tokio::test]
async fn an_ocpp_charge_point_boots_reports_and_is_remote_controlled() {
    let port = free_port().await;
    let app = build_ev_adapter(ocpp_config(port)).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let (mut cp, head) = FakeChargePoint::connect(port, "CP-001").await;
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols"),
        "{head}"
    );
    assert!(head.contains("Sec-WebSocket-Accept: "));
    assert!(head.contains("Sec-WebSocket-Protocol: ocpp1.6"));

    // Boot.
    cp.send_call(
        "1",
        ocpp::BOOT_NOTIFICATION,
        json!({ "chargePointVendor": "VendorX", "chargePointModel": "SingleSocket" }),
    )
    .await;
    let boot = cp.expect_result("1").await;
    assert_eq!(boot["status"], json!("Accepted"));
    assert!(boot["currentTime"].as_str().expect("a time").ends_with('Z'));
    assert_eq!(boot["interval"], json!(300));

    // Status: the connector thing appears with its canonical state.
    cp.send_call(
        "2",
        ocpp::STATUS_NOTIFICATION,
        json!({ "connectorId": 1, "errorCode": "NoError", "status": "Preparing" }),
    )
    .await;
    assert_eq!(cp.expect_result("2").await, json!({}));

    let state = harness
        .next_fact_matching("/ev-sim/charger/1", schema_name("ev_charger@1"), WAIT)
        .await
        .expect("an ev_charger fact");
    assert_eq!(state.payload["state"], json!("preparing"));
    assert_eq!(state.payload["raw_status"], json!("Preparing"));

    // A transaction starts, so the switch surface reports charging enabled.
    cp.send_call(
        "3",
        ocpp::START_TRANSACTION,
        json!({ "connectorId": 1, "idTag": "ABC12345", "meterStart": 15_000, "timestamp": "2026-01-15T10:30:00Z" }),
    )
    .await;
    let start = cp.expect_result("3").await;
    let transaction_id = start["transactionId"].as_i64().expect("a transaction id");
    assert!(transaction_id > 0);
    assert_eq!(start["idTagInfo"]["status"], json!("Accepted"));

    let switch = harness
        .next_fact_matching("/ev-sim/charger/1", schemas::switch(), WAIT)
        .await
        .expect("a switch fact");
    assert_eq!(switch.payload, json!({ "on": true }));

    // Meter values publish power and energy.
    cp.send_call(
        "4",
        ocpp::METER_VALUES,
        json!({
            "connectorId": 1,
            "transactionId": transaction_id,
            "meterValue": [{
                "timestamp": "2026-01-15T10:40:00Z",
                "sampledValue": [
                    { "value": "16250", "measurand": ocpp::MEASURAND_ENERGY_REGISTER, "unit": "Wh" },
                    { "value": "7200", "measurand": ocpp::MEASURAND_POWER, "unit": "W" }
                ]
            }]
        }),
    )
    .await;
    assert_eq!(cp.expect_result("4").await, json!({}));

    let power = harness
        .next_fact_matching("/ev-sim/charger/1/power", schema_name("power@1"), WAIT)
        .await
        .expect("a power fact");
    assert_eq!(power.payload["watts"], json!(7200.0));
    assert_eq!(power.payload["role"], json!("ev_charger"));

    // The transaction start already published the meter reading it carried; the meter values then
    // publish the newer one.
    let at_start = harness
        .next_fact_matching("/ev-sim/charger/1/energy", schema_name("energy@1"), WAIT)
        .await
        .expect("an energy fact from the transaction start");
    assert_eq!(at_start.payload["kwh"], json!(15.0));

    let energy = harness
        .next_fact_matching("/ev-sim/charger/1/energy", schema_name("energy@1"), WAIT)
        .await
        .expect("an energy fact");
    assert_eq!(energy.payload["kwh"], json!(16.25));
    assert_eq!(energy.payload["cumulative"], json!(true));

    // A remote stop: the adapter sends a CALL, the charge point answers, the caller gets a
    // correlated Response.
    let (response, _) = tokio::join!(
        harness.request(
            "/ev-sim/charger/1",
            schemas::switch(),
            json!({ "on": false })
        ),
        async {
            let (id, payload) = cp.wait_for_call(ocpp::REMOTE_STOP_TRANSACTION).await;
            assert_eq!(payload["transactionId"], json!(transaction_id));
            cp.send_result(&id, json!({ "status": "Accepted" })).await;
        }
    );
    let response = response.expect("a correlated response");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(response.schema, schemas::switch());
    assert_eq!(response.payload, json!({ "on": false }));

    // A dynamic limit becomes a charging profile on the running transaction.
    let (response, _) = tokio::join!(
        harness.request(
            "/ev-sim/charger/1",
            schema_name("ev_charger@1"),
            json!({ "max_amps": 16 })
        ),
        async {
            let (id, payload) = cp.wait_for_call(ocpp::SET_CHARGING_PROFILE).await;
            assert_eq!(payload["connectorId"], json!(1));
            let profile = &payload["csChargingProfiles"];
            assert_eq!(profile["chargingProfilePurpose"], json!("TxProfile"));
            assert_eq!(profile["transactionId"], json!(transaction_id));
            assert_eq!(profile["chargingProfileKind"], json!("Relative"));
            assert_eq!(
                profile["chargingSchedule"]["chargingSchedulePeriod"][0]["limit"],
                json!(16.0)
            );
            cp.send_result(&id, json!({ "status": "Accepted" })).await;
        }
    );
    let response = response.expect("a correlated response");
    assert_eq!(response.schema, schema_name("ev_charger@1"));
    assert_eq!(response.payload["limit_amps"], json!(16.0));

    // The charge point stops the transaction, which ends the session energy.
    cp.send_call(
        "5",
        ocpp::STOP_TRANSACTION,
        json!({
            "transactionId": transaction_id,
            "meterStop": 18_500,
            "timestamp": "2026-01-15T12:00:00Z",
            "reason": "Remote"
        }),
    )
    .await;
    // No idTag was presented, so the confirmation carries no idTagInfo.
    assert_eq!(cp.expect_result("5").await, json!({}));

    let stopped = await_fact_where(
        &harness,
        "/ev-sim/charger/1",
        schema_name("ev_charger@1"),
        |payload| payload["transaction_active"] == json!(false),
    )
    .await;
    assert_eq!(stopped["session_kwh"], json!(3.5));
    assert_eq!(stopped["transaction_active"], json!(false));
    assert_eq!(stopped["limit_amps"], json!(16.0));
}

#[tokio::test]
async fn a_limit_outside_the_envelope_never_reaches_the_charge_point() {
    let port = free_port().await;
    let app = build_ev_adapter(ocpp_config(port)).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let (mut cp, _) = FakeChargePoint::connect(port, "CP-001").await;
    cp.send_call(
        "1",
        ocpp::STATUS_NOTIFICATION,
        json!({ "connectorId": 1, "errorCode": "NoError", "status": "Available" }),
    )
    .await;
    cp.expect_result("1").await;

    let response = harness
        .request(
            "/ev-sim/charger/1",
            schema_name("ev_charger@1"),
            json!({ "max_amps": 400 }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["ok"], json!(false));
    assert_eq!(response.payload["code"], json!("limit_out_of_range"));

    // Nothing was sent to the charge point beyond the one status answer.
    let sent: Vec<String> = cp
        .seen()
        .iter()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    assert!(
        !sent.iter().any(|text| text.contains("SetChargingProfile")),
        "a refused limit must never reach the wire: {sent:?}"
    );
}

#[tokio::test]
async fn a_command_without_a_session_is_refused() {
    let port = free_port().await;
    let app = build_ev_adapter(ocpp_config(port)).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    // No charge point ever connected, so the adapter has mounted nothing. The thing is registered
    // here so the Request can be routed; what is under test is the refusal, not the routing.
    register_connector_thing(&harness);

    let response = harness
        .request(
            "/ev-sim/charger/1",
            schemas::switch(),
            json!({ "on": true }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], json!("charger_offline"));
}

#[tokio::test]
async fn a_second_charge_point_is_refused_while_a_session_is_open() {
    let port = free_port().await;
    let app = build_ev_adapter(ocpp_config(port)).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let (_first, head) = FakeChargePoint::connect(port, "CP-001").await;
    assert!(head.starts_with("HTTP/1.1 101"));

    let mut second = connect_with_retry(port).await;
    let key = base64::encode(&[9u8; 16]);
    let request = format!(
        "GET /CP-001 HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    second
        .write_all(request.as_bytes())
        .await
        .expect("write the second handshake");
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 512];
    let head = loop {
        if let Some(end) = find_subslice(&buffer, b"\r\n\r\n") {
            break String::from_utf8_lossy(&buffer[..end]).to_string();
        }
        let read = second.read(&mut chunk).await.expect("read the refusal");
        if read == 0 {
            panic!("the adapter closed without answering");
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    assert!(
        head.starts_with("HTTP/1.1 503"),
        "a second session must be refused: {head}"
    );
}

#[tokio::test]
async fn an_unexpected_charge_point_identity_is_closed_after_the_handshake() {
    let port = free_port().await;
    let app = build_ev_adapter(ocpp_config(port)).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let (mut cp, head) = FakeChargePoint::connect(port, "OTHER").await;
    assert!(head.starts_with("HTTP/1.1 101"));

    let frame = tokio::time::timeout(WAIT, cp.next_frame())
        .await
        .expect("a close frame in time")
        .expect("a frame");
    assert_eq!(frame.opcode, ws::Opcode::Close);
    let (code, _) = ws::parse_close(&frame.payload).expect("a close payload");
    assert_eq!(code, 1008, "a policy violation closes the session");
}

#[tokio::test]
async fn an_openevse_unit_polls_mounts_and_switches() {
    let unit = FakeOpenEvse::spawn(true, false).await;
    let app = build_ev_adapter(openevse_config(unit.port)).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let state = harness
        .next_fact_matching("/ev-sim/charger/1", schema_name("ev_charger@1"), WAIT)
        .await
        .expect("an ev_charger fact from the first poll");
    assert_eq!(state.payload["state"], json!("charging"));
    assert_eq!(state.payload["current_amps"], json!(16.0));
    assert_eq!(state.payload["max_amps"], json!(32));
    assert_eq!(state.payload["session_kwh"], json!(25.034));

    let power = harness
        .next_fact_matching("/ev-sim/charger/1/power", schema_name("power@1"), WAIT)
        .await
        .expect("a power fact");
    assert_eq!(power.payload["watts"], json!(3686.0));

    let energy = harness
        .next_fact_matching("/ev-sim/charger/1/energy", schema_name("energy@1"), WAIT)
        .await
        .expect("an energy fact");
    assert_eq!(energy.payload["kwh"], json!(998.0));

    // Pause charging: one POST /override with the documented body.
    let response = harness
        .request(
            "/ev-sim/charger/1",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.payload, json!({ "on": false }));

    let requests = unit.requests();
    let override_request = requests
        .iter()
        .find(|(_, target, _, _)| target == "/override")
        .expect("an override request");
    assert_eq!(override_request.0, "POST");
    let body: Value = serde_json::from_slice(&override_request.3).expect("a JSON body");
    assert_eq!(body["state"], json!("disabled"));

    // A dynamic limit: one RAPI passthrough with the guard header the firmware requires.
    let response = harness
        .request(
            "/ev-sim/charger/1",
            schema_name("ev_charger@1"),
            json!({ "max_amps": 16 }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.payload["limit_amps"], json!(16.0));

    let requests = unit.requests();
    let rapi = requests
        .iter()
        .find(|(_, target, _, _)| target.starts_with("/rapi"))
        .expect("a RAPI request");
    assert_eq!(rapi.1, "/rapi?rapi=%24SC+16&json=1");
    assert!(rapi
        .2
        .iter()
        .any(|(name, value)| name == "X-Requested-With" && value == "OpenEVSE"));

    // A limit outside the envelope never reaches the unit.
    let before = unit.targets().len();
    let response = harness
        .request(
            "/ev-sim/charger/1",
            schema_name("ev_charger@1"),
            json!({ "max_amps": 200 }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], json!("limit_out_of_range"));
    assert_eq!(unit.targets().len(), before, "no request may be sent");
}

#[tokio::test]
async fn an_openevse_unit_without_override_falls_back_to_rapi() {
    let unit = FakeOpenEvse::spawn(false, false).await;
    let app = build_ev_adapter(openevse_config(unit.port)).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let response = harness
        .request(
            "/ev-sim/charger/1",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.payload, json!({ "on": false }));

    let targets = unit.targets();
    assert!(
        targets.iter().any(|target| target == "/override"),
        "the adapter must try the documented endpoint first: {targets:?}"
    );
    assert!(
        targets
            .iter()
            .any(|target| target == "/rapi?rapi=%24FD&json=1"),
        "and fall back to RAPI once: {targets:?}"
    );
}

#[tokio::test]
async fn an_openevse_credential_is_sent_as_basic_auth_and_never_in_the_clear() {
    let unit = FakeOpenEvse::spawn(true, true).await;
    let config = openevse_config(unit.port).with_credentials(OpenEvseCredentials {
        username: "admin".to_string(),
        password: "correct horse".to_string(),
    });
    let app = build_ev_adapter(config).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let state = harness
        .next_fact_matching("/ev-sim/charger/1", schema_name("ev_charger@1"), WAIT)
        .await
        .expect("an authenticated poll must produce a fact");
    assert_eq!(state.payload["state"], json!("charging"));

    let requests = unit.requests();
    assert!(!requests.is_empty());
    for (_, target, headers, body) in &requests {
        let authorization = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value.clone())
            .expect("a Basic credential");
        assert!(authorization.starts_with("Basic "));
        assert!(
            !authorization.contains("correct horse"),
            "the password must never travel in the clear"
        );
        assert!(
            !target.contains("correct horse")
                && !body.windows(6).any(|w| w == b"correct"[..].as_ref()),
            "the password must never appear in a target or body"
        );
    }
}

#[tokio::test]
async fn an_openevse_unit_that_requires_credentials_fails_closed_without_one() {
    let unit = FakeOpenEvse::spawn(true, true).await;
    let app = build_ev_adapter(openevse_config(unit.port)).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    // The poll was refused, so nothing was mounted; register the thing so the Request can be
    // routed and the refusal observed.
    register_connector_thing(&harness);

    let response = harness
        .request(
            "/ev-sim/charger/1",
            schemas::switch(),
            json!({ "on": true }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], json!("unauthorized"));
}

#[tokio::test]
async fn an_openevse_state_change_is_reflected_on_the_next_poll() {
    let unit = FakeOpenEvse::spawn(true, false).await;
    let config = openevse_config(unit.port).with_poll_interval(Duration::from_millis(50));
    let app = build_ev_adapter(config).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let first = harness
        .next_fact_matching("/ev-sim/charger/1", schema_name("ev_charger@1"), WAIT)
        .await
        .expect("the first poll");
    assert_eq!(first.payload["state"], json!("charging"));

    unit.set_state(254);

    let suspended = harness
        .next_fact_matching("/ev-sim/charger/1", schema_name("ev_charger@1"), WAIT)
        .await
        .expect("a fact after the state changed");
    assert_eq!(suspended.payload["state"], json!("suspended"));
    assert_eq!(suspended.payload["raw_status"], json!("sleeping"));
}

/// Every switch fact still queued for `path`, oldest first.
async fn queued_switch_facts(harness: &TestHarness, path: &str) -> Vec<Value> {
    let mut published = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(path, schemas::switch(), Duration::ZERO)
        .await
    {
        published.push(fact.payload["on"].clone());
    }
    published
}

/// A poll's status read goes out before a command, and its reply (still `on`) reaches the
/// integration only after the command was confirmed `off`. That reply describes the charger before
/// the command; publishing it would show the charger bouncing back on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_reply_requested_before_a_command_never_overwrites_its_confirmation() {
    let device = FakeOpenEvse::spawn(true, false).await;
    let app = build_ev_adapter(openevse_config(device.port).with_poll_interval(MIN_POLL_INTERVAL))
        .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    let start_up = harness
        .next_fact_matching(CHARGER_PATH, schemas::switch(), Duration::from_secs(5))
        .await
        .expect("the start-up switch fact");
    assert_eq!(start_up.payload["on"], json!(true));

    device.hold.arm(HoldTarget::PollReply);
    device.hold.reached(HoldStage::Holding).await;
    let response = harness
        .request(CHARGER_PATH, schemas::switch(), json!({ "on": false }))
        .await
        .expect("a correlated response");
    assert_eq!(response.payload["on"], json!(false));
    device.hold.release();
    device.hold.reached(HoldStage::Released).await;
    device.hold.handled().await;

    let published = queued_switch_facts(&harness, CHARGER_PATH).await;
    assert!(!published.is_empty(), "the confirmation was published");
    assert!(
        published.iter().all(|on| *on == json!(false)),
        "after the confirmed off the charger was published as {published:?}"
    );
    assert!(!device.charging_enabled());
}

/// Two switch commands race: the device answers the newer one (`on`) first and the older one
/// (`off`) last. The charger is on; publishing the older answer last would show it off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    let device = FakeOpenEvse::spawn(true, false).await;
    let app = build_ev_adapter(openevse_config(device.port)).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    harness
        .next_fact_matching(CHARGER_PATH, schemas::switch(), Duration::from_secs(5))
        .await
        .expect("the start-up switch fact");

    device.hold.arm(HoldTarget::CommandReply);
    let older = harness.request(CHARGER_PATH, schemas::switch(), json!({ "on": false }));
    let newer_then_release = async {
        device.hold.reached(HoldStage::Holding).await;
        let newer = harness
            .request(CHARGER_PATH, schemas::switch(), json!({ "on": true }))
            .await
            .expect("the newer command is answered");
        device.hold.release();
        newer
    };
    let (older, newer) = tokio::join!(older, newer_then_release);
    assert_eq!(newer.payload["on"], json!(true));
    older.expect("the older command is answered");

    // The charger was on before both commands, so nothing needs publishing, and `off` never may.
    let published = queued_switch_facts(&harness, CHARGER_PATH).await;
    assert!(
        published.iter().all(|on| *on == json!(true)),
        "the charger is on, yet the switch facts published were {published:?}"
    );
    assert!(device.charging_enabled());
}
