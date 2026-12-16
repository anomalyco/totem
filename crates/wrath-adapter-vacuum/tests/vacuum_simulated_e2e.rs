#![cfg(feature = "host")]

//! End-to-end proof that the pure Valetudo codec is run entirely by the host runtime.
//!
//! The codec in `src/codec.rs` never sees a credential, a socket or a clock. This file runs
//! that same codec against a simulated Valetudo robot that speaks the production wire shape
//! (`GET /api/v2/robot/state`, the two capability documents, the `POST` actions and the two
//! `PUT` commands), with a real core bus deciding who may actuate.
//!
//! What it proves, in order:
//!
//! 1. the configuration refuses a non-local origin and a public CIDR, and the manifest it
//!    builds declares strictly local egress, both schemas and an external-untrusted principal;
//! 2. the first poll projects the robot and its battery, the capability documents contribute the
//!    cleanable segment ids, every fact stays tainted by the external device, and an unchanged
//!    poll emits no duplicate;
//! 3. a bus request becomes exactly one HTTP request, is acknowledged on the non-retained
//!    `adapter.ack@1` rather than with the robot's own JSON, and a reply that *is* a state
//!    document is folded back onto the bus;
//! 4. a rejected command never reaches the robot;
//! 5. an inbound MQTT message updates the bus, and an MQTT command publishes without touching
//!    HTTP at all;
//! 6. a hostile state document yields only the two canonical things.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use wrath_adapter_sdk::wrath_core::{
    Adapter, EgressRule, Event, EventKind, PrincipalKind, SandboxCapability, SchemaName,
};
use wrath_adapter_sdk::{adapter_ack_name, adapter_error_name, TestHarness};

use wrath_adapter_vacuum::{
    battery, build_vacuum_adapter, vacuum, CommandTransport, InMemoryMqtt, VacuumAdapter,
    VacuumConfig, BATTERY_SCHEMA_TAG, VACUUM_SCHEMA_TAG,
};

/// How long a test waits for a fact before failing.
const WAIT: Duration = Duration::from_secs(10);

/// Largest request head the mock will buffer before dropping a connection.
const MAX_HEAD_BYTES: usize = 64 * 1024;

const STATE_PATH: &str = "/api/v2/robot/state";
const BASIC_CONTROL: &str = "/api/v2/robot/capabilities/BasicControlCapability";
const FAN_SPEED: &str = "/api/v2/robot/capabilities/FanSpeedControlCapability";
const MAP_SEGMENTATION: &str = "/api/v2/robot/capabilities/MapSegmentationCapability";
const LOCATE: &str = "/api/v2/robot/capabilities/LocateCapability";

// ---------------------------------------------------------------------------------------------
// A simulated Valetudo robot: one state document, the two capability documents and the
// capability endpoints a command travels to.
// ---------------------------------------------------------------------------------------------

/// One request the mock answered.
#[derive(Clone, Debug)]
struct Recorded {
    method: String,
    path: String,
    body: Value,
}

impl Recorded {
    fn is_command(&self) -> bool {
        self.method != "GET"
    }
}

#[derive(Clone)]
struct MockRobot {
    state: Arc<Mutex<Value>>,
    requests: Arc<Mutex<Vec<Recorded>>>,
    state_hits: Arc<AtomicUsize>,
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

impl MockRobot {
    fn new(state: Value) -> Self {
        Self {
            state: Arc::new(Mutex::new(state)),
            requests: Arc::new(Mutex::new(Vec::new())),
            state_hits: Arc::new(AtomicUsize::new(0)),
            hold: Arc::new(Hold::new()),
        }
    }

    fn state(&self) -> Value {
        self.state.lock().expect("state lock").clone()
    }

    fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().expect("requests lock").clone()
    }

    fn commands(&self) -> Vec<Recorded> {
        self.requests()
            .into_iter()
            .filter(Recorded::is_command)
            .collect()
    }

    fn state_hits(&self) -> usize {
        self.state_hits.load(Ordering::SeqCst)
    }

    /// Sets one attribute of the state document, adding it when it is not there yet.
    fn set_attribute(&self, class: &str, field: &str, value: Value) {
        let mut guard = self.state.lock().expect("state lock");
        let Some(root) = guard.as_object_mut() else {
            return;
        };
        let attributes = root
            .entry("attributes".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(entries) = attributes.as_array_mut() else {
            return;
        };
        for entry in entries.iter_mut() {
            let matches = entry
                .get("__class")
                .and_then(Value::as_str)
                .is_some_and(|seen| seen == class);
            if matches {
                if let Some(object) = entry.as_object_mut() {
                    object.insert(field.to_string(), value.clone());
                }
                return;
            }
        }
        entries.push(json!({ "__class": class, field: value }));
    }
}

fn presets_document() -> Value {
    json!({
        "type": "FanSpeedControlCapability",
        "properties": { "availablePresets": ["min", "low", "medium", "high", "max"] }
    })
}

fn segments_document() -> Value {
    json!({
        "type": "MapSegmentationCapability",
        "properties": {
            "segments": [
                { "id": "1", "name": "Kitchen" },
                { "id": "2", "name": "Hallway" }
            ]
        }
    })
}

/// The end of the request head, if it has arrived.
fn head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

/// Boots the mock robot on an ephemeral loopback port. Never a real host.
async fn spawn_robot(robot: MockRobot) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the mock robot binds an ephemeral loopback port");
    let addr = listener
        .local_addr()
        .expect("the mock robot has a local address");

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let robot = robot.clone();
            tokio::spawn(async move {
                serve_connection(stream, robot).await;
            });
        }
    });

    addr
}

/// Serves one connection: read the head, read the body, route, answer, close.
async fn serve_connection(mut stream: TcpStream, robot: MockRobot) {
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
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }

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
    let parsed_body: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };

    robot.requests.lock().expect("requests lock").push(Recorded {
        method: method.clone(),
        path: path.clone(),
        body: parsed_body.clone(),
    });

    let (status, payload) = route(&robot, &method, &path, &parsed_body);
    let reason = if status == 200 { "OK" } else { "Not Found" };
    let response = match payload {
        Some(payload) => {
            let body = payload.to_string();
            format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        }
        None => format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    };
    let kind = match method.as_str() {
        "GET" if path == STATE_PATH => Some(HoldTarget::PollReply),
        "PUT" if path == format!("{FAN_SPEED}/preset") => Some(HoldTarget::CommandReply),
        _ => None,
    };
    let held = robot.hold.gate(kind).await;
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
    if held {
        robot.hold.written();
    }
}

/// Routes one request the way a Valetudo robot answers it.
fn route(robot: &MockRobot, method: &str, path: &str, body: &Value) -> (u16, Option<Value>) {
    match (method, path) {
        ("GET", STATE_PATH) => {
            robot.state_hits.fetch_add(1, Ordering::SeqCst);
            (200, Some(robot.state()))
        }
        ("GET", FAN_SPEED) => (200, Some(presets_document())),
        ("GET", MAP_SEGMENTATION) => (200, Some(segments_document())),
        ("POST", other) if other == format!("{BASIC_CONTROL}/start") => {
            robot.set_attribute("StatusStateAttribute", "value", json!("cleaning"));
            (200, None)
        }
        ("POST", other) if other == format!("{BASIC_CONTROL}/pause") => {
            robot.set_attribute("StatusStateAttribute", "value", json!("paused"));
            (200, None)
        }
        ("POST", other) if other == format!("{BASIC_CONTROL}/stop") => {
            robot.set_attribute("StatusStateAttribute", "value", json!("docked"));
            (200, None)
        }
        ("POST", other) if other == format!("{BASIC_CONTROL}/home") => {
            robot.set_attribute("StatusStateAttribute", "value", json!("returning"));
            (200, None)
        }
        ("POST", other) if other == format!("{LOCATE}/locate") => (200, None),
        ("PUT", other) if other == format!("{FAN_SPEED}/preset") => {
            let preset = body.get("name").cloned().unwrap_or(Value::Null);
            robot.set_attribute("FanSpeedStateAttribute", "value", preset);
            // Valetudo answers a preset change with the resulting state, which is what lets the
            // bus learn the new value without waiting for the next poll.
            (200, Some(robot.state()))
        }
        ("PUT", other) if other == format!("{MAP_SEGMENTATION}/clean") => {
            robot.set_attribute("StatusStateAttribute", "value", json!("cleaning"));
            (200, None)
        }
        _ => (404, Some(json!({ "error": "not found" }))),
    }
}

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

struct Fixture {
    harness: TestHarness,
    robot: MockRobot,
}

fn schema(tag: &str) -> SchemaName {
    SchemaName::parse(tag).expect("static schema tag is valid")
}

fn fixture_state() -> Value {
    json!({
        "meta": { "version": "2024.01.0", "identifier": "roborock-s5", "name": "Hallway Robot" },
        "attributes": [
            { "__class": "StatusStateAttribute", "value": "docked", "flag": "none" },
            { "__class": "BatteryStateAttribute", "level": 87, "flag": "charging" },
            { "__class": "FanSpeedStateAttribute", "value": "medium" }
        ]
    })
}

/// A state document built to escape the adapter's owned prefix or poison a retained payload.
fn hostile_state() -> Value {
    json!({
        "meta": { "name": "Kitchen Robot", "identifier": "../../etc/passwd" },
        "attributes": [
            { "__class": "StatusStateAttribute", "value": "docked", "flag": "none" },
            { "__class": "BatteryStateAttribute", "level": 50, "flag": "charging" },
            { "__class": "FanSpeedStateAttribute", "value": "../../etc/passwd" },
            { "__class": "ErrorStateAttribute", "error": { "message": "../../etc/passwd" } },
            { "__class": "StatusStateAttribute", "value": "dancing" },
            { "__class": "UnknownAttribute", "value": "Kitchen" },
            { "__class": "BatteryStateAttribute", "level": 1e30 },
            "not-an-object",
            42,
            null
        ],
        "map": { "segments": [ { "id": "../../etc/passwd", "name": "Kitchen" } ] }
    })
}

async fn boot(
    state: Value,
    mqtt: Option<InMemoryMqtt>,
    transport: CommandTransport,
) -> Fixture {
    let robot = MockRobot::new(state);
    let addr = spawn_robot(robot.clone()).await;
    let base_url = format!("http://{addr}");

    let harness = TestHarness::new();

    let mut config = VacuumConfig::new(base_url)
        .expect("a loopback origin is accepted")
        .with_egress_cidrs(["127.0.0.1/32"])
        .with_poll_interval(Duration::from_secs(30))
        .with_request_timeout(Duration::from_secs(5))
        .with_connect_timeout(Duration::from_secs(5))
        .with_command_transport(transport);
    if mqtt.is_some() {
        config = config.with_mqtt_robot_id("robot-1");
    }

    let app = match mqtt.clone() {
        Some(bridge) => VacuumAdapter::with_mqtt(config, Arc::new(bridge))
            .expect("the adapter builds")
            .into_app(),
        None => VacuumAdapter::new(config)
            .expect("the adapter builds")
            .into_app(),
    };

    harness
        .mount_app(Arc::new(app))
        .await
        .expect("the adapter mounts and becomes ready");

    Fixture { harness, robot }
}

async fn fact(harness: &TestHarness, path: &str, tag: SchemaName) -> Event {
    harness
        .next_fact_matching(path, tag, WAIT)
        .await
        .unwrap_or_else(|err| panic!("no fact for {path}: {err}"))
}

/// Injects one MQTT message until the bus reports it.
///
/// A message injected before the loop has selected on the bridge would be lost, and an
/// unchanged payload is suppressed by the change-only diff, so the injection is repeated until
/// the fact lands.
async fn wait_for_injected_fact(
    harness: &TestHarness,
    bridge: &InMemoryMqtt,
    topic: &str,
    payload: &str,
    path: &str,
    tag: SchemaName,
) -> Event {
    for _ in 0..40 {
        assert!(bridge.inject(topic, payload.as_bytes().to_vec()));
        if let Ok(event) = harness
            .next_fact_matching(path, tag.clone(), Duration::from_millis(500))
            .await
        {
            return event;
        }
    }
    panic!("no fact for {path} after repeated injections");
}

// ---------------------------------------------------------------------------------------------
// 1. Configuration and manifest
// ---------------------------------------------------------------------------------------------

#[test]
fn configuration_refuses_unsafe_setups_and_the_manifest_declares_local_egress() {
    assert!(
        VacuumConfig::new("ftp://192.168.0.10").is_err(),
        "a non-http origin must be refused"
    );
    assert!(
        VacuumConfig::new("http://user:secret@192.168.0.10").is_err(),
        "an origin with credentials must be refused"
    );
    assert!(
        VacuumConfig::new("http://192.168.0.10")
            .expect("a private origin is accepted")
            .with_egress_cidrs(["192.0.2.0/24"])
            .validate()
            .is_err(),
        "a public egress CIDR must be refused"
    );

    let config = VacuumConfig::new("http://127.0.0.1:9")
        .expect("a loopback origin is accepted")
        .with_egress_cidrs(["127.0.0.1/32"]);
    let app = build_vacuum_adapter(config).expect("the adapter builds without I/O");
    let manifest = app.manifest();

    assert_eq!(manifest.principal.as_str(), "/adapters/vacuum");
    assert_eq!(manifest.owned_prefix.as_str(), "/vacuum");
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

    for tag in [VACUUM_SCHEMA_TAG, BATTERY_SCHEMA_TAG] {
        assert!(
            manifest
                .schemas_emitted
                .iter()
                .any(|name| name.as_str() == tag),
            "the manifest must emit {tag}"
        );
    }
    let accepted: Vec<&str> = manifest
        .schemas_accepted
        .iter()
        .map(|name| name.as_str())
        .collect();
    assert_eq!(
        accepted,
        vec![VACUUM_SCHEMA_TAG],
        "only the robot accepts commands"
    );
}

// ---------------------------------------------------------------------------------------------
// 2. The first poll projects the robot and its battery
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_first_poll_projects_the_robot_and_its_battery() {
    let fixture = boot(fixture_state(), None, CommandTransport::Rest).await;
    let harness = &fixture.harness;

    assert!(
        fixture.robot.state_hits() >= 1,
        "the adapter polled the robot before becoming ready"
    );

    let robot = fact(harness, "/vacuum/robot", vacuum()).await;
    assert_eq!(robot.payload["state"], json!("docked"));
    assert_eq!(robot.payload["fan_speed"], json!("medium"));
    assert_eq!(
        robot.payload["segments"],
        json!(["1", "2"]),
        "the segmentation capability contributed the cleanable ids"
    );
    assert_eq!(robot.payload["error_code"], json!("none"));
    assert!(
        robot.provenance().tainted_by_external,
        "device-derived facts must stay tainted"
    );

    let battery_fact = fact(harness, "/vacuum/robot/battery", battery()).await;
    assert_eq!(battery_fact.payload["level"], json!(87));
    assert_eq!(battery_fact.payload["low"], json!(false));
    assert_eq!(battery_fact.payload["charging"], json!(true));
    assert!(battery_fact.provenance().tainted_by_external);

    // An unchanged second poll emits no duplicate.
    harness.drain_events();
    assert!(
        harness
            .next_fact_matching("/vacuum/robot", vacuum(), Duration::from_millis(300))
            .await
            .is_err(),
        "an unchanged robot must not emit a duplicate vacuum@1 fact"
    );
}

// ---------------------------------------------------------------------------------------------
// 3. A command reaches the robot exactly once and is acknowledged without device JSON
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_command_reaches_the_robot_and_is_acknowledged_without_device_json() {
    // Polled often, so the poll that teaches the bus below comes after the command. With the
    // default interval only a poll overlapping the command could, and such a poll's answer is
    // not published because it may describe the robot before the command.
    let fixture = boot_polled(Duration::from_millis(100)).await;
    let harness = &fixture.harness;
    let robot = &fixture.robot;
    harness.drain_events();

    let response = harness
        .request("/vacuum/robot", vacuum(), json!({ "action": "start" }))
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
        "the robot's reply body is never echoed back onto the bus"
    );
    assert!(
        response.provenance().tainted_by_external,
        "an external command response must preserve external taint"
    );

    let commands = robot.commands();
    assert_eq!(commands.len(), 1, "exactly one request per accepted command");
    assert_eq!(commands[0].method, "POST");
    assert_eq!(commands[0].path, format!("{BASIC_CONTROL}/start"));
    assert_eq!(
        commands[0].body,
        Value::Null,
        "an action carries no body"
    );

    // The robot moved; the next poll teaches the bus. A command reply that is empty teaches the
    // codec nothing, which is exactly what the change-only diff proves here.
    robot.set_attribute("StatusStateAttribute", "value", json!("cleaning"));
    let updated = fact(harness, "/vacuum/robot", vacuum()).await;
    assert_eq!(updated.payload["state"], json!("cleaning"));
}

#[tokio::test]
async fn a_fan_speed_command_is_a_put_whose_state_reply_is_folded_back() {
    let fixture = boot(fixture_state(), None, CommandTransport::Rest).await;
    let harness = &fixture.harness;
    let robot = &fixture.robot;

    fact(harness, "/vacuum/robot", vacuum()).await;
    harness.drain_events();

    let response = harness
        .request(
            "/vacuum/robot",
            vacuum(),
            json!({ "action": "set_fan_speed", "fan_speed": "MAX" }),
        )
        .await
        .expect("a command response");
    assert_eq!(response.schema, adapter_ack_name());

    let commands = robot.commands();
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].method, "PUT");
    assert_eq!(commands[0].path, format!("{FAN_SPEED}/preset"));
    assert_eq!(
        commands[0].body,
        json!({ "name": "max" }),
        "the preset name is validated and lowercased before it is sent"
    );

    // The reply was a state document, so the bus learns the new value without waiting for a poll.
    let updated = fact(harness, "/vacuum/robot", vacuum()).await;
    assert_eq!(updated.payload["fan_speed"], json!("max"));
}

#[tokio::test]
async fn a_segment_clean_command_names_only_segments_the_robot_reported() {
    let fixture = boot(fixture_state(), None, CommandTransport::Rest).await;
    let harness = &fixture.harness;
    let robot = &fixture.robot;

    fact(harness, "/vacuum/robot", vacuum()).await;
    harness.drain_events();

    let response = harness
        .request(
            "/vacuum/robot",
            vacuum(),
            json!({ "action": "clean_segments", "segment_ids": ["2", "1", "2"] }),
        )
        .await
        .expect("a command response");
    assert_eq!(response.schema, adapter_ack_name());

    let commands = robot.commands();
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].method, "PUT");
    assert_eq!(commands[0].path, format!("{MAP_SEGMENTATION}/clean"));
    assert_eq!(
        commands[0].body,
        json!({ "segment_ids": ["2", "1"], "repeat_count": 1 })
    );

    // A segment the robot never reported is refused, and nothing reaches it.
    let refused = harness
        .request(
            "/vacuum/robot",
            vacuum(),
            json!({ "action": "clean_segments", "segment_ids": ["9"] }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(refused.schema, adapter_error_name());
    assert_eq!(refused.payload["ok"], json!(false));
    assert_eq!(refused.payload["code"], json!("unsupported_command"));
    assert_eq!(
        robot.commands().len(),
        1,
        "a refused command must never reach the robot"
    );
}

// ---------------------------------------------------------------------------------------------
// 4. A rejected command never reaches the robot
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_rejected_command_never_reaches_the_robot() {
    let fixture = boot(fixture_state(), None, CommandTransport::Rest).await;
    let harness = &fixture.harness;
    let robot = &fixture.robot;

    fact(harness, "/vacuum/robot", vacuum()).await;
    harness.drain_events();

    // A field the action does not accept.
    let foreign_field = harness
        .request(
            "/vacuum/robot",
            vacuum(),
            json!({ "action": "start", "fan_speed": "max" }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(foreign_field.schema, adapter_error_name());

    // An action the codec does not model.
    let unknown_action = harness
        .request("/vacuum/robot", vacuum(), json!({ "action": "fly" }))
        .await
        .expect("a correlated error response");
    assert_eq!(unknown_action.schema, adapter_error_name());

    // A preset the robot does not offer: the capability sync read its preset list.
    let unknown_preset = harness
        .request(
            "/vacuum/robot",
            vacuum(),
            json!({ "action": "set_fan_speed", "fan_speed": "turbo" }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(unknown_preset.schema, adapter_error_name());
    assert_eq!(unknown_preset.payload["code"], json!("unsupported_command"));

    // A path that was never mounted.
    let unmounted = harness
        .request(
            "/vacuum/robot/segments",
            vacuum(),
            json!({ "action": "start" }),
        )
        .await;
    assert!(
        unmounted.is_err(),
        "a path that is not mounted must never reach a handler"
    );

    assert!(
        robot.commands().is_empty(),
        "a rejected command must never reach the robot"
    );
}

// ---------------------------------------------------------------------------------------------
// 5. MQTT
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_inbound_mqtt_message_updates_the_bus() {
    let bridge = InMemoryMqtt::new();
    let fixture = boot(fixture_state(), Some(bridge.clone()), CommandTransport::Rest).await;
    let harness = &fixture.harness;

    fact(harness, "/vacuum/robot", vacuum()).await;
    harness.drain_events();

    let status = wait_for_injected_fact(
        harness,
        &bridge,
        "valetudo/robot-1/StatusStateAttribute/status",
        r#"{"value":"cleaning","flag":"none"}"#,
        "/vacuum/robot",
        vacuum(),
    )
    .await;
    assert_eq!(status.payload["state"], json!("cleaning"));
    assert!(status.provenance().tainted_by_external);

    let battery_fact = wait_for_injected_fact(
        harness,
        &bridge,
        "valetudo/robot-1/BatteryStateAttribute/level",
        r#"{"level":12}"#,
        "/vacuum/robot/battery",
        battery(),
    )
    .await;
    assert_eq!(battery_fact.payload["level"], json!(12));
    assert_eq!(battery_fact.payload["low"], json!(true));
}

#[tokio::test]
async fn an_mqtt_command_publishes_and_never_touches_http() {
    let bridge = InMemoryMqtt::new();
    let fixture = boot(fixture_state(), Some(bridge.clone()), CommandTransport::Mqtt).await;
    let harness = &fixture.harness;
    let robot = &fixture.robot;

    fact(harness, "/vacuum/robot", vacuum()).await;
    harness.drain_events();

    let response = harness
        .request("/vacuum/robot", vacuum(), json!({ "action": "start" }))
        .await
        .expect("a command response");
    assert_eq!(response.schema, adapter_ack_name());

    let published = bridge.published();
    assert_eq!(published.len(), 1, "exactly one publish per command");
    assert_eq!(
        published[0].topic,
        "valetudo/robot-1/BasicControlCapability/start/set"
    );
    assert!(published[0].payload.is_empty());
    assert_eq!(published[0].qos, 1);
    assert!(!published[0].retain, "a command is never retained");

    assert!(
        robot.commands().is_empty(),
        "an MQTT command must not also be sent over HTTP"
    );
}

// ---------------------------------------------------------------------------------------------
// 6. A hostile document
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_hostile_state_document_yields_only_the_two_canonical_things() {
    let fixture = boot(hostile_state(), None, CommandTransport::Rest).await;
    let harness = &fixture.harness;

    let robot = fact(harness, "/vacuum/robot", vacuum()).await;
    assert_eq!(robot.payload["state"], json!("docked"));
    assert_eq!(
        robot.payload["fan_speed"],
        Value::Null,
        "a preset name that is not a short token is dropped rather than published"
    );
    assert_eq!(
        robot.payload["segments"],
        json!(["1", "2"]),
        "the state document's own map is ignored entirely; only the segmentation capability \
         contributes ids"
    );
    assert_eq!(
        robot.payload["error_code"],
        json!("none"),
        "an error that does not belong to an error status is not published"
    );

    let battery_fact = fact(harness, "/vacuum/robot/battery", battery()).await;
    assert_eq!(battery_fact.payload["level"], json!(50));

    for hostile in [
        "/vacuum/robot/segments",
        "/vacuum/robot/battery/level",
        "/vacuum/kitchen-robot",
        "/vacuum/passwd",
        "/vacuum/robot/map",
    ] {
        for tag in [vacuum(), battery(), schema("adapter.ack@1")] {
            assert!(
                harness
                    .next_fact_matching(hostile, tag.clone(), Duration::from_millis(150))
                    .await
                    .is_err(),
                "{hostile} must never become a thing"
            );
        }
    }

    let rendered = serde_json::to_string(&robot.payload).expect("payload serializes");
    for needle in ["Kitchen", "passwd", "dancing"] {
        assert!(
            !rendered.contains(needle),
            "a device string must never reach a retained payload: {needle}"
        );
    }
}

const ROBOT_PATH: &str = "/vacuum/robot";

/// Boots against a robot polled every `poll_interval` and waits for its start-up state.
async fn boot_polled(poll_interval: Duration) -> Fixture {
    let robot = MockRobot::new(fixture_state());
    let addr = spawn_robot(robot.clone()).await;
    let harness = TestHarness::new();
    let config = VacuumConfig::new(format!("http://{addr}"))
        .expect("a loopback origin is accepted")
        .with_egress_cidrs(["127.0.0.1/32"])
        .with_poll_interval(poll_interval)
        .with_request_timeout(Duration::from_secs(5))
        .with_connect_timeout(Duration::from_secs(5))
        .with_command_transport(CommandTransport::Rest);
    let app = VacuumAdapter::new(config)
        .expect("the adapter builds")
        .into_app();
    harness
        .mount_app(Arc::new(app))
        .await
        .expect("the adapter mounts and becomes ready");
    fact(&harness, ROBOT_PATH, vacuum()).await;
    Fixture { harness, robot }
}

/// Every fan speed still queued for the robot, oldest first.
async fn queued_fan_speeds(harness: &TestHarness) -> Vec<Value> {
    let mut published = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(ROBOT_PATH, vacuum(), Duration::ZERO)
        .await
    {
        published.push(fact.payload["fan_speed"].clone());
    }
    published
}

fn set_fan_speed(preset: &str) -> Value {
    json!({ "action": "set_fan_speed", "fan_speed": preset })
}

/// A poll read goes out before a fan speed command, and its reply (the old speed) reaches the
/// integration only after the command's reply said `max`. That reply describes the robot before
/// the command; publishing it would show the speed jumping back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_reply_requested_before_a_command_never_overwrites_its_confirmation() {
    let fixture = boot_polled(Duration::from_millis(100)).await;
    let (harness, robot) = (&fixture.harness, &fixture.robot);

    robot.hold.arm(HoldTarget::PollReply);
    robot.hold.reached(HoldStage::Holding).await;
    harness.drain_events();
    harness
        .request(ROBOT_PATH, vacuum(), set_fan_speed("max"))
        .await
        .expect("a command response");
    robot.hold.release();
    robot.hold.reached(HoldStage::Released).await;
    robot.hold.handled().await;

    let published = queued_fan_speeds(harness).await;
    assert!(!published.is_empty(), "the confirmation was published");
    assert!(
        published.iter().all(|speed| *speed == json!("max")),
        "after the confirmed max the fan speed was published as {published:?}"
    );
}

/// Two fan speed commands race: the robot answers the newer one (`max`) first and the older one
/// (`min`) last. The robot runs at `max`; publishing the older answer last would show `min`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    let fixture = boot_polled(Duration::from_secs(600)).await;
    let (harness, robot) = (&fixture.harness, &fixture.robot);

    robot.hold.arm(HoldTarget::CommandReply);
    let older = harness.request(ROBOT_PATH, vacuum(), set_fan_speed("min"));
    let newer_then_release = async {
        robot.hold.reached(HoldStage::Holding).await;
        let newer = harness
            .request(ROBOT_PATH, vacuum(), set_fan_speed("max"))
            .await
            .expect("the newer command is answered");
        robot.hold.release();
        newer
    };
    let (older, _newer) = tokio::join!(older, newer_then_release);
    older.expect("the older command is answered");

    let published = queued_fan_speeds(harness).await;
    assert_eq!(
        published.last(),
        Some(&json!("max")),
        "the robot runs at max, yet the fan speeds published were {published:?}"
    );
}

/// Every battery level still queued for the robot, oldest first.
async fn queued_battery_levels(harness: &TestHarness) -> Vec<Value> {
    let mut levels = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching("/vacuum/robot/battery", battery(), Duration::ZERO)
        .await
    {
        levels.push(fact.payload["level"].clone());
    }
    levels
}

/// A fan speed command goes out while the battery is at 87, and its reply (a state document
/// saying 87) is held. Meanwhile the battery drops to 40 and a poll publishes it. The held reply
/// then arrives: it is older than the poll, and folding it in would put the battery back at 87.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_reply_older_than_a_poll_never_undoes_what_the_poll_taught() {
    let fixture = boot_polled(Duration::from_secs(2)).await;
    let (harness, robot) = (&fixture.harness, &fixture.robot);
    let start_up = fact(harness, "/vacuum/robot/battery", battery()).await;
    assert_eq!(start_up.payload["level"], json!(87));

    robot.hold.arm(HoldTarget::CommandReply);
    let held = harness.request(ROBOT_PATH, vacuum(), set_fan_speed("max"));
    let drain_then_release = async {
        robot.hold.reached(HoldStage::Holding).await;
        robot.set_attribute("BatteryStateAttribute", "level", json!(40));
        let polled = harness
            .next_fact_matching("/vacuum/robot/battery", battery(), Duration::from_secs(10))
            .await
            .expect("a poll publishes the lower battery");
        assert_eq!(polled.payload["level"], json!(40));
        robot.hold.release();
    };
    let (held, ()) = tokio::join!(held, drain_then_release);
    held.expect("the held command is answered");

    let levels = queued_battery_levels(harness).await;
    assert!(
        levels.iter().all(|level| *level == json!(40)),
        "the battery is at 40, yet after the poll it was published as {levels:?}"
    );
}

/// A poll starts while a fan speed command is in flight and observes the pre-command speed
/// (`medium`) alongside a newer battery reading (`40`) before the command's reply (`max`,
/// battery `87`) arrives. The command's reply must still publish `max` for the commanded robot
/// without overwriting the newer battery level.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_overlapping_poll_with_pre_command_speed_never_drops_the_command_reply() {
    let fixture = boot_polled(Duration::from_secs(2)).await;
    let (harness, robot) = (&fixture.harness, &fixture.robot);
    let start_up = fact(harness, "/vacuum/robot/battery", battery()).await;
    assert_eq!(start_up.payload["level"], json!(87));
    harness.drain_events();

    robot.hold.arm(HoldTarget::CommandReply);
    let held = harness.request(ROBOT_PATH, vacuum(), set_fan_speed("max"));
    let poll_then_release = async {
        robot.hold.reached(HoldStage::Holding).await;
        // Simulate an overlapping poll that read the robot before the command changed fan speed,
        // while the battery also dropped to 40.
        robot.set_attribute("FanSpeedStateAttribute", "value", json!("medium"));
        robot.set_attribute("BatteryStateAttribute", "level", json!(40));
        let polled = harness
            .next_fact_matching("/vacuum/robot/battery", battery(), Duration::from_secs(10))
            .await
            .expect("the overlapping poll completes and publishes the lower battery");
        assert_eq!(polled.payload["level"], json!(40));
        // Restore the robot's post-command fan speed before releasing so any subsequent poll
        // reflects the confirmed state.
        robot.set_attribute("FanSpeedStateAttribute", "value", json!("max"));
        robot.hold.release();
    };
    let (held, ()) = tokio::join!(held, poll_then_release);
    held.expect("the held command is answered");

    let updated = fact(harness, ROBOT_PATH, vacuum()).await;
    assert_eq!(
        updated.payload["fan_speed"],
        json!("max"),
        "an overlapping poll must not cause the command's confirmed fan speed to be dropped"
    );
    let levels = queued_battery_levels(harness).await;
    assert!(
        levels.iter().all(|level| *level == json!(40)),
        "the battery is at 40, yet after the command reply it was published as {levels:?}"
    );
}
