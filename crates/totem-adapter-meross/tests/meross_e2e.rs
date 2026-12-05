//! Simulated end-to-end tests for `totem-adapter-meross`.
//!
//! Each test boots the real adapter on `totem-adapter-sdk`'s [`TestHarness`] against an
//! in-process device that speaks the Meross LAN protocol: plain HTTP `POST /config`, a JSON
//! envelope, and `sign = md5(messageId + key + timestamp)`. The fake verifies the signature on
//! every request, so a codec that signed incorrectly could not reach a command at all.
//!
//! The tests assert the whole path: discovery of the device's surfaces, the Totem Things that get
//! mounted, the Facts that get emitted, the wire documents a Totem Request produces, and the
//! correlated Response a caller receives. The garage test additionally asserts that a command is
//! answered only after the simulated reed switch reports the requested end state.
//!
//! Nothing here reaches the network beyond loopback.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_adapter_meross::md5;
use totem_adapter_meross::{
    build_meross_adapter_with_vault, MerossConfig, MerossFamily, MIN_POLL_INTERVAL,
};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::{
    Adapter, BusAction, EventKind, PrincipalId, SchemaName, SchemaPattern,
};
use totem_adapter_sdk::TestHarness;
use totem_adapter_vault::{SecretEntry, SecretKind, SecretValue, VaultStore};

const DEVICE_KEY: &str = "0123456789abcdef";
const DEVICE_UUID: &str = "00112233445566778899aabbccddeeff";

const SWITCH_PATH: &str = "/meross-sim/switch/0";

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("valid test schema")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FakeKind {
    Plug,
    Garage,
}

struct FakeState {
    kind: FakeKind,
    on: bool,
    garage_open: Vec<bool>,
    garage_target: Option<Vec<bool>>,
    garage_moves_left: u8,
    requests: Vec<Value>,
}

#[derive(Clone)]
struct FakeMeross {
    port: u16,
    state: Arc<std::sync::Mutex<FakeState>>,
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

impl FakeMeross {
    async fn spawn(kind: FakeKind) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake device");
        let port = listener.local_addr().expect("local address").port();
        let channels = 1;
        let state = Arc::new(std::sync::Mutex::new(FakeState {
            kind,
            on: true,
            garage_open: vec![false; channels],
            garage_target: None,
            garage_moves_left: 0,
            requests: Vec::new(),
        }));
        let hold = Arc::new(Hold::new());
        let shared = Arc::clone(&state);
        let task_hold = Arc::clone(&hold);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&shared);
                let hold = Arc::clone(&task_hold);
                tokio::spawn(async move {
                    if let Some((_head, body)) = read_request(&mut stream).await {
                        let reply = handle_request(&state, &body);
                        let document: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        let header = &document["header"];
                        let kind = match (header["namespace"].as_str(), header["method"].as_str()) {
                            (
                                Some("Appliance.System.All" | "Appliance.Control.ToggleX"),
                                Some("GET"),
                            ) => Some(HoldTarget::PollReply),
                            (Some("Appliance.Control.ToggleX"), Some("SET")) => {
                                Some(HoldTarget::CommandReply)
                            }
                            _ => None,
                        };
                        let held = hold.gate(kind).await;
                        write_response(&mut stream, &reply).await;
                        if held {
                            hold.written();
                        }
                    }
                });
            }
        });
        Self { port, state, hold }
    }

    fn relay_on(&self) -> bool {
        self.state.lock().expect("state lock").on
    }

    fn garage_open(&self) -> bool {
        self.state.lock().expect("state lock").garage_open[0]
    }

    fn requests(&self) -> Vec<Value> {
        self.state.lock().expect("state lock").requests.clone()
    }
}

async fn read_request(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(header_end) = find_header_end(&buffer) {
            let head = std::str::from_utf8(&buffer[..header_end]).ok()?.to_string();
            let length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buffer.len() < header_end + 4 + length {
                let read = stream.read(&mut chunk).await.ok()?;
                if read == 0 {
                    return None;
                }
                buffer.extend_from_slice(&chunk[..read]);
            }
            let body = buffer[header_end + 4..header_end + 4 + length].to_vec();
            return Some((head, body));
        }
    }
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n")
}

async fn write_response(stream: &mut TcpStream, document: &Value) {
    let body = serde_json::to_vec(document).expect("serialize the reply");
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.shutdown().await;
}

fn envelope(
    namespace: &str,
    method: &str,
    message_id: &str,
    timestamp: i64,
    payload: Value,
) -> Value {
    json!({
        "header": {
            "messageId": message_id,
            "namespace": namespace,
            "method": method,
            "payloadVersion": 1,
            "from": "/appliance/device/publish",
            "timestamp": timestamp,
            "sign": md5::meross_sign(message_id, DEVICE_KEY, timestamp)
        },
        "payload": payload
    })
}

fn error_envelope(namespace: &str, message_id: &str, timestamp: i64, detail: &str) -> Value {
    json!({
        "header": {
            "messageId": message_id,
            "namespace": namespace,
            "method": "ERROR",
            "payloadVersion": 1,
            "timestamp": timestamp,
            "sign": md5::meross_sign(message_id, DEVICE_KEY, timestamp)
        },
        "payload": { "error": { "code": -1, "detail": detail } }
    })
}

fn handle_request(state: &Arc<std::sync::Mutex<FakeState>>, body: &[u8]) -> Value {
    let document: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let header = &document["header"];
    let namespace = header["namespace"].as_str().unwrap_or_default().to_string();
    let method = header["method"].as_str().unwrap_or_default().to_string();
    let message_id = header["messageId"].as_str().unwrap_or_default().to_string();
    let timestamp = header["timestamp"].as_i64().unwrap_or_default();
    let sign = header["sign"].as_str().unwrap_or_default();
    let expected = md5::meross_sign(&message_id, DEVICE_KEY, timestamp);

    if sign != expected {
        return error_envelope(&namespace, &message_id, timestamp, "invalid sign");
    }

    let mut guard = state.lock().expect("state lock");
    guard.requests.push(document.clone());

    match (namespace.as_str(), method.as_str()) {
        ("Appliance.System.All", "GET") => match guard.kind {
            FakeKind::Plug => envelope(
                &namespace,
                "GETACK",
                &message_id,
                timestamp,
                json!({
                    "all": {
                        "system": {
                            "hardware": {
                                "type": "mss310",
                                "uuid": DEVICE_UUID,
                                "macAddress": "34:29:8f:00:00:01"
                            },
                            "firmware": { "version": "1.1.13" },
                            "online": { "status": 1 }
                        },
                        "digest": {
                            "togglex": [{ "channel": 0, "onoff": i64::from(guard.on), "lmTime": 0 }],
                            "electricity": {
                                "channel": 0,
                                "current": 52,
                                "voltage": 2350,
                                "power": 12345
                            }
                        }
                    }
                }),
            ),
            FakeKind::Garage => {
                let garage: Vec<Value> = guard
                    .garage_open
                    .iter()
                    .enumerate()
                    .map(|(channel, open)| {
                        json!({
                            "channel": channel,
                            "open": i64::from(*open),
                            "doorEnable": 1
                        })
                    })
                    .collect();
                envelope(
                    &namespace,
                    "GETACK",
                    &message_id,
                    timestamp,
                    json!({
                        "all": {
                            "system": {
                                "hardware": {
                                    "type": "msg100",
                                    "uuid": DEVICE_UUID,
                                    "macAddress": "34:29:8f:00:00:02"
                                },
                                "online": { "status": 1 }
                            },
                            "digest": { "garageDoor": garage }
                        }
                    }),
                )
            }
        },
        ("Appliance.Control.ToggleX", "GET") => envelope(
            &namespace,
            "GETACK",
            &message_id,
            timestamp,
            json!({
                "togglex": [{ "channel": 0, "onoff": i64::from(guard.on), "lmTime": 0 }]
            }),
        ),
        ("Appliance.Control.ToggleX", "SET") => {
            guard.on = document["payload"]["togglex"]["onoff"]
                .as_i64()
                .unwrap_or_default()
                != 0;
            envelope(&namespace, "SETACK", &message_id, timestamp, json!({}))
        }
        ("Appliance.Control.Electricity", "GET") => envelope(
            &namespace,
            "GETACK",
            &message_id,
            timestamp,
            json!({
                "electricity": {
                    "channel": 0,
                    "current": 52,
                    "voltage": 2350,
                    "power": 12345
                }
            }),
        ),
        ("Appliance.GarageDoor.State", "GET") => {
            if guard.garage_target.is_some() && guard.garage_moves_left > 0 {
                guard.garage_moves_left -= 1;
                if guard.garage_moves_left == 0 {
                    if let Some(target) = guard.garage_target.take() {
                        guard.garage_open = target;
                    }
                }
            }
            let state_value = garage_state_payload(&guard);
            envelope(&namespace, "GETACK", &message_id, timestamp, state_value)
        }
        ("Appliance.GarageDoor.State", "SET") => {
            let payload = &document["payload"]["state"];
            let channel = usize::try_from(payload["channel"].as_i64().unwrap_or_default())
                .unwrap_or_default();
            let open = payload["open"].as_i64().unwrap_or_default() != 0;
            let uuid_ok = payload["uuid"].as_str() == Some(DEVICE_UUID);
            let execute_ok = payload["execute"].as_i64() == Some(1);
            if !uuid_ok || !execute_ok || channel >= guard.garage_open.len() {
                return error_envelope(
                    &namespace,
                    &message_id,
                    timestamp,
                    "malformed garage command",
                );
            }
            let mut target = guard.garage_open.clone();
            target[channel] = open;
            guard.garage_target = Some(target);
            guard.garage_moves_left = 2;
            let state_value = garage_state_payload(&guard);
            envelope(&namespace, "SETACK", &message_id, timestamp, state_value)
        }
        _ => error_envelope(&namespace, &message_id, timestamp, "unsupported namespace"),
    }
}

fn garage_state_payload(state: &FakeState) -> Value {
    let entries: Vec<Value> = state
        .garage_open
        .iter()
        .enumerate()
        .map(|(channel, open)| {
            json!({
                "channel": channel,
                "open": i64::from(*open),
                "doorEnable": 1,
                "lmTime": 1_700_000_000i64
            })
        })
        .collect();
    if entries.len() == 1 {
        json!({ "state": entries[0] })
    } else {
        json!({ "state": entries })
    }
}

fn sim_config(port: u16) -> MerossConfig {
    MerossConfig::new("127.0.0.1")
        .expect("loopback is a LAN host")
        .with_port(port)
        .with_name("meross-sim")
        .with_owned_prefix("/meross-sim")
        .with_poll_interval(Duration::from_secs(60))
        .with_verification_timing(Duration::from_millis(10), Duration::from_secs(2))
        .with_secret_handle("secret://meross-key")
        .expect("a valid vault handle")
}

fn vault_with_key() -> Arc<VaultStore> {
    let vault = Arc::new(VaultStore::in_memory());
    vault
        .put(SecretEntry::new(
            PrincipalId::new("/adapters/meross-sim").expect("valid principal"),
            "meross-key",
            Vec::new(),
            SecretKind::StaticToken,
            SecretValue::from_utf8(DEVICE_KEY),
            None,
        ))
        .expect("seal the test key");
    vault
}

#[tokio::test]
async fn a_meross_plug_polls_mounts_and_switches() {
    let device = FakeMeross::spawn(FakeKind::Plug).await;
    let config = sim_config(device.port);
    let app = build_meross_adapter_with_vault(config, vault_with_key()).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let state = harness
        .next_fact_matching(
            "/meross-sim/switch/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a switch fact from the first poll");
    assert_eq!(state.payload, json!({ "on": true }));

    let power = harness
        .next_fact_matching(
            "/meross-sim/switch/0/power",
            schema_name("power@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("a power fact from the first poll");
    assert_eq!(power.payload["watts"], json!(12.345));
    assert_eq!(power.payload["volts"], json!(235.0));
    assert_eq!(power.payload["amps"], json!(0.052));

    let response = harness
        .request(
            "/meross-sim/switch/0",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .expect("a correlated response");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(response.schema, schemas::switch());
    assert_eq!(response.payload, json!({ "on": false }));

    assert!(!device.relay_on(), "the fake relay must have switched off");
    let toggle = device
        .requests()
        .into_iter()
        .find(|request| {
            request["header"]["namespace"] == json!("Appliance.Control.ToggleX")
                && request["header"]["method"] == json!("SET")
        })
        .expect("a ToggleX SET must have reached the device");
    assert_eq!(toggle["payload"]["togglex"]["channel"], json!(0));
    assert_eq!(toggle["payload"]["togglex"]["onoff"], json!(0));

    let fact = harness
        .next_fact_matching(
            "/meross-sim/switch/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a switch fact caused by the command");
    assert_eq!(fact.payload, json!({ "on": false }));
    assert!(fact.causality.caused_by.is_some());
}

#[tokio::test]
async fn a_meross_garage_door_answers_only_after_the_end_state_is_observed() {
    let device = FakeMeross::spawn(FakeKind::Garage).await;
    let config = sim_config(device.port)
        .with_family(MerossFamily::Garage)
        .with_garage_channels(1);
    let app = build_meross_adapter_with_vault(config, vault_with_key()).expect("build the adapter");

    let harness = TestHarness::new();
    // A critical barrier must be declared and pinned by the host before it is discovered.
    let principal = app.manifest().principal.clone();
    let cover = harness
        .mount_critical_thing(
            "/meross-sim/cover/0",
            vec![schemas::cover()],
            vec![schemas::cover()],
        )
        .expect("pre-mount the critical cover");
    harness
        .pin_adapter_critical_thing(&principal, "/meross-sim/cover/0", schemas::cover())
        .expect("pin the adapter to the critical cover");
    harness
        .pin_thing(
            &PrincipalId::root(),
            BusAction::Request,
            cover,
            SchemaPattern::Exact(schemas::cover()),
        )
        .expect("pin root's request to the critical cover");
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let closed = harness
        .next_fact_matching(
            "/meross-sim/cover/0",
            schemas::cover(),
            Duration::from_secs(5),
        )
        .await
        .expect("a cover fact from the first poll");
    assert_eq!(closed.payload["position"], json!(0.0));
    assert_eq!(closed.payload["state"], json!("closed"));

    let response = harness
        .request(
            "/meross-sim/cover/0",
            schemas::cover(),
            json!({ "state": "open" }),
        )
        .await
        .expect("the verified response");
    assert_eq!(
        response.schema,
        schemas::cover(),
        "payload: {}",
        response.payload
    );
    assert_eq!(response.payload["position"], json!(1.0));
    assert_eq!(response.payload["state"], json!("open"));
    assert!(device.garage_open(), "the fake door must be open");

    let requests = device.requests();
    let set = requests
        .iter()
        .find(|request| {
            request["header"]["namespace"] == json!("Appliance.GarageDoor.State")
                && request["header"]["method"] == json!("SET")
        })
        .expect("a GarageDoor.State SET must have reached the device");
    assert_eq!(set["payload"]["state"]["channel"], json!(0));
    assert_eq!(set["payload"]["state"]["open"], json!(1));
    assert_eq!(set["payload"]["state"]["execute"], json!(1));
    assert_eq!(set["payload"]["state"]["uuid"], json!(DEVICE_UUID));

    let observations = requests
        .iter()
        .filter(|request| {
            request["header"]["namespace"] == json!("Appliance.GarageDoor.State")
                && request["header"]["method"] == json!("GET")
        })
        .count();
    assert!(
        observations >= 2,
        "the adapter must observe the door at least twice (one closed, one open), saw {observations}"
    );

    let progress = harness
        .next_fact_matching(
            "/meross-sim/cover/0",
            schemas::cover(),
            Duration::from_secs(5),
        )
        .await
        .expect("an opening progress fact");
    assert_eq!(progress.payload["state"], json!("opening"));
    assert!(progress.causality.caused_by.is_some());

    let opened = harness
        .next_fact_matching(
            "/meross-sim/cover/0",
            schemas::cover(),
            Duration::from_secs(5),
        )
        .await
        .expect("a cover fact caused by the command");
    assert_eq!(opened.payload["state"], json!("open"));
    assert!(opened.causality.caused_by.is_some());
}

#[tokio::test]
async fn a_schema_the_channel_does_not_accept_is_refused() {
    let device = FakeMeross::spawn(FakeKind::Plug).await;
    let config = sim_config(device.port);
    let app = build_meross_adapter_with_vault(config, vault_with_key()).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let response = harness
        .request(
            "/meross-sim/switch/0",
            schemas::brightness(),
            json!({ "level": 0.5 }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["ok"], json!(false));
    assert_eq!(response.payload["code"], json!("unsupported_schema"));
    assert!(
        !device
            .requests()
            .iter()
            .any(|request| { request["header"]["namespace"] == json!("Appliance.Control.Light") }),
        "a refused command must never reach the device"
    );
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
/// integration only after the command was confirmed `off`. That reply describes the plug before
/// the command; publishing it would show the plug bouncing back on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_reply_requested_before_a_command_never_overwrites_its_confirmation() {
    let device = FakeMeross::spawn(FakeKind::Plug).await;
    let app = build_meross_adapter_with_vault(
        sim_config(device.port).with_poll_interval(MIN_POLL_INTERVAL),
        vault_with_key(),
    )
    .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    let start_up = harness
        .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(5))
        .await
        .expect("the start-up switch fact");
    assert_eq!(start_up.payload["on"], json!(true));

    device.hold.arm(HoldTarget::PollReply);
    device.hold.reached(HoldStage::Holding).await;
    let response = harness
        .request(SWITCH_PATH, schemas::switch(), json!({ "on": false }))
        .await
        .expect("a correlated response");
    assert_eq!(response.payload["on"], json!(false));
    device.hold.release();
    device.hold.reached(HoldStage::Released).await;
    device.hold.handled().await;

    let published = queued_switch_facts(&harness, SWITCH_PATH).await;
    assert!(!published.is_empty(), "the confirmation was published");
    assert!(
        published.iter().all(|on| *on == json!(false)),
        "after the confirmed off the plug was published as {published:?}"
    );
    assert!(!device.relay_on());
}

/// Two switch commands race: the device answers the newer one (`on`) first and the older one
/// (`off`) last. The plug is on; publishing the older answer last would show it off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    let device = FakeMeross::spawn(FakeKind::Plug).await;
    let app = build_meross_adapter_with_vault(sim_config(device.port), vault_with_key())
        .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    harness
        .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(5))
        .await
        .expect("the start-up switch fact");

    device.hold.arm(HoldTarget::CommandReply);
    let older = harness.request(SWITCH_PATH, schemas::switch(), json!({ "on": false }));
    let newer_then_release = async {
        device.hold.reached(HoldStage::Holding).await;
        let newer = harness
            .request(SWITCH_PATH, schemas::switch(), json!({ "on": true }))
            .await
            .expect("the newer command is answered");
        device.hold.release();
        newer
    };
    let (older, newer) = tokio::join!(older, newer_then_release);
    assert_eq!(newer.payload["on"], json!(true));
    older.expect("the older command is answered");

    // The plug was on before both commands, so nothing needs publishing, and `off` never may.
    let published = queued_switch_facts(&harness, SWITCH_PATH).await;
    assert!(
        published.iter().all(|on| *on == json!(true)),
        "the plug is on, yet the switch facts published were {published:?}"
    );
    assert!(device.relay_on());
}

/// Whether a device is listed at `path` on the harness's hub.
fn listed(harness: &TestHarness, path: &str) -> bool {
    let path = totem_adapter_sdk::totem_core::Path::new(path).expect("a path");
    harness.bus().paths().resolve(&path).is_some()
}

#[tokio::test]
async fn an_entered_device_is_listed_as_its_type_before_it_answers_and_refuses_a_command_in_words() {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().expect("addr").port()
    };
    let config = sim_config(port).with_family(MerossFamily::Plug);
    let app = build_meross_adapter_with_vault(config, vault_with_key()).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    assert!(listed(&harness, SWITCH_PATH), "the plug entered is listed before it answers");
    let response = harness
        .request(SWITCH_PATH, schemas::switch(), json!({ "on": true }))
        .await
        .expect("a correlated error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], json!("not_connected"), "{}", response.payload);
}

#[tokio::test]
async fn a_device_that_answers_as_another_type_says_so_in_its_status() {
    let device = FakeMeross::spawn(FakeKind::Garage).await;
    let config = sim_config(device.port).with_family(MerossFamily::Plug);
    let app = build_meross_adapter_with_vault(config, vault_with_key()).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let health = harness
        .next_fact_matching("/meross-sim/connection", SchemaName::adapter_health(), Duration::from_secs(5))
        .await
        .expect("a status after the first poll");
    assert_eq!(health.payload["status"], json!("degraded"), "{}", health.payload);
    assert_eq!(
        health.payload["reason"],
        json!("It answered as a garage door opener, not a plug: change its type to Garage door opener in the integration's settings")
    );
}
