#![cfg(feature = "host")]

//! Simulated end-to-end tests for `totem-adapter-hvac`.
//!
//! Each test boots the real adapter on `totem-adapter-sdk`'s [`TestHarness`] against an
//! in-process device:
//!
//! 1. a fake **Midea** air conditioner over TCP that answers a v2 query with a real
//!    AES-128-ECB sealed status frame and records the sealed control frame it receives;
//! 2. a fake **Venstar** controller that answers `GET /query/info` and `POST /control` over the
//!    same HTTP text the real controller speaks; and
//! 3. the derived **thermal comfort** surface, which must appear from the temperature and
//!    humidity carried by either device.
//!
//! Nothing here reaches the network beyond loopback.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use totem_adapter_hvac::{
    build_hvac_adapter, http, midea, MideaFan, MideaKeys, MideaMode, MideaStatus, MideaVersion,
    VenstarUnit, HvacConfig, MIN_POLL_INTERVAL,
};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::SchemaName;
use totem_adapter_sdk::TestHarness;

fn thermal_comfort() -> SchemaName {
    SchemaName::parse("thermal_comfort@1").expect("static schema name")
}

fn keys() -> MideaKeys {
    MideaKeys::from_hex(
        "00112233445566778899aabbccddeeff",
        "ffeeddccbbaa99887766554433221100",
    )
    .expect("valid key material")
}

/// The mutable state of the simulated air conditioner.
#[derive(Clone)]
struct MideaState {
    status: MideaStatus,
}

struct FakeMidea {
    port: u16,
    state: Arc<Mutex<MideaState>>,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    _task: JoinHandle<()>,
}

impl FakeMidea {
    async fn spawn(version: MideaVersion, keys: Option<MideaKeys>) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake air conditioner");
        let port = listener.local_addr().expect("local address").port();
        let state = Arc::new(Mutex::new(MideaState {
            status: MideaStatus {
                power: true,
                mode: MideaMode::Cool,
                fan: MideaFan::Auto,
                target_celsius: 22.0,
                eco: false,
                swing: false,
                indoor_celsius: Some(24.0),
                outdoor_celsius: Some(30.0),
                humidity_percent: Some(60.0),
            },
        }));
        let frames = Arc::new(Mutex::new(Vec::new()));

        let task_state = Arc::clone(&state);
        let task_frames = Arc::clone(&frames);
        let task_keys = keys.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&task_state);
                let frames = Arc::clone(&task_frames);
                let keys = task_keys.clone();
                tokio::spawn(async move {
                    let Ok(frame) = read_midea_frame(&mut stream).await else {
                        return;
                    };
                    frames.lock().expect("frames lock").push(frame.clone());
                    let Ok((_, parsed_version, message)) = midea::frame_body(&frame) else {
                        return;
                    };
                    if parsed_version != version {
                        return;
                    }
                    let reply = match message {
                        midea::MESSAGE_QUERY => {
                            let status = state.lock().expect("state lock").status;
                            midea::build_status_frame(version, &status, keys.as_ref())
                        }
                        midea::MESSAGE_CONTROL => {
                            let Ok(command) =
                                midea::parse_control_frame(version, &frame, keys.as_ref())
                            else {
                                return;
                            };
                            {
                                let mut state = state.lock().expect("state lock");
                                state.status.power = command.power;
                                state.status.mode = command.mode;
                                state.status.fan = command.fan;
                                state.status.target_celsius = command.target_celsius;
                                state.status.eco = command.eco;
                                state.status.swing = command.swing;
                            }
                            midea::build_ack_frame(version, true, keys.as_ref())
                        }
                        _ => return,
                    };
                    if let Ok(reply) = reply {
                        let _ = stream.write_all(&reply).await;
                        let _ = stream.flush().await;
                    }
                });
            }
        });

        Self {
            port,
            state,
            frames,
            _task: task,
        }
    }

    fn control_frame(&self, version: MideaVersion, keys: &MideaKeys) -> Vec<u8> {
        self.frames
            .lock()
            .expect("frames lock")
            .iter()
            .rev()
            .find(|frame| {
                midea::frame_body(frame)
                    .map(|(_, _, message)| message == midea::MESSAGE_CONTROL)
                    .unwrap_or(false)
                    && midea::parse_control_frame(version, frame, Some(keys)).is_ok()
            })
            .cloned()
            .expect("a control frame reached the fake device")
    }
}

async fn read_midea_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut header = [0u8; 3];
    stream.read_exact(&mut header).await?;
    let mut body = vec![0u8; header[2] as usize];
    stream.read_exact(&mut body).await?;
    let mut frame = Vec::with_capacity(3 + body.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// The mutable state of the simulated Venstar controller.
struct VenstarState {
    info: Value,
}

struct FakeVenstar {
    port: u16,
    requests: Arc<Mutex<Vec<http::HttpRequest>>>,
    _task: JoinHandle<()>,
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
        tokio::time::timeout(Duration::from_secs(20), rx.wait_for(|now| *now == stage))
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
            Duration::from_secs(20),
            rx.wait_for(|(seen, at_release)| seen > at_release),
        )
        .await
        .expect("the integration sends another request after the held reply")
        .expect("the fake device is running");
    }
}

impl FakeVenstar {
    async fn spawn() -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake thermostat");
        let port = listener.local_addr().expect("local address").port();
        let state = Arc::new(Mutex::new(VenstarState {
            info: json!({
                "mode": 1,
                "fan": 0,
                "heat_setpoint": 70,
                "cool_setpoint": 78,
                "temp": 72,
                "humidity": 40,
                "away": 0,
                "schedule": 1,
                "tempunits": 0
            }),
        }));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let hold = Arc::new(Hold::new());

        let task_state = Arc::clone(&state);
        let task_requests = Arc::clone(&requests);
        let task_hold = Arc::clone(&hold);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&task_state);
                let requests = Arc::clone(&task_requests);
                let hold = Arc::clone(&task_hold);
                tokio::spawn(async move {
                    let Some(raw) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let Ok(request) = http::parse_request(&raw) else {
                        return;
                    };
                    requests
                        .lock()
                        .expect("requests lock")
                        .push(request.clone());
                    let response = match (request.method.as_str(), request.target.as_str()) {
                        ("GET", "/query/info") => {
                            let info = state.lock().expect("state lock").info.clone();
                            http::encode_response(200, "application/json", info.to_string().as_bytes())
                        }
                        ("POST", "/control") => {
                            let Ok(update) = serde_json::from_slice::<Value>(&request.body) else {
                                return;
                            };
                            let mut state = state.lock().expect("state lock");
                            if let Some(object) = state.info.as_object_mut() {
                                for field in [
                                    "mode",
                                    "fan",
                                    "heat_setpoint",
                                    "cool_setpoint",
                                    "away",
                                    "schedule",
                                ] {
                                    if let Some(value) = update.get(field) {
                                        object.insert(field.to_string(), value.clone());
                                    }
                                }
                            }
                            http::encode_response(
                                200,
                                "application/json",
                                br#"{"success":true}"#,
                            )
                        }
                        _ => http::encode_response(200, "application/json", b"{}"),
                    };
                    let kind = match (request.method.as_str(), request.target.as_str()) {
                        ("GET", "/query/info") => Some(HoldTarget::PollReply),
                        ("POST", "/control") => Some(HoldTarget::CommandReply),
                        _ => None,
                    };
                    let held = hold.gate(kind).await;
                    let _ = stream.write_all(&response).await;
                    let _ = stream.flush().await;
                    if held {
                        hold.written();
                    }
                });
            }
        });

        Self {
            port,
            requests,
            hold,
            _task: task,
        }
    }

    fn last_request(&self, target: &str) -> http::HttpRequest {
        self.requests
            .lock()
            .expect("requests lock")
            .iter()
            .rev()
            .find(|request| request.target == target)
            .cloned()
            .expect("the expected request reached the fake controller")
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if http::parse_request(&buffer).is_ok() {
            return Some(buffer);
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

async fn wait_for(mut predicate: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        if predicate() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    predicate()
}

#[tokio::test]
async fn midea_v2_end_to_end_status_comfort_and_control() {
    let harness = TestHarness::new();
    let keys = keys();
    let device = FakeMidea::spawn(MideaVersion::V2, Some(keys.clone())).await;
    let config = HvacConfig::midea("127.0.0.1")
        .expect("config validates")
        .with_port(device.port)
        .with_midea_version(MideaVersion::V2)
        .with_midea_keys(keys.clone())
        .with_poll_interval(Duration::from_secs(5));
    let app = build_hvac_adapter(config).expect("adapter builds");
    harness
        .mount_app(Arc::clone(&app))
        .await
        .expect("adapter mounts");

    let thermostat = harness
        .next_fact_matching(
            "/hvac-midea/climate/0",
            schemas::thermostat(),
            Duration::from_secs(4),
        )
        .await
        .expect("thermostat fact");
    assert_eq!(thermostat.payload["mode"], "cool");
    assert_eq!(thermostat.payload["target_celsius"], 22.0);
    assert_eq!(thermostat.payload["current_celsius"], 24.0);
    assert_eq!(thermostat.payload["hvac_action"], "cooling");
    assert_eq!(thermostat.payload["fan_mode"], "auto");

    let temperature = harness
        .next_fact_matching(
            "/hvac-midea/climate/0",
            schemas::temperature(),
            Duration::from_secs(2),
        )
        .await
        .expect("temperature fact");
    assert_eq!(temperature.payload["celsius"], 24.0);

    let humidity = harness
        .next_fact_matching(
            "/hvac-midea/climate/0",
            schemas::humidity(),
            Duration::from_secs(2),
        )
        .await
        .expect("humidity fact");
    assert_eq!(humidity.payload["percent"], 60.0);

    let comfort = harness
        .next_fact_matching(
            "/hvac-midea/comfort/0",
            thermal_comfort(),
            Duration::from_secs(2),
        )
        .await
        .expect("comfort fact");
    assert!(comfort.payload["dew_point_celsius"].as_f64().unwrap() > 15.0);
    assert_eq!(comfort.payload["mold_risk"], "moderate");
    assert_eq!(comfort.payload["frost_risk"], false);

    let response = harness
        .request(
            "/hvac-midea/climate/0",
            schemas::thermostat(),
            json!({ "mode": "heat", "target_celsius": 21.5 }),
        )
        .await
        .expect("command response");
    assert_eq!(response.payload["mode"], "heat");
    assert_eq!(response.payload["target_celsius"], 21.5);

    assert!(
        wait_for(|| device.state.lock().expect("state lock").status.mode == MideaMode::Heat).await,
        "the fake device never applied the mode"
    );
    let frame = device.control_frame(MideaVersion::V2, &keys);
    let command = midea::parse_control_frame(MideaVersion::V2, &frame, Some(&keys))
        .expect("the adapter sealed a valid v2 control frame");
    assert!(command.power);
    assert_eq!(command.mode, MideaMode::Heat);
    assert_eq!(command.target_celsius, 21.5);
}

#[tokio::test]
async fn venstar_end_to_end_status_comfort_and_control() {
    let harness = TestHarness::new();
    let device = FakeVenstar::spawn().await;
    let config = HvacConfig::venstar("127.0.0.1")
        .expect("config validates")
        .with_port(device.port)
        .with_venstar_unit(VenstarUnit::Fahrenheit)
        .with_poll_interval(Duration::from_secs(5));
    let app = build_hvac_adapter(config).expect("adapter builds");
    harness
        .mount_app(Arc::clone(&app))
        .await
        .expect("adapter mounts");

    let thermostat = harness
        .next_fact_matching(
            "/hvac-venstar/climate/0",
            schemas::thermostat(),
            Duration::from_secs(4),
        )
        .await
        .expect("thermostat fact");
    assert_eq!(thermostat.payload["mode"], "heat");
    assert_eq!(thermostat.payload["schedule"], true);
    assert!((thermostat.payload["target_celsius"].as_f64().unwrap() - 21.1).abs() < 0.1);
    assert!((thermostat.payload["current_celsius"].as_f64().unwrap() - 22.2).abs() < 0.1);

    let comfort = harness
        .next_fact_matching(
            "/hvac-venstar/comfort/0",
            thermal_comfort(),
            Duration::from_secs(2),
        )
        .await
        .expect("comfort fact");
    assert!(comfort.payload["absolute_humidity_gm3"].as_f64().unwrap() > 5.0);
    assert_eq!(comfort.payload["mold_risk"], "none");

    let response = harness
        .request(
            "/hvac-venstar/climate/0",
            schemas::thermostat(),
            json!({ "target_celsius": 23.0, "fan_mode": "high" }),
        )
        .await
        .expect("command response");
    assert_eq!(response.payload["target_celsius"], 23.0);
    assert_eq!(response.payload["fan_mode"], "high");

    let request = device.last_request("/control");
    let body: Value = serde_json::from_slice(&request.body).expect("control body is JSON");
    assert_eq!(body["mode"], 1);
    assert_eq!(body["fan"], 1);
    let heat = body["heat_setpoint"].as_f64().expect("heat setpoint");
    assert!((heat - 73.5).abs() < 0.01, "heat setpoint was {heat} °F");
}

#[tokio::test]
async fn a_public_controller_address_is_refused_before_any_socket() {
    let error = HvacConfig::venstar("203.0.113.7").expect_err("a public literal must fail");
    let rendered = error.to_string();
    assert!(rendered.contains("not a private"), "{rendered}");
}

const VENSTAR_PATH: &str = "/hvac-venstar/climate/0";

async fn boot_venstar(poll_interval: Duration) -> (TestHarness, FakeVenstar) {
    let harness = TestHarness::new();
    let device = FakeVenstar::spawn().await;
    let config = HvacConfig::venstar("127.0.0.1")
        .expect("config validates")
        .with_port(device.port)
        .with_venstar_unit(VenstarUnit::Fahrenheit)
        .with_poll_interval(poll_interval);
    let app = build_hvac_adapter(config).expect("adapter builds");
    harness.mount_app(app).await.expect("adapter mounts");
    let start_up = harness
        .next_fact_matching(VENSTAR_PATH, schemas::thermostat(), Duration::from_secs(4))
        .await
        .expect("the start-up thermostat fact");
    assert!((target_of(&start_up.payload) - 21.1).abs() < 0.1);
    (harness, device)
}

fn target_of(payload: &Value) -> f64 {
    payload["target_celsius"]
        .as_f64()
        .expect("a numeric target")
}

/// Every target temperature still queued for the thermostat, oldest first.
async fn queued_targets(harness: &TestHarness) -> Vec<f64> {
    let mut published = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(VENSTAR_PATH, schemas::thermostat(), Duration::ZERO)
        .await
    {
        published.push(target_of(&fact.payload));
    }
    published
}

/// A poll read goes out before a command, and its reply (the old 21.1 degree target) reaches the
/// integration only after the command was confirmed at 23. That reply describes the thermostat
/// before the command; publishing it would show the target jumping back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poll_reply_requested_before_a_command_never_overwrites_its_confirmation() {
    let (harness, device) = boot_venstar(MIN_POLL_INTERVAL).await;

    device.hold.arm(HoldTarget::PollReply);
    device.hold.reached(HoldStage::Holding).await;
    let response = harness
        .request(VENSTAR_PATH, schemas::thermostat(), json!({ "target_celsius": 23.0 }))
        .await
        .expect("a correlated response");
    assert_eq!(response.payload["target_celsius"], 23.0);
    device.hold.release();
    device.hold.reached(HoldStage::Released).await;
    device.hold.handled().await;

    let published = queued_targets(&harness).await;
    assert!(!published.is_empty(), "the confirmation was published");
    assert!(
        published.iter().all(|target| (target - 23.0).abs() < 0.2),
        "after the confirmed 23 degrees the target was published as {published:?}"
    );
}

/// Two commands race: the device answers the newer one (23 degrees) first and the older one (25)
/// last. The thermostat is at 23; publishing the older answer last would show 25.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    let (harness, device) = boot_venstar(Duration::from_secs(600)).await;

    device.hold.arm(HoldTarget::CommandReply);
    let older = harness.request(
        VENSTAR_PATH,
        schemas::thermostat(),
        json!({ "target_celsius": 25.0 }),
    );
    let newer_then_release = async {
        device.hold.reached(HoldStage::Holding).await;
        let newer = harness
            .request(VENSTAR_PATH, schemas::thermostat(), json!({ "target_celsius": 23.0 }))
            .await
            .expect("the newer command is answered");
        device.hold.release();
        newer
    };
    let (older, newer) = tokio::join!(older, newer_then_release);
    assert_eq!(newer.payload["target_celsius"], 23.0);
    older.expect("the older command is answered");

    let published = queued_targets(&harness).await;
    assert!(
        published.last().is_some_and(|target| (target - 23.0).abs() < 0.2),
        "the thermostat is at 23 degrees, yet the targets published were {published:?}"
    );
}

/// Whether a device is listed at `path` on the harness's hub.
fn listed(harness: &TestHarness, path: &str) -> bool {
    let path = totem_adapter_sdk::totem_core::Path::new(path).expect("a path");
    harness.bus().paths().resolve(&path).is_some()
}

#[tokio::test]
async fn an_entered_thermostat_is_listed_before_it_answers_and_refuses_a_command_in_words() {
    let port = {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("reserve a port");
        listener.local_addr().expect("local address").port()
    };
    let config = HvacConfig::venstar("127.0.0.1")
        .expect("config validates")
        .with_port(port)
        .with_poll_interval(Duration::from_secs(60));
    let harness = TestHarness::new();
    harness.mount_app(build_hvac_adapter(config).expect("adapter builds")).await.expect("adapter mounts");

    assert!(listed(&harness, VENSTAR_PATH), "the thermostat entered is listed before it answers");
    let response = harness
        .request(VENSTAR_PATH, schemas::thermostat(), json!({ "mode": "heat" }))
        .await
        .expect("a correlated error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], json!("not_connected"), "{}", response.payload);
}

#[tokio::test]
async fn a_unit_that_answers_as_another_type_says_so_in_its_status() {
    // Something answers at the address, but not as a Venstar thermostat.
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local address").port();
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = read_http_request(&mut stream).await;
            let body = "<html>router</html>";
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    let config = HvacConfig::venstar("127.0.0.1")
        .expect("config validates")
        .with_port(port)
        .with_poll_interval(Duration::from_secs(60));
    let harness = TestHarness::new();
    harness.mount_app(build_hvac_adapter(config).expect("adapter builds")).await.expect("adapter mounts");

    let health = harness
        .next_fact_matching("/hvac-venstar/connection", SchemaName::adapter_health(), Duration::from_secs(5))
        .await
        .expect("a status after the first poll");
    assert_eq!(health.payload["status"], json!("degraded"), "{}", health.payload);
    assert_eq!(
        health.payload["reason"],
        json!("It answered, but not as a Venstar thermostat: check its type in the integration's settings")
    );
    server.abort();
}
