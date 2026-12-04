//! Simulated end-to-end tests for `totem-adapter-irrigation`.
//!
//! Each test boots the real adapter on `totem-adapter-sdk`'s [`TestHarness`] against an
//! in-process OpenSprinkler controller that speaks the vendor's HTTP/JSON API byte for byte: it
//! serves `/js`, `/jc`, `/jn` and `/jo`, performs `/cm` and `/cv`, and refuses any request whose
//! `pw` parameter is not the lowercase MD5 hash of the device password.
//!
//! The tests assert the whole path: the Totem Things that get mounted, the Facts that get emitted
//! once a host pins a grant to the Critical zone Things, the wire targets a Totem Request
//! produces, and the correlated Response a caller receives. Nothing here reaches the network
//! beyond loopback.
//!
//! # Why the pinning step exists
//!
//! `valve@1`, `valve.request@1` and `irrigation.control@1` are `SafetyClass::Critical`, and
//! `totem-core` downgrades a non-pinned grant on a newly mounted Critical Thing to `Ask`. An emit
//! cannot suspend, so the adapter's first poll is refused; the shell reports the failed publish to
//! the codec, which republishes on the next poll. These tests pin the grants exactly as a host
//! would and then assert the republished Facts arrive — which is the retry path working.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_adapter_irrigation::{
    build_irrigation_adapter, md5_hex, probe_controller, ControllerCredential, IrrigationConfig,
    ProbedController, DEFAULT_DEVICE_CIDRS, IRRIGATION_CONTROL_SCHEMA_TAG,
    IRRIGATION_STATUS_SCHEMA_TAG, VALVE_REQUEST_SCHEMA_TAG, VALVE_SCHEMA_TAG,
};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::{BusAction, EventKind, PrincipalId, SchemaName, SchemaPattern};
use totem_adapter_sdk::TestHarness;

const ZONES: usize = 8;
const PASSWORD: &str = "sprinkler";
const PASSWORD_HASH: &str = "e0ff85143dfa717536cbb668cc8f8e8b";
const PREFIX: &str = "/irrigation-sim";
const ADAPTER_NAME: &str = "irrigation-sim";
const FACT_TIMEOUT: Duration = Duration::from_secs(10);

/// The mutable state of the fake controller.
struct ControllerState {
    open: Vec<bool>,
    program: Vec<u32>,
    remaining: Vec<u32>,
    rain_delay_hours: u32,
    device_epoch: i64,
    targets: Vec<String>,
}

impl ControllerState {
    fn new() -> Self {
        Self {
            open: vec![false; ZONES],
            program: vec![0; ZONES],
            remaining: vec![0; ZONES],
            rain_delay_hours: 0,
            device_epoch: 1_700_000_000,
            targets: Vec::new(),
        }
    }

    fn station_status(&self) -> Value {
        json!({
            "sn": self.open.iter().map(|open| u8::from(*open)).collect::<Vec<_>>(),
            "nstations": ZONES,
        })
    }

    fn controller_variables(&self) -> Value {
        let program_status: Vec<Value> = (0..ZONES)
            .map(|index| {
                json!([
                    self.program[index],
                    self.remaining[index],
                    self.device_epoch - 60,
                    0
                ])
            })
            .collect();
        json!({
            "devt": self.device_epoch,
            "nbrd": 1,
            "en": 1,
            "sn1": 0,
            "sn2": 0,
            "rd": u8::from(self.rain_delay_hours > 0),
            "rdst": self.device_epoch + i64::from(self.rain_delay_hours) * 3_600,
            "sbits": [0],
            "pq": 0,
            "nq": self.program.iter().filter(|program| **program > 0).count(),
            "dname": "Sim Controller",
            "ps": program_status,
        })
    }

    fn station_names(&self) -> Value {
        json!({
            "snames": (0..ZONES).map(|index| format!("Zone {index}")).collect::<Vec<_>>(),
            "stn_dis": [0],
            "maxlen": 32,
        })
    }

    fn options(&self) -> Value {
        json!({ "wl": 100, "sn1t": 1, "mas": 0, "mas2": 0, "ipas": 0 })
    }

    /// Applies a `/cm` or `/cv` request, returning the documented result document.
    fn apply(&mut self, path: &str, query: &str) -> Value {
        let params = parse_query(query);
        let value = |name: &str| -> Option<String> {
            params
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        };
        match path {
            "/cm" => {
                let station = value("sid").and_then(|raw| raw.parse::<usize>().ok());
                let enable = value("en").is_some_and(|raw| raw == "1");
                let seconds = value("t").and_then(|raw| raw.parse::<u32>().ok());
                match station {
                    Some(index) if index < ZONES => {
                        if enable {
                            let Some(seconds) = seconds else {
                                return json!({ "result": 16 });
                            };
                            self.open[index] = true;
                            self.program[index] = 99;
                            self.remaining[index] = seconds;
                        } else {
                            self.open[index] = false;
                            self.program[index] = 0;
                            self.remaining[index] = 0;
                        }
                        json!({ "result": 1 })
                    }
                    _ => json!({ "result": 17 }),
                }
            }
            "/cv" => {
                if value("rsn").is_some_and(|raw| raw == "1") {
                    for index in 0..ZONES {
                        self.open[index] = false;
                        self.program[index] = 0;
                        self.remaining[index] = 0;
                    }
                }
                if let Some(hours) = value("rd").and_then(|raw| raw.parse::<u32>().ok()) {
                    self.rain_delay_hours = hours;
                }
                json!({ "result": 1 })
            }
            _ => json!({ "result": 32 }),
        }
    }
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            pair.split_once('=')
                .map(|(name, value)| (name.to_string(), value.to_string()))
        })
        .collect()
}

/// A fake OpenSprinkler controller on loopback.
struct FakeController {
    port: u16,
    state: Arc<Mutex<ControllerState>>,
}

impl FakeController {
    async fn spawn(password: Option<&str>) -> Self {
        Self::spawn_with(password, false).await
    }

    /// Spawns a controller whose reads succeed even with a wrong password, so a test can isolate
    /// the write path: the zone Things exist, and only `/cm` and `/cv` enforce the password.
    async fn spawn_lenient_reads(password: &str) -> Self {
        Self::spawn_with(Some(password), true).await
    }

    async fn spawn_with(password: Option<&str>, lenient_reads: bool) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake controller");
        let port = listener.local_addr().expect("local address").port();
        let state = Arc::new(Mutex::new(ControllerState::new()));
        let password_hash = password.map(|raw| md5_hex(raw.as_bytes()));

        let task_state = Arc::clone(&state);
        let task_hash = password_hash.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = Arc::clone(&task_state);
                let hash = task_hash.clone();
                tokio::spawn(async move { serve(&mut stream, state, hash, lenient_reads).await });
            }
        });

        Self { port, state }
    }

    fn targets(&self) -> Vec<String> {
        self.state.lock().expect("state lock").targets.clone()
    }

    fn zone_open(&self, index: usize) -> bool {
        self.state.lock().expect("state lock").open[index]
    }

    fn zone_remaining(&self, index: usize) -> u32 {
        self.state.lock().expect("state lock").remaining[index]
    }

    fn rain_delay_hours(&self) -> u32 {
        self.state.lock().expect("state lock").rain_delay_hours
    }
}

async fn read_request_head(stream: &mut TcpStream) -> Option<String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            return String::from_utf8(buffer[..position].to_vec()).ok();
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > 64 * 1024 {
            return None;
        }
    }
}

async fn write_json(stream: &mut TcpStream, body: &Value) {
    let body = body.to_string();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn serve(
    stream: &mut TcpStream,
    state: Arc<Mutex<ControllerState>>,
    hash: Option<String>,
    lenient_reads: bool,
) {
    let Some(head) = read_request_head(stream).await else {
        return;
    };
    let Some(request_line) = head.lines().next() else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let _method = parts.next();
    let Some(target) = parts.next() else {
        return;
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    state
        .lock()
        .expect("state lock")
        .targets
        .push(target.to_string());

    let is_write = path == "/cm" || path == "/cv";
    let supplied = parse_query(query)
        .into_iter()
        .find(|(name, _)| name == "pw")
        .map(|(_, value)| value);
    if let Some(expected) = hash.as_deref() {
        if supplied.as_deref() != Some(expected) && (is_write || !lenient_reads) {
            write_json(stream, &json!({ "result": 2 })).await;
            return;
        }
    }

    let body = {
        let mut guard = state.lock().expect("state lock");
        match path {
            "/js" => guard.station_status(),
            "/jc" => guard.controller_variables(),
            "/jn" => guard.station_names(),
            "/jo" => guard.options(),
            other => guard.apply(other, query),
        }
    };
    write_json(stream, &body).await;
}

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name")
}

fn sim_config(port: u16) -> IrrigationConfig {
    IrrigationConfig::new("127.0.0.1")
        .expect("loopback is a LAN host")
        .with_port(port)
        .with_name(ADAPTER_NAME)
        .with_owned_prefix(PREFIX)
        .with_poll_interval(Duration::from_secs(2))
}

fn zone_path(index: usize) -> String {
    format!("{PREFIX}/zones/{index}")
}

/// Pins the adapter's and the root principal's interest in every Critical Thing this adapter
/// mounts, exactly as a host would before a Critical surface may be used.
fn pin_critical_surfaces(harness: &TestHarness) {
    let adapter = PrincipalId::new(format!("/adapters/{ADAPTER_NAME}")).expect("principal");
    let root = PrincipalId::root();

    for index in 0..ZONES {
        for tag in [VALVE_SCHEMA_TAG, VALVE_REQUEST_SCHEMA_TAG] {
            let name = schema_name(tag);
            let thing_id = harness
                .pin_adapter_critical_thing(&adapter, zone_path(index), name.clone())
                .expect("pin the zone thing");
            harness
                .pin_thing(
                    &root,
                    BusAction::Request,
                    thing_id,
                    SchemaPattern::Exact(name),
                )
                .expect("pin the requester's interest");
        }
    }

    for tag in [IRRIGATION_CONTROL_SCHEMA_TAG, IRRIGATION_STATUS_SCHEMA_TAG] {
        let name = schema_name(tag);
        let thing_id = harness
            .pin_adapter_critical_thing(&adapter, format!("{PREFIX}/controller"), name.clone())
            .expect("pin the controller thing");
        harness
            .pin_thing(
                &root,
                BusAction::Request,
                thing_id,
                SchemaPattern::Exact(name),
            )
            .expect("pin the requester's interest");
    }
}

#[tokio::test]
async fn a_controller_polls_mounts_and_runs_a_zone() {
    let device = FakeController::spawn(Some(PASSWORD)).await;
    let config = sim_config(device.port).with_credential(ControllerCredential {
        password: PASSWORD.to_string(),
    });
    // The bus must exist before the adapter is built: a manifest grant is stamped when it is
    // created, and `totem-core` treats a Critical schema on a Thing mounted *after* that stamp as
    // newly mounted, downgrading a non-pinned RegisterSchema grant to `Ask`. A real host builds
    // adapters against a running bus, so this ordering mirrors production.
    let harness = TestHarness::new();
    let app = build_irrigation_adapter(config).expect("build the adapter");
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    pin_critical_surfaces(&harness);

    // The integration reports each zone it owns as soon as it mounts it.
    // The first report may come before the controller named the zone; wait for the named one.
    let idle = loop {
        let fact = harness
            .next_fact_matching(zone_path(1), schema_name(VALVE_SCHEMA_TAG), FACT_TIMEOUT)
            .await
            .expect("a zone fact");
        if fact.payload["zone_name"].is_string() {
            break fact;
        }
    };
    assert_eq!(idle.payload["active"], json!(false));
    assert_eq!(idle.payload["in_use"], json!(false));
    assert_eq!(idle.payload["valve_type"], json!("irrigation"));
    assert_eq!(idle.payload["zone_name"], json!("Zone 1"));

    let status = harness
        .next_fact_matching(
            format!("{PREFIX}/controller"),
            schema_name(IRRIGATION_STATUS_SCHEMA_TAG),
            FACT_TIMEOUT,
        )
        .await
        .expect("a controller status fact");
    assert_eq!(status.payload["enabled"], json!(true));
    assert_eq!(status.payload["rain_delay"], json!(false));
    assert_eq!(status.payload["device_name"], json!("Sim Controller"));

    // The controller document arrives before the options document in the same poll, so the
    // watering level and the rain-sensor type are published as a second, settled Fact.
    let settled = harness
        .next_fact_matching(
            format!("{PREFIX}/controller"),
            schema_name(IRRIGATION_STATUS_SCHEMA_TAG),
            FACT_TIMEOUT,
        )
        .await
        .expect("a settled controller status fact");
    assert_eq!(settled.payload["water_level_pct"], json!(100));
    assert_eq!(settled.payload["rain_sensor"], json!(false));
    assert_eq!(settled.payload["sensor_active"], json!(false));

    let response = harness
        .request(
            zone_path(1),
            schema_name(VALVE_SCHEMA_TAG),
            json!({ "active": true, "set_duration_secs": 300 }),
        )
        .await
        .expect("a correlated response");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(response.schema, schema_name(VALVE_SCHEMA_TAG));
    assert_eq!(response.payload["active"], json!(true));
    assert_eq!(response.payload["in_use"], json!(true));
    assert_eq!(response.payload["set_duration_secs"], json!(300));
    assert_eq!(response.payload["remaining_duration_secs"], json!(300));

    assert!(
        device
            .targets()
            .iter()
            .any(|target| target == &format!("/cm?sid=1&en=1&t=300&pw={PASSWORD_HASH}")),
        "the controller must have received the manual run: {:?}",
        device.targets()
    );
    assert!(device.zone_open(1), "the fake zone must be open");
    assert_eq!(device.zone_remaining(1), 300);

    let fact = harness
        .next_fact_matching(zone_path(1), schema_name(VALVE_SCHEMA_TAG), FACT_TIMEOUT)
        .await
        .expect("a zone fact caused by the command");
    assert_eq!(fact.payload["in_use"], json!(true));
    assert!(fact.causality.caused_by.is_some());
}

#[tokio::test]
async fn a_run_longer_than_the_cap_never_reaches_the_controller() {
    let device = FakeController::spawn(Some(PASSWORD)).await;
    let config = sim_config(device.port)
        .with_credential(ControllerCredential {
            password: PASSWORD.to_string(),
        })
        .with_max_run_secs(600);
    // The bus must exist before the adapter is built: a manifest grant is stamped when it is
    // created, and `totem-core` treats a Critical schema on a Thing mounted *after* that stamp as
    // newly mounted, downgrading a non-pinned RegisterSchema grant to `Ask`. A real host builds
    // adapters against a running bus, so this ordering mirrors production.
    let harness = TestHarness::new();
    let app = build_irrigation_adapter(config).expect("build the adapter");
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    pin_critical_surfaces(&harness);

    let response = harness
        .request(
            zone_path(2),
            schema_name(VALVE_REQUEST_SCHEMA_TAG),
            json!({ "active": true, "set_duration": 86_400 }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.schema, schema_name(VALVE_SCHEMA_TAG));
    assert_eq!(response.payload["set_duration_secs"], json!(600));

    assert!(
        device
            .targets()
            .iter()
            .any(|target| target == &format!("/cm?sid=2&en=1&t=600&pw={PASSWORD_HASH}")),
        "the capped run must reach the controller: {:?}",
        device.targets()
    );
    assert!(!device
        .targets()
        .iter()
        .any(|target| target.contains("t=86400")));
    assert_eq!(device.zone_remaining(2), 600);
}

#[tokio::test]
async fn a_duration_only_write_never_opens_a_valve() {
    let device = FakeController::spawn(Some(PASSWORD)).await;
    let config = sim_config(device.port).with_credential(ControllerCredential {
        password: PASSWORD.to_string(),
    });
    // The bus must exist before the adapter is built: a manifest grant is stamped when it is
    // created, and `totem-core` treats a Critical schema on a Thing mounted *after* that stamp as
    // newly mounted, downgrading a non-pinned RegisterSchema grant to `Ask`. A real host builds
    // adapters against a running bus, so this ordering mirrors production.
    let harness = TestHarness::new();
    let app = build_irrigation_adapter(config).expect("build the adapter");
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    pin_critical_surfaces(&harness);

    let response = harness
        .request(
            zone_path(3),
            schema_name(VALVE_REQUEST_SCHEMA_TAG),
            json!({ "set_duration": 900 }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.schema, schema_name(VALVE_SCHEMA_TAG));
    assert_eq!(response.payload["set_duration_secs"], json!(900));
    assert_eq!(response.payload["in_use"], json!(false));

    assert!(
        !device
            .targets()
            .iter()
            .any(|target| target.starts_with("/cm")),
        "a duration write must not actuate: {:?}",
        device.targets()
    );
    assert!(!device.zone_open(3));
}

#[tokio::test]
async fn stop_all_and_rain_delay_reach_the_controller() {
    let device = FakeController::spawn(Some(PASSWORD)).await;
    let config = sim_config(device.port).with_credential(ControllerCredential {
        password: PASSWORD.to_string(),
    });
    // The bus must exist before the adapter is built: a manifest grant is stamped when it is
    // created, and `totem-core` treats a Critical schema on a Thing mounted *after* that stamp as
    // newly mounted, downgrading a non-pinned RegisterSchema grant to `Ask`. A real host builds
    // adapters against a running bus, so this ordering mirrors production.
    let harness = TestHarness::new();
    let app = build_irrigation_adapter(config).expect("build the adapter");
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    pin_critical_surfaces(&harness);

    // Open two zones first, so stop-all has something to stop.
    for index in [0usize, 1] {
        harness
            .request(
                zone_path(index),
                schema_name(VALVE_SCHEMA_TAG),
                json!({ "active": true, "set_duration_secs": 120 }),
            )
            .await
            .expect("a correlated response");
        assert!(device.zone_open(index));
    }

    let stop = harness
        .request(
            format!("{PREFIX}/controller"),
            schema_name(IRRIGATION_CONTROL_SCHEMA_TAG),
            json!({ "action": "stop_all" }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(stop.schema, schema_name(IRRIGATION_CONTROL_SCHEMA_TAG));
    assert_eq!(stop.payload["action"], json!("stop_all"));
    assert!(
        device
            .targets()
            .iter()
            .any(|target| target == &format!("/cv?rsn=1&pw={PASSWORD_HASH}")),
        "stop-all must reach the controller: {:?}",
        device.targets()
    );
    assert!(!device.zone_open(0) && !device.zone_open(1));

    // Drop everything buffered so far, so the next controller Fact is the one the rain-delay
    // command causes rather than an earlier poll's.
    harness.drain_events();

    let delay = harness
        .request(
            format!("{PREFIX}/controller"),
            schema_name(IRRIGATION_CONTROL_SCHEMA_TAG),
            json!({ "action": "rain_delay", "hours": 24 }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(delay.payload["hours"], json!(24));
    assert!(
        device
            .targets()
            .iter()
            .any(|target| target == &format!("/cv?rd=24&pw={PASSWORD_HASH}")),
        "the rain delay must reach the controller: {:?}",
        device.targets()
    );
    assert_eq!(device.rain_delay_hours(), 24);

    let status = harness
        .next_fact_matching(
            format!("{PREFIX}/controller"),
            schema_name(IRRIGATION_STATUS_SCHEMA_TAG),
            FACT_TIMEOUT,
        )
        .await
        .expect("a controller status fact");
    assert_eq!(status.payload["rain_delay"], json!(true));
}

#[tokio::test]
async fn a_refused_command_never_reaches_the_controller() {
    let device = FakeController::spawn(Some(PASSWORD)).await;
    let config = sim_config(device.port).with_credential(ControllerCredential {
        password: PASSWORD.to_string(),
    });
    // The bus must exist before the adapter is built: a manifest grant is stamped when it is
    // created, and `totem-core` treats a Critical schema on a Thing mounted *after* that stamp as
    // newly mounted, downgrading a non-pinned RegisterSchema grant to `Ask`. A real host builds
    // adapters against a running bus, so this ordering mirrors production.
    let harness = TestHarness::new();
    let app = build_irrigation_adapter(config).expect("build the adapter");
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    pin_critical_surfaces(&harness);

    // A schema the zone Thing does not declare is refused by the bus before any handler runs.
    let bus_rejection = harness
        .request(
            zone_path(0),
            schema_name(IRRIGATION_STATUS_SCHEMA_TAG),
            json!({ "active": true }),
        )
        .await
        .expect("a correlated rejection");
    assert_eq!(bus_rejection.schema, SchemaName::request_rejected());

    // A payload this adapter cannot honour is refused by the codec and answered as
    // `adapter.error@1` with a stable code.
    let refused = harness
        .request(
            zone_path(0),
            schema_name(VALVE_SCHEMA_TAG),
            json!({ "set_duration_secs": 0 }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(refused.schema, schemas::adapter_error());
    assert_eq!(refused.payload["ok"], json!(false));
    assert_eq!(refused.payload["code"], json!("invalid_payload"));

    assert!(
        !device
            .targets()
            .iter()
            .any(|target| target.starts_with("/cm")),
        "a refused command must never reach the controller: {:?}",
        device.targets()
    );
    assert!(!device.zone_open(0));
}

#[tokio::test]
async fn a_wrong_device_password_is_refused_without_leaking_the_credential() {
    // Reads succeed so the zone Things exist; the write path still enforces the password.
    let device = FakeController::spawn_lenient_reads(PASSWORD).await;
    let config = sim_config(device.port).with_credential(ControllerCredential {
        password: "not-the-password".to_string(),
    });
    let harness = TestHarness::new();
    let app = build_irrigation_adapter(config).expect("build the adapter");
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    pin_critical_surfaces(&harness);

    let response = harness
        .request(
            zone_path(0),
            schema_name(VALVE_SCHEMA_TAG),
            json!({ "active": true, "set_duration_secs": 60 }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], json!("device_unauthorized"));

    let rendered = response.payload.to_string();
    assert!(!rendered.contains("not-the-password"));
    assert!(!rendered.contains(&md5_hex(b"not-the-password")));
    assert!(
        !device.zone_open(0),
        "an unauthorized run must not open a zone"
    );
}

#[tokio::test]
async fn a_wrong_device_password_mounts_nothing() {
    // With a controller that enforces the password on reads too, every document is refused, so no
    // Thing is mounted and the adapter still becomes ready.
    let device = FakeController::spawn(Some(PASSWORD)).await;
    let config = sim_config(device.port).with_credential(ControllerCredential {
        password: "not-the-password".to_string(),
    });
    let harness = TestHarness::new();
    let app = build_irrigation_adapter(config).expect("build the adapter");
    let _handle = harness
        .mount_app(app)
        .await
        .expect("the adapter must become ready even when the password is wrong");

    let zone = totem_adapter_sdk::totem_core::Path::new(zone_path(0)).expect("a valid path");
    assert!(
        harness.bus().paths().resolve(&zone).is_none(),
        "an unauthorized controller must not produce a zone Thing"
    );
    assert!(
        device.targets().iter().all(|target| target.contains("pw=")),
        "every request must still carry the (wrong) digest: {:?}",
        device.targets()
    );
}

#[tokio::test]
async fn a_controller_that_ignores_the_password_is_reached_without_one() {
    let device = FakeController::spawn(None).await;
    let harness = TestHarness::new();
    let app = build_irrigation_adapter(sim_config(device.port)).expect("build the adapter");
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    pin_critical_surfaces(&harness);

    harness
        .next_fact_matching(zone_path(0), schema_name(VALVE_SCHEMA_TAG), FACT_TIMEOUT)
        .await
        .expect("a zone fact from an unauthenticated controller");
    assert!(
        device
            .targets()
            .iter()
            .all(|target| !target.contains("pw=")),
        "no password parameter may be sent when none is configured: {:?}",
        device.targets()
    );
}

#[tokio::test]
async fn an_offline_controller_does_not_stop_the_adapter_from_becoming_ready() {
    // Nothing is listening on this port: the first poll fails, and readiness must still publish.
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind a port to learn a free one");
    let port = listener.local_addr().expect("local address").port();
    drop(listener);

    let harness = TestHarness::new();
    let app = build_irrigation_adapter(sim_config(port)).expect("build the adapter");
    let _handle = harness
        .mount_app(app)
        .await
        .expect("the adapter must become ready even with no controller");
}

#[tokio::test]
async fn the_probe_identifies_a_controller_and_refuses_a_stranger() {
    let device = FakeController::spawn(Some(PASSWORD)).await;
    let cidrs: Vec<String> = DEFAULT_DEVICE_CIDRS
        .iter()
        .map(|cidr| (*cidr).to_string())
        .collect();

    let probed: ProbedController = probe_controller(
        "127.0.0.1",
        device.port,
        &cidrs,
        Duration::from_secs(5),
        Some(PASSWORD_HASH),
    )
    .await
    .expect("a confirmed controller");
    assert_eq!(probed.device_name.as_deref(), Some("Sim Controller"));
    assert_eq!(probed.board_count, Some(1));
    assert_eq!(probed.implied_station_count, Some(8));

    let wrong = probe_controller(
        "127.0.0.1",
        device.port,
        &cidrs,
        Duration::from_secs(5),
        Some(&md5_hex(b"nope")),
    )
    .await;
    assert!(
        wrong.is_err(),
        "an unauthorized probe must not confirm a device"
    );

    let public = probe_controller(
        "203.0.113.5",
        device.port,
        &cidrs,
        Duration::from_secs(1),
        None,
    )
    .await;
    assert!(
        public.is_err(),
        "a public literal must be refused before any socket"
    );
}

#[tokio::test]
async fn a_zone_thing_reports_the_controller_state_it_was_asked_for() {
    // A regression guard for the mirror fields the HomeKit Bridge projection reads: one valve@1
    // Thing must carry both the Valve (D0) and the Irrigation System (CF) field names.
    let device = FakeController::spawn(Some(PASSWORD)).await;
    let config = sim_config(device.port).with_credential(ControllerCredential {
        password: PASSWORD.to_string(),
    });
    // The bus must exist before the adapter is built: a manifest grant is stamped when it is
    // created, and `totem-core` treats a Critical schema on a Thing mounted *after* that stamp as
    // newly mounted, downgrading a non-pinned RegisterSchema grant to `Ask`. A real host builds
    // adapters against a running bus, so this ordering mirrors production.
    let harness = TestHarness::new();
    let app = build_irrigation_adapter(config).expect("build the adapter");
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
    pin_critical_surfaces(&harness);

    harness
        .request(
            zone_path(4),
            schema_name(VALVE_SCHEMA_TAG),
            json!({ "active": true, "set_duration_secs": 240 }),
        )
        .await
        .expect("a correlated response");

    // The zone reported its idle state when it was mounted; wait for the running one.
    let fact = loop {
        let fact = harness
            .next_fact_matching(zone_path(4), schema_name(VALVE_SCHEMA_TAG), FACT_TIMEOUT)
            .await
            .expect("a zone fact");
        if fact.payload["on"] == json!(true) {
            break fact;
        }
    };
    for (field, expected) in [
        ("on", json!(true)),
        ("kind", json!("irrigation")),
        ("set_duration", json!(240)),
        ("program_mode", json!("active")),
        ("system_active", json!(true)),
        ("system_in_use", json!(true)),
    ] {
        assert_eq!(fact.payload[field], expected, "mirror {field}");
    }
    assert!(fact.payload["remaining_duration"].is_number());
    assert!(fact.payload["system_remaining_duration"].is_number());
}
