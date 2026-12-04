//! Simulated end-to-end tests: a real `totem-core` bus, a real adapter, a fake Govee device.
//!
//! The fake device is a real UDP socket on loopback that speaks the same JSON protocol a light
//! does: it answers `scan` with its identity and `devStatus` with its state, applies `turn`,
//! `brightness` and `colorwc`, and stays silent after a command exactly as a Govee device does
//! (commands are acknowledged only by asking for state). Nothing here leaves loopback, and no
//! wall-clock value affects an assertion — every wait is a bounded timeout on an observed event.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use totem_adapter_govee::schemas::color;
use totem_adapter_govee::{GoveeAdapter, GoveeAdapterConfig};
use totem_adapter_sdk::schemas::{brightness, color_temp, switch};
use totem_adapter_sdk::TestHarness;
use totem_core::{Event, PrincipalId, PrincipalKind, SchemaName, SubscriberClass};

/// A synthetic device identifier; no real device is addressed.
const DEVICE_ID: &str = "AA:BB:CC:DD:EE:FF";
const DEVICE_PATH: &str = "/govee/h6159-aa-bb-cc-dd-ee-ff";

#[derive(Debug, Clone)]
struct DeviceState {
    on_off: bool,
    brightness: u8,
    color: (u8, u8, u8),
    kelvin: u32,
}

impl Default for DeviceState {
    fn default() -> Self {
        Self {
            on_off: true,
            brightness: 50,
            color: (255, 0, 0),
            kelvin: 0,
        }
    }
}

/// Where the fake device is in holding back one status reply.
///
/// This is how a test forces the reply to a refresh query to reach the adapter only after the
/// reply that confirms a later command: the device reads its state when the query arrives, keeps
/// the answer, and sends it straight after the first status reply it sends once a `turn` has been
/// applied. Ordering is decided by the device, never by a timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldStage {
    /// Every status query is answered at once.
    Idle,
    /// The next status query will be answered late.
    Armed,
    /// A reply describing the state before any command is held back.
    Holding,
    /// The held reply was sent, after a reply describing the commanded state.
    Released,
}

struct Hold {
    stage: HoldStage,
    reply: Option<(Value, std::net::SocketAddr)>,
    turned: bool,
}

struct FakeDevice {
    addr: std::net::SocketAddr,
    state: Arc<Mutex<DeviceState>>,
    answers_status: Arc<AtomicBool>,
    hold: Arc<Mutex<Hold>>,
    stage_rx: watch::Receiver<HoldStage>,
    task: JoinHandle<()>,
}

fn data_of<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .get("msg")
        .and_then(|msg| msg.get("data"))
        .and_then(|data| data.get(key))
}

fn command_of(value: &Value) -> Option<&str> {
    value
        .get("msg")
        .and_then(|msg| msg.get("cmd"))
        .and_then(Value::as_str)
}

fn status_document(state: &DeviceState) -> Value {
    json!({
        "msg": {
            "cmd": "devStatus",
            "data": {
                "onOff": if state.on_off { 1 } else { 0 },
                "brightness": state.brightness,
                "color": { "r": state.color.0, "g": state.color.1, "b": state.color.2 },
                "colorTemInKelvin": state.kelvin
            }
        }
    })
}

fn scan_document() -> Value {
    json!({
        "msg": {
            "cmd": "scan",
            "data": {
                "ip": "127.0.0.1",
                "device": DEVICE_ID,
                "sku": "H6159",
                "bleVersionHard": "3.01.01",
                "bleVersionSoft": "1.02.01",
                "wifiVersionHard": "1.00.10",
                "wifiVersionSoft": "1.00.00"
            }
        }
    })
}

impl FakeDevice {
    async fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("fake device binds");
        let addr = socket.local_addr().expect("fake device address");
        let state = Arc::new(Mutex::new(DeviceState::default()));
        let answers_status = Arc::new(AtomicBool::new(true));
        let hold = Arc::new(Mutex::new(Hold {
            stage: HoldStage::Idle,
            reply: None,
            turned: false,
        }));
        let (stage_tx, stage_rx) = watch::channel(HoldStage::Idle);
        let loop_state = Arc::clone(&state);
        let loop_answers = Arc::clone(&answers_status);
        let loop_hold = Arc::clone(&hold);

        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 8192];
            loop {
                let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                    break;
                };
                let Some(bytes) = buffer.get(..len) else {
                    continue;
                };
                let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
                    continue;
                };
                let Some(command) = command_of(&value) else {
                    continue;
                };
                let mut late = None;
                let reply = match command {
                    "scan" => Some(scan_document()),
                    "devStatus" if loop_answers.load(Ordering::Relaxed) => {
                        let document = status_document(&loop_state.lock());
                        let mut hold = loop_hold.lock();
                        match hold.stage {
                            HoldStage::Armed => {
                                hold.stage = HoldStage::Holding;
                                hold.reply = Some((document, from));
                                let _ = stage_tx.send(HoldStage::Holding);
                                None
                            }
                            HoldStage::Holding if hold.turned => {
                                hold.stage = HoldStage::Released;
                                late = hold.reply.take();
                                Some(document)
                            }
                            _ => Some(document),
                        }
                    }
                    "turn" => {
                        if let Some(value) = data_of(&value, "value").and_then(Value::as_i64) {
                            loop_state.lock().on_off = value != 0;
                        }
                        let mut hold = loop_hold.lock();
                        if hold.stage == HoldStage::Holding {
                            hold.turned = true;
                        }
                        None
                    }
                    "brightness" => {
                        if let Some(value) = data_of(&value, "value").and_then(Value::as_i64) {
                            loop_state.lock().brightness = value.clamp(1, 100) as u8;
                        }
                        None
                    }
                    "colorwc" => {
                        let kelvin = data_of(&value, "colorTemInKelvin")
                            .and_then(Value::as_i64)
                            .unwrap_or(0);
                        let color = data_of(&value, "color");
                        let mut guard = loop_state.lock();
                        if kelvin > 0 {
                            guard.kelvin = kelvin as u32;
                            guard.color = (0, 0, 0);
                        } else {
                            guard.kelvin = 0;
                            if let Some(color) = color {
                                guard.color = (
                                    color.get("r").and_then(Value::as_u64).unwrap_or(0) as u8,
                                    color.get("g").and_then(Value::as_u64).unwrap_or(0) as u8,
                                    color.get("b").and_then(Value::as_u64).unwrap_or(0) as u8,
                                );
                            }
                        }
                        None
                    }
                    _ => None,
                };
                if let Some(reply) = reply {
                    if let Ok(bytes) = serde_json::to_vec(&reply) {
                        let _ = socket.send_to(&bytes, from).await;
                    }
                }
                if let Some((reply, to)) = late {
                    if let Ok(bytes) = serde_json::to_vec(&reply) {
                        let _ = socket.send_to(&bytes, to).await;
                    }
                    let _ = stage_tx.send(HoldStage::Released);
                }
            }
        });

        Self {
            addr,
            state,
            answers_status,
            hold,
            stage_rx,
            task,
        }
    }

    /// Makes the device answer the next status query late (see [`HoldStage`]).
    fn hold_next_status_reply(&self) {
        let mut hold = self.hold.lock();
        hold.stage = HoldStage::Armed;
        hold.reply = None;
        hold.turned = false;
    }

    /// Waits, bounded, until the hold reaches `stage`.
    async fn reached(&self, stage: HoldStage) {
        let mut rx = self.stage_rx.clone();
        tokio::time::timeout(Duration::from_secs(3), rx.wait_for(|now| *now == stage))
            .await
            .unwrap_or_else(|_| panic!("the fake device never reached {stage:?}"))
            .expect("the fake device is running");
    }

    fn set_brightness(&self, brightness: u8) {
        self.state.lock().brightness = brightness;
    }

    fn snapshot(&self) -> DeviceState {
        self.state.lock().clone()
    }

    fn set_answers_status(&self, answers: bool) {
        self.answers_status.store(answers, Ordering::Relaxed);
    }
}

impl Drop for FakeDevice {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn config(device: &FakeDevice) -> GoveeAdapterConfig {
    GoveeAdapterConfig::new()
        .with_bind_addr("127.0.0.1:0")
        .with_multicast_addr(device.addr.to_string())
        .with_command_port(device.addr.port())
        .with_discovery_wait(Duration::from_secs(3))
        .with_request_budget(Duration::from_millis(300), 2)
        .with_intervals(Duration::from_secs(30), Duration::from_secs(30))
}

/// Awaits the fact the adapter published to confirm the Request that `response` answers.
///
/// The confirmation is the fact caused by that Request. Waiting for it by causation means a fact
/// that was already queued (the start-up state, a refresh) can never be taken for it.
async fn fact_confirming(harness: &TestHarness, response: &Event, schema: SchemaName) -> Event {
    let request = response
        .causality
        .caused_by
        .expect("a response names the Request it answers");
    next_fact_where(harness, schema, |fact| {
        fact.causality.caused_by == Some(request)
    })
    .await
}

/// Awaits the next fact of `schema` on the device's path that satisfies `wanted`, within one
/// bounded wait. Facts that do not satisfy it are consumed.
async fn next_fact_where(
    harness: &TestHarness,
    schema: SchemaName,
    wanted: impl Fn(&Event) -> bool,
) -> Event {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let fact = harness
            .next_fact_matching(DEVICE_PATH, schema.clone(), left)
            .await
            .expect("the awaited fact");
        if wanted(&fact) {
            return fact;
        }
    }
}

async fn boot() -> (TestHarness, GoveeAdapter, FakeDevice) {
    let device = FakeDevice::start().await;
    let harness = TestHarness::new();
    let adapter = GoveeAdapter::build(config(&device)).expect("adapter builds");
    harness
        .mount_app(adapter.app())
        .await
        .expect("adapter becomes ready");
    adapter
        .wait_discovered()
        .await
        .expect("the fake device is discovered");
    (harness, adapter, device)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_mounts_the_device_and_publishes_its_state() {
    let (harness, _adapter, device) = boot().await;

    let switch_fact = harness
        .next_fact_matching("/govee/**", switch(), Duration::from_secs(3))
        .await
        .expect("a switch fact");
    assert_eq!(switch_fact.path.as_str(), DEVICE_PATH);
    assert_eq!(switch_fact.payload["on"], json!(true));

    let brightness_fact = harness
        .next_fact_matching("/govee/**", brightness(), Duration::from_secs(3))
        .await
        .expect("a brightness fact");
    let level = brightness_fact.payload["level"]
        .as_f64()
        .expect("a numeric level");
    assert!((level - 0.5).abs() <= 0.01, "level was {level}");

    let color_fact = harness
        .next_fact_matching("/govee/**", color(), Duration::from_secs(3))
        .await
        .expect("a colour fact");
    assert!((color_fact.payload["hue"].as_f64().expect("hue") - 0.0).abs() <= 0.5);
    assert!((color_fact.payload["saturation"].as_f64().expect("sat") - 1.0).abs() <= 0.01);

    // The device was asked, not assumed.
    assert_eq!(device.snapshot().brightness, 50);
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_request_is_confirmed_by_the_device_status_reply() {
    let (harness, _adapter, device) = boot().await;
    harness.drain_events();

    let response = harness
        .request(DEVICE_PATH, switch(), json!({ "on": false }))
        .await
        .expect("a correlated response");
    assert_eq!(response.payload["on"], json!(false));
    assert!(!device.snapshot().on_off, "the device really turned off");

    let fact = fact_confirming(&harness, &response, switch()).await;
    assert_eq!(fact.payload["on"], json!(false));
    harness.shutdown();
}

/// The interleaving that failed in CI, forced. `wait_discovered` resolves when the Thing is
/// mounted, which is before the loop publishes the start-up state, so a drain right after it can
/// run before that state is on the bus. Not draining at all leaves exactly that queue: the
/// start-up `on` fact ahead of the confirmation of the test's own Request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_confirmation_is_found_behind_a_start_up_fact_still_queued() {
    let (harness, _adapter, device) = boot().await;

    let response = harness
        .request(DEVICE_PATH, switch(), json!({ "on": false }))
        .await
        .expect("a correlated response");
    assert_eq!(response.payload["on"], json!(false));
    assert!(!device.snapshot().on_off, "the device really turned off");

    let fact = fact_confirming(&harness, &response, switch()).await;
    assert_eq!(fact.payload["on"], json!(false));
    harness.shutdown();
}

/// A refresh query goes out before a command, and its reply (still `on`) reaches the adapter only
/// after the reply that confirmed `off`. That late reply describes the light before the command;
/// publishing it would show the light bouncing back on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_reply_requested_before_a_command_never_overwrites_its_confirmation() {
    let device = FakeDevice::start().await;
    let harness = TestHarness::new();
    // Refreshes every 20ms, so one is in flight whenever a command goes out. A reply may stay in
    // flight for one attempt's timeout, generous here so a loaded machine cannot outlast it.
    let adapter = GoveeAdapter::build(
        config(&device)
            .with_request_budget(Duration::from_secs(2), 0)
            .with_intervals(Duration::from_secs(30), Duration::from_millis(20)),
    )
    .expect("adapter builds");
    harness
        .mount_app(adapter.app())
        .await
        .expect("adapter becomes ready");
    adapter
        .wait_discovered()
        .await
        .expect("the fake device is discovered");
    // The start-up state is published once; nothing changes it until the Request.
    let start_up = harness
        .next_fact_matching(DEVICE_PATH, switch(), Duration::from_secs(3))
        .await
        .expect("the start-up switch fact");
    assert_eq!(start_up.payload["on"], json!(true));

    // The device reads its state (on) for the next refresh query and keeps the answer back.
    device.hold_next_status_reply();
    device.reached(HoldStage::Holding).await;

    let response = harness
        .request(DEVICE_PATH, switch(), json!({ "on": false }))
        .await
        .expect("a correlated response");
    assert_eq!(response.payload["on"], json!(false));

    // The held `on` reply is on the wire, behind the reply that confirmed `off`. A brightness the
    // device reports only in replies sent after it marks the point where the adapter has handled
    // the held reply.
    device.reached(HoldStage::Released).await;
    device.set_brightness(77);
    next_fact_where(&harness, brightness(), |fact| {
        fact.payload["level"]
            .as_f64()
            .is_some_and(|level| (level - 0.77).abs() <= 0.01)
    })
    .await;

    let mut published = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(DEVICE_PATH, switch(), Duration::ZERO)
        .await
    {
        published.push(fact.payload["on"].clone());
    }
    assert!(!published.is_empty(), "the confirmation was published");
    assert!(
        published.iter().all(|on| *on == json!(false)),
        "after the confirmed off the light was published as {published:?}"
    );
    assert!(!device.snapshot().on_off);
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn brightness_colour_and_temperature_requests_reach_the_device() {
    let (harness, _adapter, device) = boot().await;
    harness.drain_events();

    let response = harness
        .request(DEVICE_PATH, brightness(), json!({ "level": 1.0 }))
        .await
        .expect("a brightness response");
    assert_eq!(response.payload["level"], json!(1.0));
    assert_eq!(device.snapshot().brightness, 100);

    let response = harness
        .request(
            DEVICE_PATH,
            color(),
            json!({ "hue": 120.0, "saturation": 1.0 }),
        )
        .await
        .expect("a colour response");
    assert!((response.payload["hue"].as_f64().expect("hue") - 120.0).abs() <= 1.0);
    assert_eq!(device.snapshot().color, (0, 255, 0));

    let response = harness
        .request(DEVICE_PATH, color_temp(), json!({ "kelvin": 4_000 }))
        .await
        .expect("a colour temperature response");
    assert_eq!(
        response.payload["kelvin"],
        json!(4_000),
        "response payload was {}",
        response.payload
    );
    assert_eq!(device.snapshot().kelvin, 4_000);
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_to_a_silent_device_times_out_within_the_budget() {
    let (harness, _adapter, device) = boot().await;
    device.set_answers_status(false);
    harness.drain_events();

    let started = Instant::now();
    let response = harness
        .request(DEVICE_PATH, switch(), json!({ "on": false }))
        .await
        .expect("a correlated error response");
    let elapsed = started.elapsed();

    assert_eq!(response.payload["ok"], json!(false));
    assert_eq!(response.payload["code"], json!("device_timeout"));
    // Three attempts of 300ms each, and never the request's own 2s deadline.
    assert!(
        elapsed >= Duration::from_millis(500),
        "the adapter must actually wait for the device: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1_900),
        "the retry budget must be bounded: {elapsed:?}"
    );
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ungranted_principal_cannot_switch_the_light() {
    let (harness, _adapter, _device) = boot().await;
    let stranger = harness
        .register_principal(
            "/principals/stranger",
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .expect("principal registers");
    assert_ne!(stranger, PrincipalId::root());

    harness
        .assert_request_denied(&stranger, DEVICE_PATH, switch(), json!({ "on": false }))
        .await;
    harness.shutdown();
}
