//! Simulated end-to-end tests: a real `totem-core` bus, a real adapter, fake WiZ devices.
//!
//! Each fake device is a real UDP socket on loopback that speaks the same JSON the devices do: it
//! answers `getSystemConfig` with its MAC and module name, `getPilot` with its state, and applies
//! `setPilot` (acknowledging it, or refusing it when told to). Nothing leaves loopback, and every
//! wait is a bounded timeout on an observed event.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use totem_adapter_sdk::schemas::{brightness, color_temp, switch};
use totem_adapter_sdk::TestHarness;
use totem_adapter_wiz::schemas::color;
use totem_adapter_wiz::{WizAdapter, WizAdapterConfig};
use totem_core::{Event, PrincipalId, PrincipalKind, SchemaName, SubscriberClass};

const COLOR_MAC: &str = "a8bb5006033d";
const COLOR_PATH: &str = "/wiz/light-a8bb5006033d";
const PLUG_MAC: &str = "a8bb50aabbcc";
const PLUG_PATH: &str = "/wiz/plug-a8bb50aabbcc";

#[derive(Debug, Clone)]
struct Bulb {
    state: bool,
    dimming: u8,
    temp: Option<u32>,
    rgb: Option<(u8, u8, u8)>,
}

impl Default for Bulb {
    fn default() -> Self {
        Self {
            state: true,
            dimming: 50,
            temp: None,
            rgb: Some((255, 0, 0)),
        }
    }
}

/// Where the fake device is in holding back one state reply (see the fencing test).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldStage {
    Idle,
    Armed,
    Holding,
    Released,
}

struct Hold {
    stage: HoldStage,
    reply: Option<(Value, std::net::SocketAddr)>,
    changed: bool,
}

struct FakeDevice {
    addr: std::net::SocketAddr,
    state: Arc<Mutex<Bulb>>,
    answers: Arc<AtomicBool>,
    refuses: Arc<AtomicBool>,
    hold: Arc<Mutex<Hold>>,
    stage_rx: watch::Receiver<HoldStage>,
    task: JoinHandle<()>,
}

fn pilot_document(mac: &str, bulb: &Bulb) -> Value {
    let mut result = json!({
        "mac": mac,
        "rssi": -60,
        "state": bulb.state,
        "sceneId": 0,
        "dimming": bulb.dimming,
    });
    if let Some(temp) = bulb.temp {
        result["temp"] = json!(temp);
    }
    if let Some((r, g, b)) = bulb.rgb {
        result["r"] = json!(r);
        result["g"] = json!(g);
        result["b"] = json!(b);
        result["c"] = json!(0);
        result["w"] = json!(0);
    }
    json!({ "method": "getPilot", "env": "pro", "result": result })
}

impl FakeDevice {
    async fn start(mac: &'static str, module: &'static str) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("fake device binds");
        let addr = socket.local_addr().expect("fake device address");
        let state = Arc::new(Mutex::new(Bulb::default()));
        let answers = Arc::new(AtomicBool::new(true));
        let refuses = Arc::new(AtomicBool::new(false));
        let hold = Arc::new(Mutex::new(Hold {
            stage: HoldStage::Idle,
            reply: None,
            changed: false,
        }));
        let (stage_tx, stage_rx) = watch::channel(HoldStage::Idle);
        let (loop_state, loop_answers, loop_refuses, loop_hold) = (
            Arc::clone(&state),
            Arc::clone(&answers),
            Arc::clone(&refuses),
            Arc::clone(&hold),
        );

        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            loop {
                let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                    break;
                };
                if !loop_answers.load(Ordering::Relaxed) {
                    continue;
                }
                let Ok(request) = serde_json::from_slice::<Value>(&buffer[..len]) else {
                    continue;
                };
                let method = request["method"].as_str().unwrap_or_default().to_string();
                let params = request["params"].clone();
                let mut late = None;
                let reply = match method.as_str() {
                    "getSystemConfig" => Some(json!({
                        "method": "getSystemConfig",
                        "env": "pro",
                        "result": {
                            "mac": mac, "homeId": 1, "roomId": 2, "rgn": "us",
                            "moduleName": module, "fwVersion": "1.30.0"
                        }
                    })),
                    "getPilot" => {
                        let document = pilot_document(mac, &loop_state.lock());
                        let mut hold = loop_hold.lock();
                        match hold.stage {
                            HoldStage::Armed => {
                                hold.stage = HoldStage::Holding;
                                hold.reply = Some((document, from));
                                let _ = stage_tx.send(HoldStage::Holding);
                                None
                            }
                            HoldStage::Holding if hold.changed => {
                                hold.stage = HoldStage::Released;
                                late = hold.reply.take();
                                Some(document)
                            }
                            _ => Some(document),
                        }
                    }
                    "setPilot" if loop_refuses.load(Ordering::Relaxed) => Some(json!({
                        "method": "setPilot",
                        "env": "pro",
                        "error": { "code": -32600, "message": "Invalid Request" }
                    })),
                    "setPilot" => {
                        let mut bulb = loop_state.lock();
                        if let Some(on) = params["state"].as_bool() {
                            bulb.state = on;
                        }
                        if let Some(dimming) = params["dimming"].as_u64() {
                            bulb.dimming = dimming.clamp(10, 100) as u8;
                        }
                        if let Some(temp) = params["temp"].as_u64() {
                            bulb.temp = Some(temp as u32);
                            bulb.rgb = None;
                        }
                        if let (Some(r), Some(g), Some(b)) = (
                            params["r"].as_u64(),
                            params["g"].as_u64(),
                            params["b"].as_u64(),
                        ) {
                            bulb.rgb = Some((r as u8, g as u8, b as u8));
                            bulb.temp = None;
                        }
                        let mut hold = loop_hold.lock();
                        if hold.stage == HoldStage::Holding {
                            hold.changed = true;
                        }
                        Some(
                            json!({ "method": "setPilot", "env": "pro", "result": { "success": true } }),
                        )
                    }
                    _ => None,
                };
                if let Some(reply) = reply {
                    let _ = socket
                        .send_to(&serde_json::to_vec(&reply).expect("json"), from)
                        .await;
                }
                if let Some((reply, to)) = late {
                    let _ = socket
                        .send_to(&serde_json::to_vec(&reply).expect("json"), to)
                        .await;
                    let _ = stage_tx.send(HoldStage::Released);
                }
            }
        });

        Self {
            addr,
            state,
            answers,
            refuses,
            hold,
            stage_rx,
            task,
        }
    }

    fn snapshot(&self) -> Bulb {
        self.state.lock().clone()
    }

    fn set_answers(&self, answers: bool) {
        self.answers.store(answers, Ordering::Relaxed);
    }

    fn set_refuses(&self, refuses: bool) {
        self.refuses.store(refuses, Ordering::Relaxed);
    }

    fn hold_next_state_reply(&self) {
        let mut hold = self.hold.lock();
        hold.stage = HoldStage::Armed;
        hold.reply = None;
        hold.changed = false;
    }

    async fn reached(&self, stage: HoldStage) {
        let mut rx = self.stage_rx.clone();
        tokio::time::timeout(Duration::from_secs(3), rx.wait_for(|now| *now == stage))
            .await
            .unwrap_or_else(|_| panic!("the fake device never reached {stage:?}"))
            .expect("the fake device is running");
    }
}

impl Drop for FakeDevice {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A loopback address where nothing answers.
async fn silent() -> (UdpSocket, std::net::SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = socket.local_addr().expect("addr");
    (socket, addr)
}

fn config(broadcast: std::net::SocketAddr) -> WizAdapterConfig {
    WizAdapterConfig::new()
        .with_bind_addr("127.0.0.1:0")
        .with_broadcast_addr(broadcast.to_string())
        .with_discovery_wait(Duration::from_secs(3))
        .with_request_budget(Duration::from_millis(300), 2)
        .with_intervals(Duration::from_secs(30), Duration::from_secs(30))
}

fn listed(harness: &TestHarness, path: &str) -> bool {
    let path = totem_core::Path::new(path).expect("a path");
    harness.bus().paths().resolve(&path).is_some()
}

async fn next_fact_where(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    wanted: impl Fn(&Event) -> bool,
) -> Event {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let fact = harness
            .next_fact_matching(path, schema.clone(), left)
            .await
            .expect("the awaited fact");
        if wanted(&fact) {
            return fact;
        }
    }
}

async fn boot(device: &FakeDevice) -> (TestHarness, WizAdapter) {
    let harness = TestHarness::new();
    let adapter = WizAdapter::build(config(device.addr)).expect("adapter builds");
    harness
        .mount_app(adapter.app())
        .await
        .expect("adapter becomes ready");
    adapter
        .wait_discovered()
        .await
        .expect("the fake device is found");
    (harness, adapter)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_mounts_the_light_and_publishes_its_state() {
    let device = FakeDevice::start(COLOR_MAC, "ESP01_SHRGB_03").await;
    let (harness, _adapter) = boot(&device).await;

    let on = harness
        .next_fact_matching("/wiz/**", switch(), Duration::from_secs(3))
        .await
        .expect("a switch fact");
    assert_eq!(on.path.as_str(), COLOR_PATH);
    assert_eq!(on.payload["on"], json!(true));
    let level = harness
        .next_fact_matching(COLOR_PATH, brightness(), Duration::from_secs(3))
        .await
        .expect("a brightness fact");
    assert!((level.payload["level"].as_f64().expect("level") - 0.5).abs() < 0.01);
    let colour = harness
        .next_fact_matching(COLOR_PATH, color(), Duration::from_secs(3))
        .await
        .expect("a colour fact");
    assert!(colour.payload["hue"].as_f64().expect("hue").abs() < 0.5);
    assert!((colour.payload["saturation"].as_f64().expect("sat") - 1.0).abs() < 0.01);
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_request_is_confirmed_by_the_lights_own_state() {
    let device = FakeDevice::start(COLOR_MAC, "ESP01_SHRGB_03").await;
    let (harness, _adapter) = boot(&device).await;

    let response = harness
        .request(COLOR_PATH, switch(), json!({ "on": false }))
        .await
        .expect("a correlated response");
    assert_eq!(response.payload["on"], json!(false), "{}", response.payload);
    assert!(!device.snapshot().state, "the light really turned off");
    let request = response.causality.caused_by.expect("names its request");
    next_fact_where(&harness, COLOR_PATH, switch(), |fact| {
        fact.causality.caused_by == Some(request)
    })
    .await;
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn brightness_colour_and_temperature_reach_the_light() {
    let device = FakeDevice::start(COLOR_MAC, "ESP01_SHRGB_03").await;
    let (harness, _adapter) = boot(&device).await;

    let response = harness
        .request(COLOR_PATH, brightness(), json!({ "level": 0.3 }))
        .await
        .expect("a brightness response");
    assert!((response.payload["level"].as_f64().expect("level") - 0.3).abs() < 0.01);
    assert_eq!(device.snapshot().dimming, 30);

    let response = harness
        .request(
            COLOR_PATH,
            color(),
            json!({ "hue": 120.0, "saturation": 1.0 }),
        )
        .await
        .expect("a colour response");
    assert!((response.payload["hue"].as_f64().expect("hue") - 120.0).abs() < 1.0);
    assert_eq!(device.snapshot().rgb, Some((0, 255, 0)));

    let response = harness
        .request(COLOR_PATH, color_temp(), json!({ "kelvin": 9_000 }))
        .await
        .expect("a colour temperature response");
    assert_eq!(
        response.payload["kelvin"],
        json!(6_500),
        "{}",
        response.payload
    );
    assert_eq!(
        device.snapshot().temp,
        Some(6_500),
        "kept within what the light accepts"
    );

    // A level of zero turns the light off.
    let response = harness
        .request(COLOR_PATH, brightness(), json!({ "level": 0.0 }))
        .await
        .expect("a brightness response");
    assert_eq!(
        response.payload["level"],
        json!(0.0),
        "{}",
        response.payload
    );
    assert!(!device.snapshot().state);
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plug_switches_but_refuses_brightness() {
    let device = FakeDevice::start(PLUG_MAC, "ESP10_SOCKET_06").await;
    let (harness, _adapter) = boot(&device).await;
    assert!(listed(&harness, PLUG_PATH));

    let response = harness
        .request(PLUG_PATH, switch(), json!({ "on": false }))
        .await
        .expect("a switch response");
    assert_eq!(response.payload["on"], json!(false));

    let before = device.snapshot();
    if let Ok(response) = harness
        .request(PLUG_PATH, brightness(), json!({ "level": 0.5 }))
        .await
    {
        assert_eq!(response.payload["ok"], json!(false), "{}", response.payload);
    }
    assert_eq!(
        device.snapshot().dimming,
        before.dimming,
        "the plug was not dimmed"
    );
    harness.shutdown();
}

/// A refresh goes out before a command, and its reply (still `on`) reaches the adapter only
/// after the reply that confirmed `off`. Publishing it would show the light bouncing back on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_reply_from_before_a_command_never_overwrites_its_confirmation() {
    let device = FakeDevice::start(COLOR_MAC, "ESP01_SHRGB_03").await;
    let harness = TestHarness::new();
    let adapter = WizAdapter::build(
        config(device.addr)
            .with_request_budget(Duration::from_secs(2), 0)
            .with_intervals(Duration::from_secs(30), Duration::from_millis(20)),
    )
    .expect("adapter builds");
    harness
        .mount_app(adapter.app())
        .await
        .expect("adapter becomes ready");
    adapter.wait_discovered().await.expect("found");
    let start_up = harness
        .next_fact_matching(COLOR_PATH, switch(), Duration::from_secs(3))
        .await
        .expect("the start-up switch fact");
    assert_eq!(start_up.payload["on"], json!(true));

    device.hold_next_state_reply();
    device.reached(HoldStage::Holding).await;
    let response = harness
        .request(COLOR_PATH, switch(), json!({ "on": false }))
        .await
        .expect("a correlated response");
    assert_eq!(response.payload["on"], json!(false));

    device.reached(HoldStage::Released).await;
    device.state.lock().dimming = 77;
    next_fact_where(&harness, COLOR_PATH, brightness(), |fact| {
        fact.payload["level"]
            .as_f64()
            .is_some_and(|level| (level - 0.77).abs() < 0.01)
    })
    .await;

    let mut published = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(COLOR_PATH, switch(), Duration::ZERO)
        .await
    {
        published.push(fact.payload["on"].clone());
    }
    assert!(!published.is_empty(), "the confirmation was published");
    assert!(
        published.iter().all(|on| *on == json!(false)),
        "after the confirmed off the light was published as {published:?}"
    );
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_to_a_silent_light_times_out_within_the_budget() {
    let device = FakeDevice::start(COLOR_MAC, "ESP01_SHRGB_03").await;
    let (harness, _adapter) = boot(&device).await;
    device.set_answers(false);

    let started = Instant::now();
    let response = harness
        .request(COLOR_PATH, switch(), json!({ "on": false }))
        .await
        .expect("a correlated error response");
    let elapsed = started.elapsed();
    assert_eq!(response.payload["ok"], json!(false));
    assert_eq!(response.payload["code"], json!("device_timeout"));
    assert!(
        elapsed >= Duration::from_millis(500),
        "waited for the light: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1_900),
        "bounded: {elapsed:?}"
    );
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_the_light_refuses_is_answered_as_refused() {
    let device = FakeDevice::start(COLOR_MAC, "ESP01_SHRGB_03").await;
    let (harness, _adapter) = boot(&device).await;
    device.set_refuses(true);

    let response = harness
        .request(COLOR_PATH, switch(), json!({ "on": false }))
        .await
        .expect("a correlated error response");
    assert_eq!(response.payload["ok"], json!(false));
    assert_eq!(
        response.payload["code"],
        json!("device_refused"),
        "{}",
        response.payload
    );
    assert!(device.snapshot().state, "nothing changed");
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_light_given_by_address_is_found_without_the_broadcast() {
    let device = FakeDevice::start(COLOR_MAC, "ESP15_SHTW1_01").await;
    let (_quiet, nobody) = silent().await;
    let harness = TestHarness::new();
    let adapter = WizAdapter::build(config(nobody).with_static_targets([device.addr.to_string()]))
        .expect("adapter builds");
    harness
        .mount_app(adapter.app())
        .await
        .expect("adapter becomes ready");
    adapter
        .wait_discovered()
        .await
        .expect("found by its address");

    let on = harness
        .next_fact_matching(COLOR_PATH, switch(), Duration::from_secs(3))
        .await
        .expect("a switch fact");
    assert_eq!(on.payload["on"], json!(true));
    // A tunable white light is not offered colour.
    let response = harness
        .request(
            COLOR_PATH,
            color(),
            json!({ "hue": 10.0, "saturation": 1.0 }),
        )
        .await;
    if let Ok(response) = response {
        assert_eq!(response.payload["ok"], json!(false), "{}", response.payload);
    }
    assert_eq!(
        device.snapshot().rgb,
        Some((255, 0, 0)),
        "the colour was not changed"
    );
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entered_light_is_listed_at_once_and_comes_online_when_it_answers() {
    let device = FakeDevice::start(COLOR_MAC, "ESP01_SHRGB_03").await;
    device.set_answers(false);
    let (_quiet, nobody) = silent().await;
    let harness = TestHarness::new();
    let adapter = WizAdapter::build(
        config(nobody)
            .with_entered_lights([("porch".to_string(), device.addr.to_string())])
            .with_request_budget(Duration::from_millis(100), 0)
            .with_intervals(Duration::from_millis(100), Duration::from_secs(30)),
    )
    .expect("adapter builds");
    harness
        .mount_app(adapter.app())
        .await
        .expect("adapter becomes ready");

    assert!(listed(&harness, "/wiz/porch"), "listed before it answers");
    let response = harness
        .request("/wiz/porch", switch(), json!({ "on": false }))
        .await
        .expect("a correlated error response");
    assert_eq!(response.payload["ok"], json!(false));
    assert_eq!(
        response.payload["code"],
        json!("device_unreachable"),
        "{}",
        response.payload
    );

    // The light comes on and answers the next question.
    device.set_answers(true);
    let on = harness
        .next_fact_matching("/wiz/**", switch(), Duration::from_secs(3))
        .await
        .expect("a switch fact once it answers");
    assert_eq!(
        on.path.as_str(),
        "/wiz/porch",
        "it keeps the place it was listed at"
    );
    assert!(!listed(&harness, COLOR_PATH), "listed once");

    let response = harness
        .request("/wiz/porch", switch(), json!({ "on": false }))
        .await
        .expect("a response");
    assert_eq!(response.payload["on"], json!(false), "{}", response.payload);
    assert!(!device.snapshot().state);
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ungranted_principal_cannot_switch_the_light() {
    let device = FakeDevice::start(COLOR_MAC, "ESP01_SHRGB_03").await;
    let (harness, _adapter) = boot(&device).await;
    let stranger = harness
        .register_principal(
            "/principals/stranger",
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .expect("principal registers");
    assert_ne!(stranger, PrincipalId::root());
    harness
        .assert_request_denied(&stranger, COLOR_PATH, switch(), json!({ "on": false }))
        .await;
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn color_accepts_hex_rgb_and_hs_for_ff6a00_and_preserves_dimming() {
    let device = FakeDevice::start(COLOR_MAC, "ESP01_SHRGB_03").await;
    let (harness, _adapter) = boot(&device).await;

    // Dim to 20% first, matching the real-home scenario.
    let dim = harness
        .request(COLOR_PATH, brightness(), json!({ "level": 0.2 }))
        .await
        .expect("brightness response");
    assert!((dim.payload["level"].as_f64().expect("level") - 0.2).abs() < 0.01);
    assert_eq!(device.snapshot().dimming, 20);

    // 1. Canonical HS payload for #FF6A00 (hue=24.94, saturation=1.0).
    let hs_resp = harness
        .request(
            COLOR_PATH,
            color(),
            json!({ "hue": 24.94, "saturation": 1.0 }),
        )
        .await
        .expect("hs color response");
    assert_eq!(device.snapshot().rgb, Some((255, 106, 0)));
    assert_eq!(device.snapshot().dimming, 20, "dimming must stay at 20%");
    assert!((hs_resp.payload["hue"].as_f64().expect("hue") - 24.94).abs() < 0.1);
    assert!((hs_resp.payload["saturation"].as_f64().expect("sat") - 1.0).abs() < 0.01);

    // 2. Direct RGB payload { r: 255, g: 106, b: 0 } on color@1.
    let rgb_resp = harness
        .request(
            COLOR_PATH,
            color(),
            json!({ "r": 255, "g": 106, "b": 0 }),
        )
        .await
        .expect("rgb color response");
    assert_eq!(rgb_resp.payload["ok"], Value::Null, "must not be an error: {}", rgb_resp.payload);
    assert_eq!(device.snapshot().rgb, Some((255, 106, 0)));
    assert!((rgb_resp.payload["hue"].as_f64().expect("hue") - 24.94).abs() < 0.1);

    // 3. Hex payload { hex: "#FF6A00" } on color@1.
    let hex_resp = harness
        .request(COLOR_PATH, color(), json!({ "hex": "#FF6A00" }))
        .await
        .expect("hex color response");
    assert_eq!(hex_resp.payload["ok"], Value::Null, "must not be an error: {}", hex_resp.payload);
    assert_eq!(device.snapshot().rgb, Some((255, 106, 0)));
    assert!((hex_resp.payload["hue"].as_f64().expect("hue") - 24.94).abs() < 0.1);

    // 4. Partial update { saturation: 0.5 } keeps current hue (~24.94) and updates saturation.
    let partial_resp = harness
        .request(COLOR_PATH, color(), json!({ "saturation": 0.5 }))
        .await
        .expect("partial color response");
    assert!((partial_resp.payload["hue"].as_f64().expect("hue") - 24.94).abs() < 1.0);
    assert!((partial_resp.payload["saturation"].as_f64().expect("sat") - 0.5).abs() < 0.05);

    harness.shutdown();
}
