//! Simulated end-to-end tests: a real `totem-core` bus, a real adapter, a fake LIFX device.
//!
//! The fake device is a real UDP socket on loopback that speaks the same binary protocol a
//! light does: it answers `GetService`, `GetLabel`, `GetVersion`, `GetColor` and
//! `GetColorZones`, and it applies `SetPower` / `SetColor` / `SetColorZones` and echoes the
//! request's sequence number exactly as a device does. Nothing here leaves loopback, and no
//! wall-clock value affects an assertion — every wait is a bounded timeout on an observed event.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;

use totem_adapter_lifx::packet::{
    decode_packet, encode_packet_vec, Hsbk, Label, LifxPayload, MacAddress, MessageType,
    PacketHeader, TargetField, MAX_DATAGRAM_LEN,
};
use totem_adapter_lifx::schemas::color;
use totem_adapter_lifx::{LifxAdapter, LifxAdapterConfig};
use totem_adapter_sdk::schemas::{brightness, color_temp, switch};
use totem_adapter_sdk::TestHarness;
use totem_core::{Event, PrincipalId, PrincipalKind, SchemaName, SubscriberClass};

/// A synthetic device address in LIFX's vendor range; no real device is addressed.
const DEVICE_MAC: MacAddress = MacAddress::new([0xd0, 0x73, 0xd5, 0x00, 0x00, 0x01]);
const DEVICE_LABEL: &str = "Kitchen Lamp";
const DEVICE_PATH: &str = "/lifx/kitchen-lamp";

/// How the fake device behaves.
#[derive(Debug, Clone, Copy)]
struct FakeDeviceConfig {
    /// Number of zones; `0` makes it a single-zone device that ignores zone queries.
    zones: u8,
    /// When false the device receives commands but never answers them.
    answers_commands: bool,
}

impl Default for FakeDeviceConfig {
    fn default() -> Self {
        Self {
            zones: 0,
            answers_commands: true,
        }
    }
}

#[derive(Debug, Clone)]
struct DeviceState {
    hsbk: Hsbk,
    power: u16,
    zones: BTreeMap<u8, Hsbk>,
}

/// Which reply the fake device holds back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldTarget {
    /// The reply to the next `GetColor` (a refresh query).
    RefreshReply,
    /// The reply to the next `SetPower` (a command).
    PowerReply,
}

/// Where the fake device is in holding back one reply.
///
/// This is how a test forces an answer to reach the adapter only after the reply that confirms a
/// later command: the device reads its state when the held message arrives and keeps the answer.
/// A held refresh reply is sent straight after the reply to the next `SetPower`; a held `SetPower`
/// reply is sent when the test calls [`FakeDevice::release`]. Ordering is decided by the device
/// and the test, never by a timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldStage {
    /// Every message is answered at once.
    Idle,
    /// The next message of the target kind will be answered late.
    Armed(HoldTarget),
    /// An answer describing the state at that moment is held back.
    Holding,
    /// The held answer was sent.
    Released,
}

struct Hold {
    stage: HoldStage,
    target: Option<HoldTarget>,
    reply: Option<(Vec<u8>, SocketAddr)>,
}

struct FakeDevice {
    addr: SocketAddr,
    state: Arc<Mutex<DeviceState>>,
    hold: Arc<Mutex<Hold>>,
    stage_tx: watch::Sender<HoldStage>,
    release: Arc<Notify>,
    task: JoinHandle<()>,
}

impl FakeDevice {
    async fn start_with(config: FakeDeviceConfig) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("fake device binds");
        let addr = socket.local_addr().expect("fake device address");
        let mut zones = BTreeMap::new();
        for index in 0..config.zones {
            zones.insert(index, Hsbk::new(0, 0, 65_535, 2_700));
        }
        let state = Arc::new(Mutex::new(DeviceState {
            hsbk: Hsbk::new(32_768, 32_768, 32_768, 2_700),
            power: 65_535,
            zones,
        }));
        let loop_state = Arc::clone(&state);
        let hold = Arc::new(Mutex::new(Hold {
            stage: HoldStage::Idle,
            target: None,
            reply: None,
        }));
        let loop_hold = Arc::clone(&hold);
        let (stage_tx, _) = watch::channel(HoldStage::Idle);
        let loop_stage_tx = stage_tx.clone();
        let release = Arc::new(Notify::new());
        let loop_release = Arc::clone(&release);

        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM_LEN];
            loop {
                let (len, from) = tokio::select! {
                    received = socket.recv_from(&mut buffer) => match received {
                        Ok(received) => received,
                        Err(_) => break,
                    },
                    () = loop_release.notified() => {
                        let held = loop_hold.lock().reply.take();
                        if let Some((late, to)) = held {
                            let _ = socket.send_to(&late, to).await;
                            loop_hold.lock().stage = HoldStage::Released;
                            loop_stage_tx.send_replace(HoldStage::Released);
                        }
                        continue;
                    }
                };
                let Some(bytes) = buffer.get(..len) else {
                    continue;
                };
                let Ok(decoded) = decode_packet(bytes) else {
                    continue;
                };
                let snapshot = loop_state.lock().clone();

                let reply = match decoded.header.message_type {
                    MessageType::GetService => Some((
                        MessageType::StateService,
                        LifxPayload::StateService {
                            service: 1,
                            port: u32::from(addr.port()),
                        },
                    )),
                    MessageType::GetLabel => Some((
                        MessageType::StateLabel,
                        LifxPayload::StateLabel {
                            label: Label::from_text(DEVICE_LABEL),
                        },
                    )),
                    MessageType::GetVersion => Some((
                        MessageType::StateVersion,
                        LifxPayload::StateVersion {
                            vendor: 1,
                            product: 55,
                            version: 3,
                        },
                    )),
                    MessageType::GetColor => Some((
                        MessageType::State,
                        LifxPayload::State {
                            hsbk: snapshot.hsbk,
                            power: snapshot.power,
                            label: None,
                        },
                    )),
                    MessageType::GetColorZones if config.zones > 0 => {
                        // One StateZone per zone in the requested range, like a real strip.
                        let (start, end) = match decoded.payload {
                            LifxPayload::GetColorZones { start, end } => (start, end),
                            _ => (0, 0),
                        };
                        let last = end.min(config.zones.saturating_sub(1));
                        let mut frames = Vec::new();
                        for index in start..=last {
                            let hsbk = snapshot
                                .zones
                                .get(&index)
                                .copied()
                                .unwrap_or(Hsbk::DEFAULT);
                            frames.push((
                                MessageType::StateZone,
                                LifxPayload::StateZone {
                                    count: config.zones,
                                    index,
                                    hsbk,
                                },
                            ));
                        }
                        for (message_type, payload) in frames {
                            let header = PacketHeader::new(
                                0,
                                TargetField::Mac(DEVICE_MAC),
                                decoded.header.sequence,
                                message_type,
                                0,
                            );
                            if let Ok(bytes) = encode_packet_vec(&header, &payload) {
                                let _ = socket.send_to(&bytes, from).await;
                            }
                        }
                        None
                    }
                    MessageType::SetPower if config.answers_commands => {
                        if let LifxPayload::SetPower { level, .. } = decoded.payload {
                            loop_state.lock().power = level;
                        }
                        let level = loop_state.lock().power;
                        Some((MessageType::StatePower, LifxPayload::StatePower { level }))
                    }
                    MessageType::SetColor if config.answers_commands => {
                        if let LifxPayload::SetColor { hsbk, .. } = decoded.payload {
                            loop_state.lock().hsbk = hsbk;
                        }
                        let guard = loop_state.lock();
                        Some((
                            MessageType::State,
                            LifxPayload::State {
                                hsbk: guard.hsbk,
                                power: guard.power,
                                label: None,
                            },
                        ))
                    }
                    MessageType::SetColorZones if config.answers_commands => {
                        let LifxPayload::SetColorZones {
                            start, end, hsbk, ..
                        } = decoded.payload
                        else {
                            continue;
                        };
                        {
                            let mut guard = loop_state.lock();
                            for index in start..=end {
                                guard.zones.insert(index, hsbk);
                            }
                        }
                        Some((
                            MessageType::StateZone,
                            LifxPayload::StateZone {
                                count: config.zones.max(1),
                                index: start,
                                hsbk,
                            },
                        ))
                    }
                    // A single-zone device ignores zone queries, and a muted device ignores
                    // commands — both exactly as a real device would.
                    _ => None,
                };

                let Some((message_type, payload)) = reply else {
                    continue;
                };
                let header = PacketHeader::new(
                    0,
                    TargetField::Mac(DEVICE_MAC),
                    decoded.header.sequence,
                    message_type,
                    0,
                );
                let Ok(bytes) = encode_packet_vec(&header, &payload) else {
                    continue;
                };

                let target = match decoded.header.message_type {
                    MessageType::GetColor => Some(HoldTarget::RefreshReply),
                    MessageType::SetPower => Some(HoldTarget::PowerReply),
                    _ => None,
                };
                let mut late = None;
                {
                    let mut hold = loop_hold.lock();
                    match (hold.stage, target) {
                        (HoldStage::Armed(armed), Some(target)) if armed == target => {
                            hold.stage = HoldStage::Holding;
                            hold.reply = Some((bytes, from));
                            loop_stage_tx.send_replace(HoldStage::Holding);
                            continue;
                        }
                        (HoldStage::Holding, Some(HoldTarget::PowerReply))
                            if hold.target == Some(HoldTarget::RefreshReply) =>
                        {
                            hold.stage = HoldStage::Released;
                            late = hold.reply.take();
                        }
                        _ => {}
                    }
                }
                let _ = socket.send_to(&bytes, from).await;
                if let Some((late, to)) = late {
                    let _ = socket.send_to(&late, to).await;
                    loop_stage_tx.send_replace(HoldStage::Released);
                }
            }
        });

        Self {
            addr,
            state,
            hold,
            stage_tx,
            release,
            task,
        }
    }

    /// Makes the device answer the next message of `target` late (see [`HoldStage`]).
    fn hold_next(&self, target: HoldTarget) {
        let mut hold = self.hold.lock();
        hold.stage = HoldStage::Armed(target);
        hold.target = Some(target);
        hold.reply = None;
        self.stage_tx.send_replace(hold.stage);
    }

    /// Sends a held `SetPower` reply now.
    fn release(&self) {
        self.release.notify_one();
    }

    /// Waits, bounded, until the hold reaches `stage`.
    async fn reached(&self, stage: HoldStage) {
        let mut rx = self.stage_tx.subscribe();
        tokio::time::timeout(Duration::from_secs(3), rx.wait_for(|now| *now == stage))
            .await
            .unwrap_or_else(|_| panic!("the fake device never reached {stage:?}"))
            .expect("the fake device is running");
    }

    fn set_brightness(&self, brightness: u16) {
        self.state.lock().hsbk.brightness = brightness;
    }

    fn snapshot(&self) -> DeviceState {
        self.state.lock().clone()
    }
}

impl Drop for FakeDevice {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn config(device: &FakeDevice) -> LifxAdapterConfig {
    LifxAdapterConfig::new()
        .with_bind_addr("127.0.0.1:0")
        .with_broadcast_addr(device.addr.to_string())
        .with_discovery_wait(Duration::from_secs(3))
        .with_request_budget(Duration::from_millis(300), 2)
        .with_intervals(Duration::from_secs(30), Duration::from_secs(30))
}

async fn boot_with(device_config: FakeDeviceConfig) -> (TestHarness, LifxAdapter, FakeDevice) {
    let device = FakeDevice::start_with(device_config).await;
    let harness = TestHarness::new();
    let adapter = LifxAdapter::build(config(&device)).expect("adapter builds");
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

async fn boot() -> (TestHarness, LifxAdapter, FakeDevice) {
    boot_with(FakeDeviceConfig::default()).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_mounts_the_device_and_publishes_its_state() {
    let (harness, _adapter, device) = boot().await;

    let switch_fact = harness
        .next_fact_matching("/lifx/**", switch(), Duration::from_secs(3))
        .await
        .expect("a switch fact");
    assert_eq!(switch_fact.path.as_str(), DEVICE_PATH);
    assert_eq!(switch_fact.payload["on"], json!(true));

    let brightness_fact = harness
        .next_fact_matching("/lifx/**", brightness(), Duration::from_secs(3))
        .await
        .expect("a brightness fact");
    let level = brightness_fact.payload["level"]
        .as_f64()
        .expect("a numeric level");
    assert!((level - 0.5).abs() <= 0.01, "level was {level}");

    let color_fact = harness
        .next_fact_matching("/lifx/**", color(), Duration::from_secs(3))
        .await
        .expect("a colour fact");
    assert!(color_fact.payload["hue"].is_number());
    assert!(color_fact.payload["saturation"].is_number());

    let temp_fact = harness
        .next_fact_matching("/lifx/**", color_temp(), Duration::from_secs(3))
        .await
        .expect("a colour temperature fact");
    assert_eq!(temp_fact.payload["kelvin"], json!(2_700));

    // The device was asked, not assumed: it reported the state the adapter published.
    assert_eq!(device.snapshot().power, 65_535);
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_request_is_confirmed_by_the_device_reply() {
    let (harness, _adapter, device) = boot().await;
    // Wait for discovery's initial switch fact before draining so it cannot race the switch-off fact.
    let initial = harness
        .next_fact_matching(DEVICE_PATH, switch(), Duration::from_secs(3))
        .await
        .expect("the initial switch fact");
    assert_eq!(initial.payload["on"], json!(true));
    harness.drain_events();

    let response = harness
        .request(DEVICE_PATH, switch(), json!({ "on": false }))
        .await
        .expect("a correlated response");
    assert_eq!(response.payload["on"], json!(false));
    assert_eq!(device.snapshot().power, 0, "the device really turned off");

    let fact = harness
        .next_fact_matching(DEVICE_PATH, switch(), Duration::from_secs(3))
        .await
        .expect("the confirmed fact");
    assert_eq!(fact.payload["on"], json!(false));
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
    assert_eq!(device.snapshot().hsbk.brightness, 65_535);

    let response = harness
        .request(
            DEVICE_PATH,
            color(),
            json!({ "hue": 120.0, "saturation": 1.0 }),
        )
        .await
        .expect("a colour response");
    assert_eq!(response.payload["hue"], json!(120.0));
    assert_eq!(device.snapshot().hsbk.saturation, 65_535);
    let hue = device.snapshot().hsbk.hue;
    assert!((f64::from(hue) - 21_845.0).abs() <= 2.0, "hue was {hue}");

    let response = harness
        .request(DEVICE_PATH, color_temp(), json!({ "kelvin": 6_500 }))
        .await
        .expect("a colour temperature response");
    assert_eq!(response.payload["kelvin"], json!(6_500));
    assert_eq!(device.snapshot().hsbk.kelvin, 6_500);
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multizone_device_mounts_one_thing_per_zone() {
    let (harness, _adapter, device) = boot_with(FakeDeviceConfig {
        zones: 2,
        answers_commands: true,
    })
    .await;

    // The zone fact is read before draining: the poll interval is long, so a fact
    // already published during start-up would never be re-emitted and draining it
    // first would make this wait time out.
    let zone_fact = harness
        .next_fact_matching(
            "/lifx/kitchen-lamp/zones/1",
            brightness(),
            Duration::from_secs(3),
        )
        .await
        .expect("a zone brightness fact");
    assert_eq!(zone_fact.path.as_str(), "/lifx/kitchen-lamp/zones/1");
    harness.drain_events();

    let response = harness
        .request(
            "/lifx/kitchen-lamp/zones/1",
            color(),
            json!({ "hue": 240.0, "saturation": 1.0 }),
        )
        .await
        .expect("a zone colour response");
    assert_eq!(response.payload["hue"], json!(240.0));
    let zone = device
        .snapshot()
        .zones
        .get(&1)
        .copied()
        .expect("zone 1 exists");
    assert_eq!(zone.saturation, 65_535);
    assert_eq!(zone.kelvin, 2_700, "the zone's own colour temperature is kept");
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zone_rejects_switch_with_a_correlated_error() {
    let (harness, _adapter, _device) = boot_with(FakeDeviceConfig {
        zones: 2,
        answers_commands: true,
    })
    .await;

    // The zone Thing must be mounted before a Request can address it. The fact is
    // read before draining, because a fact published during start-up is not
    // re-emitted on the long poll interval.
    harness
        .next_fact_matching(
            "/lifx/kitchen-lamp/zones/0",
            brightness(),
            Duration::from_secs(3),
        )
        .await
        .expect("zone 0 is mounted and publishing");
    harness.drain_events();

    let response = harness
        .request(
            "/lifx/kitchen-lamp/zones/0",
            switch(),
            json!({ "on": false }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(response.payload["ok"], json!(false));
    assert_eq!(response.payload["code"], json!("unsupported_capability"));
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_to_a_silent_device_times_out_within_the_budget() {
    let (harness, _adapter, _device) = boot_with(FakeDeviceConfig {
        zones: 0,
        answers_commands: false,
    })
    .await;
    harness.drain_events();

    let started = Instant::now();
    let response = harness
        .request(DEVICE_PATH, switch(), json!({ "on": false }))
        .await
        .expect("a correlated error response");
    let elapsed = started.elapsed();

    assert_eq!(response.payload["ok"], json!(false));
    assert_eq!(response.payload["code"], json!("device_timeout"));
    // Two attempts of 300ms each, and never the request's own 2s deadline.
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

/// Boots against a device refreshed every `refresh`, and waits until the start-up state (`on`)
/// has been published.
async fn boot_refreshing(refresh: Duration) -> (TestHarness, LifxAdapter, FakeDevice) {
    let device = FakeDevice::start_with(FakeDeviceConfig::default()).await;
    let harness = TestHarness::new();
    let adapter = LifxAdapter::build(
        config(&device)
            .with_request_budget(Duration::from_secs(2), 0)
            .with_intervals(Duration::from_secs(30), refresh),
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
    let start_up = harness
        .next_fact_matching(DEVICE_PATH, switch(), Duration::from_secs(3))
        .await
        .expect("the start-up switch fact");
    assert_eq!(start_up.payload["on"], json!(true));
    (harness, adapter, device)
}

/// Waits until a refresh reply carrying `raw` brightness has been published. The receive loop
/// handles datagrams in the order they arrive, so every datagram the device sent before that
/// reply has been handled by then.
async fn wait_until_handled_through(harness: &TestHarness, device: &FakeDevice, raw: u16) {
    device.set_brightness(raw);
    let expected = f64::from(raw) / 65_535.0;
    next_fact_where(harness, brightness(), |fact| {
        fact.payload["level"]
            .as_f64()
            .is_some_and(|level| (level - expected).abs() <= 0.001)
    })
    .await;
}

/// Every switch fact still queued for the device, oldest first.
async fn queued_switch_facts(harness: &TestHarness) -> Vec<serde_json::Value> {
    let mut published = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(DEVICE_PATH, switch(), Duration::ZERO)
        .await
    {
        published.push(fact.payload["on"].clone());
    }
    published
}

/// A refresh query goes out before a command, and its reply (still `on`) reaches the adapter only
/// after the reply that confirmed `off`. That late reply describes the light before the command;
/// publishing it would show the light bouncing back on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_reply_requested_before_a_command_never_overwrites_its_confirmation() {
    // Refreshes every 20ms, so one is in flight whenever a command goes out.
    let (harness, _adapter, device) = boot_refreshing(Duration::from_millis(20)).await;

    device.hold_next(HoldTarget::RefreshReply);
    device.reached(HoldStage::Holding).await;

    let response = harness
        .request(DEVICE_PATH, switch(), json!({ "on": false }))
        .await
        .expect("a correlated response");
    assert_eq!(response.payload["on"], json!(false));

    device.reached(HoldStage::Released).await;
    wait_until_handled_through(&harness, &device, 50_000).await;

    let published = queued_switch_facts(&harness).await;
    assert!(!published.is_empty(), "the confirmation was published");
    assert!(
        published.iter().all(|on| *on == json!(false)),
        "after the confirmed off the light was published as {published:?}"
    );
    assert_eq!(device.snapshot().power, 0);
    harness.shutdown();
}

/// Two switch commands race: the device answers the newer one (`on`) first and the older one
/// (`off`) last. The light is on; publishing the older answer last would show it off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_older_of_two_racing_commands_never_has_the_last_word() {
    // No refresh during the test, so every switch fact comes from a command reply.
    let (harness, _adapter, device) = boot_refreshing(Duration::from_secs(30)).await;

    device.hold_next(HoldTarget::PowerReply);
    let older = harness.request(DEVICE_PATH, switch(), json!({ "on": false }));
    let newer_then_release = async {
        device.reached(HoldStage::Holding).await;
        let newer = harness
            .request(DEVICE_PATH, switch(), json!({ "on": true }))
            .await
            .expect("the newer command is answered");
        // The newer command is confirmed and published; only now does the older answer arrive.
        device.release();
        newer
    };
    let (older, newer) = tokio::join!(older, newer_then_release);
    assert_eq!(newer.payload["on"], json!(true));
    // The older Request is answered once its late reply has been handled.
    older.expect("the older command is answered");
    device.reached(HoldStage::Released).await;

    let published = queued_switch_facts(&harness).await;
    assert_eq!(
        published.last(),
        Some(&json!(true)),
        "the light is on, yet the switch facts published were {published:?}"
    );
    assert_eq!(device.snapshot().power, 65_535);
    harness.shutdown();
}

/// Whether a device is listed at `path` on the harness's hub.
fn listed(harness: &TestHarness, path: &str) -> bool {
    let path = totem_core::Path::new(path).expect("a path");
    harness.bus().paths().resolve(&path).is_some()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entered_light_is_listed_before_it_answers_and_refuses_a_command_as_not_answering() {
    // Nothing answers at this address.
    let silent = {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        socket.local_addr().expect("addr")
    };
    let config = LifxAdapterConfig::new()
        .with_bind_addr("127.0.0.1:0")
        .with_broadcast_addr(silent.to_string())
        .with_entered_lights([("porch".to_string(), silent.to_string())])
        .with_discovery_wait(Duration::from_secs(3))
        .with_request_budget(Duration::from_millis(100), 0)
        .with_intervals(Duration::from_secs(30), Duration::from_secs(30));
    let adapter = LifxAdapter::build(config).expect("adapter builds");
    let harness = TestHarness::new();
    harness.mount_app(adapter.app()).await.expect("adapter becomes ready");

    assert!(listed(&harness, "/lifx/porch"), "the light entered is listed before it answers");
    let response = harness
        .request("/lifx/porch", switch(), json!({ "on": true }))
        .await
        .expect("a correlated error response");
    assert_eq!(response.payload["ok"], json!(false), "{}", response.payload);
    assert_eq!(response.payload["code"], json!("device_unreachable"), "{}", response.payload);
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entered_light_that_answers_keeps_the_place_it_was_listed_at() {
    let device = FakeDevice::start_with(FakeDeviceConfig::default()).await;
    let config = config(&device).with_entered_lights([("desk-lamp".to_string(), device.addr.to_string())]);
    let adapter = LifxAdapter::build(config).expect("adapter builds");
    let harness = TestHarness::new();
    harness.mount_app(adapter.app()).await.expect("adapter becomes ready");

    let switch_fact = harness
        .next_fact_matching("/lifx/**", switch(), Duration::from_secs(3))
        .await
        .expect("a switch fact once it answers");
    assert_eq!(switch_fact.path.as_str(), "/lifx/desk-lamp");
    assert!(!listed(&harness, DEVICE_PATH), "the light is listed once, where it was entered");
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn color_accepts_rgb_hex_hs_and_partial_updates_for_ff6a00() {
    let device = FakeDevice::start_with(FakeDeviceConfig::default()).await;
    let adapter = LifxAdapter::build(config(&device)).expect("adapter builds");
    let harness = TestHarness::new();
    harness
        .mount_app(adapter.app())
        .await
        .expect("adapter becomes ready");
    adapter
        .wait_discovered()
        .await
        .expect("device discovered");

    // 1. Canonical HS payload for #FF6A00.
    let hs_resp = harness
        .request(
            DEVICE_PATH,
            color(),
            json!({ "hue": 24.94, "saturation": 1.0 }),
        )
        .await
        .expect("hs color response");
    assert!((hs_resp.payload["hue"].as_f64().expect("hue") - 24.94).abs() < 0.1);
    assert!((hs_resp.payload["saturation"].as_f64().expect("sat") - 1.0).abs() < 0.01);

    // 2. Direct RGB payload { r: 255, g: 106, b: 0 } on color@1.
    let rgb_resp = harness
        .request(
            DEVICE_PATH,
            color(),
            json!({ "r": 255, "g": 106, "b": 0 }),
        )
        .await
        .expect("rgb color response");
    assert_eq!(
        rgb_resp.payload["ok"],
        serde_json::Value::Null,
        "must not be an error: {}",
        rgb_resp.payload
    );
    assert!((rgb_resp.payload["hue"].as_f64().expect("hue") - 24.94).abs() < 0.1);
    assert!((rgb_resp.payload["saturation"].as_f64().expect("sat") - 1.0).abs() < 0.01);

    // 3. Hex payload { hex: "#FF6A00" } on color@1.
    let hex_resp = harness
        .request(DEVICE_PATH, color(), json!({ "hex": "#FF6A00" }))
        .await
        .expect("hex color response");
    assert_eq!(
        hex_resp.payload["ok"],
        serde_json::Value::Null,
        "must not be an error: {}",
        hex_resp.payload
    );
    assert!((hex_resp.payload["hue"].as_f64().expect("hue") - 24.94).abs() < 0.1);

    // 4. Partial update { saturation: 0.5 } keeps current hue (~24.94).
    let partial_resp = harness
        .request(DEVICE_PATH, color(), json!({ "saturation": 0.5 }))
        .await
        .expect("partial color response");
    assert!((partial_resp.payload["hue"].as_f64().expect("hue") - 24.94).abs() < 0.2);
    assert!((partial_resp.payload["saturation"].as_f64().expect("sat") - 0.5).abs() < 0.02);

    harness.shutdown();
}
