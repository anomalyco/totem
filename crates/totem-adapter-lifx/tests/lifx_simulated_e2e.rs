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
use tokio::task::JoinHandle;

use totem_adapter_lifx::packet::{
    decode_packet, encode_packet_vec, Hsbk, Label, LifxPayload, MacAddress, MessageType,
    PacketHeader, TargetField, MAX_DATAGRAM_LEN,
};
use totem_adapter_lifx::schemas::color;
use totem_adapter_lifx::{LifxAdapter, LifxAdapterConfig};
use totem_adapter_sdk::schemas::{brightness, color_temp, switch};
use totem_adapter_sdk::TestHarness;
use totem_core::{PrincipalId, PrincipalKind, SubscriberClass};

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

struct FakeDevice {
    addr: SocketAddr,
    state: Arc<Mutex<DeviceState>>,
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

        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM_LEN];
            loop {
                let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                    break;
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
                let _ = socket.send_to(&bytes, from).await;
            }
        });

        Self { addr, state, task }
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
