//! Simulated end-to-end tests: a real `totem-core` bus and the real Adapter.
//!
//! Nothing here touches a radio or a wall clock assertion. Advertisements are published as
//! `ble.advertisement@1` Facts, exactly as a Bluetooth proxy bridge would publish them, and the
//! test waits on observed facts with bounded timeouts. The monotonic second the Adapter uses is
//! its own; the walk itself is driven by the order of the published advertisements.

use std::time::Duration;

use serde_json::{json, Value};

use totem_adapter_ble::schemas::ble_advertisement_schema;
use totem_adapter_room_presence::config::{RoomPresenceConfig, ScannerConfig, TrackedDevice};
use totem_adapter_room_presence::math::RssiSmoothing;
use totem_adapter_room_presence::schemas::{
    ble_advertisement, occupancy, presence_room, room_occupancy,
};
use totem_adapter_room_presence::{RoomPresenceAdapter, RoomPresenceAdapterConfig};
use totem_adapter_sdk::TestHarness;

const DEVICE_PATH: &str = "/room-presence/devices/phone";
const KITCHEN_PATH: &str = "/room-presence/rooms/kitchen";
const HALL_PATH: &str = "/room-presence/rooms/hall";
const SOURCE_PATH: &str = "/ble/raw/proxy";
const ADDRESS: &str = "AA:BB:CC:DD:EE:01";
const SHORT_WAIT: Duration = Duration::from_millis(200);

fn core_config() -> RoomPresenceConfig {
    RoomPresenceConfig {
        scanners: vec![
            ScannerConfig::new("scanner-kitchen", "kitchen").with_position_m(0.0, 0.0),
            ScannerConfig::new("scanner-hall", "hall").with_position_m(5.0, 0.0),
            ScannerConfig::new("scanner-office", "office").with_position_m(5.0, 5.0),
        ],
        devices: vec![TrackedDevice::new("phone").with_address(ADDRESS)],
        smoothing: RssiSmoothing::Ewma { alpha: 1.0 },
        stale_after_secs: 10,
        dwell_secs: 1,
        distance_margin_m: 0.8,
        max_distance_m: 100.0,
    }
}

fn advertisement(scanner: &str, rssi: i16) -> Value {
    json!({
        "address": ADDRESS,
        "payload_hex": "020106",
        "rssi": rssi,
        "source": scanner,
    })
}

fn publish(harness: &TestHarness, samples: &[(&str, i16)]) {
    for (scanner, rssi) in samples {
        harness
            .emit(
                SOURCE_PATH,
                ble_advertisement(),
                advertisement(scanner, *rssi),
            )
            .expect("advertisement emits");
    }
}

async fn publish_until_room(
    harness: &TestHarness,
    samples: &[(&str, i16)],
    expected_room: &str,
) -> Value {
    for _ in 0..50 {
        publish(harness, samples);
        if let Ok(event) = harness
            .next_fact_matching(DEVICE_PATH, presence_room(), SHORT_WAIT)
            .await
        {
            if event.payload["located"] == json!(true)
                && event.payload["room"].as_str() == Some(expected_room)
            {
                return event.payload;
            }
        }
    }
    panic!("the device never reached room {expected_room}");
}

async fn wait_room_occupancy(harness: &TestHarness, path: &str, expected_occupied: bool) -> Value {
    for _ in 0..50 {
        if let Ok(event) = harness
            .next_fact_matching(path, occupancy(), SHORT_WAIT)
            .await
        {
            if event.payload["occupied"] == json!(expected_occupied) {
                return event.payload;
            }
        }
    }
    panic!("room at {path} never reported occupied={expected_occupied}");
}

#[tokio::test]
async fn a_multi_scanner_room_walk_assigns_rooms_and_occupancy() {
    let harness = TestHarness::new();
    let config = RoomPresenceAdapterConfig::new()
        .with_core(core_config())
        .with_bus_source("/ble/raw/**")
        .with_tick_every_secs(1);
    let adapter = RoomPresenceAdapter::build(config).expect("adapter builds");
    harness.mount_app(adapter.app()).await.expect("mounts");
    harness
        .register_schema(ble_advertisement_schema())
        .expect("the source contract registers");
    harness
        .register_thing(SOURCE_PATH, vec![ble_advertisement()], Vec::new())
        .expect("source Thing registers");

    // Phase one: the device is in the kitchen and barely audible from the other rooms.
    let kitchen_payload = publish_until_room(
        &harness,
        &[
            ("scanner-kitchen", -50),
            ("scanner-hall", -80),
            ("scanner-office", -90),
        ],
        "kitchen",
    )
    .await;
    assert_eq!(kitchen_payload["device"], json!("phone"));
    assert_eq!(kitchen_payload["nearest_scanner"], json!("scanner-kitchen"));
    let distance = kitchen_payload["distance_m"].as_f64().expect("a distance");
    assert!((0.2..0.6).contains(&distance), "distance was {distance}");
    let confidence = kitchen_payload["confidence"].as_f64().expect("confidence");
    assert!((0.0..=1.0).contains(&confidence));

    let kitchen_occupied = wait_room_occupancy(&harness, KITCHEN_PATH, true).await;
    assert_eq!(
        kitchen_occupied,
        json!({ "occupied": true }),
        "the canonical occupancy@1 payload must stay byte-compatible"
    );

    // Phase two: the device walks to the hall. The kitchen is now far away and the hall is
    // close, so the challenger clears both the margin and the one-second dwell.
    let hall_payload = publish_until_room(
        &harness,
        &[
            ("scanner-kitchen", -90),
            ("scanner-hall", -45),
            ("scanner-office", -85),
        ],
        "hall",
    )
    .await;
    assert_eq!(hall_payload["device"], json!("phone"));
    assert_eq!(hall_payload["nearest_scanner"], json!("scanner-hall"));

    let hall_occupied = wait_room_occupancy(&harness, HALL_PATH, true).await;
    assert_eq!(hall_occupied, json!({ "occupied": true }));
    let kitchen_empty = wait_room_occupancy(&harness, KITCHEN_PATH, false).await;
    assert_eq!(kitchen_empty, json!({ "occupied": false }));

    // The richer companion on the same room Thing carries the roster.
    let mut summary = Value::Null;
    for _ in 0..50 {
        if let Ok(event) = harness
            .next_fact_matching(HALL_PATH, room_occupancy(), SHORT_WAIT)
            .await
        {
            if event.payload["occupied"] == json!(true) {
                summary = event.payload;
                break;
            }
        }
    }
    assert_eq!(summary["room"], json!("hall"));
    assert_eq!(summary["occupied"], json!(true));
    assert_eq!(summary["occupant_count"], json!(1));
    assert_eq!(summary["occupants"], json!(["phone"]));

    harness.shutdown();
}

#[tokio::test]
async fn an_advertisement_from_an_unconfigured_device_creates_nothing() {
    let harness = TestHarness::new();
    let config = RoomPresenceAdapterConfig::new()
        .with_core(core_config())
        .with_bus_source("/ble/raw/**");
    let adapter = RoomPresenceAdapter::build(config).expect("adapter builds");
    harness.mount_app(adapter.app()).await.expect("mounts");
    harness
        .register_schema(ble_advertisement_schema())
        .expect("the source contract registers");
    harness
        .register_thing(SOURCE_PATH, vec![ble_advertisement()], Vec::new())
        .expect("source Thing registers");

    harness
        .emit(
            SOURCE_PATH,
            ble_advertisement(),
            json!({
                "address": "11:22:33:44:55:66",
                "payload_hex": "020106",
                "rssi": -40,
                "source": "scanner-kitchen",
            }),
        )
        .expect("emits");

    assert!(
        harness
            .next_fact_matching(DEVICE_PATH, presence_room(), Duration::from_millis(600))
            .await
            .is_err(),
        "an untracked address must not mount a Thing or publish a fact"
    );

    harness.shutdown();
}

#[tokio::test]
async fn mounting_without_a_bus_feed_stays_quiet() {
    let harness = TestHarness::new();
    let config = RoomPresenceAdapterConfig::new()
        .with_core(core_config())
        .without_bus_source();
    let adapter = RoomPresenceAdapter::build(config).expect("adapter builds");
    harness.mount_app(adapter.app()).await.expect("mounts");
    assert!(harness
        .next_fact_matching(DEVICE_PATH, presence_room(), Duration::from_millis(300))
        .await
        .is_err());
    harness.shutdown();
}
