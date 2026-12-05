//! Simulated end-to-end tests: a real `totem-core` bus, the real Adapter, and a fake source.
//!
//! Nothing here touches a radio. The channel source stands in for a host-owned scanner and the
//! bus stands in for an ESPHome Bluetooth Proxy bridge, which is exactly the two shapes the
//! Adapter is built for. No wall-clock value affects an assertion: every wait is a bounded
//! timeout on an observed event.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use totem_adapter_ble::adv::{MacAddress, RawAdvertisement};
use totem_adapter_ble::hex::encode_hex;
use totem_adapter_ble::schemas::{ble_advertisement, humidity, pressure, temperature};
use totem_adapter_ble::source::ChannelSource;
use totem_adapter_ble::{BleAdapter, BleAdapterConfig};
use totem_adapter_sdk::TestHarness;

const KITCHEN_MAC: MacAddress = MacAddress::new([0x54, 0x48, 0xE6, 0x8F, 0x80, 0xA5]);
const RUUVI_MAC: MacAddress = MacAddress::new([0xCB, 0xB8, 0x33, 0x4C, 0x88, 0x4F]);
const FACT_TIMEOUT: Duration = Duration::from_secs(5);

/// A BTHome v2 advertisement with a local name, so the device slug is predictable.
///
/// "Kitchen Sensor" is fourteen bytes, so its element length is one type byte plus fourteen.
fn bthome_payload(objects: &[u8]) -> Vec<u8> {
    let mut payload = vec![0x02, 0x01, 0x06];
    payload.extend_from_slice(&[0x0F, 0x09]);
    payload.extend_from_slice(b"Kitchen Sensor");
    payload.push(u8::try_from(objects.len() + 4).unwrap_or(0));
    payload.push(0x16);
    payload.extend_from_slice(&[0xD2, 0xFC, 0x40]);
    payload.extend_from_slice(objects);
    payload
}

fn kitchen(objects: &[u8]) -> RawAdvertisement {
    RawAdvertisement::new(KITCHEN_MAC, Some(-60), bthome_payload(objects))
}

/// The published RuuviTag RAWv2 "valid data" record, behind a local name.
fn ruuvi_payload() -> Vec<u8> {
    let record = [
        0x05, 0x12, 0xFC, 0x53, 0x94, 0xC3, 0x7C, 0x00, 0x04, 0xFF, 0xFC, 0x04, 0x0C, 0xAC, 0x36,
        0x42, 0x00, 0xCD, 0xCB, 0xB8, 0x33, 0x4C, 0x88, 0x4F,
    ];
    let mut payload = vec![0x02, 0x01, 0x06];
    payload.extend_from_slice(&[0x0A, 0x09]);
    payload.extend_from_slice(b"Ruuvi Tag");
    payload.push(u8::try_from(record.len() + 3).unwrap_or(0));
    payload.push(0xFF);
    payload.extend_from_slice(&[0x99, 0x04]);
    payload.extend_from_slice(&record);
    payload
}

async fn mount(harness: &TestHarness, config: BleAdapterConfig) {
    let (source, sender) = ChannelSource::new(16).expect("channel builds");
    let adapter = BleAdapter::build(config, Arc::new(source)).expect("adapter builds");
    harness.mount_app(adapter.app()).await.expect("mounts");
    // Dropping the sender closes the channel, so the source feed ends at once; the Adapter
    // itself keeps running until the supervisor stops it.
    drop(sender);
}

#[tokio::test]
async fn a_bthome_sensor_publishes_one_thing_per_capability() {
    let harness = TestHarness::new();
    let (source, sender) = ChannelSource::new(16).expect("channel builds");
    let adapter = BleAdapter::build(
        BleAdapterConfig::new().without_bus_source(),
        Arc::new(source),
    )
    .expect("adapter builds");
    harness.mount_app(adapter.app()).await.expect("mounts");

    sender
        .send(kitchen(&[0x02, 0xC4, 0x09, 0x03, 0xBF, 0x13, 0x01, 0x61]))
        .await
        .expect("queued");

    let temperature = harness
        .next_fact_matching(
            "/ble/kitchen-sensor/temperature",
            temperature(),
            FACT_TIMEOUT,
        )
        .await
        .expect("a temperature fact");
    assert_eq!(temperature.payload["celsius"].as_f64(), Some(25.0));

    let humidity = harness
        .next_fact_matching("/ble/kitchen-sensor/humidity", humidity(), FACT_TIMEOUT)
        .await
        .expect("a humidity fact");
    let percent = humidity.payload["percent"].as_f64().expect("a number");
    assert!((percent - 50.55).abs() < 0.001, "percent was {percent}");

    let battery = harness
        .next_fact_matching(
            "/ble/kitchen-sensor/battery",
            totem_adapter_ble::schemas::battery(),
            FACT_TIMEOUT,
        )
        .await
        .expect("a battery fact");
    assert_eq!(battery.payload["level"].as_f64(), Some(97.0));
    assert_eq!(battery.payload["low"].as_bool(), Some(false));

    harness.shutdown();
}

#[tokio::test]
async fn a_ruuvi_tag_publishes_pressure_in_hectopascals() {
    let harness = TestHarness::new();
    let (source, sender) = ChannelSource::new(8).expect("channel builds");
    let adapter = BleAdapter::build(
        BleAdapterConfig::new().without_bus_source(),
        Arc::new(source),
    )
    .expect("adapter builds");
    harness.mount_app(adapter.app()).await.expect("mounts");

    sender
        .send(RawAdvertisement::new(RUUVI_MAC, Some(-70), ruuvi_payload()))
        .await
        .expect("queued");

    let fact = harness
        .next_fact_matching("/ble/ruuvi-tag/pressure", pressure(), FACT_TIMEOUT)
        .await
        .expect("a pressure fact");
    let hectopascal = fact.payload["hectopascal"].as_f64().expect("a number");
    assert!(
        (hectopascal - 1000.44).abs() < 0.001,
        "hectopascal was {hectopascal}"
    );

    harness.shutdown();
}

#[tokio::test]
async fn a_retransmitted_bthome_packet_id_publishes_nothing() {
    let harness = TestHarness::new();
    let (source, sender) = ChannelSource::new(16).expect("channel builds");
    let adapter = BleAdapter::build(
        BleAdapterConfig::new().without_bus_source(),
        Arc::new(source),
    )
    .expect("adapter builds");
    harness.mount_app(adapter.app()).await.expect("mounts");

    // Packet id 1 with 25.00 degrees.
    sender
        .send(kitchen(&[0x00, 0x01, 0x02, 0xC4, 0x09]))
        .await
        .expect("queued");
    let first = harness
        .next_fact_matching(
            "/ble/kitchen-sensor/temperature",
            temperature(),
            FACT_TIMEOUT,
        )
        .await
        .expect("the first temperature fact");
    assert_eq!(first.payload["celsius"].as_f64(), Some(25.0));

    // Packet id 1 again, with 27.00 degrees: the same measurement, so nothing is published.
    sender
        .send(kitchen(&[0x00, 0x01, 0x02, 0x8C, 0x0A]))
        .await
        .expect("queued");
    // Packet id 2 with 26.00 degrees: a new measurement.
    sender
        .send(kitchen(&[0x00, 0x02, 0x02, 0x28, 0x0A]))
        .await
        .expect("queued");

    let second = harness
        .next_fact_matching(
            "/ble/kitchen-sensor/temperature",
            temperature(),
            FACT_TIMEOUT,
        )
        .await
        .expect("the second temperature fact");
    assert_eq!(
        second.payload["celsius"].as_f64(),
        Some(26.0),
        "the retransmission must not have published 27.0"
    );

    harness.shutdown();
}

/// Runs on the hub's kind of runtime, where the feed's task and the caller run side by side, and
/// many times over, because an ordering gap shows up only on some runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_advertisement_published_on_the_bus_as_soon_as_it_is_ready_becomes_a_fact() {
    for _ in 0..200 {
        one_advertisement_as_soon_as_ready().await;
    }
}

async fn one_advertisement_as_soon_as_ready() {
    let harness = TestHarness::new();
    harness
        .register_thing("/ble/raw/proxy", vec![ble_advertisement()], Vec::new())
        .expect("the source thing registers");
    let (source, _sender) = ChannelSource::new(4).expect("channel builds");
    let adapter = BleAdapter::build(
        BleAdapterConfig::new().with_bus_source("/ble/raw/**"),
        Arc::new(source),
    )
    .expect("adapter builds");
    harness.mount_app(adapter.app()).await.expect("mounts");

    // Ready means its feed is already listening: one advertisement, sent at once, is enough.
    harness
        .emit(
            "/ble/raw/proxy",
            ble_advertisement(),
            json!({
                "address": "54:48:E6:8F:80:A5",
                "payload_hex": encode_hex(&bthome_payload(&[0x02, 0xC4, 0x09])),
                "rssi": -60,
                "source": "esphome-proxy"
            }),
        )
        .expect("emits");
    let fact = harness
        .next_fact_matching("/ble/kitchen-sensor/temperature", temperature(), FACT_TIMEOUT)
        .await
        .expect("a temperature fact reached the bus");
    assert_eq!(fact.payload["celsius"].as_f64(), Some(25.0));

    harness.shutdown();
}

#[tokio::test]
async fn the_adapter_mounts_without_a_source_and_stays_quiet() {
    let harness = TestHarness::new();
    mount(&harness, BleAdapterConfig::new().without_bus_source()).await;
    harness.shutdown();
}
