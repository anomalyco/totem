//! A message definition the hub refuses stops the integration with a reason naming it.

use serde_json::json;
use totem_adapter_room_presence::config::{RoomPresenceConfig, ScannerConfig, TrackedDevice};
use totem_adapter_room_presence::math::RssiSmoothing;
use totem_adapter_room_presence::schemas::room_presence_schemas;
use totem_adapter_room_presence::{RoomPresenceAdapter, RoomPresenceAdapterConfig};
use totem_adapter_sdk::totem_core::Schema;
use totem_adapter_sdk::TestHarness;

#[tokio::test]
async fn a_definition_another_part_of_the_hub_defines_differently_stops_it_with_its_name() {
    let harness = TestHarness::new();
    // The first of its own definitions the hub does not hold yet, registered differently first.
    let mine = room_presence_schemas()
        .into_iter()
        .find(|mine| {
            harness
                .register_schema(Schema::new(mine.name.clone(), json!({"type": "object", "description": "another version"})))
                .is_ok()
        })
        .expect("a definition of its own");
    let config = RoomPresenceConfig {
        scanners: vec![ScannerConfig::new("scanner-kitchen", "kitchen").with_position_m(0.0, 0.0)],
        devices: vec![TrackedDevice::new("phone").with_address("AA:BB:CC:DD:EE:01")],
        smoothing: RssiSmoothing::Ewma { alpha: 1.0 },
        stale_after_secs: 10,
        dwell_secs: 1,
        distance_margin_m: 0.8,
        max_distance_m: 100.0,
    };
    let adapter = RoomPresenceAdapter::build(RoomPresenceAdapterConfig::new().with_core(config)).expect("adapter builds");
    let refused = harness.mount_app(adapter.app()).await.expect_err("it must not run half working");
    let reason = refused.to_string();
    assert!(reason.contains(&format!("{} messages differently", mine.name)), "{reason}");
}
