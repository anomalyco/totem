//! A message definition the hub refuses stops the integration with a reason naming it.

use std::sync::Arc;

use serde_json::json;
use totem_adapter_ble::schemas::ble_schemas;
use totem_adapter_ble::source::ChannelSource;
use totem_adapter_ble::{BleAdapter, BleAdapterConfig};
use totem_adapter_sdk::totem_core::Schema;
use totem_adapter_sdk::TestHarness;

#[tokio::test]
async fn a_definition_another_part_of_the_hub_defines_differently_stops_it_with_its_name() {
    let harness = TestHarness::new();
    // The first of its own definitions the hub does not hold yet, registered differently first.
    let mine = ble_schemas()
        .into_iter()
        .find(|mine| {
            harness
                .register_schema(Schema::new(mine.name.clone(), json!({"type": "object", "description": "another version"})))
                .is_ok()
        })
        .expect("a definition of its own");
    let (source, _sender) = ChannelSource::new(4).expect("channel builds");
    let adapter = BleAdapter::build(BleAdapterConfig::new(), Arc::new(source)).expect("adapter builds");
    let refused = harness.mount_app(adapter.app()).await.expect_err("it must not run half working");
    let reason = refused.to_string();
    assert!(reason.contains(&format!("{} messages differently", mine.name)), "{reason}");
}
