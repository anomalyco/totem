//! A message definition the hub refuses stops the integration with a reason naming it.

use std::sync::Arc;

use serde_json::json;
use totem_adapter_sdk::testing::TestHarness;
use totem_adapter_sdk::totem_core::{Adapter, Schema};
use totem_adapter_zigbee::{zigbee_schemas, ChannelTransport, ZigbeeAdapter, ZigbeeConfig, ZigbeeTransport};

#[tokio::test]
async fn a_definition_another_part_of_the_hub_defines_differently_stops_it_with_its_name() {
    let harness = TestHarness::new();
    // The first of its own definitions the hub does not hold yet, registered differently first.
    let mine = zigbee_schemas()
        .into_iter()
        .find(|mine| {
            harness
                .register_schema(Schema::new(mine.name.clone(), json!({"type": "object", "description": "another version"})))
                .is_ok()
        })
        .expect("a definition of its own");
    let (transport, _inbound, _outbound) = ChannelTransport::pair();
    let adapter = Arc::new(
        ZigbeeAdapter::new(ZigbeeConfig::new().expect("config"), Arc::new(transport) as Arc<dyn ZigbeeTransport>)
            .expect("adapter builds"),
    );
    harness.mount_adapter(adapter.clone() as Arc<dyn Adapter>).await.expect("mount");
    let refused = adapter.wait_ready().await.expect_err("it must not run half working");
    let reason = refused.to_string();
    assert!(reason.contains(&format!("{} messages differently", mine.name)), "{reason}");
}
