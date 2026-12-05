//! When the MQTT broker Zigbee2MQTT uses cannot be reached, the reason a person reads names the
//! broker, not "the device", in words the hub shows as they are.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Mutex;
use totem_adapter_sdk::testing::TestHarness;
use totem_adapter_sdk::totem_core::{Adapter, SchemaName};
use totem_adapter_zigbee::{
    zigbee_schemas, ZigbeeAdapter, ZigbeeConfig, ZigbeeMessage, ZigbeeTransport, ZigbeeTransportError,
};

/// A broker connection that fails once with `failure`, then stays quiet.
struct Unreachable {
    failure: Mutex<Option<ZigbeeTransportError>>,
}

#[async_trait]
impl ZigbeeTransport for Unreachable {
    async fn subscribe(&self, _topic_filter: &str) -> Result<(), ZigbeeTransportError> {
        Ok(())
    }

    async fn next_message(&self) -> Option<Result<ZigbeeMessage, ZigbeeTransportError>> {
        match self.failure.lock().await.take() {
            Some(failure) => Some(Err(failure)),
            None => std::future::pending().await,
        }
    }

    async fn publish(&self, _topic: &str, _payload: &[u8], _retain: bool) -> Result<(), ZigbeeTransportError> {
        Err(ZigbeeTransportError::Closed)
    }
}

async fn reason_for(failure: ZigbeeTransportError) -> String {
    let harness = TestHarness::new();
    for descriptor in zigbee_schemas() {
        harness.register_schema(descriptor).expect("descriptor registration");
    }
    let transport = Arc::new(Unreachable { failure: Mutex::new(Some(failure)) });
    let adapter = Arc::new(
        ZigbeeAdapter::new(ZigbeeConfig::new().expect("config"), transport as Arc<dyn ZigbeeTransport>)
            .expect("adapter builds"),
    );
    harness.mount_adapter(adapter.clone() as Arc<dyn Adapter>).await.expect("mount");
    adapter.wait_ready().await.expect("ready");
    let report = harness
        .next_fact_matching("/zigbee/connection", SchemaName::adapter_health(), Duration::from_secs(5))
        .await
        .expect("a connection report");
    report.payload["reason"].as_str().expect("a reason").to_string()
}

#[tokio::test]
async fn a_broker_that_does_not_answer_is_named_as_the_broker() {
    for (failure, says) in [
        (ZigbeeTransportError::Io("I/O: connection timed out".to_string()), "did not answer"),
        (ZigbeeTransportError::Io("I/O: Connection refused (os error 61)".to_string()), "Nothing is answering"),
        (ZigbeeTransportError::Rejected("connection refused: not authorized".to_string()), "user name and password"),
        (ZigbeeTransportError::Closed, "lost"),
    ] {
        let reason = reason_for(failure).await;
        assert!(reason.contains("MQTT broker"), "{reason}");
        assert!(reason.contains(says), "{reason}");
        let lower = reason.to_ascii_lowercase();
        // Words the hub would turn into "the device did not answer in time", or that are jargon.
        for word in ["timed out", "timeout", "transport", "zigbee transport", "i/o", "os error", "connection refused"] {
            assert!(!lower.contains(word), "{reason}");
        }
    }
}
