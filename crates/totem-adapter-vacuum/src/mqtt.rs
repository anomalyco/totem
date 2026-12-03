//! Pluggable MQTT transport for the vacuum shell.
//!
//! The pure codec in [`crate::codec`] already owns the MQTT vocabulary: it turns a command into
//! an [`MqttPublish`] and an inbound message into deltas. What it deliberately does not own is a
//! socket, a broker connection or a reconnect policy - none of which a value can hold.
//!
//! This module is the seam. [`VacuumMqttBridge`] is the whole surface the shell needs, so a
//! deployment (or the wiring step) can put any MQTT client behind it - including
//! `totem-adapter-mqtt`'s - without this crate depending on one. Totem's workspace ships no MQTT
//! client crate, so this adapter does not link one; [`InMemoryMqtt`] is the deterministic
//! implementation the tests drive.
//!
//! Nothing here interprets a topic or a payload: a bridge moves bytes, and every decision about
//! what those bytes mean stays in the codec.

use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::mpsc;

use totem_adapter_sdk::SdkResult;

use crate::codec::{MqttMessage, MqttPublish};

/// The MQTT transport the shell drives.
///
/// One trait rather than a publisher and a subscriber because a bridge that can only publish
/// would let a command reach a robot with no way to see the answer.
#[async_trait]
pub trait VacuumMqttBridge: Send + Sync + 'static {
    /// Publishes one message.
    ///
    /// # Errors
    ///
    /// Whatever the transport reports; the shell turns it into a failed command rather than
    /// pretending the robot accepted it.
    async fn publish(&self, publish: &MqttPublish) -> SdkResult<()>;

    /// Awaits the next inbound message, returning `Ok(None)` when the transport closed.
    ///
    /// # Errors
    ///
    /// Whatever the transport reports.
    async fn next_message(&self) -> SdkResult<Option<MqttMessage>>;
}

/// A deterministic in-process bridge: records what was published and accepts injected messages.
///
/// Used by the simulated end-to-end tests, and useful to a host that wants to observe exactly
/// what this adapter would put on a broker without opening one.
#[derive(Clone)]
pub struct InMemoryMqtt {
    published: Arc<Mutex<Vec<MqttPublish>>>,
    inbound: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<MqttMessage>>>,
    sender: mpsc::UnboundedSender<MqttMessage>,
}

impl Default for InMemoryMqtt {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryMqtt {
    /// Creates an empty bridge.
    #[must_use]
    pub fn new() -> Self {
        let (sender, receiver) = mpsc::unbounded_channel();
        Self {
            published: Arc::new(Mutex::new(Vec::new())),
            inbound: Arc::new(tokio::sync::Mutex::new(receiver)),
            sender,
        }
    }

    /// Queues one inbound message, returning `false` when the receiver is gone.
    pub fn inject(&self, topic: impl Into<String>, payload: impl Into<Vec<u8>>) -> bool {
        self.sender.send(MqttMessage::new(topic, payload)).is_ok()
    }

    /// Every message published so far, in order.
    #[must_use]
    pub fn published(&self) -> Vec<MqttPublish> {
        self.published.lock().clone()
    }

    /// Forgets every recorded publish.
    pub fn clear_published(&self) {
        self.published.lock().clear();
    }
}

#[async_trait]
impl VacuumMqttBridge for InMemoryMqtt {
    async fn publish(&self, publish: &MqttPublish) -> SdkResult<()> {
        self.published.lock().push(publish.clone());
        Ok(())
    }

    async fn next_message(&self) -> SdkResult<Option<MqttMessage>> {
        let mut receiver = self.inbound.lock().await;
        Ok(receiver.recv().await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_in_memory_bridge_records_publishes_and_delivers_injected_messages() {
        let bridge = InMemoryMqtt::new();
        assert!(bridge.published().is_empty());

        bridge
            .publish(&MqttPublish {
                topic: "valetudo/robot-1/BasicControlCapability/start/set".to_string(),
                payload: Vec::new(),
                qos: 1,
                retain: false,
            })
            .await
            .expect("publishes");
        assert_eq!(bridge.published().len(), 1);

        assert!(bridge.inject("valetudo/robot-1/StatusStateAttribute/status", b"{}"));
        let message = bridge
            .next_message()
            .await
            .expect("delivers")
            .expect("a message");
        assert_eq!(message.topic, "valetudo/robot-1/StatusStateAttribute/status");

        bridge.clear_published();
        assert!(bridge.published().is_empty());
    }
}
