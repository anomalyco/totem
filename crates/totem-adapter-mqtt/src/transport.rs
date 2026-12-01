//! Pluggable MQTT transport abstraction with a real `rumqttc` client and a
//! deterministic in-memory mock broker for testing.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::RwLock;
use thiserror::Error;
use tokio::sync::{mpsc, Mutex, Notify};

/// MQTT Quality of Service level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum QoS {
    #[default]
    AtMostOnce,
    AtLeastOnce,
    ExactlyOnce,
}

impl QoS {
    pub fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::AtLeastOnce,
            2 => Self::ExactlyOnce,
            _ => Self::AtMostOnce,
        }
    }

    fn to_rumqttc(self) -> rumqttc::QoS {
        match self {
            Self::AtMostOnce => rumqttc::QoS::AtMostOnce,
            Self::AtLeastOnce => rumqttc::QoS::AtLeastOnce,
            Self::ExactlyOnce => rumqttc::QoS::ExactlyOnce,
        }
    }

    fn from_rumqttc(qos: rumqttc::QoS) -> Self {
        match qos {
            rumqttc::QoS::AtMostOnce => Self::AtMostOnce,
            rumqttc::QoS::AtLeastOnce => Self::AtLeastOnce,
            rumqttc::QoS::ExactlyOnce => Self::ExactlyOnce,
        }
    }
}

/// An inbound or outbound MQTT publish packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttMessage {
    pub topic: String,
    pub payload: Vec<u8>,
    pub qos: QoS,
    pub retain: bool,
}

impl MqttMessage {
    pub fn new(topic: impl Into<String>, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            topic: topic.into(),
            payload: payload.into(),
            qos: QoS::AtLeastOnce,
            retain: false,
        }
    }

    pub fn with_qos(mut self, qos: QoS) -> Self {
        self.qos = qos;
        self
    }

    pub fn with_retain(mut self, retain: bool) -> Self {
        self.retain = retain;
        self
    }

    pub fn payload_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.payload)
    }
}

/// Lifecycle and message events produced by an [`MqttTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MqttTransportEvent {
    Connected,
    Disconnected { reason: String },
    Message(MqttMessage),
}

/// Errors returned by [`MqttTransport`] operations.
#[derive(Debug, Error)]
pub enum MqttTransportError {
    #[error("mqtt subscribe failed for '{topic}': {reason}")]
    Subscribe { topic: String, reason: String },
    #[error("mqtt unsubscribe failed for '{topic}': {reason}")]
    Unsubscribe { topic: String, reason: String },
    #[error("mqtt publish failed for '{topic}': {reason}")]
    Publish { topic: String, reason: String },
    #[error("mqtt transport disconnected")]
    Disconnected,
}

/// Pluggable async MQTT client transport trait.
#[async_trait]
pub trait MqttTransport: Send + Sync + 'static {
    async fn subscribe(&self, topic_filter: &str, qos: QoS) -> Result<(), MqttTransportError>;
    async fn unsubscribe(&self, topic_filter: &str) -> Result<(), MqttTransportError>;
    async fn publish(&self, message: MqttMessage) -> Result<(), MqttTransportError>;
    async fn next_event(&self) -> Option<MqttTransportEvent>;
}

/// Clean-room OASIS MQTT 5.0 (§4.7) topic filter matcher supporting `+` and `#`.
pub fn mqtt_topic_matches(filter: &str, topic: &str) -> bool {
    if filter.is_empty() || topic.is_empty() {
        return false;
    }
    // OASIS MQTT §4.7.2: leading wildcard must not match $-prefixed server topics.
    if topic.starts_with('$') && (filter.starts_with('#') || filter.starts_with('+')) {
        return false;
    }

    let filter_levels: Vec<&str> = filter.split('/').collect();
    let topic_levels: Vec<&str> = topic.split('/').collect();

    let mut fi = 0usize;
    let mut ti = 0usize;

    while fi < filter_levels.len() {
        let f = filter_levels[fi];
        if f == "#" {
            // `#` is only valid as the final level and matches zero or more levels.
            return fi + 1 == filter_levels.len();
        }
        if ti >= topic_levels.len() {
            return false;
        }
        if f != "+" && f != topic_levels[ti] {
            return false;
        }
        fi += 1;
        ti += 1;
    }

    if ti == topic_levels.len() {
        return true;
    }
    // Check if the remaining filter level is a trailing `/#` matching parent level (`a/b/#` matches `a/b`).
    false
}

/// Extended check handling the MQTT §4.7.1.2 parent-level match for trailing `/#`
/// (e.g. `sport/tennis/player1/#` matches `sport/tennis/player1`).
pub fn mqtt_topic_matches_spec(filter: &str, topic: &str) -> bool {
    if mqtt_topic_matches(filter, topic) {
        return true;
    }
    if let Some(prefix) = filter.strip_suffix("/#") {
        if topic.starts_with('$') && (prefix.starts_with('+') || prefix.is_empty()) {
            return false;
        }
        return mqtt_topic_matches(prefix, topic);
    }
    false
}

/// Configuration for the real `rumqttc` MQTT client transport.
#[derive(Debug, Clone)]
pub struct RumqttcConfig {
    pub client_id: String,
    pub host: String,
    pub port: u16,
    pub keep_alive_secs: u64,
    pub clean_session: bool,
    pub username: Option<String>,
    pub password: Option<String>,
    pub channel_capacity: usize,
}

impl RumqttcConfig {
    pub fn new(client_id: impl Into<String>, host: impl Into<String>, port: u16) -> Self {
        Self {
            client_id: client_id.into(),
            host: host.into(),
            port,
            keep_alive_secs: 30,
            clean_session: true,
            username: None,
            password: None,
            channel_capacity: 256,
        }
    }

    pub fn with_credentials(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
    }
}

/// Production MQTT client transport backed by `rumqttc::AsyncClient`.
pub struct RumqttcTransport {
    client: rumqttc::AsyncClient,
    events_rx: Mutex<mpsc::Receiver<MqttTransportEvent>>,
    eventloop_task: tokio::task::JoinHandle<()>,
}

impl RumqttcTransport {
    /// Creates a `RumqttcTransport` and starts its background network event loop.
    pub fn connect(config: RumqttcConfig) -> Self {
        let mut opts = rumqttc::MqttOptions::new(config.client_id, config.host, config.port);
        opts.set_keep_alive(Duration::from_secs(config.keep_alive_secs.max(5)));
        opts.set_clean_session(config.clean_session);
        if let (Some(user), Some(pass)) = (config.username, config.password) {
            opts.set_credentials(user, pass);
        }

        let cap = config.channel_capacity.max(16);
        let (client, mut eventloop) = rumqttc::AsyncClient::new(opts, cap);
        let (tx, rx) = mpsc::channel(cap);

        let eventloop_task = tokio::spawn(async move {
            loop {
                match eventloop.poll().await {
                    Ok(rumqttc::Event::Incoming(rumqttc::Packet::ConnAck(_))) => {
                        if tx.send(MqttTransportEvent::Connected).await.is_err() {
                            break;
                        }
                    }
                    Ok(rumqttc::Event::Incoming(rumqttc::Packet::Publish(p))) => {
                        let msg = MqttMessage {
                            topic: p.topic,
                            payload: p.payload.to_vec(),
                            qos: QoS::from_rumqttc(p.qos),
                            retain: p.retain,
                        };
                        if tx.send(MqttTransportEvent::Message(msg)).await.is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        if tx
                            .send(MqttTransportEvent::Disconnected {
                                reason: err.to_string(),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        });

        Self {
            client,
            events_rx: Mutex::new(rx),
            eventloop_task,
        }
    }
}

impl Drop for RumqttcTransport {
    fn drop(&mut self) {
        self.eventloop_task.abort();
    }
}

#[async_trait]
impl MqttTransport for RumqttcTransport {
    async fn subscribe(&self, topic_filter: &str, qos: QoS) -> Result<(), MqttTransportError> {
        self.client
            .subscribe(topic_filter, qos.to_rumqttc())
            .await
            .map_err(|e| MqttTransportError::Subscribe {
                topic: topic_filter.to_string(),
                reason: e.to_string(),
            })
    }

    async fn unsubscribe(&self, topic_filter: &str) -> Result<(), MqttTransportError> {
        self.client
            .unsubscribe(topic_filter)
            .await
            .map_err(|e| MqttTransportError::Unsubscribe {
                topic: topic_filter.to_string(),
                reason: e.to_string(),
            })
    }

    async fn publish(&self, message: MqttMessage) -> Result<(), MqttTransportError> {
        self.client
            .publish(
                &message.topic,
                message.qos.to_rumqttc(),
                message.retain,
                message.payload,
            )
            .await
            .map_err(|e| MqttTransportError::Publish {
                topic: message.topic,
                reason: e.to_string(),
            })
    }

    async fn next_event(&self) -> Option<MqttTransportEvent> {
        self.events_rx.lock().await.recv().await
    }
}

struct MockClientSlot {
    subscriptions: HashSet<String>,
    tx: mpsc::UnboundedSender<MqttTransportEvent>,
}

#[derive(Default)]
struct MockBrokerState {
    next_client_id: u64,
    clients: BTreeMap<u64, MockClientSlot>,
    retained: BTreeMap<String, MqttMessage>,
    published: Vec<MqttMessage>,
}

/// Deterministic in-memory MQTT broker for unit and integration tests.
///
/// Supports wildcard subscriptions (`+`, `#`), retained message storage and replay
/// on subscribe, and multi-client pub/sub inspection without network sockets.
#[derive(Clone, Default)]
pub struct MockMqttBroker {
    state: Arc<RwLock<MockBrokerState>>,
    publish_notify: Arc<Notify>,
}

impl MockMqttBroker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Connects a new [`MockMqttTransport`] client to this in-memory broker.
    pub fn connect_client(&self) -> Arc<MockMqttTransport> {
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = tx.send(MqttTransportEvent::Connected);
        let client_id = {
            let mut guard = self.state.write();
            guard.next_client_id += 1;
            let id = guard.next_client_id;
            guard.clients.insert(
                id,
                MockClientSlot {
                    subscriptions: HashSet::new(),
                    tx,
                },
            );
            id
        };
        Arc::new(MockMqttTransport {
            client_id,
            broker: self.clone(),
            rx: Mutex::new(rx),
        })
    }

    /// Publishes a message from an external simulated device into the broker.
    pub fn publish_from_device(&self, msg: MqttMessage) {
        self.route_publish(msg, None);
    }

    /// Convenience helper for publishing a UTF-8 string payload from a simulated device.
    pub fn publish_str(&self, topic: impl Into<String>, payload: impl AsRef<str>, retain: bool) {
        self.publish_from_device(
            MqttMessage::new(topic, payload.as_ref().as_bytes().to_vec()).with_retain(retain),
        );
    }

    /// Returns all messages published through this broker (both device and adapter).
    pub fn all_published(&self) -> Vec<MqttMessage> {
        self.state.read().published.clone()
    }

    /// Returns all messages published on an exact `topic`.
    pub fn published_on(&self, topic: &str) -> Vec<MqttMessage> {
        self.state
            .read()
            .published
            .iter()
            .filter(|m| m.topic == topic)
            .cloned()
            .collect()
    }

    /// Returns the currently retained message for `topic`, if any.
    pub fn retained(&self, topic: &str) -> Option<MqttMessage> {
        self.state.read().retained.get(topic).cloned()
    }

    /// Returns the active subscription filters for a connected client.
    pub fn subscriptions_for(&self, client_id: u64) -> HashSet<String> {
        self.state
            .read()
            .clients
            .get(&client_id)
            .map(|c| c.subscriptions.clone())
            .unwrap_or_default()
    }

    /// Simulates a clean-session broker disconnect + reconnect for `client_id`.
    ///
    /// Clears all broker-side subscriptions for `client_id` (matching MQTT clean-session
    /// reconnect semantics) and delivers `Disconnected` followed by `Connected`.
    pub fn simulate_reconnect(&self, client_id: u64) {
        let tx = {
            let mut guard = self.state.write();
            let Some(slot) = guard.clients.get_mut(&client_id) else {
                return;
            };
            slot.subscriptions.clear();
            slot.tx.clone()
        };
        let _ = tx.send(MqttTransportEvent::Disconnected {
            reason: "simulated broker reconnect".to_string(),
        });
        let _ = tx.send(MqttTransportEvent::Connected);
    }

    /// Waits until a message is published on `topic` (after `already_seen` prior messages on it).
    pub async fn wait_for_publish(
        &self,
        topic: &str,
        already_seen: usize,
        timeout: Duration,
    ) -> Option<MqttMessage> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.publish_notify.notified();
            {
                let guard = self.state.read();
                let matches: Vec<&MqttMessage> = guard
                    .published
                    .iter()
                    .filter(|m| m.topic == topic)
                    .collect();
                if matches.len() > already_seen {
                    return Some(matches[already_seen].clone());
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return None;
            }
        }
    }

    fn route_publish(&self, msg: MqttMessage, _source_client: Option<u64>) {
        let recipients: Vec<mpsc::UnboundedSender<MqttTransportEvent>> = {
            let mut guard = self.state.write();
            if msg.retain {
                if msg.payload.is_empty() {
                    guard.retained.remove(&msg.topic);
                } else {
                    guard.retained.insert(msg.topic.clone(), msg.clone());
                }
            }
            guard.published.push(msg.clone());
            guard
                .clients
                .values()
                .filter(|slot| {
                    slot.subscriptions
                        .iter()
                        .any(|filter| mqtt_topic_matches_spec(filter, &msg.topic))
                })
                .map(|slot| slot.tx.clone())
                .collect()
        };

        // Live deliveries carry retain=false unless replayed on subscribe (OASIS MQTT §3.3.1.3).
        let live_msg = MqttMessage {
            retain: false,
            ..msg
        };
        for tx in recipients {
            let _ = tx.send(MqttTransportEvent::Message(live_msg.clone()));
        }
        self.publish_notify.notify_waiters();
    }

    fn client_subscribe(&self, client_id: u64, filter: &str) -> Result<(), MqttTransportError> {
        let (tx, replayed) = {
            let mut guard = self.state.write();
            let replayed: Vec<MqttMessage> = guard
                .retained
                .values()
                .filter(|m| mqtt_topic_matches_spec(filter, &m.topic))
                .cloned()
                .collect();
            let slot = guard
                .clients
                .get_mut(&client_id)
                .ok_or(MqttTransportError::Disconnected)?;
            let newly_inserted = slot.subscriptions.insert(filter.to_string());
            let tx = slot.tx.clone();
            if newly_inserted {
                (tx, replayed)
            } else {
                (tx, Vec::new())
            }
        };
        for mut msg in replayed {
            msg.retain = true;
            let _ = tx.send(MqttTransportEvent::Message(msg));
        }
        Ok(())
    }

    fn client_unsubscribe(&self, client_id: u64, filter: &str) -> Result<(), MqttTransportError> {
        let mut guard = self.state.write();
        let slot = guard
            .clients
            .get_mut(&client_id)
            .ok_or(MqttTransportError::Disconnected)?;
        slot.subscriptions.remove(filter);
        Ok(())
    }
}

/// Client handle connected to a [`MockMqttBroker`].
pub struct MockMqttTransport {
    client_id: u64,
    broker: MockMqttBroker,
    rx: Mutex<mpsc::UnboundedReceiver<MqttTransportEvent>>,
}

impl MockMqttTransport {
    pub fn client_id(&self) -> u64 {
        self.client_id
    }
}

#[async_trait]
impl MqttTransport for MockMqttTransport {
    async fn subscribe(&self, topic_filter: &str, _qos: QoS) -> Result<(), MqttTransportError> {
        self.broker.client_subscribe(self.client_id, topic_filter)
    }

    async fn unsubscribe(&self, topic_filter: &str) -> Result<(), MqttTransportError> {
        self.broker.client_unsubscribe(self.client_id, topic_filter)
    }

    async fn publish(&self, message: MqttMessage) -> Result<(), MqttTransportError> {
        self.broker.route_publish(message, Some(self.client_id));
        Ok(())
    }

    async fn next_event(&self) -> Option<MqttTransportEvent> {
        self.rx.lock().await.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matching_follows_mqtt_spec() {
        assert!(mqtt_topic_matches_spec(
            "homeassistant/+/+/config",
            "homeassistant/light/lamp/config"
        ));
        assert!(!mqtt_topic_matches_spec(
            "homeassistant/+/+/config",
            "homeassistant/light/node1/lamp/config"
        ));
        assert!(mqtt_topic_matches_spec(
            "homeassistant/+/+/+/config",
            "homeassistant/light/node1/lamp/config"
        ));
        assert!(mqtt_topic_matches_spec("zigbee2mqtt/#", "zigbee2mqtt"));
        assert!(mqtt_topic_matches_spec(
            "zigbee2mqtt/#",
            "zigbee2mqtt/kitchen/bulb"
        ));
        assert!(!mqtt_topic_matches_spec("#", "$SYS/broker/uptime"));
        assert!(!mqtt_topic_matches_spec("+/broker/uptime", "$SYS/broker/uptime"));
        assert!(mqtt_topic_matches_spec(
            "$SYS/broker/+",
            "$SYS/broker/uptime"
        ));
    }
}
