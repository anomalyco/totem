//! Pluggable MQTT transport abstraction with a real `rumqttc` client and a
//! deterministic in-memory mock broker for testing.
//!
//! # TLS
//!
//! [`RumqttcConfig::with_tls`] dials the broker over TLS with `rustls` and the `ring`
//! provider (never `aws-lc-rs`). Given the broker's CA certificate, only that CA is trusted;
//! without one, the computer's trusted certificates are. A TLS setup that cannot be built
//! never falls back to plain TCP: the transport reports itself disconnected with the reason.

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
    #[error("MQTT TLS setup failed: {0}")]
    Tls(String),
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
#[derive(Clone)]
pub struct RumqttcConfig {
    pub client_id: String,
    pub host: String,
    pub port: u16,
    pub keep_alive_secs: u64,
    pub clean_session: bool,
    pub username: Option<String>,
    pub password: Option<String>,
    pub channel_capacity: usize,
    /// Dial the broker over TLS (usually port 8883).
    pub tls: bool,
    /// The broker's CA certificate (PEM). With TLS on, only this CA is trusted; without it,
    /// the computer's trusted certificates are.
    pub ca_pem: Option<String>,
}

impl std::fmt::Debug for RumqttcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the password: configs end up in logs.
        f.debug_struct("RumqttcConfig")
            .field("client_id", &self.client_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("keep_alive_secs", &self.keep_alive_secs)
            .field("clean_session", &self.clean_session)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("channel_capacity", &self.channel_capacity)
            .field("tls", &self.tls)
            .field("ca_pem_set", &self.ca_pem.is_some())
            .finish()
    }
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
            tls: false,
            ca_pem: None,
        }
    }

    /// Dials the broker over TLS, trusting only `ca_pem` when given.
    pub fn with_tls(mut self, ca_pem: Option<String>) -> Self {
        self.tls = true;
        self.ca_pem = ca_pem;
        self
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

type RustlsClientConfig = rumqttc::tokio_rustls::rustls::ClientConfig;

/// Builds the TLS client configuration for an MQTT broker, on `rustls` with the `ring`
/// provider.
///
/// With `ca_pem`, only the certificates in it are trusted (a broker with its own CA, as most
/// home brokers have). Without it, the computer's trusted certificates are.
pub fn tls_client_config(
    ca_pem: Option<&str>,
) -> Result<Arc<RustlsClientConfig>, MqttTransportError> {
    use rumqttc::tokio_rustls::rustls;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;

    let Some(pem) = ca_pem else {
        return platform_tls_config();
    };
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| MqttTransportError::Tls(format!("the CA certificate could not be read: {e}")))?;
    if certs.is_empty() {
        return Err(MqttTransportError::Tls(
            "the CA certificate PEM holds no certificate".to_string(),
        ));
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| MqttTransportError::Tls(format!("the CA certificate is not usable: {e}")))?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| MqttTransportError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// The computer's trusted certificates, as `rumqttc` loads them. Its loader panics on a
/// platform store it cannot read; that is reported as an error instead.
fn platform_tls_config() -> Result<Arc<RustlsClientConfig>, MqttTransportError> {
    match std::panic::catch_unwind(rumqttc::TlsConfiguration::default) {
        Ok(rumqttc::TlsConfiguration::Rustls(config)) => Ok(config),
        Ok(_) => Err(MqttTransportError::Tls(
            "the computer's trusted certificates are not available".to_string(),
        )),
        Err(_) => Err(MqttTransportError::Tls(
            "the computer's trusted certificates could not be loaded; give the broker's CA certificate"
                .to_string(),
        )),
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
    ///
    /// With TLS on and a TLS setup that cannot be built, nothing is dialled (never plain TCP):
    /// the transport reports itself disconnected with the reason, and every subscribe and
    /// publish fails.
    pub fn connect(config: RumqttcConfig) -> Self {
        let tls = config
            .tls
            .then(|| tls_client_config(config.ca_pem.as_deref()));
        let mut opts = rumqttc::MqttOptions::new(config.client_id, config.host, config.port);
        opts.set_keep_alive(Duration::from_secs(config.keep_alive_secs.max(5)));
        opts.set_clean_session(config.clean_session);
        if let (Some(user), Some(pass)) = (config.username, config.password) {
            opts.set_credentials(user, pass);
        }
        let tls_failure = match tls {
            Some(Ok(tls_config)) => {
                opts.set_transport(rumqttc::Transport::Tls(
                    rumqttc::TlsConfiguration::Rustls(tls_config),
                ));
                None
            }
            Some(Err(err)) => Some(err.to_string()),
            None => None,
        };

        let cap = config.channel_capacity.max(16);
        let (client, mut eventloop) = rumqttc::AsyncClient::new(opts, cap);
        let (tx, rx) = mpsc::channel(cap);

        if let Some(reason) = tls_failure {
            // Dropping the event loop makes every request fail at once instead of queueing.
            drop(eventloop);
            let _ = tx.try_send(MqttTransportEvent::Disconnected { reason });
            let eventloop_task = tokio::spawn(async move {
                // Keep the event stream open so the adapter keeps reporting why.
                let _keep_open = tx;
                std::future::pending::<()>().await;
            });
            return Self {
                client,
                events_rx: Mutex::new(rx),
                eventloop_task,
            };
        }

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

    /// A self-signed P-256 CA certificate made only for these tests (its key was discarded).
    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBejCCAR+gAwIBAgIJAJng0BuOO1JUMAoGCCqGSM49BAMCMB8xHTAbBgNVBAMM
FFRvdGVtIFRlc3QgQnJva2VyIENBMCAXDTI2MTIwNzEyNTg0OFoYDzIxMjYxMTEz
MTI1ODQ4WjAfMR0wGwYDVQQDDBRUb3RlbSBUZXN0IEJyb2tlciBDQTBZMBMGByqG
SM49AgEGCCqGSM49AwEHA0IABJWtwhLMWVTFR4g3112NpsxxcAlR8wmYRmFpl/n+
75B6CBNlcIF6H6ElFFmz4rRjbEoKDMpP271EGvH9jFQn76CjQjBAMA8GA1UdEwEB
/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgIEMB0GA1UdDgQWBBSEb2XJ9ONzUvE3HWRY
cAWTgPBJHDAKBggqhkjOPQQDAgNJADBGAiEA0MTtAxdespd5oA2ual4fm3gm6WcU
0LZsMxueWQTVRaoCIQDnss++LasJoh0R4AFoDYCiuyDYRuavRQP/MwZyeSmOvQ==
-----END CERTIFICATE-----
";

    #[test]
    fn tls_trusts_a_given_ca_and_refuses_an_unreadable_one() {
        assert!(tls_client_config(Some(TEST_CA_PEM)).is_ok());
        let garbage = tls_client_config(Some("-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n"));
        assert!(matches!(garbage, Err(MqttTransportError::Tls(_))));
        let empty = tls_client_config(Some("no certificate here"));
        assert!(matches!(empty, Err(MqttTransportError::Tls(_))));
    }

    #[test]
    fn tls_is_off_by_default_and_the_password_never_prints() {
        let plain = RumqttcConfig::new("c", "broker", 1883).with_credentials("u", "hunter2");
        assert!(!plain.tls);
        assert!(!format!("{plain:?}").contains("hunter2"));
        let secure = plain.with_tls(Some(TEST_CA_PEM.to_string()));
        assert!(secure.tls);
        assert!(secure.ca_pem.is_some());
    }

    #[tokio::test]
    async fn a_tls_setup_that_cannot_be_built_never_dials_and_says_why() {
        let config = RumqttcConfig::new("c", "192.0.2.1", 8883).with_tls(Some("bad".to_string()));
        let transport = RumqttcTransport::connect(config);
        let event = tokio::time::timeout(Duration::from_secs(2), transport.next_event())
            .await
            .expect("an event")
            .expect("the stream stays open");
        match event {
            MqttTransportEvent::Disconnected { reason } => {
                assert!(reason.contains("TLS"), "{reason}");
            }
            other => panic!("expected a disconnect, got {other:?}"),
        }
        assert!(transport.subscribe("a/b", QoS::AtLeastOnce).await.is_err());
    }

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
