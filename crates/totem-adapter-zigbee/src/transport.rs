//! The host-owned MQTT seam.
//!
//! This adapter never dials a broker itself. A host supplies a [`ZigbeeTransport`] — over
//! `rumqttc`, an existing MQTT adapter, a recorded capture or a pair of channels — and the
//! shell only asks it to subscribe to the filters the pure codec derives, to hand over the
//! next inbound message, and to publish one command frame.
//!
//! [`ChannelTransport`] is the in-memory implementation used by the simulated end-to-end
//! tests and by any host that already owns a broker connection and wants to feed this adapter
//! from it.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::{mpsc, Mutex};

/// Default capacity of the in-memory transport's channels.
pub const DEFAULT_CHANNEL_CAPACITY: usize = 64;

/// One MQTT message crossing the seam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZigbeeMessage {
    /// The full topic.
    pub topic: String,
    /// The payload bytes.
    pub payload: Vec<u8>,
    /// Whether the broker delivered the message as retained.
    pub retained: bool,
}

/// Why a transport operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZigbeeTransportError {
    /// The transport is gone and will not come back.
    Closed,
    /// The broker refused the operation.
    Rejected(String),
    /// The transport failed for any other reason.
    Io(String),
}

impl fmt::Display for ZigbeeTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(f, "zigbee transport is closed"),
            Self::Rejected(reason) => write!(f, "zigbee transport rejected the request: {reason}"),
            Self::Io(reason) => write!(f, "zigbee transport failure: {reason}"),
        }
    }
}

impl std::error::Error for ZigbeeTransportError {}

/// A host-owned MQTT connection.
///
/// `subscribe` is called once per filter the codec derives before the first message is read;
/// `next_message` returns `None` when the transport is gone for good; `publish` is only called
/// for commands.
#[async_trait]
pub trait ZigbeeTransport: Send + Sync + 'static {
    /// Subscribes to one MQTT topic filter.
    async fn subscribe(&self, topic_filter: &str) -> Result<(), ZigbeeTransportError>;

    /// Awaits the next inbound message.
    async fn next_message(&self) -> Option<Result<ZigbeeMessage, ZigbeeTransportError>>;

    /// Publishes one outbound message.
    async fn publish(
        &self,
        topic: &str,
        payload: &[u8],
        retain: bool,
    ) -> Result<(), ZigbeeTransportError>;
}

#[async_trait]
impl<T> ZigbeeTransport for Arc<T>
where
    T: ZigbeeTransport + ?Sized,
{
    async fn subscribe(&self, topic_filter: &str) -> Result<(), ZigbeeTransportError> {
        (**self).subscribe(topic_filter).await
    }

    async fn next_message(&self) -> Option<Result<ZigbeeMessage, ZigbeeTransportError>> {
        (**self).next_message().await
    }

    async fn publish(
        &self,
        topic: &str,
        payload: &[u8],
        retain: bool,
    ) -> Result<(), ZigbeeTransportError> {
        (**self).publish(topic, payload, retain).await
    }
}

/// A [`ZigbeeTransport`] backed by two bounded channels.
///
/// The adapter reads from `inbound` and writes commands to `outbound`; the peer ends are what a
/// test — or a host that already owns a broker connection — drives.
pub struct ChannelTransport {
    inbound: Mutex<mpsc::Receiver<ZigbeeMessage>>,
    outbound: mpsc::Sender<ZigbeeMessage>,
    subscriptions: Mutex<Vec<String>>,
}

impl ChannelTransport {
    /// Builds a transport plus its two peer ends, with the given capacity.
    ///
    /// Returns `(transport, peer_to_adapter, adapter_to_peer)`.
    #[must_use]
    pub fn channels(
        capacity: usize,
    ) -> (
        Self,
        mpsc::Sender<ZigbeeMessage>,
        mpsc::Receiver<ZigbeeMessage>,
    ) {
        let capacity = capacity.max(1);
        let (inbound_tx, inbound_rx) = mpsc::channel(capacity);
        let (outbound_tx, outbound_rx) = mpsc::channel(capacity);
        (
            Self {
                inbound: Mutex::new(inbound_rx),
                outbound: outbound_tx,
                subscriptions: Mutex::new(Vec::new()),
            },
            inbound_tx,
            outbound_rx,
        )
    }

    /// Convenience wrapper around [`Self::channels`] with [`DEFAULT_CHANNEL_CAPACITY`].
    #[must_use]
    pub fn pair() -> (
        Self,
        mpsc::Sender<ZigbeeMessage>,
        mpsc::Receiver<ZigbeeMessage>,
    ) {
        Self::channels(DEFAULT_CHANNEL_CAPACITY)
    }

    /// Every topic filter the adapter subscribed to, in subscription order.
    pub async fn subscriptions(&self) -> Vec<String> {
        self.subscriptions.lock().await.clone()
    }
}

#[async_trait]
impl ZigbeeTransport for ChannelTransport {
    async fn subscribe(&self, topic_filter: &str) -> Result<(), ZigbeeTransportError> {
        self.subscriptions
            .lock()
            .await
            .push(topic_filter.to_string());
        Ok(())
    }

    async fn next_message(&self) -> Option<Result<ZigbeeMessage, ZigbeeTransportError>> {
        self.inbound.lock().await.recv().await.map(Ok)
    }

    async fn publish(
        &self,
        topic: &str,
        payload: &[u8],
        retain: bool,
    ) -> Result<(), ZigbeeTransportError> {
        self.outbound
            .send(ZigbeeMessage {
                topic: topic.to_string(),
                payload: payload.to_vec(),
                retained: retain,
            })
            .await
            .map_err(|_| ZigbeeTransportError::Closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn channel_transport_round_trips_messages_and_records_filters() {
        let (transport, inbound, mut outbound) = ChannelTransport::pair();
        transport
            .subscribe("zigbee2mqtt/+")
            .await
            .expect("subscribe");
        assert_eq!(transport.subscriptions().await, vec!["zigbee2mqtt/+"]);

        inbound
            .send(ZigbeeMessage {
                topic: "zigbee2mqtt/kitchen".to_string(),
                payload: b"{}".to_vec(),
                retained: false,
            })
            .await
            .expect("send");
        let received = transport
            .next_message()
            .await
            .expect("message")
            .expect("ok message");
        assert_eq!(received.topic, "zigbee2mqtt/kitchen");

        transport
            .publish("zigbee2mqtt/kitchen/set", b"{\"state\":\"ON\"}", false)
            .await
            .expect("publish");
        let published = outbound.recv().await.expect("published");
        assert_eq!(published.topic, "zigbee2mqtt/kitchen/set");
        assert_eq!(published.payload, b"{\"state\":\"ON\"}".to_vec());
        assert!(!published.retained);
    }

    #[tokio::test]
    async fn a_closed_peer_ends_the_stream_and_fails_publishes() {
        let (transport, inbound, outbound) = ChannelTransport::pair();
        drop(inbound);
        drop(outbound);
        assert!(transport.next_message().await.is_none());
        assert_eq!(
            transport.publish("a/b", b"", false).await,
            Err(ZigbeeTransportError::Closed)
        );
    }
}
