//! Pluggable peer transport abstractions for Totem federation.
//!
//! Decouples the [`crate::bridge`] state machine from the underlying network
//! transport so WebSocket, in-memory channels, or future transports (NATS, Zenoh,
//! QUIC) all share the exact same loop-prevention, grant, and resync engine.

use async_trait::async_trait;
use tokio::sync::mpsc;

use crate::error::FederationError;
use crate::wire::FederationFrame;

/// Outbound half of a bidirectional peer transport.
#[async_trait]
pub trait PeerSender: Send + 'static {
    /// Sends a single serialized [`FederationFrame`] to the remote peer.
    async fn send(&mut self, frame: FederationFrame) -> Result<(), FederationError>;

    /// Gracefully closes the outbound half of the transport.
    async fn close(&mut self) -> Result<(), FederationError>;
}

/// Inbound half of a bidirectional peer transport.
#[async_trait]
pub trait PeerReceiver: Send + 'static {
    /// Awaits the next [`FederationFrame`] from the remote peer, returning `Ok(None)` on clean EOF.
    async fn recv(&mut self) -> Result<Option<FederationFrame>, FederationError>;
}

/// Split bidirectional peer transport handed to the federation bridge.
pub struct PeerTransport {
    pub sender: Box<dyn PeerSender>,
    pub receiver: Box<dyn PeerReceiver>,
}

impl PeerTransport {
    pub fn new(sender: impl PeerSender, receiver: impl PeerReceiver) -> Self {
        Self {
            sender: Box::new(sender),
            receiver: Box::new(receiver),
        }
    }
}

/// Pluggable outbound connector used by [`crate::edge::FederationEdgeAdapter`]
/// to establish and re-establish peer links across reconnects.
#[async_trait]
pub trait PeerConnector: Send + Sync + 'static {
    async fn connect(&self) -> Result<PeerTransport, FederationError>;
}

struct ChannelSender {
    tx: mpsc::Sender<FederationFrame>,
}

#[async_trait]
impl PeerSender for ChannelSender {
    async fn send(&mut self, frame: FederationFrame) -> Result<(), FederationError> {
        self.tx
            .send(frame)
            .await
            .map_err(|_| FederationError::Disconnected)
    }

    async fn close(&mut self) -> Result<(), FederationError> {
        Ok(())
    }
}

struct ChannelReceiver {
    rx: mpsc::Receiver<FederationFrame>,
}

#[async_trait]
impl PeerReceiver for ChannelReceiver {
    async fn recv(&mut self) -> Result<Option<FederationFrame>, FederationError> {
        Ok(self.rx.recv().await)
    }
}

/// In-memory duplex transport pair for deterministic testing and in-process bridges.
pub struct InMemoryTransport;

impl InMemoryTransport {
    /// Creates a connected pair of [`PeerTransport`] endpoints backed by bounded channels.
    pub fn pair(capacity: usize) -> (PeerTransport, PeerTransport) {
        let cap = capacity.max(1);
        let (a_tx, b_rx) = mpsc::channel(cap);
        let (b_tx, a_rx) = mpsc::channel(cap);
        let a = PeerTransport::new(ChannelSender { tx: a_tx }, ChannelReceiver { rx: a_rx });
        let b = PeerTransport::new(ChannelSender { tx: b_tx }, ChannelReceiver { rx: b_rx });
        (a, b)
    }
}
