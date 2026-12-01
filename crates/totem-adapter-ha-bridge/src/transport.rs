//! Pluggable WebSocket transport trait and real `tokio-tungstenite` client implementation.

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use crate::error::BridgeError;

/// Active text-frame WebSocket connection abstraction.
#[async_trait]
pub trait WsConnection: Send + 'static {
    /// Sends a UTF-8 JSON text frame to the remote Home Assistant server.
    async fn send_text(&mut self, text: String) -> Result<(), BridgeError>;

    /// Awaits the next UTF-8 JSON text frame, returning `Ok(None)` on clean close/EOF.
    async fn recv_text(&mut self) -> Result<Option<String>, BridgeError>;

    /// Initiates a clean WebSocket close handshake.
    async fn close(&mut self) -> Result<(), BridgeError>;
}

/// Pluggable WebSocket dialer trait enabling real `tokio-tungstenite` connections or
/// deterministic in-memory transports for tests.
#[async_trait]
pub trait WsTransport: Send + Sync + 'static {
    /// Opens a fresh WebSocket connection to `url` (e.g. `ws://127.0.0.1:8123/api/websocket`).
    async fn connect(&self, url: &str) -> Result<Box<dyn WsConnection>, BridgeError>;
}

/// Real WebSocket transport backed by `tokio-tungstenite`.
#[derive(Debug, Default, Clone)]
pub struct TungsteniteTransport;

impl TungsteniteTransport {
    /// Creates a new `TungsteniteTransport`.
    pub fn new() -> Self {
        Self
    }
}

struct TungsteniteConnection {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

#[async_trait]
impl WsConnection for TungsteniteConnection {
    async fn send_text(&mut self, text: String) -> Result<(), BridgeError> {
        self.stream
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| BridgeError::Transport(e.to_string()))
    }

    async fn recv_text(&mut self) -> Result<Option<String>, BridgeError> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Text(text))) => return Ok(Some(text.to_string())),
                Some(Ok(Message::Ping(payload))) => {
                    let _ = self.stream.send(Message::Pong(payload)).await;
                }
                Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => continue,
                Some(Ok(Message::Binary(bytes))) => {
                    let text = String::from_utf8(bytes.to_vec())
                        .map_err(|e| BridgeError::Protocol(format!("non-utf8 binary frame: {e}")))?;
                    return Ok(Some(text));
                }
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Err(err)) => return Err(BridgeError::Transport(err.to_string())),
            }
        }
    }

    async fn close(&mut self) -> Result<(), BridgeError> {
        let _ = self.stream.close(None).await;
        Ok(())
    }
}

#[async_trait]
impl WsTransport for TungsteniteTransport {
    async fn connect(&self, url: &str) -> Result<Box<dyn WsConnection>, BridgeError> {
        let (stream, _response) = connect_async(url)
            .await
            .map_err(|e| BridgeError::Transport(format!("failed to connect to {url}: {e}")))?;
        Ok(Box::new(TungsteniteConnection { stream }))
    }
}
