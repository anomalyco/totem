//! Pluggable WebSocket transport trait and real `tokio-tungstenite` client implementation.

use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{
    connect_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream,
};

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

/// The cached `wss://` client configuration: `ring` for crypto, `webpki-roots` for trust.
///
/// The provider is injected explicitly rather than going through `ClientConfig::builder()`,
/// which reads the *process-global* default provider and panics when the embedding host never
/// installed one (or installed a different one). Pinning `ring` here keeps this crate
/// self-contained, so a `ha-bridge`-only binary always compiles and connects on its own.
fn tls_client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

    Arc::clone(CONFIG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports the default TLS 1.2/1.3 versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

        Arc::new(config)
    }))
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
        let (stream, _response) = connect_async_tls_with_config(
            url,
            None,
            false,
            Some(Connector::Rustls(tls_client_config())),
        )
        .await
        .map_err(|e| BridgeError::Transport(format!("failed to connect to {url}: {e}")))?;
        Ok(Box::new(TungsteniteConnection { stream }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_tls_config_builds_without_a_process_global_provider() {
        let config = tls_client_config();

        // The provider is the explicitly supplied `ring` one, not whatever the process default
        // happens to be: this is what lets the bridge compile and connect standalone.
        let expected: Vec<u16> = rustls::crypto::ring::default_provider()
            .cipher_suites
            .iter()
            .map(|suite| u16::from(suite.suite()))
            .collect();
        let actual: Vec<u16> = config
            .crypto_provider()
            .cipher_suites
            .iter()
            .map(|suite| u16::from(suite.suite()))
            .collect();
        assert!(!expected.is_empty(), "the ring provider must offer suites");
        assert_eq!(actual, expected);

        // Cached behind a `OnceLock`, so reconnecting never rebuilds it.
        assert!(std::sync::Arc::ptr_eq(&config, &tls_client_config()));
    }
}
