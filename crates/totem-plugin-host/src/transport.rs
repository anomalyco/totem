//! How the engine reaches devices: one trait, with the host's real implementation over the UDP
//! broker, the TCP broker and the vault's egress broker, and in-process fakes in tests.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{mpsc, watch};
use totem_adapter_vault::egress::EgressOptions;
use totem_adapter_vault::{EgressBroker, EgressRequest, VaultError};
use totem_core::AdapterManifest;

use crate::manifest::StreamKind;
use crate::push::{spawn_push_stream, PushFrame, PushStreamSpec};
use crate::tcp::{TcpError, TcpLanBroker};
use crate::udp::{UdpError, UdpLanBroker};

/// One request on the wire. Two equal values are the same request: the engine sends identical
/// polls in one tick once.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Wire {
    /// One datagram to one device.
    Datagram {
        host: String,
        port: u16,
        payload: Vec<u8>,
    },
    /// One framed message to one device over local TCP.
    TcpFrame {
        host: String,
        port: u16,
        payload: Vec<u8>,
    },
    /// One HTTP call. Header and query values may hold `secret://<field>` placeholders: the
    /// broker injects them on the hub.
    Http {
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    },
}

/// A device's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Datagram(Vec<u8>),
    Frame(Vec<u8>),
    Http { status: u16, body: Vec<u8> },
}

impl Reply {
    /// The bytes a codec reads.
    pub fn body(&self) -> &[u8] {
        match self {
            Self::Datagram(body) | Self::Frame(body) | Self::Http { body, .. } => body,
        }
    }

    /// The HTTP status that is not a success, if any.
    pub fn failed_status(&self) -> Option<u16> {
        match self {
            Self::Http { status, .. } if !(200..300).contains(status) => Some(*status),
            _ => None,
        }
    }
}

/// Why a request got no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    #[error("no answer in time")]
    Timeout,
    #[error("could not reach the device: {0}")]
    Unreachable(String),
    /// The plugin's own capabilities forbid this request.
    #[error("the plugin may not send this: {0}")]
    Denied(String),
}

/// What the engine sends through.
#[async_trait]
pub trait Transport: Send + Sync {
    /// Sends `wire` and returns the answer.
    async fn exchange(&self, wire: &Wire, timeout: Duration) -> Result<Reply, TransportError>;

    /// Broadcasts `payload` to `port` and returns every reply, by sender address, for `wait`.
    async fn broadcast(
        &self,
        port: u16,
        payload: &[u8],
        wait: Duration,
    ) -> Result<Vec<(String, Vec<u8>)>, TransportError>;

    /// Opens a host-owned push stream (SSE or WebSocket) forwarding frames into `tx` until
    /// `shutdown` fires. Returns `true` if a stream was started.
    fn open_push_stream(
        &self,
        _kind: StreamKind,
        _url: String,
        _headers: Vec<(String, String)>,
        _host: Option<String>,
        _tx: mpsc::Sender<PushFrame>,
        _shutdown: watch::Receiver<bool>,
    ) -> bool {
        false
    }
}

/// The host's real transport for one plugin.
pub struct HostTransport {
    udp: Option<Arc<UdpLanBroker>>,
    tcp: Option<Arc<TcpLanBroker>>,
    http: Option<(Arc<EgressBroker>, AdapterManifest, EgressOptions)>,
    push_backoff: Option<(Duration, Duration)>,
}

impl HostTransport {
    /// Datagrams through `broker`.
    pub fn udp(broker: Arc<UdpLanBroker>) -> Self {
        Self {
            udp: Some(broker),
            tcp: None,
            http: None,
            push_backoff: None,
        }
    }

    /// Framed local TCP through `broker`.
    pub fn tcp(broker: Arc<TcpLanBroker>) -> Self {
        Self {
            udp: None,
            tcp: Some(broker),
            http: None,
            push_backoff: None,
        }
    }

    /// HTTP (and optional SSE/WebSocket push streams) through the vault's egress broker,
    /// under `manifest` and `options`.
    pub fn http(
        broker: Arc<EgressBroker>,
        manifest: AdapterManifest,
        options: EgressOptions,
    ) -> Self {
        Self {
            udp: None,
            tcp: None,
            http: Some((broker, manifest, options)),
            push_backoff: None,
        }
    }

    /// Overrides the reconnect backoff bounds used for push streams (useful in tests).
    pub fn with_push_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.push_backoff = Some((initial, max));
        self
    }
}

fn udp_error(err: UdpError) -> TransportError {
    match err {
        UdpError::Timeout(_) => TransportError::Timeout,
        UdpError::Io(message) => TransportError::Unreachable(message),
        other => TransportError::Denied(other.to_string()),
    }
}

fn tcp_error(err: TcpError) -> TransportError {
    match err {
        TcpError::Timeout(_) => TransportError::Timeout,
        TcpError::Io(message) => TransportError::Unreachable(message),
        other => TransportError::Denied(other.to_string()),
    }
}

fn vault_error(err: VaultError) -> TransportError {
    match err {
        VaultError::Timeout { .. } => TransportError::Timeout,
        VaultError::HttpTransport(m) | VaultError::TlsError(m) => TransportError::Unreachable(m),
        VaultError::DnsResolutionFailed { host, reason } => {
            TransportError::Unreachable(format!("{host}: {reason}"))
        }
        other => TransportError::Denied(other.to_string()),
    }
}

#[async_trait]
impl Transport for HostTransport {
    async fn exchange(&self, wire: &Wire, timeout: Duration) -> Result<Reply, TransportError> {
        match wire {
            Wire::Datagram {
                host,
                port,
                payload,
            } => {
                let broker = self.udp.as_ref().ok_or_else(|| {
                    TransportError::Denied("this plugin has no datagrams".to_string())
                })?;
                broker
                    .request(host, *port, payload, timeout)
                    .await
                    .map(Reply::Datagram)
                    .map_err(udp_error)
            }
            Wire::TcpFrame {
                host,
                port,
                payload,
            } => {
                let broker = self.tcp.as_ref().ok_or_else(|| {
                    TransportError::Denied("this plugin has no local TCP".to_string())
                })?;
                broker
                    .request(host, *port, payload, timeout)
                    .await
                    .map(Reply::Frame)
                    .map_err(tcp_error)
            }
            Wire::Http {
                method,
                url,
                headers,
                body,
            } => {
                let (broker, manifest, options) = self
                    .http
                    .as_ref()
                    .ok_or_else(|| TransportError::Denied("this plugin has no HTTP".to_string()))?;
                let request = EgressRequest {
                    method: method.clone(),
                    url: url.clone(),
                    headers: headers.clone(),
                    body: body.clone(),
                    timeout_ms: Some(timeout.as_millis() as u64),
                };
                broker
                    .execute_with(manifest, request, options)
                    .await
                    .map(|r| Reply::Http {
                        status: r.status,
                        body: r.body,
                    })
                    .map_err(vault_error)
            }
        }
    }

    async fn broadcast(
        &self,
        port: u16,
        payload: &[u8],
        wait: Duration,
    ) -> Result<Vec<(String, Vec<u8>)>, TransportError> {
        let broker = self
            .udp
            .as_ref()
            .ok_or_else(|| TransportError::Denied("this plugin has no datagrams".to_string()))?;
        broker
            .discover(port, payload, wait)
            .await
            .map(|found| {
                found
                    .into_iter()
                    .map(|(ip, b)| (ip.to_string(), b))
                    .collect()
            })
            .map_err(udp_error)
    }

    fn open_push_stream(
        &self,
        kind: StreamKind,
        url: String,
        headers: Vec<(String, String)>,
        host: Option<String>,
        tx: mpsc::Sender<PushFrame>,
        shutdown: watch::Receiver<bool>,
    ) -> bool {
        let Some((broker, manifest, options)) = self.http.as_ref() else {
            return false;
        };
        let mut spec = PushStreamSpec::new(
            kind,
            url,
            headers,
            host,
            manifest.clone(),
            options.clone(),
            Arc::clone(broker.store()),
        );
        if let Some((initial, max)) = self.push_backoff {
            spec.initial_backoff = initial;
            spec.max_backoff = max;
        }
        drop(spawn_push_stream(spec, tx, shutdown));
        true
    }
}
