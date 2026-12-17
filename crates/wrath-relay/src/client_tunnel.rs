//! Remote client side of the end-to-end encrypted relay tunnel.
//!
//! This module dials *in* to a [`crate::relay_server`] from anywhere, presents a hub-issued
//! admission ticket, authenticates the home hub against a **pinned** Noise static key and then
//! exposes the resulting encrypted session two ways:
//!
//! * [`ClientTunnel::request`] — an in-process request API for Rust callers.
//! * [`start_local_proxy`] — a loopback HTTP/1.1 proxy, so any local application (curl, a
//!   browser, `wrath-client`) can use the tunnel with no code changes at all.
//!
//! # Threat model
//!
//! The relay is untrusted. It is assumed to be able to read every byte, rewrite every byte,
//! replay old bytes, delay bytes, and to run several honest-looking endpoints at once. The
//! defences are, in the order they are applied by [`ClientTunnel::connect`]:
//!
//! 1. **An admission ticket.** [`ClientTunnelConfig::admission_ticket`] is a credential the hub's
//!    Ed25519 identity key signed for *this* device. The relay verifies it before it allocates a
//!    slot, so an unauthenticated peer costs the relay a signature check and nothing else. A
//!    refusal arrives as [`crate::wire::RelayControl::ClientRejected`] and becomes
//!    [`RelayError::AdmissionTicket`].
//! 2. **Key pinning.** [`ClientTunnelConfig::hub_noise_pubkey`] is the only trust anchor. The
//!    relay tells the client which Noise static it *believes* the hub has
//!    ([`crate::wire::RelayControl::ClientAdmitted::hub_x25519_pubkey`]); that value is
//!    **untrusted**, and this module refuses the connection unless it equals the pinned key — or
//!    unless the hub's own signed registration declared the pinned key as the previous
//!    generation it still accepts during a rotation grace window
//!    ([`crate::wire::RelayControl::ClientAdmitted::previous_x25519_pubkey`]). A relay that
//!    substituted a responder of its own choosing dies here, before a single Noise message is
//!    produced.
//! 3. **Noise XK.** `Noise_XK_25519_ChaChaPoly_SHA256`
//!    ([`crate::crypto::NoiseInitiator`]) authenticates the hub through the pinned static key and
//!    sends this device's own static key **encrypted**, so the relay never learns which enrolled
//!    device connected.
//! 4. **AEAD with per-direction keys and strictly contiguous counters.** Everything after the
//!    handshake is ChaCha20-Poly1305 sealed by [`crate::crypto::NoiseTransport`], which rejects
//!    replays, gaps and out-of-order frames, and pads every payload to a fixed bucket so the
//!    relay cannot read a request's exact size.
//!
//! Nothing in this module ever logs or embeds a header value, a URI containing a query string, a
//! request or response body, or key material.
//!
//! # Keepalive
//!
//! The relay resets a connection's idle deadline only on frames it forwards, so a client holding
//! an open SSE stream — and therefore sending nothing — would be reaped at the relay's
//! `idle_timeout`. The writer task therefore also emits a relay-level keepalive on the raw
//! WebSocket every [`ClientTunnelConfig::keepalive_interval`]. It is never sealed, carries no
//! payload and is never forwarded, so the hub never sees it.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};

use crate::crypto::{ClientAdmissionTicket, DeviceKeypair, NoiseInitiator, NoiseTransport};
use crate::error::RelayError;
use crate::http1;
use crate::wire::{self, NoiseHandshakeFrame, RelayControl, TunnelMessage};

// ---------------------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------------------

/// Bounded queue of sealed frames waiting to reach the socket.
const WRITER_QUEUE: usize = 64;

/// Bounded queue of inbound tunnel messages per open stream.
const STREAM_QUEUE: usize = 32;

/// Longest accepted HTTP method token.
const MAX_METHOD_LEN: usize = 16;

/// Longest accepted request target.
const MAX_URI_LEN: usize = 2048;

/// How long a loopback proxy connection may take to deliver its request head.
const LOCAL_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Fixed, credential-free reason sent with a [`TunnelMessage::StreamReset`] when this client
/// gives up on a stream.
const STREAM_ABANDONED_REASON: &str = "client abandoned the stream";

/// Smallest accepted `keepalive_interval`.
const MIN_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);

/// Largest accepted `keepalive_interval`.
const MAX_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// The concrete WebSocket stream type a client tunnel runs over.
type WsStream = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

/// Registry of open streams, keyed by stream id.
type StreamRegistry = Mutex<HashMap<u32, mpsc::Sender<TunnelMessage>>>;

// ---------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------

/// Configuration for [`ClientTunnel::connect`].
///
/// It is deliberately not `Clone`: it owns a device secret key, and a secret that can be copied
/// by accident is a secret that ends up somewhere it should not.
#[derive(Debug)]
pub struct ClientTunnelConfig {
    /// Base relay URL, for example `wss://relay.example` (no path, no query).
    ///
    /// Validated by [`wire::validate_relay_url`] with [`Self::allow_loopback_ws`], so plaintext
    /// `ws://` is only ever dialled to a strictly loopback host and only when the operator said
    /// so.
    pub relay_url: String,

    /// Whether a plaintext `ws://` relay on a strictly loopback host may be dialled.
    ///
    /// Defaults to `false` in [`ClientTunnelConfig::default`].
    pub allow_loopback_ws: bool,

    /// Trust anchors for a `wss://` relay.
    ///
    /// Required for `wss://`: there is no implicit "trust the public web PKI" here, so a
    /// self-hoster pins their relay's CA (see [`wire::root_store_from_pem`]). Ignored for a
    /// loopback `ws://` relay.
    pub tls_root_certs: Option<Arc<rustls::RootCertStore>>,

    /// The home hub's opaque routing id (43 base64url characters).
    ///
    /// It is derived from the hub's Ed25519 identity key, which the invite carries, and it is
    /// never taken from the relay.
    pub hub_id: String,

    /// The home hub's Noise static X25519 public key.
    ///
    /// **This is the trust anchor.** It is never taken from the relay, from the handshake or
    /// from any server response. [`crate::wire::RelayControl::ClientAdmitted`] repeats it, and
    /// this module refuses the connection unless the two agree — a relay that pointed the
    /// client at a responder of its own choosing is caught before a Noise message exists.
    pub hub_noise_pubkey: [u8; 32],

    /// This device's Noise static keypair, whose possession is proven inside Noise message 3.
    pub device_keypair: DeviceKeypair,

    /// The admission ticket the hub issued for this device.
    ///
    /// A ticket is short-lived, single-use and bound to one hub and one device key. The relay
    /// verifies it before it allocates a slot at all.
    pub admission_ticket: ClientAdmissionTicket,

    /// Largest number of concurrently open tunnel streams.
    pub max_streams: usize,

    /// Largest number of concurrently served loopback proxy connections.
    pub max_concurrent_proxy_connections: usize,

    /// Deadline for the whole admission and Noise handshake once the socket is open.
    pub handshake_timeout: Duration,

    /// Deadline for a response head after a request has been queued.
    pub request_timeout: Duration,

    /// Deadline for the TCP + WebSocket connect to the relay.
    pub connect_timeout: Duration,

    /// How often the client sends a relay-level keepalive on the raw WebSocket.
    ///
    /// It MUST be well below the relay's `idle_timeout`. A keepalive carries no payload, is
    /// never sealed and is never forwarded, so the hub never sees it.
    pub keepalive_interval: Duration,
}

impl Default for ClientTunnelConfig {
    /// Bounded defaults. `allow_loopback_ws` is **false**: a caller must opt in to plaintext.
    ///
    /// The key material fields are left empty; a caller must supply a hub id, a pinned hub Noise
    /// key, a device keypair and a ticket, so there is no way to build a usable configuration by
    /// accident.
    fn default() -> Self {
        Self {
            relay_url: String::new(),
            allow_loopback_ws: false,
            tls_root_certs: None,
            hub_id: String::new(),
            hub_noise_pubkey: [0u8; 32],
            device_keypair: DeviceKeypair::generate().unwrap_or_else(|_| {
                // `generate` only fails when the OS CSPRNG is unavailable, which is a
                // configuration-time catastrophe rather than something to paper over: a
                // predictable device key would be worse than no device key at all.
                panic!("the operating system random number generator is unavailable")
            }),
            admission_ticket: ClientAdmissionTicket {
                hub_id: String::new(),
                ticket_id: [0u8; 16],
                device_key_hash: [0u8; 32],
                expires_at_unix: 0,
                signature: [0u8; 64],
            },
            max_streams: 8,
            max_concurrent_proxy_connections: 8,
            handshake_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            keepalive_interval: Duration::from_secs(30),
        }
    }
}

impl ClientTunnelConfig {
    /// Rejects a configuration that could not be served safely.
    ///
    /// Called before any I/O happens, so a bad configuration can never open a socket.
    pub fn validate(&self) -> Result<(), RelayError> {
        wire::validate_relay_url(&self.relay_url, self.allow_loopback_ws)?;
        if wire::relay_url_scheme(&self.relay_url) == Some("wss") && self.tls_root_certs.is_none() {
            return Err(RelayError::InvalidConfig(
                "a wss:// relay URL requires tls_root_certs; there is no implicit trust store"
                    .to_string(),
            ));
        }

        wire::validate_hub_id(&self.hub_id)?;
        if self.hub_noise_pubkey.iter().all(|byte| *byte == 0) {
            return Err(RelayError::InvalidConfig(
                "hub_noise_pubkey is all zero; a pinned key is required".to_string(),
            ));
        }
        // A ticket that names another hub, or another device, would be refused by the relay
        // anyway. Catching it here turns a mysterious connection failure into a clear
        // configuration error.
        if self.admission_ticket.hub_id != self.hub_id {
            return Err(RelayError::InvalidConfig(
                "the admission ticket was issued for a different hub".to_string(),
            ));
        }
        if self.admission_ticket.device_key_hash != self.device_keypair.public_key().key_hash() {
            return Err(RelayError::InvalidConfig(
                "the admission ticket was issued for a different device key".to_string(),
            ));
        }

        if self.max_streams == 0 {
            return Err(RelayError::InvalidConfig(
                "max_streams must be at least 1".to_string(),
            ));
        }
        if self.max_streams > wire::MAX_TUNNEL_STREAMS {
            return Err(RelayError::InvalidConfig(format!(
                "max_streams must not exceed {}",
                wire::MAX_TUNNEL_STREAMS
            )));
        }
        if self.max_concurrent_proxy_connections == 0 {
            return Err(RelayError::InvalidConfig(
                "max_concurrent_proxy_connections must be at least 1".to_string(),
            ));
        }
        for (name, value) in [
            ("handshake_timeout", self.handshake_timeout),
            ("request_timeout", self.request_timeout),
            ("connect_timeout", self.connect_timeout),
        ] {
            if value.is_zero() {
                return Err(RelayError::InvalidConfig(format!(
                    "{name} must be greater than zero"
                )));
            }
        }
        if self.keepalive_interval < MIN_KEEPALIVE_INTERVAL
            || self.keepalive_interval > MAX_KEEPALIVE_INTERVAL
        {
            return Err(RelayError::InvalidConfig(format!(
                "keepalive_interval must be between {}s and {}s",
                MIN_KEEPALIVE_INTERVAL.as_secs(),
                MAX_KEEPALIVE_INTERVAL.as_secs()
            )));
        }
        Ok(())
    }

    /// Builds the WebSocket connector this configuration permits.
    fn connector(&self) -> Result<tokio_tungstenite::Connector, RelayError> {
        let roots = match wire::relay_url_scheme(&self.relay_url) {
            Some("wss") => self.tls_root_certs.clone().ok_or_else(|| {
                RelayError::InvalidConfig(
                    "a wss:// relay URL requires tls_root_certs".to_string(),
                )
            })?,
            // Never consulted: `websocket_connector` returns a plaintext connector for a
            // validated `ws://` loopback URL.
            _ => Arc::new(rustls::RootCertStore::empty()),
        };
        wire::websocket_connector(&self.relay_url, self.allow_loopback_ws, roots)
    }
}

// ---------------------------------------------------------------------------------------
// Requests and responses
// ---------------------------------------------------------------------------------------

/// One HTTP request to send through the tunnel.
///
/// `Debug` is hand-written: it prints the method, the request path, the header *count* and the
/// body *length*, never a header value or a body byte.
#[derive(Clone, PartialEq, Eq)]
pub struct TunnelHttpRequest {
    /// HTTP method: 1 to 16 upper-case ASCII letters.
    pub method: String,
    /// Request target in origin form, for example `/v1/paths?x=1`.
    pub uri: String,
    /// Request headers in wire order.
    ///
    /// May contain credentials: they only ever exist inside an AEAD-sealed frame, and are never
    /// logged.
    pub headers: Vec<(String, String)>,
    /// Request body, at most [`wire::MAX_REQUEST_BODY_BYTES`].
    pub body: Vec<u8>,
}

impl fmt::Debug for TunnelHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelHttpRequest")
            .field("method", &self.method)
            .field("path", &wire::redact_query(&self.uri))
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// A streaming HTTP response received through the tunnel.
pub struct TunnelHttpResponse {
    /// HTTP status code reported by the hub.
    status: u16,
    /// Response headers in wire order.
    headers: Vec<(String, String)>,
    /// Inbound messages for this stream.
    body: mpsc::Receiver<TunnelMessage>,
    /// Session state: deregistering the stream and sending a reset both go through it.
    shared: Arc<Shared>,
    /// Stream id, used to deregister and to address a reset.
    stream_id: u32,
    phase: ResponsePhase,
}

enum ResponsePhase {
    Streaming,
    Closed { outcome: ResponseOutcome },
}

#[derive(Debug)]
enum ResponseOutcome {
    Complete,
    Reset,
    Abandoned,
}

impl TunnelHttpResponse {
    /// Next body chunk. `None` means the body is complete. `Some(Err(..))` is a stream abort.
    pub async fn next_chunk(&mut self) -> Option<Result<Vec<u8>, RelayError>> {
        if matches!(self.phase, ResponsePhase::Closed { .. }) {
            return None;
        }
        match self.body.recv().await {
            Some(TunnelMessage::HttpResponseBody { data, .. }) => Some(Ok(data)),
            Some(TunnelMessage::HttpResponseEnd { .. }) => {
                self.close(ResponseOutcome::Complete);
                None
            }
            Some(TunnelMessage::StreamReset { reason, .. }) => {
                self.close(ResponseOutcome::Reset);
                Some(Err(RelayError::Http(wire::sanitize_untrusted_text(&reason))))
            }
            Some(_) => {
                self.abandon();
                Some(Err(RelayError::InvalidMessage(
                    "unexpected tunnel message on a response stream".to_string(),
                )))
            }
            None => {
                self.abandon();
                Some(Err(RelayError::RelayClosed(
                    "tunnel stream ended before the response body completed".to_string(),
                )))
            }
        }
    }

    fn close(&mut self, outcome: ResponseOutcome) {
        if matches!(self.phase, ResponsePhase::Streaming) {
            // Shared::forward already removes the slot for a peer end or reset.
            // A local failure must release it and stop the hub immediately.
            if matches!(outcome, ResponseOutcome::Abandoned) {
                self.shared.abandon_stream(self.stream_id);
            }
            self.body.close();
            self.phase = ResponsePhase::Closed { outcome };
        }
    }

    fn abandon(&mut self) {
        self.close(ResponseOutcome::Abandoned);
    }

    /// Collects the whole body, failing if it exceeds `max_bytes`.
    pub async fn collect_body(mut self, max_bytes: usize) -> Result<Vec<u8>, RelayError> {
        let mut out: Vec<u8> = Vec::new();
        while let Some(chunk) = self.next_chunk().await {
            let chunk = chunk?;
            let total = out
                .len()
                .checked_add(chunk.len())
                .ok_or(RelayError::FrameTooLarge {
                    actual: usize::MAX,
                    limit: max_bytes,
                })?;
            if total > max_bytes {
                return Err(RelayError::FrameTooLarge {
                    actual: total,
                    limit: max_bytes,
                });
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// Returns the first header whose name matches `name` case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The HTTP status code the hub reported for this response.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The response headers in wire order.
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }
}

impl Drop for TunnelHttpResponse {
    fn drop(&mut self) {
        self.abandon();
    }
}

impl fmt::Debug for TunnelHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelHttpResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field(
                "outcome",
                &match &self.phase {
                    ResponsePhase::Streaming => None,
                    ResponsePhase::Closed { outcome } => Some(outcome),
                },
            )
            .finish_non_exhaustive()
    }
}

/// Validates one request, failing closed before anything is sealed or sent.
fn validate_request(req: &TunnelHttpRequest) -> Result<(), RelayError> {
    if req.method.is_empty() || req.method.len() > MAX_METHOD_LEN {
        return Err(RelayError::InvalidMessage(format!(
            "method must be 1 to {MAX_METHOD_LEN} bytes, got {}",
            req.method.len()
        )));
    }
    if !req.method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(RelayError::InvalidMessage(
            "method must be upper-case ASCII letters".to_string(),
        ));
    }

    if req.uri.is_empty() || req.uri.len() > MAX_URI_LEN {
        return Err(RelayError::InvalidMessage(format!(
            "uri must be 1 to {MAX_URI_LEN} bytes, got {}",
            req.uri.len()
        )));
    }
    if !req.uri.starts_with('/') {
        return Err(RelayError::InvalidMessage(
            "uri must be in origin form and start with '/'".to_string(),
        ));
    }
    if req.uri.starts_with("//") {
        return Err(RelayError::InvalidMessage(
            "uri must not be in protocol-relative form".to_string(),
        ));
    }
    if req
        .uri
        .bytes()
        .any(|b| matches!(b, b' ' | 0x00..=0x1F | 0x7F))
    {
        return Err(RelayError::InvalidMessage(
            "uri must not contain spaces or control characters".to_string(),
        ));
    }

    if req.headers.len() > wire::MAX_HEADER_COUNT {
        return Err(RelayError::InvalidMessage(format!(
            "at most {} headers are allowed, got {}",
            wire::MAX_HEADER_COUNT,
            req.headers.len()
        )));
    }
    for (name, value) in &req.headers {
        if name.is_empty() {
            return Err(RelayError::InvalidMessage(
                "header name must not be empty".to_string(),
            ));
        }
        if name
            .bytes()
            .any(|b| b == b':' || b == b' ' || b < 0x20 || b == 0x7F)
        {
            return Err(RelayError::InvalidMessage(
                "header name must not contain a colon, a space or a control character"
                    .to_string(),
            ));
        }
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0x00) {
            return Err(RelayError::InvalidMessage(
                "header value must not contain CR, LF or NUL".to_string(),
            ));
        }
    }

    if req.body.len() > wire::MAX_REQUEST_BODY_BYTES {
        return Err(RelayError::FrameTooLarge {
            actual: req.body.len(),
            limit: wire::MAX_REQUEST_BODY_BYTES,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Shared session state
// ---------------------------------------------------------------------------------------

/// The session's outbound half: the Noise transport and the ordered queue of sealed frames.
///
/// Both live under **one** mutex because sealing and enqueueing must be a single critical
/// section. [`NoiseTransport::seal_message`] consumes a send counter, so a frame that is sealed
/// and then dropped — or sealed by one task and enqueued after another task's frame — leaves a
/// permanent gap or reordering in the counter sequence. The hub rejects a gap and ends the whole
/// session.
struct Outbound {
    /// The session's Noise transport.
    channel: NoiseTransport,
    /// Ordered queue of sealed frames waiting for the writer task.
    writer: mpsc::Sender<Vec<u8>>,
}

/// State shared by the caller-facing [`ClientTunnel`] and its two background tasks.
struct Shared {
    config: ClientTunnelConfig,
    outbound: Mutex<Outbound>,
    streams: Arc<StreamRegistry>,
    next_stream_id: AtomicU32,
    closed: AtomicBool,
    shutdown: watch::Sender<bool>,
    unknown_stream_frames: AtomicU64,
    dropped_stream_frames: AtomicU64,
}

impl Shared {
    fn lock_streams(&self) -> MutexGuard<'_, HashMap<u32, mpsc::Sender<TunnelMessage>>> {
        self.streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_outbound(&self) -> MutexGuard<'_, Outbound> {
        self.outbound
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Seals `message` **and** enqueues the resulting frame, in one critical section.
    ///
    /// Once `seal_message` has returned, the counter is spent, so this frame can never be
    /// dropped: the hub would reject the next frame as a gap and tear the session down. This
    /// function therefore waits for nothing and drops nothing — it **fails the session** and
    /// returns the same error to the caller.
    fn seal_and_enqueue(&self, message: &TunnelMessage) -> Result<(), RelayError> {
        let mut outbound = self.lock_outbound();
        let frame = outbound.channel.seal_message(message)?;
        let queued = outbound.writer.try_send(frame);
        drop(outbound);
        match queued {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.close(RelayError::ResourceExhausted(
                    "tunnel writer queue is full; closing the session rather than leaving a gap in the frame counter sequence".to_string(),
                ));
                Err(RelayError::ResourceExhausted(
                    "tunnel writer queue is full".to_string(),
                ))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.close(RelayError::RelayClosed(
                    "tunnel writer stopped".to_string(),
                ));
                Err(RelayError::RelayClosed(
                    "tunnel writer stopped".to_string(),
                ))
            }
        }
    }

    fn open(&self, frame: &[u8]) -> Result<TunnelMessage, RelayError> {
        self.lock_outbound().channel.open_message(frame)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Fails the whole tunnel, once, and wakes every waiter.
    fn close(&self, reason: RelayError) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.lock_streams().clear();
        let _ = self.shutdown.send(true);
        tracing::warn!(error = %reason, "client tunnel closed");
    }

    /// Hands one inbound message to its stream.
    fn forward(&self, stream_id: u32, message: TunnelMessage, terminal: bool) {
        let mut registry = self.lock_streams();
        let Some(sender) = registry.get(&stream_id) else {
            self.unknown_stream_frames.fetch_add(1, Ordering::Relaxed);
            return;
        };
        match sender.try_send(message) {
            Ok(()) => {
                if terminal {
                    registry.remove(&stream_id);
                }
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                registry.remove(&stream_id);
                self.dropped_stream_frames.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    stream_id,
                    "dropping a tunnel stream whose bounded queue overflowed"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                registry.remove(&stream_id);
            }
        }
    }

    /// Reserves a free stream id and registers `sender` for it, atomically.
    fn register_stream(
        &self,
        sender: mpsc::Sender<TunnelMessage>,
    ) -> Result<u32, RelayError> {
        let mut registry = self.lock_streams();
        for _ in 0..=self.config.max_streams {
            let candidate = self.next_stream_id.load(Ordering::Relaxed);
            let next = if candidate == u32::MAX { 1 } else { candidate + 1 };
            self.next_stream_id.store(next, Ordering::Relaxed);
            if let std::collections::hash_map::Entry::Vacant(slot) = registry.entry(candidate) {
                slot.insert(sender);
                return Ok(candidate);
            }
        }
        Err(RelayError::TooManyStreams(self.config.max_streams))
    }

    fn deregister_stream(&self, stream_id: u32) {
        self.lock_streams().remove(&stream_id);
    }

    /// Deregisters a stream locally **and** tells the hub to stop working on it.
    fn abandon_stream(&self, stream_id: u32) {
        self.deregister_stream(stream_id);
        let _ = self.seal_and_enqueue(&TunnelMessage::StreamReset {
            stream_id,
            reason: STREAM_ABANDONED_REASON.to_string(),
        });
    }
}

// ---------------------------------------------------------------------------------------
// Inbound framing
// ---------------------------------------------------------------------------------------

/// One decoded inbound relay message.
enum Inbound {
    /// A frame the relay itself reads: admission, eviction, a relay-level error.
    Control(RelayControl),
    /// An opaque endpoint frame the relay forwarded from the hub.
    Frame(Vec<u8>),
    /// A legacy relay-level error envelope.
    LegacyError(String),
}

/// Decodes one binary relay message.
fn decode_inbound(data: &[u8]) -> Result<Inbound, RelayError> {
    if data.len() > wire::MAX_FRAME_BYTES {
        return Err(RelayError::FrameTooLarge {
            actual: data.len(),
            limit: wire::MAX_FRAME_BYTES,
        });
    }
    if wire::is_relay_control_frame(data) {
        return Ok(Inbound::Control(RelayControl::decode(data)?));
    }
    match wire::RelayToClient::decode(data)? {
        wire::RelayToClient::Frame { frame } => Ok(Inbound::Frame(frame)),
        wire::RelayToClient::Error { reason } => Ok(Inbound::LegacyError(reason)),
    }
}

/// Turns a control frame the relay sent into the error this tunnel fails with.
fn control_error(control: RelayControl) -> RelayError {
    match control {
        RelayControl::Evicted { reason, .. } => {
            RelayError::Evicted(wire::sanitize_untrusted_text(&reason))
        }
        RelayControl::ClientRejected { reason } => {
            RelayError::AdmissionTicket(wire::sanitize_untrusted_text(&reason))
        }
        RelayControl::Error { reason } => {
            RelayError::RelayRejected(wire::sanitize_untrusted_text(&reason))
        }
        other => RelayError::InvalidFrame(format!(
            "unexpected relay control frame on a client tunnel: {}",
            control_kind(&other)
        )),
    }
}

/// Names a control frame for an error message, without printing any of its contents.
fn control_kind(control: &RelayControl) -> &'static str {
    match control {
        RelayControl::ClientHello { .. } => "ClientHello",
        RelayControl::ClientAdmitted { .. } => "ClientAdmitted",
        RelayControl::ClientRejected { .. } => "ClientRejected",
        RelayControl::HubHello { .. } => "HubHello",
        RelayControl::HubChallenge { .. } => "HubChallenge",
        RelayControl::HubRegister { .. } => "HubRegister",
        RelayControl::HubRegistered { .. } => "HubRegistered",
        RelayControl::ClientJoined { .. } => "ClientJoined",
        RelayControl::ClientLeft { .. } => "ClientLeft",
        RelayControl::Evict { .. } => "Evict",
        RelayControl::Evicted { .. } => "Evicted",
        RelayControl::Error { .. } => "Error",
    }
}

// ---------------------------------------------------------------------------------------
// Background tasks
// ---------------------------------------------------------------------------------------

/// Reads the socket, opens sealed frames and dispatches them to streams.
///
/// This task owns the only `open` path in the session, so frame ordering and the replay window
/// are enforced in exactly one place.
async fn reader_task(
    mut read: SplitStream<WsStream>,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let item = tokio::select! {
            changed = shutdown.changed() => {
                let _ = changed;
                return;
            }
            item = read.next() => item,
        };

        let Some(item) = item else {
            shared.close(RelayError::RelayClosed(
                "relay closed the websocket".to_string(),
            ));
            return;
        };

        let data = match item {
            Ok(Message::Binary(data)) => data.to_vec(),
            // Tungstenite answers pings itself; they carry no tunnel data.
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => continue,
            Ok(Message::Close(_)) => {
                shared.close(RelayError::RelayClosed(
                    "relay closed the websocket".to_string(),
                ));
                return;
            }
            Ok(Message::Text(_)) | Ok(Message::Frame(_)) => {
                shared.close(RelayError::InvalidFrame(
                    "relay sent a non-binary websocket message".to_string(),
                ));
                return;
            }
            Err(err) => {
                shared.close(RelayError::websocket(err));
                return;
            }
        };

        let frame = match decode_inbound(&data) {
            Ok(Inbound::Control(control)) => {
                // An eviction is the hub's decision and is reported as such; everything else in
                // the control plane is a relay-level failure, which is never security relevant
                // because both endpoints authenticate each other independently.
                shared.close(control_error(control));
                return;
            }
            Ok(Inbound::LegacyError(reason)) => {
                shared.close(RelayError::RelayClosed(wire::sanitize_untrusted_text(
                    &reason,
                )));
                return;
            }
            Ok(Inbound::Frame(frame)) => frame,
            Err(err) => {
                shared.close(err);
                return;
            }
        };

        let message = match shared.open(&frame) {
            Ok(message) => message,
            Err(err) => {
                // A frame that does not open is tampering, a replay or a protocol violation.
                // There is no safe way to continue.
                shared.close(err);
                return;
            }
        };

        let terminal = matches!(
            message,
            TunnelMessage::HttpResponseEnd { .. } | TunnelMessage::StreamReset { .. }
        );
        match message {
            TunnelMessage::HttpResponseHead { stream_id, .. }
            | TunnelMessage::HttpResponseBody { stream_id, .. }
            | TunnelMessage::HttpResponseEnd { stream_id }
            | TunnelMessage::StreamReset { stream_id, .. } => {
                shared.forward(stream_id, message, terminal);
            }
            TunnelMessage::Goodbye { reason } => {
                shared.close(RelayError::RelayClosed(wire::sanitize_untrusted_text(
                    &reason,
                )));
                return;
            }
            TunnelMessage::HttpRequest { .. } => {
                shared.close(RelayError::InvalidMessage(
                    "hub sent an http request on the client tunnel".to_string(),
                ));
                return;
            }
        }
    }
}

/// Writes sealed frames to the socket.
///
/// The task never inspects a frame: everything it is handed was already sealed by
/// [`Shared::seal_and_enqueue`], so no plaintext ever passes through this queue.
///
/// The same task sends the relay-level keepalive, because it is the only thing that may touch
/// the sink. A keepalive is written on the **raw** WebSocket: it is never sealed, carries no
/// payload, is consumed by the relay and is never forwarded, so the hub never sees it.
async fn writer_task(
    mut sink: SplitSink<WsStream, Message>,
    mut frames: mpsc::Receiver<Vec<u8>>,
    mut shutdown: watch::Receiver<bool>,
    shared: Arc<Shared>,
    keepalive_interval: Duration,
) {
    let mut next_keepalive = tokio::time::Instant::now() + keepalive_interval;
    loop {
        let now = tokio::time::Instant::now();
        if now >= next_keepalive {
            if sink
                .send(Message::binary(wire::encode_client_keepalive()))
                .await
                .is_err()
            {
                break;
            }
            if sink.flush().await.is_err() {
                break;
            }
            next_keepalive = now + keepalive_interval;
            continue;
        }
        let wait = next_keepalive.saturating_duration_since(tokio::time::Instant::now());
        let frame = tokio::select! {
            changed = shutdown.changed() => {
                let _ = changed;
                break;
            }
            _ = tokio::time::sleep(wait) => continue,
            frame = frames.recv() => match frame {
                Some(frame) => frame,
                None => break,
            },
        };
        if sink.send(Message::binary(frame)).await.is_err() {
            break;
        }
        if sink.flush().await.is_err() {
            break;
        }
    }

    let _ = sink.send(Message::Close(None)).await;
    let _ = sink.flush().await;
    shared.close(RelayError::RelayClosed(
        "tunnel writer stopped".to_string(),
    ));
}

// ---------------------------------------------------------------------------------------
// The tunnel
// ---------------------------------------------------------------------------------------

/// A verified, end-to-end encrypted client session with a home hub.
///
/// Obtained from [`ClientTunnel::connect`], which performs and verifies admission, the pinned
/// key and the Noise handshake before returning. Every method fails closed once the tunnel is
/// closed.
pub struct ClientTunnel {
    shared: Arc<Shared>,
    tasks: Mutex<Option<Vec<JoinHandle<()>>>>,
}

impl ClientTunnel {
    /// Connects, presents the admission ticket, verifies the pinned hub key, completes the Noise
    /// XK handshake and starts the reader/writer tasks.
    ///
    /// The order of operations is the security argument:
    ///
    /// 1. validate the configuration (no I/O yet);
    /// 2. dial the relay under `connect_timeout`;
    /// 3. send [`crate::wire::RelayControl::ClientHello`] and read the relay's answer — a
    ///    [`crate::wire::RelayControl::ClientRejected`] becomes
    ///    [`RelayError::AdmissionTicket`];
    /// 4. compare the hub Noise key the relay *claims* with the one this client **pinned**; a
    ///    mismatch ends the connection before a Noise message exists;
    /// 5. run `Noise_XK_25519_ChaChaPoly_SHA256`: message 1 out, message 2 in (which only the
    ///    holder of the pinned static key could have produced), message 3 out (this device's
    ///    static key, encrypted);
    /// 6. only then start serving requests.
    pub async fn connect(config: ClientTunnelConfig) -> Result<Arc<Self>, RelayError> {
        config.validate()?;
        let url = wire::build_relay_url(
            &config.relay_url,
            wire::RelayRole::Client,
            config.allow_loopback_ws,
        )?;
        let connector = config.connector()?;

        // The relay is untrusted, so cap what it can make this process allocate before a single
        // byte is read.
        let ws_config = WebSocketConfig::default()
            .read_buffer_size(wire::MAX_FRAME_BYTES)
            .max_message_size(Some(wire::MAX_FRAME_BYTES))
            .max_frame_size(Some(wire::MAX_FRAME_BYTES));

        let dial = tokio_tungstenite::connect_async_tls_with_config(
            url.as_str(),
            Some(ws_config),
            false,
            Some(connector),
        );
        let (mut ws, _response) = tokio::time::timeout(config.connect_timeout, dial)
            .await
            .map_err(|_| RelayError::Timeout("relay connect timed out".to_string()))?
            .map_err(RelayError::websocket)?;

        let deadline = tokio::time::Instant::now() + config.handshake_timeout;

        // Admission. The ticket is the credential that gets this device a slot at all.
        let hello = RelayControl::ClientHello {
            hub_id: config.hub_id.clone(),
            ticket: config.admission_ticket.clone(),
        };
        let encoded = hello.encode()?;
        ws.send(Message::binary(encoded))
            .await
            .map_err(RelayError::websocket)?;
        ws.flush().await.map_err(RelayError::websocket)?;

        let (session_id, hub_id, claimed_key, claimed_previous) =
            match next_inbound(&mut ws, deadline).await? {
                Inbound::Control(RelayControl::ClientAdmitted {
                    session_id,
                    hub_id,
                    hub_x25519_pubkey,
                    previous_x25519_pubkey,
                }) => (
                    session_id,
                    hub_id,
                    hub_x25519_pubkey,
                    previous_x25519_pubkey,
                ),
                Inbound::Control(control) => return Err(control_error(control)),
                Inbound::LegacyError(reason) => {
                    return Err(RelayError::RelayRejected(wire::sanitize_untrusted_text(
                        &reason,
                    )))
                }
                Inbound::Frame(_) => {
                    return Err(RelayError::InvalidFrame(
                        "expected an admission answer, got an endpoint frame".to_string(),
                    ))
                }
            };
        let _ = session_id;

        // Pin check. `claimed_key` is the relay's word and nothing more.
        if hub_id != config.hub_id {
            return Err(RelayError::IdentityVerification(
                "the relay routed this client to a different hub".to_string(),
            ));
        }
        // The relay's claim must either be the pinned key, or name the pinned key as the
        // generation this hub still accepts. The previous generation is not the relay's word
        // alone: the hub signed it inside its registration proof, and the relay only relays it.
        // Either way Noise XK below runs against the **pinned** key, so a relay that named a
        // responder of its own choosing still dies at message 2.
        let pinned = config.hub_noise_pubkey;
        let pin_ok = claimed_key == pinned || claimed_previous == Some(pinned);
        if !pin_ok {
            return Err(RelayError::IdentityVerification(
                "the relay named a hub noise key that does not match the pinned key".to_string(),
            ));
        }

        // Noise XK against the **pinned** key, never against the relay's claim.
        let mut initiator = NoiseInitiator::new(&config.hub_noise_pubkey, &config.device_keypair)?;
        let message_1 = initiator.write_message_1()?;
        send_endpoint_frame(&mut ws, &message_1.encode_frame()).await?;

        let message_2 = match next_inbound(&mut ws, deadline).await? {
            Inbound::Frame(frame) => NoiseHandshakeFrame::decode_frame(&frame)?,
            Inbound::Control(control) => return Err(control_error(control)),
            Inbound::LegacyError(reason) => {
                return Err(RelayError::RelayRejected(wire::sanitize_untrusted_text(
                    &reason,
                )))
            }
        };
        initiator.read_message_2(&message_2)?;

        let message_3 = initiator.write_message_3()?;
        send_endpoint_frame(&mut ws, &message_3.encode_frame()).await?;

        let transport = initiator.finish()?;

        let (sink, stream) = ws.split();
        let (writer_tx, writer_rx) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let shared = Arc::new(Shared {
            config,
            outbound: Mutex::new(Outbound {
                channel: transport,
                writer: writer_tx,
            }),
            streams: Arc::new(Mutex::new(HashMap::new())),
            next_stream_id: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            shutdown: shutdown_tx,
            unknown_stream_frames: AtomicU64::new(0),
            dropped_stream_frames: AtomicU64::new(0),
        });

        let reader = tokio::spawn(reader_task(stream, Arc::clone(&shared), shutdown_rx.clone()));
        let writer = tokio::spawn(writer_task(
            sink,
            writer_rx,
            shutdown_rx,
            Arc::clone(&shared),
            shared.config.keepalive_interval,
        ));

        Ok(Arc::new(Self {
            shared,
            tasks: Mutex::new(Some(vec![reader, writer])),
        }))
    }

    /// Sends one request and returns once the response head arrives.
    ///
    /// The body is streamed: see [`TunnelHttpResponse::next_chunk`].
    pub async fn request(&self, req: TunnelHttpRequest) -> Result<TunnelHttpResponse, RelayError> {
        if self.shared.is_closed() {
            return Err(RelayError::RelayClosed("tunnel is closed".to_string()));
        }
        validate_request(&req)?;

        if self.open_stream_count() >= self.shared.config.max_streams {
            return Err(RelayError::TooManyStreams(
                self.shared.config.max_streams,
            ));
        }

        let (tx, mut rx) = mpsc::channel::<TunnelMessage>(STREAM_QUEUE);
        let stream_id = self.shared.register_stream(tx)?;

        let head = wire::HttpRequestHead::new(&req.method, &req.uri, req.headers.clone(), &req.body);
        let sealed = self
            .shared
            .seal_and_enqueue(&TunnelMessage::HttpRequest { stream_id, head });
        if let Err(err) = sealed {
            self.shared.deregister_stream(stream_id);
            return Err(err);
        }

        match tokio::time::timeout(self.shared.config.request_timeout, rx.recv()).await {
            Err(_) => {
                self.shared.abandon_stream(stream_id);
                Err(RelayError::Timeout(
                    "timed out waiting for the response head".to_string(),
                ))
            }
            Ok(None) => {
                self.shared.abandon_stream(stream_id);
                Err(RelayError::RelayClosed(
                    "tunnel closed before the response head arrived".to_string(),
                ))
            }
            Ok(Some(TunnelMessage::HttpResponseHead { head, .. })) => Ok(TunnelHttpResponse {
                status: head.status,
                headers: head.headers,
                body: rx,
                shared: Arc::clone(&self.shared),
                stream_id,
                phase: ResponsePhase::Streaming,
            }),
            Ok(Some(_)) => {
                self.shared.abandon_stream(stream_id);
                Err(RelayError::InvalidMessage(
                    "expected a response head as the first message on a stream".to_string(),
                ))
            }
        }
    }

    /// Closes the tunnel and every open stream.
    pub async fn shutdown(&self) {
        self.shared.close(RelayError::RelayClosed(
            "tunnel shut down by the caller".to_string(),
        ));
        let tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(tasks) = tasks {
            for task in tasks {
                let _ = task.await;
            }
        }
    }

    /// Returns `true` once the tunnel has failed or been shut down.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }

    /// Number of currently registered streams.
    #[must_use]
    pub fn open_stream_count(&self) -> usize {
        self.shared.lock_streams().len()
    }

    /// The configuration this tunnel was built from.
    #[must_use]
    pub fn config(&self) -> &ClientTunnelConfig {
        &self.shared.config
    }

    /// Number of inbound messages that referenced a stream id this client does not have.
    #[must_use]
    pub fn unknown_stream_frame_count(&self) -> u64 {
        self.shared.unknown_stream_frames.load(Ordering::Relaxed)
    }

    /// Number of inbound messages dropped because a stream's bounded queue was full.
    #[must_use]
    pub fn dropped_stream_frame_count(&self) -> u64 {
        self.shared.dropped_stream_frames.load(Ordering::Relaxed)
    }
}

impl Drop for ClientTunnel {
    fn drop(&mut self) {
        self.shared.close(RelayError::RelayClosed(
            "tunnel handle dropped".to_string(),
        ));
    }
}

impl fmt::Debug for ClientTunnel {
    /// Prints only routing and liveness facts.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTunnel")
            .field("hub_id", &self.shared.config.hub_id)
            .field("closed", &self.is_closed())
            .field("open_streams", &self.open_stream_count())
            .finish_non_exhaustive()
    }
}

/// Writes one endpoint frame, which the relay forwards blindly.
async fn send_endpoint_frame(ws: &mut WsStream, frame: &[u8]) -> Result<(), RelayError> {
    ws.send(Message::binary(frame.to_vec()))
        .await
        .map_err(RelayError::websocket)?;
    ws.flush().await.map_err(RelayError::websocket)
}

/// Reads the next decoded relay message, under one absolute deadline.
async fn next_inbound(
    ws: &mut WsStream,
    deadline: tokio::time::Instant,
) -> Result<Inbound, RelayError> {
    loop {
        let next = tokio::time::timeout_at(deadline, ws.next())
            .await
            .map_err(|_| RelayError::Timeout("relay handshake timed out".to_string()))?;
        match next {
            None | Some(Ok(Message::Close(_))) => {
                return Err(RelayError::RelayClosed(
                    "relay closed the connection during the handshake".to_string(),
                ))
            }
            Some(Err(err)) => return Err(RelayError::websocket(err)),
            Some(Ok(Message::Binary(data))) => return decode_inbound(&data),
            // Tungstenite answers pings itself; they carry no tunnel data.
            Some(Ok(Message::Text(_)))
            | Some(Ok(Message::Ping(_)))
            | Some(Ok(Message::Pong(_)))
            | Some(Ok(Message::Frame(_))) => continue,
        }
    }
}

// ---------------------------------------------------------------------------------------
// Loopback HTTP proxy
// ---------------------------------------------------------------------------------------

/// A running loopback proxy in front of a [`ClientTunnel`].
pub struct RunningProxy {
    /// The address the proxy actually bound, including the resolved port.
    pub addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl RunningProxy {
    /// Stops the accept loop and drops the listener.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.accept_task.await;
    }
}

impl fmt::Debug for RunningProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningProxy")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// Binds a loopback HTTP proxy in front of `tunnel` and serves it in a background task.
pub async fn start_local_proxy(
    addr: SocketAddr,
    tunnel: Arc<ClientTunnel>,
) -> Result<RunningProxy, RelayError> {
    // Binding the proxy anywhere but loopback would expose the household tunnel to the whole
    // network.
    if !addr.ip().is_loopback() {
        return Err(RelayError::InvalidConfig(
            "proxy must bind a loopback address".to_string(),
        ));
    }
    let max_connections = tunnel.config().max_concurrent_proxy_connections;
    if max_connections == 0 {
        return Err(RelayError::InvalidConfig(
            "max_concurrent_proxy_connections must be at least 1".to_string(),
        ));
    }

    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let permits = Arc::new(Semaphore::new(max_connections));
    let (shutdown, mut shutdown_rx) = watch::channel(false);

    let accept_task = tokio::spawn(async move {
        let tasks: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        loop {
            let accepted = tokio::select! {
                changed = shutdown_rx.changed() => {
                    let _ = changed;
                    break;
                }
                accepted = listener.accept() => accepted,
            };
            let (socket, _peer) = match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::warn!(error = %err, "local proxy accept failed");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                drop(socket);
                continue;
            };
            let tunnel = Arc::clone(&tunnel);
            let handle = tokio::spawn(async move {
                let _permit = permit;
                serve_proxy_connection(socket, tunnel).await;
            });
            let mut guard = tasks.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.retain(|task| !task.is_finished());
            guard.push(handle);
        }
        let mut guard = tasks.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        for task in guard.drain(..) {
            task.abort();
        }
    });

    Ok(RunningProxy {
        addr: bound,
        shutdown,
        accept_task,
    })
}

/// Serves exactly one HTTP exchange on a loopback connection.
async fn serve_proxy_connection(mut stream: TcpStream, tunnel: Arc<ClientTunnel>) {
    let read = tokio::time::timeout(
        LOCAL_READ_TIMEOUT,
        http1::read_request(
            &mut stream,
            wire::MAX_LOCAL_HEAD_BYTES,
            wire::MAX_REQUEST_BODY_BYTES,
        ),
    )
    .await;

    let parsed = match read {
        Ok(Ok(parsed)) => parsed,
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "local proxy rejected a request");
            let _ = http1::write_error_response(&mut stream, 400, "bad request").await;
            let _ = stream.shutdown().await;
            return;
        }
        Err(_) => {
            tracing::debug!("local proxy timed out reading a request head");
            let _ = http1::write_error_response(&mut stream, 400, "bad request").await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    let request = TunnelHttpRequest {
        method: parsed.method,
        uri: parsed.uri,
        headers: parsed.headers,
        body: parsed.body,
    };

    let mut response = match tunnel.request(request).await {
        Ok(response) => response,
        Err(RelayError::Timeout(_)) => {
            let _ = http1::write_error_response(&mut stream, 504, "gateway timeout").await;
            let _ = stream.shutdown().await;
            return;
        }
        Err(err) => {
            tracing::debug!(error = %err, "local proxy could not reach the hub");
            let _ = http1::write_error_response(&mut stream, 502, "bad gateway").await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    let mut headers = response.headers.clone();
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case("connection"));
    headers.push(("connection".to_string(), "close".to_string()));
    let head = wire::HttpResponseHead {
        status: response.status,
        headers,
    };
    if http1::write_response_head(&mut stream, &head)
        .await
        .is_err()
    {
        response.abandon();
        let _ = stream.shutdown().await;
        return;
    }

    loop {
        match response.next_chunk().await {
            Some(Ok(data)) => {
                if data.is_empty() {
                    continue;
                }
                if http1::write_response_chunk(&mut stream, &data).await.is_err() {
                    break;
                }
            }
            Some(Err(_)) => {
                break;
            }
            None => {
                let _ = http1::write_response_end(&mut stream).await;
                break;
            }
        }
    }
    response.abandon();
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{HubKeypair, NoiseResponder};
    use chrono::Duration as ChronoDuration;
    use tokio::net::TcpListener;

    fn hub() -> HubKeypair {
        HubKeypair::generate().expect("csprng")
    }

    fn device() -> DeviceKeypair {
        DeviceKeypair::generate().expect("csprng")
    }

    fn unix_now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }

    fn config(relay_url: &str, hub: &HubKeypair, device: &DeviceKeypair) -> ClientTunnelConfig {
        ClientTunnelConfig {
            relay_url: relay_url.to_string(),
            allow_loopback_ws: true,
            tls_root_certs: None,
            hub_id: hub.hub_id().to_string(),
            hub_noise_pubkey: hub.x25519_public_key(),
            admission_ticket: ClientAdmissionTicket::issue(
                hub,
                &device.public_key(),
                unix_now(),
                ChronoDuration::minutes(5),
            )
            .expect("ticket issues"),
            device_keypair: DeviceKeypair::from_key_material(&device.export_key_material()),
            max_streams: 4,
            max_concurrent_proxy_connections: 4,
            handshake_timeout: Duration::from_millis(600),
            request_timeout: Duration::from_millis(600),
            connect_timeout: Duration::from_millis(600),
            keepalive_interval: Duration::from_secs(1),
        }
    }

    fn request() -> TunnelHttpRequest {
        TunnelHttpRequest {
            method: "GET".to_string(),
            uri: "/v1/paths".to_string(),
            headers: vec![("accept".to_string(), "application/json".to_string())],
            body: Vec::new(),
        }
    }

    /// Frames a session sealed, collected instead of written to a socket.
    type FrameSink = Arc<Mutex<Vec<Vec<u8>>>>;

    /// A session with no socket: a real Noise XK handshake, a real transport, and a writer queue
    /// whose frames are collected instead of written.
    ///
    /// Returns the shared state, the frames the client sealed, and the mirrored hub-side
    /// transport that can open them.
    fn test_session() -> (Arc<Shared>, FrameSink, NoiseTransport) {
        let hub_key = hub();
        let device_key = device();
        let mut initiator =
            NoiseInitiator::new(&hub_key.x25519_public_key(), &device_key).expect("initiator");
        let mut responder = NoiseResponder::new(hub_key.noise()).expect("responder");
        let message_1 = initiator.write_message_1().expect("message 1");
        responder.read_message_1(&message_1).expect("read 1");
        let message_2 = responder.write_message_2().expect("message 2");
        initiator.read_message_2(&message_2).expect("read 2");
        let message_3 = initiator.write_message_3().expect("message 3");
        responder.read_message_3(&message_3).expect("read 3");
        let channel = initiator.finish().expect("client transport");
        let hub_side = responder.finish().expect("hub transport");

        let (writer, mut rx) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
        let frames = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&frames);
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                sink.lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(frame);
            }
        });

        let (shutdown, _shutdown_rx) = watch::channel(false);
        let shared = Arc::new(Shared {
            config: config("ws://127.0.0.1:9", &hub_key, &device_key),
            outbound: Mutex::new(Outbound { channel, writer }),
            streams: Arc::new(Mutex::new(HashMap::new())),
            next_stream_id: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            shutdown,
            unknown_stream_frames: AtomicU64::new(0),
            dropped_stream_frames: AtomicU64::new(0),
        });
        (shared, frames, hub_side)
    }

    fn response_with(shared: Arc<Shared>, messages: Vec<TunnelMessage>) -> TunnelHttpResponse {
        let (tx, rx) = mpsc::channel::<TunnelMessage>(STREAM_QUEUE);
        for message in messages {
            tx.try_send(message).unwrap();
        }
        drop(tx);
        TunnelHttpResponse {
            status: 200,
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: rx,
            shared,
            stream_id: 1,
            phase: ResponsePhase::Streaming,
        }
    }

    fn sealed_frames(frames: &FrameSink) -> Vec<Vec<u8>> {
        frames
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    // -- configuration -------------------------------------------------------------------

    #[test]
    fn validate_accepts_a_valid_configuration() {
        let hub_key = hub();
        let device_key = device();
        assert!(config("ws://127.0.0.1:9", &hub_key, &device_key)
            .validate()
            .is_ok());
    }

    #[test]
    fn validate_requires_wss_off_loopback() {
        let hub_key = hub();
        let device_key = device();
        let mut cfg = config("wss://relay.example", &hub_key, &device_key);
        cfg.allow_loopback_ws = false;
        cfg.tls_root_certs = Some(Arc::new(rustls::RootCertStore::empty()));
        assert!(cfg.validate().is_ok());

        let mut plaintext = config("ws://relay.example", &hub_key, &device_key);
        plaintext.allow_loopback_ws = false;
        assert!(matches!(
            plaintext.validate(),
            Err(RelayError::RelayUrl(_))
        ));
    }

    #[test]
    fn validate_requires_tls_roots_for_wss() {
        let hub_key = hub();
        let device_key = device();
        let mut cfg = config("wss://relay.example", &hub_key, &device_key);
        cfg.tls_root_certs = None;
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(message)) if message.contains("tls_root_certs")
        ));
    }

    #[test]
    fn validate_rejects_a_bad_relay_url() {
        let hub_key = hub();
        let device_key = device();
        for bad in [
            "http://relay.example",
            "https://relay.example",
            "relay.example",
            "wss://relay.example?role=hub",
            "wss://relay.example#frag",
            "",
        ] {
            let mut cfg = config(bad, &hub_key, &device_key);
            cfg.allow_loopback_ws = true;
            assert!(
                cfg.validate().is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn validate_rejects_a_ticket_for_another_hub_or_device() {
        let hub_key = hub();
        let device_key = device();
        let other_hub = hub();
        let other_device = device();

        let mut wrong_hub = config("ws://127.0.0.1:9", &hub_key, &device_key);
        wrong_hub.admission_ticket = ClientAdmissionTicket::issue(
            &other_hub,
            &device_key.public_key(),
            unix_now(),
            ChronoDuration::minutes(5),
        )
        .expect("issues");
        assert!(matches!(
            wrong_hub.validate(),
            Err(RelayError::InvalidConfig(message))
                if message.contains("different hub")
        ));

        let mut wrong_device = config("ws://127.0.0.1:9", &hub_key, &device_key);
        wrong_device.admission_ticket = ClientAdmissionTicket::issue(
            &hub_key,
            &other_device.public_key(),
            unix_now(),
            ChronoDuration::minutes(5),
        )
        .expect("issues");
        assert!(matches!(
            wrong_device.validate(),
            Err(RelayError::InvalidConfig(message))
                if message.contains("different device key")
        ));
    }

    #[test]
    fn validate_rejects_an_all_zero_pinned_key() {
        let hub_key = hub();
        let device_key = device();
        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.hub_noise_pubkey = [0u8; 32];
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(message)) if message.contains("all zero")
        ));
    }

    #[test]
    fn validate_rejects_out_of_range_bounds() {
        let hub_key = hub();
        let device_key = device();

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.max_streams = 0;
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.max_streams = wire::MAX_TUNNEL_STREAMS + 1;
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.max_streams = wire::MAX_TUNNEL_STREAMS;
        assert!(cfg.validate().is_ok());

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.max_concurrent_proxy_connections = 0;
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(_))
        ));
    }

    #[test]
    fn validate_rejects_zero_durations() {
        let hub_key = hub();
        let device_key = device();
        for mutate in [
            |cfg: &mut ClientTunnelConfig| cfg.handshake_timeout = Duration::ZERO,
            |cfg: &mut ClientTunnelConfig| cfg.request_timeout = Duration::ZERO,
            |cfg: &mut ClientTunnelConfig| cfg.connect_timeout = Duration::ZERO,
        ] {
            let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
            mutate(&mut cfg);
            assert!(matches!(
                cfg.validate(),
                Err(RelayError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn validate_bounds_the_keepalive_interval() {
        let hub_key = hub();
        let device_key = device();

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.keepalive_interval = Duration::from_millis(999);
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.keepalive_interval = Duration::ZERO;
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.keepalive_interval = MAX_KEEPALIVE_INTERVAL + Duration::from_secs(1);
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.keepalive_interval = MIN_KEEPALIVE_INTERVAL;
        assert!(cfg.validate().is_ok());
        cfg.keepalive_interval = MAX_KEEPALIVE_INTERVAL;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn the_connector_is_plaintext_only_for_a_validated_loopback_relay() {
        let hub_key = hub();
        let device_key = device();
        let cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        assert!(matches!(
            cfg.connector().expect("connector"),
            tokio_tungstenite::Connector::Plain
        ));

        let mut remote = config("ws://relay.example", &hub_key, &device_key);
        remote.allow_loopback_ws = true;
        assert!(matches!(remote.connector(), Err(RelayError::RelayUrl(_))));
    }

    // -- request validation --------------------------------------------------------------

    #[test]
    fn validate_request_rejects_bad_methods() {
        for bad in ["get", "Get", "", "GET1", "GE T"] {
            let mut req = request();
            req.method = bad.to_string();
            assert!(
                matches!(
                    validate_request(&req),
                    Err(RelayError::InvalidMessage(_))
                ),
                "expected method {bad:?} to be rejected"
            );
        }

        let mut req = request();
        req.method = "A".repeat(MAX_METHOD_LEN + 1);
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::InvalidMessage(_))
        ));
    }

    #[test]
    fn validate_request_rejects_bad_targets() {
        for bad in [
            "",
            "v1/paths",
            "//evil.invalid/v1",
            "/v1/paths with space",
            "/v1/paths\r\nX: 1",
        ] {
            let mut req = request();
            req.uri = bad.to_string();
            assert!(
                matches!(
                    validate_request(&req),
                    Err(RelayError::InvalidMessage(_))
                ),
                "expected uri {bad:?} to be rejected"
            );
        }

        let mut req = request();
        req.uri = format!("/{}", "p".repeat(MAX_URI_LEN));
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::InvalidMessage(_))
        ));
    }

    #[test]
    fn validate_request_rejects_bad_headers() {
        let mut req = request();
        req.headers = vec![("bad:name".to_string(), "v".to_string())];
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::InvalidMessage(_))
        ));

        let mut req = request();
        req.headers = vec![("x".to_string(), "v\r\ninjected: 1".to_string())];
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::InvalidMessage(_))
        ));

        let mut req = request();
        req.headers = vec![("".to_string(), "v".to_string())];
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::InvalidMessage(_))
        ));

        let mut req = request();
        req.headers = (0..wire::MAX_HEADER_COUNT + 1)
            .map(|i| (format!("x-{i}"), "v".to_string()))
            .collect();
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::InvalidMessage(_))
        ));
    }

    #[test]
    fn validate_request_rejects_an_oversized_body() {
        let mut req = request();
        req.body = vec![0u8; wire::MAX_REQUEST_BODY_BYTES + 1];
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn validate_request_accepts_a_plain_request() {
        assert!(validate_request(&request()).is_ok());
    }

    #[test]
    fn a_request_debug_never_prints_a_header_value_or_a_query() {
        let mut req = request();
        req.headers = vec![(
            "authorization".to_string(),
            "Bearer sekret-marker".to_string(),
        )];
        req.uri = "/v1/paths?token=sekret-marker".to_string();
        let rendered = format!("{req:?}");
        assert!(!rendered.contains("sekret-marker"), "leaked: {rendered}");
        assert!(rendered.contains("header_count: 1"));
    }

    // -- sealing and streams -------------------------------------------------------------

    #[tokio::test]
    async fn sealed_frames_open_on_the_hub_side_and_stay_in_order() {
        let (shared, frames, mut hub_side) = test_session();
        for stream_id in 1..=3u32 {
            shared
                .seal_and_enqueue(&TunnelMessage::HttpRequest {
                    stream_id,
                    head: wire::HttpRequestHead::new("GET", "/x", Vec::new(), b""),
                })
                .expect("seals");
        }
        tokio::task::yield_now().await;
        let emitted = sealed_frames(&frames);
        assert_eq!(emitted.len(), 3);
        for (index, frame) in emitted.iter().enumerate() {
            match hub_side.open_message(frame).expect("opens") {
                TunnelMessage::HttpRequest { stream_id, .. } => {
                    assert_eq!(stream_id as usize, index + 1)
                }
                other => panic!("unexpected message {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_response_streams_its_body_and_ends_cleanly() {
        let (shared, _frames, _hub_side) = test_session();
        let mut response = response_with(
            shared,
            vec![
                TunnelMessage::HttpResponseBody {
                    stream_id: 1,
                    data: b"one".to_vec(),
                },
                TunnelMessage::HttpResponseBody {
                    stream_id: 1,
                    data: b"two".to_vec(),
                },
                TunnelMessage::HttpResponseEnd { stream_id: 1 },
            ],
        );
        assert_eq!(response.next_chunk().await.unwrap().unwrap(), b"one");
        assert_eq!(response.next_chunk().await.unwrap().unwrap(), b"two");
        assert!(response.next_chunk().await.is_none());
        assert!(response.next_chunk().await.is_none(), "idempotent");
    }

    #[tokio::test]
    async fn a_stream_reset_is_reported_as_an_error() {
        let (shared, _frames, _hub_side) = test_session();
        let mut response = response_with(
            shared,
            vec![TunnelMessage::StreamReset {
                stream_id: 1,
                reason: "local request failed".to_string(),
            }],
        );
        assert!(matches!(
            response.next_chunk().await,
            Some(Err(RelayError::Http(_)))
        ));
    }

    #[tokio::test]
    async fn a_truncated_body_is_an_error_not_a_clean_end() {
        let (shared, _frames, _hub_side) = test_session();
        let mut response = response_with(
            shared,
            vec![TunnelMessage::HttpResponseBody {
                stream_id: 1,
                data: b"partial".to_vec(),
            }],
        );
        assert_eq!(response.next_chunk().await.unwrap().unwrap(), b"partial");
        assert!(matches!(
            response.next_chunk().await,
            Some(Err(RelayError::RelayClosed(_)))
        ));
    }

    #[tokio::test]
    async fn unexpected_response_message_releases_the_slot_before_drop() {
        let (shared, frames, mut hub) = test_session();
        let mut response = response_with(Arc::clone(&shared), vec![]);
        let (tx, rx) = mpsc::channel(1);
        response.body = rx;
        let id = shared.register_stream(tx).unwrap();
        assert_eq!(id, response.stream_id);
        shared.forward(
            id,
            TunnelMessage::HttpResponseHead {
                stream_id: id,
                head: wire::HttpResponseHead {
                    status: 200,
                    headers: vec![],
                },
            },
            false,
        );
        assert!(matches!(
            response.next_chunk().await,
            Some(Err(RelayError::InvalidMessage(_)))
        ));
        assert!(shared.lock_streams().is_empty());
        assert!(response.next_chunk().await.is_none());
        drop(response);
        tokio::task::yield_now().await;
        let emitted = sealed_frames(&frames);
        assert_eq!(emitted.len(), 1);
        assert!(matches!(
            hub.open_message(&emitted[0]).unwrap(),
            TunnelMessage::StreamReset { stream_id: 1, .. }
        ));
    }

    #[tokio::test]
    async fn collect_body_enforces_its_bound() {
        let (shared, _frames, _hub_side) = test_session();
        let response = response_with(
            shared,
            vec![
                TunnelMessage::HttpResponseBody {
                    stream_id: 1,
                    data: vec![0u8; 10],
                },
                TunnelMessage::HttpResponseEnd { stream_id: 1 },
            ],
        );
        assert!(matches!(
            response.collect_body(5).await,
            Err(RelayError::FrameTooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn abandoning_a_stream_tells_the_hub() {
        let (shared, frames, mut hub_side) = test_session();
        {
            let response = response_with(
                Arc::clone(&shared),
                vec![TunnelMessage::HttpResponseBody {
                    stream_id: 1,
                    data: b"x".to_vec(),
                }],
            );
            drop(response);
        }
        tokio::task::yield_now().await;
        let emitted = sealed_frames(&frames);
        let last = emitted.last().expect("a reset was queued");
        assert!(matches!(
            hub_side.open_message(last).expect("opens"),
            TunnelMessage::StreamReset { stream_id: 1, .. }
        ));
    }

    #[tokio::test]
    async fn stream_ids_are_bounded_and_recycled() {
        let (shared, _frames, _hub_side) = test_session();
        let mut ids = Vec::new();
        for _ in 0..shared.config.max_streams {
            let (tx, _rx) = mpsc::channel::<TunnelMessage>(1);
            ids.push(shared.register_stream(tx).expect("registers"));
        }
        assert_eq!(ids.len(), shared.config.max_streams);
        // Freeing one lets the next caller in again.
        shared.deregister_stream(ids[0]);
        let (tx, _rx) = mpsc::channel::<TunnelMessage>(1);
        assert!(shared.register_stream(tx).is_ok());
    }

    // -- inbound decoding ----------------------------------------------------------------

    #[test]
    fn a_control_frame_is_never_mistaken_for_an_endpoint_frame() {
        let control = RelayControl::Evicted {
            session_id: wire::SessionId::new(3),
            reason: "revoked".to_string(),
        }
        .encode()
        .expect("encodes");
        match decode_inbound(&control).expect("decodes") {
            Inbound::Control(RelayControl::Evicted { reason, .. }) => assert_eq!(reason, "revoked"),
            _ => panic!("expected an Evicted control frame"),
        }

        // The relay always wraps an endpoint frame in its own envelope, so a raw endpoint frame
        // on the wire is a protocol violation rather than something to forward.
        let endpoint = NoiseHandshakeFrame::message_1(&[0u8; wire::NOISE_MSG1_LEN])
            .expect("frame")
            .encode_frame();
        assert!(decode_inbound(&endpoint).is_err());

        let wrapped = wire::RelayToClient::Frame {
            frame: endpoint.clone(),
        }
        .encode();
        match decode_inbound(&wrapped).expect("decodes") {
            Inbound::Frame(frame) => assert_eq!(frame, endpoint),
            _ => panic!("expected a forwarded endpoint frame"),
        }
    }

    #[test]
    fn an_eviction_becomes_an_evicted_error() {
        let err = control_error(RelayControl::Evicted {
            session_id: wire::SessionId::new(1),
            reason: "revoked".to_string(),
        });
        assert!(matches!(err, RelayError::Evicted(reason) if reason == "revoked"));
    }

    #[test]
    fn a_rejection_becomes_an_admission_ticket_error() {
        let err = control_error(RelayControl::ClientRejected {
            reason: "relay refused the connection".to_string(),
        });
        assert!(matches!(err, RelayError::AdmissionTicket(_)));
    }

    #[test]
    fn decode_inbound_rejects_an_oversized_message() {
        let oversized = vec![0u8; wire::MAX_FRAME_BYTES + 1];
        assert!(matches!(
            decode_inbound(&oversized),
            Err(RelayError::FrameTooLarge { .. })
        ));
    }

    // -- connect -------------------------------------------------------------------------

    #[tokio::test]
    async fn connect_refuses_a_relay_that_never_answers_admission() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            let _ = websocket.next().await;
            tokio::time::sleep(Duration::from_millis(800)).await;
        });

        let hub_key = hub();
        let device_key = device();
        let mut cfg = config(&format!("ws://{addr}"), &hub_key, &device_key);
        cfg.handshake_timeout = Duration::from_millis(300);

        let result = ClientTunnel::connect(cfg).await;
        assert!(
            matches!(
                result,
                Err(RelayError::Timeout(_)) | Err(RelayError::RelayClosed(_))
            ),
            "a relay that never answers admission must not be served"
        );
        relay.await.unwrap();
    }

    #[tokio::test]
    async fn connect_turns_a_rejection_into_an_admission_ticket_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            let _ = websocket.next().await;
            let rejected = RelayControl::ClientRejected {
                reason: "relay refused the connection".to_string(),
            }
            .encode()
            .expect("encodes");
            websocket
                .send(Message::binary(rejected))
                .await
                .expect("send");
            websocket.flush().await.expect("flush");
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let hub_key = hub();
        let device_key = device();
        let cfg = config(&format!("ws://{addr}"), &hub_key, &device_key);
        assert!(matches!(
            ClientTunnel::connect(cfg).await,
            Err(RelayError::AdmissionTicket(_))
        ));
        relay.await.unwrap();
    }

    #[tokio::test]
    async fn connect_refuses_a_hub_key_that_does_not_match_the_pin() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub_key = hub();
        let impostor = hub();
        let claimed = impostor.x25519_public_key();
        let hub_id = hub_key.hub_id().to_string();
        let relay = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            let _ = websocket.next().await;
            let admitted = RelayControl::ClientAdmitted {
                session_id: wire::SessionId::new(1),
                hub_id,
                hub_x25519_pubkey: claimed,
                previous_x25519_pubkey: None,
            }
            .encode()
            .expect("encodes");
            websocket
                .send(Message::binary(admitted))
                .await
                .expect("send");
            websocket.flush().await.expect("flush");
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let device_key = device();
        let cfg = config(&format!("ws://{addr}"), &hub_key, &device_key);
        assert!(matches!(
            ClientTunnel::connect(cfg).await,
            Err(RelayError::IdentityVerification(_))
        ));
        relay.await.unwrap();
    }
}
