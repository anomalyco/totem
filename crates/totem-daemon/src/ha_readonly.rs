//! Safe, non-destructive Home Assistant mirroring: `totem-daemon` runs the Home Assistant
//! bridge strictly as a **read-only mirror**, side by side with the existing Home Assistant
//! instance, without ever being able to actuate anything in it.
//!
//! Side-by-side mirroring means the user keeps Home Assistant as the system of record (their
//! dashboards, automations and device integrations stay exactly as they are) while Totem
//! observes the same devices as native Things. The only acceptable failure mode for that
//! arrangement is "Totem shows stale/partial state"; "Totem toggled a light in Home
//! Assistant" is not acceptable. This module therefore installs **two independent
//! defense-in-depth layers**, either of which alone is sufficient to prevent actuation:
//!
//! 1. **Transport wire firewall** ([`ReadOnlyWsTransport`] / [`ReadOnlyWsConnection`]): every
//!    outbound WebSocket text frame is parsed and its `"type"` is checked against the strict
//!    allowlist [`READ_ONLY_ALLOWED_HA_TYPES`]. Anything else — `call_service`, `fire_event`,
//!    any `config/...` registry mutation, and structurally anything we cannot positively
//!    classify — **fails closed**: the frame is never handed to the inner connection, a
//!    warning naming only the message type is logged (never the payload, which can carry an
//!    access token), the shared blocked-command counter is incremented, and a
//!    [`BridgeError::Protocol`] is returned to the caller.
//! 2. **Bus/manifest firewall** ([`ReadOnlyHaBridgeAdapter`]): the wrapped adapter declares an
//!    [`AdapterManifest`] with **zero accepted actuation schemas** (`schemas_accepted` is
//!    emptied) and **no [`BusAction::Receive`] grant**. `Emit`, `RegisterSchema` and `Mount`
//!    are retained so inbound state mirroring works completely: Things still register, Paths
//!    still mount, `state_changed` Facts still emit. What disappears is the adapter's ability
//!    to be selected as the handler for an inbound Request. Note that the bridge still calls
//!    `AdapterContext::subscribe` after its initial sync (that is how it learns about Totem
//!    Requests at all); `totem-core`'s `EventBus` enforces `can_deliver_to_route` against
//!    `BusAction::Receive`, so with the grant removed any Request to the bridge's prefix is
//!    rejected immediately with `RejectionReason::NoRoute` (or `Denied`) and never reaches
//!    the adapter body. The route exists; it simply can never be granted a Request delivery.
//!
//! Both layers are enforced here, in `totem-daemon`, without modifying the bridge adapter
//! crate: the bridge keeps its normal behaviour, and the daemon composes it into a
//! read-only shape. Defence in depth means the manifest firewall would still hold if a
//! future bridge change forgot a guard, and the wire firewall would still hold if a manifest
//! was ever assembled with the wrong grants.
//!
//! ## Secret handling
//!
//! Blocked frames are never logged, formatted into errors, or retained: only the parsed
//! `"type"` string is surfaced, and it is length-bounded so a hostile/odd frame cannot flood
//! a log line. A blocked `auth` frame cannot occur (it is allowlisted); every other blocked
//! frame is rejected before its payload is read.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::watch;
use totem_adapter_ha_bridge::{
    BridgeError, BridgeStatus, HaBridgeAdapter, HaBridgeConfig, TungsteniteTransport, WsConnection,
    WsTransport,
};
use totem_core::{Adapter, AdapterContext, AdapterManifest, BusAction, CoreError};
use tracing::warn;

/// The complete set of Home Assistant WebSocket client message `"type"` values that the
/// bridge may send while behaving as a read-only mirror.
///
/// Everything in this list is either part of the authentication handshake, a read, or a
/// keepalive:
///
/// - `auth` — authenticates the session (carries the access token; never logged).
/// - `get_config` — instance configuration, used for the temperature unit system.
/// - `config/area_registry/list` — read the area registry (Path hierarchy).
/// - `config/entity_registry/list` — read the entity registry (stable unique ids, areas).
/// - `get_states` — initial state snapshot.
/// - `subscribe_events` — live `state_changed` stream.
/// - `ping` — keepalive.
///
/// Any other message type — most importantly `call_service` and `fire_event`, but also every
/// mutating `config/...` command (`config/area_registry/create`, `config/entity_registry/update`,
/// `config/device_registry/remove`, …) and anything Home Assistant adds in the future — is
/// blocked. The list is deliberately an allowlist, so new Home Assistant commands are
/// denied by default rather than silently permitted.
pub const READ_ONLY_ALLOWED_HA_TYPES: &[&str] = &[
    "auth",
    "get_config",
    "config/area_registry/list",
    "config/device_registry/list",
    "config/entity_registry/list",
    "get_states",
    "subscribe_events",
    "ping",
];

/// Maximum number of characters of a blocked `"type"` value echoed into logs/errors.
///
/// Real Home Assistant command types are short; the cap only exists so a malformed or
/// adversarial frame cannot produce an unbounded log line.
const MAX_LOGGED_TYPE_LEN: usize = 64;

/// Returns `true` when `msg_type` is one of the allowed read-only message types.
pub fn is_read_only_allowed_type(msg_type: &str) -> bool {
    READ_ONLY_ALLOWED_HA_TYPES.contains(&msg_type)
}

/// Extracts the outbound message `"type"` from a WebSocket text frame, or explains why the
/// frame cannot be positively classified.
///
/// Classification is intentionally strict: the frame must be valid JSON, must be a JSON
/// object, and must carry a string `"type"`. Anything else returns `Err`, and the caller
/// fails closed.
fn classify_outbound_frame(text: &str) -> Result<String, &'static str> {
    let value: Value = serde_json::from_str(text).map_err(|_| "frame is not valid JSON")?;
    let object = value
        .as_object()
        .ok_or("frame is not a JSON object with a 'type' field")?;
    match object.get("type") {
        Some(Value::String(msg_type)) => Ok(msg_type.clone()),
        Some(_) => Err("frame 'type' field is not a string"),
        None => Err("frame is missing a string 'type' field"),
    }
}

/// Length-bounds a message type for logging so a hostile frame cannot flood the log.
fn bounded_type(msg_type: &str) -> String {
    if msg_type.chars().count() <= MAX_LOGGED_TYPE_LEN {
        msg_type.to_string()
    } else {
        let mut truncated: String = msg_type.chars().take(MAX_LOGGED_TYPE_LEN).collect();
        truncated.push_str("...");
        truncated
    }
}

/// Read-only enforcing [`WsTransport`] wrapper.
///
/// Wraps any dialer, and hands back [`ReadOnlyWsConnection`] connections that refuse to send
/// any frame outside [`READ_ONLY_ALLOWED_HA_TYPES`]. Every block increments the shared
/// counter exposed by [`ReadOnlyWsTransport::blocked_count`], which is also reachable from the
/// resulting connections and from [`ReadOnlyHaBridgeAdapter::blocked_outbound_commands`].
pub struct ReadOnlyWsTransport {
    inner: Arc<dyn WsTransport>,
    blocked: Arc<AtomicU64>,
}

impl ReadOnlyWsTransport {
    /// Wraps `inner` with the outbound wire firewall.
    pub fn new(inner: Arc<dyn WsTransport>) -> Self {
        Self {
            inner,
            blocked: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Convenience constructor wrapping the real `tokio-tungstenite` transport.
    ///
    /// Constructing does not dial anything; the connection is opened by the bridge as usual
    /// and comes back firewalled.
    pub fn tungstenite() -> Self {
        Self::new(Arc::new(TungsteniteTransport::new()))
    }

    /// Number of outbound frames blocked by this transport (and its connections) so far.
    ///
    /// In read-only mirroring this is expected to stay at zero; a non-zero value means
    /// something upstream tried to actuate and the firewall caught it.
    pub fn blocked_count(&self) -> u64 {
        self.blocked.load(Ordering::Relaxed)
    }

    /// Shared counter handle, so other components can observe the same total.
    pub fn blocked_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.blocked)
    }
}

#[async_trait]
impl WsTransport for ReadOnlyWsTransport {
    async fn connect(&self, url: &str) -> Result<Box<dyn WsConnection>, BridgeError> {
        let inner = self.inner.connect(url).await?;
        Ok(Box::new(ReadOnlyWsConnection::with_counter(
            inner,
            Arc::clone(&self.blocked),
        )))
    }
}

/// Read-only enforcing [`WsConnection`] wrapper.
///
/// `recv_text` and `close` delegate unchanged (inbound traffic and teardown are not
/// actuation); `send_text` is the single choke point for every outbound frame and fails
/// closed on anything it cannot positively classify as a read-only command.
pub struct ReadOnlyWsConnection {
    inner: Box<dyn WsConnection>,
    blocked: Arc<AtomicU64>,
}

impl ReadOnlyWsConnection {
    /// Wraps `inner` with a private blocked-frame counter.
    /// Prefer [`ReadOnlyWsTransport`], which shares one counter across all connections.
    pub fn new(inner: Box<dyn WsConnection>) -> Self {
        Self::with_counter(inner, Arc::new(AtomicU64::new(0)))
    }

    /// Wraps `inner`, counting blocked frames into `blocked`.
    pub fn with_counter(inner: Box<dyn WsConnection>, blocked: Arc<AtomicU64>) -> Self {
        Self { inner, blocked }
    }

    /// Number of outbound frames this connection (and its counter sharers) has blocked.
    pub fn blocked_count(&self) -> u64 {
        self.blocked.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl WsConnection for ReadOnlyWsConnection {
    async fn send_text(&mut self, text: String) -> Result<(), BridgeError> {
        let msg_type = match classify_outbound_frame(&text) {
            Ok(msg_type) => msg_type,
            Err(reason) => {
                // Fail closed. The frame body is deliberately not logged: it may hold a
                // credential (e.g. a partially-serialized `auth` frame).
                self.blocked.fetch_add(1, Ordering::Relaxed);
                warn!(
                    reason,
                    "ha_bridge read_only mode blocked an unclassifiable outbound Home Assistant frame"
                );
                return Err(BridgeError::Protocol(format!(
                    "ha_bridge read_only mode blocked outbound Home Assistant frame: {reason}"
                )));
            }
        };

        if !is_read_only_allowed_type(&msg_type) {
            // Fail closed. Only the message type is logged, never the payload.
            self.blocked.fetch_add(1, Ordering::Relaxed);
            let safe_type = bounded_type(&msg_type);
            warn!(
                message_type = %safe_type,
                "ha_bridge read_only mode blocked outbound Home Assistant command"
            );
            return Err(BridgeError::Protocol(format!(
                "ha_bridge read_only mode blocked outbound Home Assistant command type '{safe_type}'"
            )));
        }

        self.inner.send_text(text).await
    }

    async fn recv_text(&mut self) -> Result<Option<String>, BridgeError> {
        self.inner.recv_text().await
    }

    async fn close(&mut self) -> Result<(), BridgeError> {
        self.inner.close().await
    }
}

/// Home Assistant bridge configured for read-only mirroring, with both firewalls applied.
///
/// The wrapped [`HaBridgeAdapter`] connects, authenticates, syncs and streams exactly as it
/// normally would; it just cannot actuate (no `call_service` survives the wire firewall) and
/// cannot be handed an inbound Totem Request (no `Receive` grant survives on the manifest).
///
/// ## Per-Thing schema metadata
///
/// Mirroring is unchanged by the firewalls: the Things this adapter mounts keep the inner
/// [`HaBridgeAdapter`]'s per-Thing schema metadata (the emitted schemas and per-Thing schema
/// declarations registered during sync are the bridge's own). Only the *inbound* half is
/// narrowed — [`AdapterManifest::schemas_accepted`] is emptied and every [`BusAction::Receive`]
/// grant is dropped, so no Request can ever select these Things as an actuation target. The
/// outer wire allowlist ([`READ_ONLY_ALLOWED_HA_TYPES`]) backs that up independently: even if a
/// caller reached the adapter body, no mutating Home Assistant command can leave the process.
pub struct ReadOnlyHaBridgeAdapter {
    inner: HaBridgeAdapter,
    transport: Arc<ReadOnlyWsTransport>,
    manifest: AdapterManifest,
}

impl ReadOnlyHaBridgeAdapter {
    /// Builds a read-only mirror over the real `tokio-tungstenite` transport.
    ///
    /// Validates the configuration (URL vs. egress, manifest invariants) before returning.
    pub fn try_new(config: HaBridgeConfig) -> Result<Self, BridgeError> {
        let transport = Arc::new(ReadOnlyWsTransport::tungstenite());
        Self::try_with_wrapped_transport(config, transport)
    }

    /// Builds a read-only mirror over a caller-supplied transport (e.g. an in-memory
    /// transport in tests, or a supervised dialer).
    ///
    /// `inner_transport` is always wrapped in [`ReadOnlyWsTransport`] here, so callers cannot
    /// accidentally hand the bridge an unfirewalled dialer.
    pub fn try_with_transport(
        config: HaBridgeConfig,
        inner_transport: Arc<dyn WsTransport>,
    ) -> Result<Self, BridgeError> {
        let transport = Arc::new(ReadOnlyWsTransport::new(inner_transport));
        Self::try_with_wrapped_transport(config, transport)
    }

    fn try_with_wrapped_transport(
        config: HaBridgeConfig,
        transport: Arc<ReadOnlyWsTransport>,
    ) -> Result<Self, BridgeError> {
        let firewalled: Arc<dyn WsTransport> = Arc::clone(&transport) as Arc<dyn WsTransport>;
        let inner = HaBridgeAdapter::try_with_transport(config, firewalled)?;

        // Sanitize a clone: the bridge keeps its own manifest untouched, so its internal
        // behaviour (schema registration, emits, mounts) is unchanged; only what we declare
        // to the Supervisor is restricted.
        let manifest = sanitize_manifest(inner.manifest().clone())?;

        Ok(Self {
            inner,
            transport,
            manifest,
        })
    }

    /// Watch receiver over the wrapped bridge's connection/sync status.
    pub fn status_watcher(&self) -> watch::Receiver<BridgeStatus> {
        self.inner.status_watcher()
    }

    /// Total outbound Home Assistant commands blocked by the wire firewall so far.
    pub fn blocked_outbound_commands(&self) -> u64 {
        self.transport.blocked_count()
    }

    /// Shared blocked-command counter, for metrics or assertions.
    pub fn blocked_outbound_counter(&self) -> Arc<AtomicU64> {
        self.transport.blocked_counter()
    }

    /// Access to the wrapped bridge adapter, for callers that need its inherent helpers.
    ///
    /// Note that the wrapped adapter is transport-firewalled regardless; this does not
    /// provide a way to bypass the wire firewall.
    pub fn inner(&self) -> &HaBridgeAdapter {
        &self.inner
    }
}

/// Strips every declared capability that could turn a mirrored Thing into an actuator.
///
/// - `schemas_accepted` is emptied: the adapter accepts **zero** actuation schemas.
/// - `bus_grants` keeps only non-[`BusAction::Receive`] grants, so inbound Request delivery
///   is never authorized while `Emit`, `RegisterSchema` and `Mount` keep mirroring intact.
fn sanitize_manifest(mut manifest: AdapterManifest) -> Result<AdapterManifest, BridgeError> {
    manifest.schemas_accepted.clear();
    manifest
        .bus_grants
        .retain(|grant| grant.action != BusAction::Receive);
    manifest.validate().map_err(|err| {
        BridgeError::Config(format!(
            "read-only ha_bridge manifest failed validation after sanitization: {err}"
        ))
    })?;
    Ok(manifest)
}

#[async_trait]
impl Adapter for ReadOnlyHaBridgeAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        self.inner.run(ctx, shutdown).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::json;
    use totem_adapter_ha_bridge::SecretToken;

    use super::*;

    /// In-memory connection that records every frame it is asked to send.
    struct RecordingConnection {
        sent: Arc<Mutex<Vec<String>>>,
        closed: bool,
    }

    #[async_trait]
    impl WsConnection for RecordingConnection {
        async fn send_text(&mut self, text: String) -> Result<(), BridgeError> {
            self.sent
                .lock()
                .expect("sent mutex not poisoned")
                .push(text);
            Ok(())
        }

        async fn recv_text(&mut self) -> Result<Option<String>, BridgeError> {
            Ok(None)
        }

        async fn close(&mut self) -> Result<(), BridgeError> {
            self.closed = true;
            Ok(())
        }
    }

    /// Transport that hands out [`RecordingConnection`]s sharing one buffer.
    struct RecordingTransport {
        sent: Arc<Mutex<Vec<String>>>,
    }

    impl RecordingTransport {
        fn new() -> Self {
            Self {
                sent: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    #[async_trait]
    impl WsTransport for RecordingTransport {
        async fn connect(&self, _url: &str) -> Result<Box<dyn WsConnection>, BridgeError> {
            Ok(Box::new(RecordingConnection {
                sent: Arc::clone(&self.sent),
                closed: false,
            }))
        }
    }

    fn recorded(sent: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        sent.lock().expect("sent mutex not poisoned").clone()
    }

    fn read_only_connection() -> (
        ReadOnlyWsConnection,
        Arc<Mutex<Vec<String>>>,
        Arc<AtomicU64>,
    ) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let counter = Arc::new(AtomicU64::new(0));
        let inner = Box::new(RecordingConnection {
            sent: Arc::clone(&sent),
            closed: false,
        });
        let conn = ReadOnlyWsConnection::with_counter(inner, Arc::clone(&counter));
        (conn, sent, counter)
    }

    #[test]
    fn allowlist_is_exactly_the_read_only_surface() {
        assert_eq!(
            READ_ONLY_ALLOWED_HA_TYPES,
            &[
                "auth",
                "get_config",
                "config/area_registry/list",
                "config/device_registry/list",
                "config/entity_registry/list",
                "get_states",
                "subscribe_events",
                "ping",
            ]
        );
        for blocked in [
            "call_service",
            "fire_event",
            "config/area_registry/create",
            "config/entity_registry/update",
            "config/device_registry/remove",
            "",
        ] {
            assert!(
                !is_read_only_allowed_type(blocked),
                "{blocked} must not be allowlisted"
            );
        }
    }

    #[tokio::test]
    async fn every_allowlisted_type_is_forwarded_unchanged() {
        let (mut conn, sent, counter) = read_only_connection();

        for msg_type in READ_ONLY_ALLOWED_HA_TYPES {
            let frame = json!({ "id": 7, "type": msg_type }).to_string();
            conn.send_text(frame.clone())
                .await
                .unwrap_or_else(|err| panic!("{msg_type} must be forwarded: {err}"));
            assert_eq!(
                recorded(&sent).last(),
                Some(&frame),
                "{msg_type} must reach the inner connection verbatim"
            );
        }

        assert_eq!(recorded(&sent).len(), READ_ONLY_ALLOWED_HA_TYPES.len());
        assert_eq!(conn.blocked_count(), 0);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn auth_frame_passes_through_with_token_intact() {
        let (mut conn, sent, counter) = read_only_connection();
        let frame = json!({ "type": "auth", "access_token": "test-token" }).to_string();

        conn.send_text(frame.clone()).await.expect("auth allowed");

        assert_eq!(recorded(&sent), vec![frame]);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn actuation_commands_are_blocked_and_never_forwarded() {
        let (mut conn, sent, counter) = read_only_connection();

        let blocked_frames = [
            json!({
                "id": 12,
                "type": "call_service",
                "domain": "light",
                "service": "turn_on",
                "service_data": { "brightness": 255 },
                "target": { "entity_id": "light.kitchen" },
            })
            .to_string(),
            json!({ "id": 13, "type": "fire_event", "event_type": "custom" }).to_string(),
            json!({ "type": "config/area_registry/create", "name": "den" }).to_string(),
            json!({ "type": "config/entity_registry/update", "entity_id": "light.kitchen" })
                .to_string(),
        ];

        for frame in &blocked_frames {
            let err = conn
                .send_text(frame.clone())
                .await
                .expect_err("actuation must fail closed");
            let message = err.to_string();
            assert!(
                matches!(err, BridgeError::Protocol(_)),
                "expected Protocol error, got {message}"
            );
            assert!(
                message.contains("read_only mode blocked outbound Home Assistant command"),
                "unexpected error text: {message}"
            );
        }

        assert!(
            recorded(&sent).is_empty(),
            "no blocked frame may reach the inner connection"
        );
        assert_eq!(counter.load(Ordering::Relaxed), blocked_frames.len() as u64);
        assert_eq!(conn.blocked_count(), blocked_frames.len() as u64);
    }

    #[tokio::test]
    async fn blocked_error_names_the_message_type_only() {
        let (mut conn, _sent, counter) = read_only_connection();
        let frame = json!({
            "id": 1,
            "type": "call_service",
            "domain": "lock",
            "service": "unlock",
            "service_data": { "code": "1234" },
        })
        .to_string();

        let err = conn.send_text(frame).await.expect_err("must block");
        let message = err.to_string();

        assert!(message.contains("'call_service'"));
        // The payload (and any token/code inside it) must never appear in the error.
        assert!(!message.contains("unlock"));
        assert!(!message.contains("1234"));
        assert!(!message.contains("domain"));
        assert_eq!(counter.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn malformed_frames_fail_closed() {
        let (mut conn, sent, counter) = read_only_connection();

        let malformed = [
            "not json at all".to_string(),
            "".to_string(),
            "[1, 2, 3]".to_string(),
            "\"get_states\"".to_string(),
            json!({ "id": 1 }).to_string(),
            json!({ "id": 1, "type": 42 }).to_string(),
            json!({ "id": 1, "type": null }).to_string(),
        ];
        let expected = malformed.len() as u64;

        for frame in &malformed {
            let err = conn
                .send_text(frame.clone())
                .await
                .expect_err("unclassifiable frame must fail closed");
            assert!(
                matches!(err, BridgeError::Protocol(_)),
                "expected Protocol error, got {err}"
            );
        }

        assert!(
            recorded(&sent).is_empty(),
            "no malformed frame may reach the inner connection"
        );
        assert_eq!(counter.load(Ordering::Relaxed), expected);
        assert_eq!(conn.blocked_count(), expected);
    }

    #[tokio::test]
    async fn allowed_frames_still_flow_after_a_block() {
        let (mut conn, sent, counter) = read_only_connection();

        conn.send_text(json!({ "id": 1, "type": "call_service" }).to_string())
            .await
            .expect_err("blocked");
        conn.send_text(json!({ "id": 2, "type": "get_states" }).to_string())
            .await
            .expect("read still allowed");

        assert_eq!(recorded(&sent).len(), 1);
        assert_eq!(counter.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn recv_and_close_delegate_to_the_inner_connection() {
        let (mut conn, _sent, _counter) = read_only_connection();
        assert_eq!(conn.recv_text().await.expect("recv delegates"), None);
        conn.close().await.expect("close delegates");
    }

    #[tokio::test]
    async fn transport_hands_out_firewalled_connections_with_a_shared_counter() {
        let recorder = Arc::new(RecordingTransport::new());
        let transport = ReadOnlyWsTransport::new(Arc::clone(&recorder) as Arc<dyn WsTransport>);

        let mut conn = transport
            .connect("ws://127.0.0.1:8123/api/websocket")
            .await
            .expect("connect");

        conn.send_text(json!({ "id": 1, "type": "call_service" }).to_string())
            .await
            .expect_err("transport-level firewall must block actuation");

        assert!(recorded(&recorder.sent).is_empty());
        // The connection shares the transport's counter, so one block is visible there even
        // though the trait object erases the `ReadOnlyWsConnection` inherent accessor.
        assert_eq!(transport.blocked_count(), 1);
        assert_eq!(transport.blocked_counter().load(Ordering::Relaxed), 1);
    }

    #[test]
    fn tungstenite_constructor_starts_clean() {
        let transport = ReadOnlyWsTransport::tungstenite();
        assert_eq!(transport.blocked_count(), 0);
    }

    fn test_config() -> HaBridgeConfig {
        HaBridgeConfig::new(
            "ws://127.0.0.1:8123/api/websocket",
            SecretToken::from_token("local-ha-test", "test-token"),
        )
    }

    fn read_only_adapter() -> ReadOnlyHaBridgeAdapter {
        let recorder = Arc::new(RecordingTransport::new());
        ReadOnlyHaBridgeAdapter::try_with_transport(
            test_config(),
            Arc::clone(&recorder) as Arc<dyn WsTransport>,
        )
        .expect("read-only adapter builds")
    }

    #[test]
    fn manifest_accepts_zero_actuation_schemas() {
        let adapter = read_only_adapter();
        let manifest = adapter.manifest();

        assert!(
            manifest.schemas_accepted.is_empty(),
            "read-only mirror must declare no accepted (actuation) schemas"
        );
        assert!(
            !manifest.schemas_emitted.is_empty(),
            "mirroring still emits Facts, so emitted schemas stay declared"
        );
        assert!(
            manifest.validate().is_ok(),
            "sanitized manifest must still validate"
        );
    }

    #[test]
    fn manifest_has_no_receive_grants_but_keeps_mirroring_grants() {
        let adapter = read_only_adapter();
        let manifest = adapter.manifest();

        assert!(
            !manifest
                .bus_grants
                .iter()
                .any(|grant| grant.action == BusAction::Receive),
            "a read-only mirror must never be authorized to receive Requests"
        );

        for action in [BusAction::RegisterSchema, BusAction::Emit, BusAction::Mount] {
            assert!(
                manifest
                    .bus_grants
                    .iter()
                    .any(|grant| grant.action == action),
                "inbound mirroring needs the {action:?} grant"
            );
        }

        // No principal may be granted Request or Spawn authority either: the bridge never
        // declares them, and sanitization must not introduce them.
        assert!(!manifest.bus_grants.iter().any(|grant| matches!(
            grant.action,
            BusAction::Request | BusAction::Spawn | BusAction::Approve
        )));
    }

    #[test]
    fn sanitization_is_stable_and_reports_zero_blocks_at_rest() {
        let adapter = read_only_adapter();
        assert_eq!(adapter.blocked_outbound_commands(), 0);

        // The wrapped bridge keeps its own (unsanitized) manifest internally; only what we
        // declare to the Supervisor is restricted.
        assert!(!adapter.inner().manifest().schemas_accepted.is_empty());
        assert!(adapter
            .inner()
            .manifest()
            .bus_grants
            .iter()
            .any(|grant| grant.action == BusAction::Receive));
    }

    #[tokio::test]
    async fn status_watcher_starts_idle() {
        let adapter = read_only_adapter();
        let status = adapter.status_watcher().borrow().clone();
        assert_eq!(status, BridgeStatus::Idle);
    }

    #[test]
    fn try_new_validates_configuration() {
        let bad_config = HaBridgeConfig::new(
            "ws://example.invalid:8123/api/websocket",
            SecretToken::from_token("local-ha-test", "test-token"),
        );
        let err = ReadOnlyHaBridgeAdapter::try_new(bad_config)
            .err()
            .expect("a non-local host under LocalOnly egress must be rejected");
        assert!(matches!(err, BridgeError::Config(_)), "got {err}");
    }
}
