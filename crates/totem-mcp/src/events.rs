//! SEP-3415 MCP push events and standard MCP resource subscriptions backed by a single
//! shared, lazily started hub SSE stream (`GET /v1/events?include_retained=false`).
//!
//! Wire contract matches OpenCode's `packages/core/src/mcp/client.ts`:
//! - Capability key: `capabilities.extensions["io.modelcontextprotocol/events"] = {}`
//! - Resource subscription capability: `capabilities.resources.subscribe = true`
//! - Event discovery: `events/list` (one page, static schemas, `delivery: ["push"]`)
//! - Push stream open: `events/stream` (long-lived request; cancelled by `notifications/cancelled`)
//! - Push notifications carry `_meta["io.modelcontextprotocol/subscriptionId"] = <request id>`:
//!   - `notifications/events/active`
//!   - `notifications/events/event`
//!   - `notifications/events/heartbeat`
//!   - `notifications/events/error`
//!   - `notifications/events/terminated`
//! - Resource notifications: `notifications/resources/updated` (`{ "uri": "..." }`)

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;
use totem_client::{ClientError, SseMessage, TotemClient};
use totem_protocol::answer::kind_of_schema;
use totem_protocol::{
    DeviceKind, Event, EventFrame, EventKind, EventStreamQuery, GrantApprovalPayload,
    GrantAskPayload, IntegrationStatus, Path, SchemaName, StreamControl,
};
use uuid::Uuid;

use crate::index::{Inventory, McpIndex, MAX_DEVICES};
use crate::jsonrpc::{
    JsonRpcNotification, ERR_EVENT_FORBIDDEN, ERR_EVENT_NOT_FOUND, ERR_INTERNAL, ERR_INVALID_PARAMS,
};

/// SEP-3415 capability extension key.
pub const EVENTS_EXTENSION_ID: &str = "io.modelcontextprotocol/events";
/// SEP-3415 `_meta` key identifying the originating `events/stream` request id.
pub const SUBSCRIPTION_ID_META_KEY: &str = "io.modelcontextprotocol/subscriptionId";

/// Default heartbeat interval advertised in `notifications/events/active` (30 seconds).
pub const DEFAULT_HEARTBEAT_MS: u64 = 30_000;
/// Minimum allowed heartbeat interval (prevents hot loops in misconfigured callers).
pub const MIN_HEARTBEAT_MS: u64 = 50;
/// Maximum concurrent `events/stream` subscriptions per MCP server process.
pub const MAX_EVENT_SUBSCRIPTIONS: usize = 64;
/// Maximum concurrent `resources/subscribe` subscriptions per MCP server process.
pub const MAX_RESOURCE_SUBSCRIPTIONS: usize = 64;

/// Maximum length of a string filter argument in `events/stream`.
const MAX_FILTER_CHARS: usize = 256;
/// Maximum length of a `cursor` argument in `events/stream`.
const MAX_CURSOR_CHARS: usize = 256;
/// Maximum tracked pending approval records for `approval.resolved` enrichment.
const MAX_APPROVAL_CACHE: usize = 256;
/// Initial reconnect backoff on transient hub SSE disconnects.
const INITIAL_BACKOFF_MS: u64 = 100;
/// Maximum reconnect backoff on transient hub SSE disconnects.
const MAX_BACKOFF_MS: u64 = 5_000;
/// Capacity requested on the live-only hub SSE stream.
const LIVE_SSE_CAPACITY: usize = 256;

mod catalog;
mod projection;
pub use catalog::{event_types_list, parse_event_stream_params, parse_resource_uri_params, EventFilter, EventStreamRequest, ResourceUri, EVENT_TYPE_NAMES};
use projection::{affects_inventory, classify_event, is_non_device_path, matching_resource_uris, ApprovalCache};

#[derive(Debug, Clone)]
struct StreamSub {
    id: Value,
    filter: EventFilter,
    active_sent: bool,
    truncated_on_next_active: bool,
}

#[derive(Default)]
struct HubState {
    streams: HashMap<String, StreamSub>,
    resources: HashSet<ResourceUri>,
    pump_gen: u64,
    pump_running: bool,
    pump_connected: bool,
    pump_stop: Option<watch::Sender<bool>>,
    pump_handle: Option<JoinHandle<()>>,
    shutdown: bool,
}

/// Manages active SEP-3415 event streams, MCP resource subscriptions, and the single
/// shared background hub SSE pump for one stdio session.
pub struct EventHub {
    identity: (totem_core::PrincipalId,totem_core::GrantEpoch),
    index: McpIndex,
    client: TotemClient,
    out_tx: mpsc::Sender<String>,
    heartbeat_ms: u64,
    state: Mutex<HubState>,
    wake_pump: Arc<Notify>,
}

impl EventHub {
    pub(crate) fn new(client: TotemClient, out_tx: mpsc::Sender<String>, heartbeat_ms: u64, index: McpIndex, identity:(totem_core::PrincipalId,totem_core::GrantEpoch)) -> Arc<Self> {
        let hub = Arc::new(Self {
            identity,
            index,
            client,
            out_tx,
            heartbeat_ms: heartbeat_ms.max(MIN_HEARTBEAT_MS),
            state: Mutex::new(HubState::default()),
            wake_pump: Arc::new(Notify::new()),
        });
        hub.start_pump_locked(&mut hub.state.lock().unwrap_or_else(|e| e.into_inner()));
        hub
    }

    pub(crate) fn stop(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.shutdown = true;
        if let Some(task) = state.pump_handle.take() { task.abort(); }
        self.index.invalidate(true);
    }

    /// Registers a validated `events/stream` subscription.
    pub fn register_stream(
        self: &Arc<Self>,
        id: Value,
        req: EventStreamRequest,
    ) -> Result<(), (i32, String)> {
        let key = id.to_string();
        let should_wake;
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.shutdown {
                return Err((
                    ERR_INTERNAL,
                    "The server is shutting down and cannot open new event streams.".to_owned(),
                ));
            }
            if guard.streams.contains_key(&key) {
                return Err((
                    ERR_INVALID_PARAMS,
                    "An event stream with that request id is already open.".to_owned(),
                ));
            }
            if guard.streams.len() >= MAX_EVENT_SUBSCRIPTIONS {
                return Err((
                    ERR_INTERNAL,
                    format!(
                        "Too many open event streams: at most {MAX_EVENT_SUBSCRIPTIONS} are allowed at once."
                    ),
                ));
            }
            guard.streams.insert(
                key,
                StreamSub {
                    id,
                    filter: req.filter,
                    active_sent: false,
                    truncated_on_next_active: req.requested_resume,
                },
            );
            should_wake = guard.pump_connected;
            if !guard.pump_running {
                self.start_pump_locked(&mut guard);
            }
        }
        if should_wake {
            self.wake_pump.notify_one();
        }
        Ok(())
    }

    /// Cancels an open `events/stream` by JSON-RPC request id.
    pub fn cancel_stream(&self, id: &Value) {
        let key = id.to_string();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.streams.remove(&key);
    }

    /// Subscribes to `notifications/resources/updated` for `uri`.
    pub fn subscribe_resource(self: &Arc<Self>, uri: ResourceUri) -> Result<(), (i32, String)> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.shutdown {
            return Err((
                ERR_INTERNAL,
                "The server is shutting down and cannot subscribe to resources.".to_owned(),
            ));
        }
        if !guard.resources.contains(&uri) && guard.resources.len() >= MAX_RESOURCE_SUBSCRIPTIONS {
            return Err((
                ERR_INTERNAL,
                format!(
                    "Too many resource subscriptions: at most {MAX_RESOURCE_SUBSCRIPTIONS} are allowed at once."
                ),
            ));
        }
        guard.resources.insert(uri);
        if !guard.pump_running {
            self.start_pump_locked(&mut guard);
        }
        Ok(())
    }

    /// Unsubscribes from `uri`.
    pub fn unsubscribe_resource(&self, uri: &ResourceUri) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.resources.remove(uri);
    }

    /// Stops all subscriptions and awaits the shared SSE pump exit cleanly on session EOF.
    pub async fn shutdown(&self) {
        let handle = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.shutdown = true;
            guard.streams.clear();
            guard.resources.clear();
            guard.pump_running = false;
            guard.pump_connected = false;
            if let Some(stop) = guard.pump_stop.take() {
                let _ = stop.send(true);
            }
            guard.pump_handle.take()
        };
        if let Some(mut handle) = handle {
            if tokio::time::timeout(Duration::from_secs(2), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
            }
        }
    }

    fn start_pump_locked(self: &Arc<Self>, guard: &mut HubState) {
        if let Some(old_handle) = guard.pump_handle.take() {
            old_handle.abort();
        }
        guard.pump_gen = guard.pump_gen.wrapping_add(1);
        let generation = guard.pump_gen;
        let (stop_tx, stop_rx) = watch::channel(false);
        guard.pump_running = true;
        guard.pump_connected = false;
        guard.pump_stop = Some(stop_tx);
        let hub = Arc::clone(self);
        let handle = tokio::spawn(async move {
            hub.run_sse_pump(generation, stop_rx).await;
        });
        guard.pump_handle = Some(handle);
    }

    async fn send_notification(&self, method: &str, params: Value) -> bool {
        let notif = JsonRpcNotification::new(method, params);
        let Ok(encoded) = serde_json::to_string(&notif) else {
            return true;
        };
        let safe = escape_invisible_json(encoded);
        self.out_tx.send(safe).await.is_ok()
    }

    /// Emits `notifications/events/active` for every open stream that has not yet received one.
    async fn flush_pending_active(&self) -> bool {
        let pending: Vec<(Value, bool)> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            for sub in guard.streams.values_mut() {
                if !sub.active_sent {
                    sub.active_sent = true;
                    let truncated = sub.truncated_on_next_active;
                    sub.truncated_on_next_active = false;
                    out.push((sub.id.clone(), truncated));
                }
            }
            out
        };
        for (id, truncated) in pending {
            let ok = self
                .send_notification(
                    "notifications/events/active",
                    json!({
                        "cursor": Value::Null,
                        "truncated": truncated,
                        "heartbeatMs": self.heartbeat_ms,
                        "_meta": { SUBSCRIPTION_ID_META_KEY: id }
                    }),
                )
                .await;
            if !ok {
                return false;
            }
        }
        true
    }

    /// Re-emits `notifications/events/active` with `truncated: true` on hub lag.
    async fn send_lagged_active(&self) -> bool {
        let ids: Vec<Value> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .streams
                .values()
                .filter(|s| s.active_sent)
                .map(|s| s.id.clone())
                .collect()
        };
        for id in ids {
            let ok = self
                .send_notification(
                    "notifications/events/active",
                    json!({
                        "cursor": Value::Null,
                        "truncated": true,
                        "heartbeatMs": self.heartbeat_ms,
                        "_meta": { SUBSCRIPTION_ID_META_KEY: id }
                    }),
                )
                .await;
            if !ok {
                return false;
            }
        }
        true
    }

    /// Emits `notifications/events/heartbeat` for every active stream.
    async fn send_heartbeats(&self) -> bool {
        let ids: Vec<Value> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .streams
                .values()
                .filter(|s| s.active_sent)
                .map(|s| s.id.clone())
                .collect()
        };
        for id in ids {
            let ok = self
                .send_notification(
                    "notifications/events/heartbeat",
                    json!({
                        "cursor": Value::Null,
                        "_meta": { SUBSCRIPTION_ID_META_KEY: id }
                    }),
                )
                .await;
            if !ok {
                return false;
            }
        }
        true
    }

    /// Emits a recoverable `notifications/events/error` to all active streams and marks them
    /// so they receive a fresh `active` (`truncated: true`) when the hub reconnects.
    async fn notify_transient_disconnect(&self, message: &str) -> bool {
        self.index.invalidate(false);
        let ids: Vec<Value> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.pump_connected = false;
            let mut out = Vec::new();
            for sub in guard.streams.values_mut() {
                if sub.active_sent {
                    out.push(sub.id.clone());
                    sub.active_sent = false;
                    sub.truncated_on_next_active = true;
                }
            }
            out
        };
        for id in ids {
            let ok = self
                .send_notification(
                    "notifications/events/error",
                    json!({
                        "error": {
                            "code": ERR_INTERNAL,
                            "message": message
                        },
                        "_meta": { SUBSCRIPTION_ID_META_KEY: id }
                    }),
                )
                .await;
            if !ok {
                return false;
            }
        }
        true
    }

    /// Emits fatal `notifications/events/terminated` to all open streams and clears them.
    async fn terminate_all_streams(&self, message: &str, reason: Option<&str>) {
        self.index.invalidate(true);
        let ids: Vec<Value> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.pump_connected = false;
            let ids = guard.streams.values().map(|s| s.id.clone()).collect();
            guard.streams.clear();
            guard.resources.clear();
            ids
        };
        for id in ids {
            let mut error = json!({
                "code": ERR_EVENT_FORBIDDEN,
                "message": message
            });
            if let Some(reason) = reason {
                if !reason.is_empty() {
                    error["data"] = json!({ "reason": reason });
                }
            }
            let _ = self
                .send_notification(
                    "notifications/events/terminated",
                    json!({
                        "error": error,
                        "_meta": { SUBSCRIPTION_ID_META_KEY: id }
                    }),
                )
                .await;
        }
    }

    async fn run_sse_pump(self: Arc<Self>, generation: u64, mut stop_rx: watch::Receiver<bool>) {
        let mut backoff_ms = INITIAL_BACKOFF_MS;


        let mut seen_paths: HashSet<String> = HashSet::new();
        let mut reported_outage = false;
        let mut out_closed = false;

        let query = EventStreamQuery {
            path_glob: Some("/**".to_owned()),
            schema: Some("*".to_owned()),
            delivery: Some("latest".to_owned()),
            capacity: Some(LIVE_SSE_CAPACITY),
            include_retained: Some(false),
        };

        'reconnect: loop {
            if *stop_rx.borrow() || self.is_idle() {
                break;
            }

            let connect = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                res = self.client.watch_events(&query) => res,
            };

            let mut stream = match connect {
                Ok(stream) => stream,
                Err(err) => {
                    if let Some((msg, reason)) = fatal_auth_error(&err) {
                        self.terminate_all_streams(msg, reason).await;
                        break;
                    }
                    if !reported_outage {
                        reported_outage = true;
                        if !self
                            .notify_transient_disconnect(
                                "Lost connection to the Totem hub; reconnecting.",
                            )
                            .await
                        {
                            out_closed = true;
                            break;
                        }
                    }
                    let wait = Duration::from_millis(backoff_ms);
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => break,
                        () = tokio::time::sleep(wait) => continue,
                    }
                }
            };

            // Publish only after the stream proves the handshake identity and epoch.
            let initial_frame = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                msg = tokio::time::timeout(Duration::from_millis(500), stream.next_message()) => msg,
            };

            match initial_frame {
                Ok(Some(Ok(SseMessage::Control(StreamControl::Connected { principal, grant_epoch }))))
                    if principal == self.identity.0 && grant_epoch == self.identity.1 => {}
                Ok(Some(Ok(SseMessage::Control(StreamControl::Revoked { reason })))) => {
                    self.terminate_all_streams(
                        "This assistant's access was revoked.",
                        Some(&reason),
                    )
                    .await;
                    break;
                }
                Ok(Some(Ok(_))) => {
                    self.terminate_all_streams("This stream does not match the assistant session.",None).await;
                    break;
                }
                Err(_) | Ok(Some(Err(_)) | None) => {
                    if !reported_outage {
                        reported_outage = true;
                        if !self
                            .notify_transient_disconnect(
                                "Lost connection to the Totem hub; reconnecting.",
                            )
                            .await
                        {
                            out_closed = true;
                            break;
                        }
                    }
                    let wait = Duration::from_millis(backoff_ms);
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => break,
                        () = tokio::time::sleep(wait) => continue,
                    }
                }
            }
            self.index.dirty();
            let mut fetch = Box::pin(self.index.fetch(&self.client));
            let mut devices = Arc::new(Inventory::default());
            let mut lagged = false;
            let mut seeded = false;
            let mut early = VecDeque::<Box<EventFrame>>::new();
            let mut expiry = None;
            seen_paths.clear();
            let mut approvals = ApprovalCache::default();

            let mut heartbeat = tokio::time::interval(Duration::from_millis(self.heartbeat_ms));
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip the immediate first tick so heartbeats fire after `heartbeat_ms`.
            heartbeat.tick().await;

            loop {
                if *stop_rx.borrow() || self.is_idle() {
                    break 'reconnect;
                }

                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break 'reconnect,
                    (ticket, result) = &mut fetch => {
                        fetch = Box::pin(self.index.fetch(&self.client));
                        match result {
                            Ok(inventory) => {
                                let Some(next) = self.index.publish(&ticket,inventory,&devices) else { continue };
                                devices = next;
                                expiry = devices.next_expiry();
                                if !seeded {
                                    {
                                        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                                        if guard.pump_gen != generation { break 'reconnect; }
                                        guard.pump_connected = true;
                                    }
                                    seeded = true;
                                    backoff_ms = INITIAL_BACKOFF_MS;
                                    reported_outage = false;
                                    seen_paths.extend(devices.devices.iter().map(|d| d.path.to_string()));
                                    if !self.flush_pending_active().await {
                                        out_closed = true;
                                        break 'reconnect;
                                    }
                                    while let Some(frame) = early.pop_front() {
                                        if !self.dispatch_frame(&frame,&mut devices,&mut approvals,&mut seen_paths).await {
                                            out_closed = true;
                                            break 'reconnect;
                                        }
                                    }
                                }
                                if lagged {
                                    lagged = false;
                                    if !self.send_lagged_active().await {
                                        out_closed = true;
                                        break 'reconnect;
                                    }
                                }
                            }
                            Err(err) => {
                                if let Some((message,reason)) = fatal_auth_error(&err) {
                                    self.terminate_all_streams(message,reason).await;
                                    break 'reconnect;
                                }
                                if !self.notify_transient_disconnect("Cannot load the device directory. Reconnecting.").await {
                                    out_closed = true;
                                    break 'reconnect;
                                }
                                reported_outage = true;
                                let wait = Duration::from_millis(backoff_ms);
                                backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                                tokio::select! {
                                    _ = stop_rx.changed() => break 'reconnect,
                                    () = tokio::time::sleep(wait) => continue 'reconnect,
                                }
                            }
                        }
                    }
                    () = async {
                        match expiry {
                            Some(at) => tokio::time::sleep_until(at).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        expiry = None;
                        self.index.dirty();
                        if !self.notify_policy(None,&devices).await {
                            out_closed = true;
                            break 'reconnect;
                        }
                    }
                    () = self.wake_pump.notified(), if seeded => {
                        if !self.flush_pending_active().await {
                            out_closed = true;
                            break 'reconnect;
                        }
                    }
                    _ = heartbeat.tick(), if seeded => {
                        if !self.flush_pending_active().await {
                            out_closed = true;
                            break 'reconnect;
                        }
                        if !self.send_heartbeats().await {
                            out_closed = true;
                            break 'reconnect;
                        }
                    }
                    maybe_msg = stream.next_message() => {
                        match maybe_msg {
                            Some(Ok(SseMessage::Event(frame))) => {
                                // Forward asks immediately, even during a slow
                                // refresh. Buffer only until initial naming is ready.
                                let event = &frame.event;
                                if event.schema == SchemaName::grant_ask() {
                                    if let Ok(ask) = serde_json::from_value::<GrantAskPayload>(event.payload.clone()) {
                                        let _ = self.index.asks.send(ask);
                                    }
                                }
                                if matches!(event.kind,EventKind::Fact) && affects_inventory(event) {
                                    self.index.dirty();
                                }
                                if !seeded {
                                    if early.len() == LIVE_SSE_CAPACITY {
                                        early.pop_front();
                                        lagged = true;
                                    }
                                    early.push_back(frame);
                                    continue;
                                }
                                if !self.flush_pending_active().await {
                                    out_closed = true;
                                    break 'reconnect;
                                }
                                if !self.dispatch_frame(&frame, &mut devices, &mut approvals, &mut seen_paths).await {
                                    out_closed = true;
                                    break 'reconnect;
                                }
                            }
                            Some(Ok(SseMessage::Control(StreamControl::Revoked { reason }))) => {
                                self.terminate_all_streams(
                                    "This assistant's access was revoked.",
                                    Some(&reason),
                                ).await;
                                break 'reconnect;
                            }
                            Some(Ok(SseMessage::Control(StreamControl::Lagged { .. }))) => {
                                devices = Arc::default();
                                approvals = ApprovalCache::default();
                                lagged = true;
                                self.index.dirty();
                            }
                            Some(Ok(SseMessage::Control(StreamControl::DevicePolicyChanged { id }))) => {
                                self.index.dirty();
                                if !self.notify_policy(id, &devices).await {
                                    out_closed = true;
                                    break 'reconnect;
                                }
                            }
                            Some(Ok(SseMessage::Control(_))) => {}
                            Some(Err(_)) | None => {
                                if !reported_outage {
                                    reported_outage = true;
                                    if !self.notify_transient_disconnect(
                                        "Lost connection to the Totem hub; reconnecting.",
                                    ).await {
                                        out_closed = true;
                                        break 'reconnect;
                                    }
                                }
                                let wait = Duration::from_millis(backoff_ms);
                                backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                                tokio::select! {
                                    biased;
                                    _ = stop_rx.changed() => break 'reconnect,
                                    () = tokio::time::sleep(wait) => continue 'reconnect,
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.pump_gen == generation {
            guard.pump_running = false;
            guard.pump_connected = false;
            guard.pump_stop = None;
            guard.pump_handle = None;
            if !guard.shutdown
                && !out_closed && !self.index.revoked()
                && (!guard.streams.is_empty() || !guard.resources.is_empty())
            {
                self.start_pump_locked(&mut guard);
            }
        }
    }

    fn is_idle(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.shutdown || self.index.revoked()
    }

    async fn notify_policy(&self,id:Option<Uuid>,devices:&Inventory) -> bool {
        let uris: Vec<_> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.resources.iter().filter(|uri| match uri {
                ResourceUri::DeviceId(target) => id.is_none_or(|id| id == *target),
                ResourceUri::Device(path) => id.is_none_or(|id| devices.get(path.as_str()).is_some_and(|d|d.id == id)),
                ResourceUri::Rooms => id.is_none(),
                ResourceUri::Directory | ResourceUri::Devices | ResourceUri::Status |
                    ResourceUri::Access | ResourceUri::Room(_) => true,
                _ => false,
            }).map(ResourceUri::as_uri).collect()
        };
        for uri in uris {
            if !self.send_notification("notifications/resources/updated",json!({"uri":uri})).await {return false;}
        }
        true
    }

    async fn dispatch_frame(
        &self,
        frame: &EventFrame,
        devices: &mut Arc<Inventory>,
        approvals: &mut ApprovalCache,
        seen_paths: &mut HashSet<String>,
    ) -> bool {
        let event = &frame.event;
        if !matches!(event.kind, EventKind::Fact) {
            if matches!(event.kind, EventKind::Response { .. }) && event.path.as_str() == "/adapters/flow"
                && !matches!(event.schema.family(),"flow.list.response"|"scene.list.response")
            {
                let uris = {
                    let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    matching_resource_uris(&guard.resources, event, false)
                };
                for uri in uris {
                    if !self.send_notification("notifications/resources/updated",json!({"uri":uri})).await {return false;}
                }
            }
            return true;
        }

        let path_str = event.path.as_str();
        if seen_paths.len() >= MAX_DEVICES { seen_paths.clear(); }
        let is_new_path = seen_paths.insert(path_str.to_owned());
        let schema_family = event.schema.family();

        if schema_family == "device.health" {
            self.index.record_health(devices, &event.payload);
        }

        // A replacement can reuse the path. Never route the new device's
        // reports or commands using the previous occupant's identity.
        let identity_changed = !is_non_device_path(path_str)
            && devices.get(path_str).is_none_or(|d| d.id != event.thing_id.id);
        if self.index.revoked() {
            self.terminate_all_streams("This assistant's access was revoked.",None).await;
            return false;
        }
        let matched_events = if schema_family == "device.health" {
            Vec::new()
        } else if identity_changed {
            // Never label a replacement using the previous occupant's name.
            classify_event(frame, &Inventory::default(), approvals)
        } else { classify_event(frame, devices, approvals) };
        let (stream_deliveries, resource_uris) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut deliveries = Vec::new();
            for candidate in &matched_events {
                for sub in guard.streams.values() {
                    if sub.active_sent && candidate.matches(&sub.filter) {
                        deliveries.push((
                            sub.id.clone(),
                            candidate.name,
                            candidate.event_id.clone(),
                            candidate.timestamp.clone(),
                            candidate.data.clone(),
                        ));
                    }
                }
            }
            let uris = matching_resource_uris(&guard.resources, event, is_new_path || identity_changed);
            (deliveries, uris)
        };

        for (sub_id, name, event_id, timestamp, data) in stream_deliveries {
            let ok = self
                .send_notification(
                    "notifications/events/event",
                    json!({
                        "eventId": event_id,
                        "name": name,
                        "timestamp": timestamp,
                        "data": data,
                        "cursor": Value::Null,
                        "_meta": { SUBSCRIPTION_ID_META_KEY: sub_id }
                    }),
                )
                .await;
            if !ok {
                return false;
            }
        }

        for uri in resource_uris {
            let ok = self
                .send_notification(
                    "notifications/resources/updated",
                    json!({ "uri": uri }),
                )
                .await;
            if !ok {
                return false;
            }
        }

        true
    }
}

fn fatal_auth_error(err: &ClientError) -> Option<(&'static str, Option<&str>)> {
    match err {
        ClientError::StreamRevoked { reason } => Some((
            "This assistant's access was revoked.",
            Some(reason.as_str()),
        )),
        ClientError::Api {
            status: 401 | 403,
            message,
            ..
        } => Some((
            "The hub refused this assistant's access token.",
            Some(message.as_str()),
        )),
        ClientError::MissingToken => Some((
            "This assistant has no usable access token.",
            None,
        )),
        _ => None,
    }
}

fn echo_short(text: &str) -> String {
    let mut shown: String = text.chars().filter(|c| !c.is_control()).take(80).collect();
    if text.chars().count() > 80 {
        shown.push_str("...");
    }
    shown
}

/// Escapes invisible/bidi-reordering Unicode characters inside an already-serialized JSON line.
fn escape_invisible_json(text: String) -> String {
    if !text.chars().any(hides_or_reorders) {
        return text;
    }
    let mut escaped = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if hides_or_reorders(c) {
            escaped.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            escaped.push(c);
        }
    }
    escaped
}

fn hides_or_reorders(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
            | '\u{061c}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_list_exposes_all_seven_push_event_types() {
        let list = event_types_list();
        let events = list["events"].as_array().expect("events array");
        assert_eq!(events.len(), 7);
        let names: Vec<&str> = events
            .iter()
            .map(|e| e["name"].as_str().expect("name"))
            .collect();
        assert_eq!(names, EVENT_TYPE_NAMES);
        for ev in events {
            assert_eq!(ev["delivery"], json!(["push"]));
            assert!(ev["inputSchema"].is_object());
            assert!(ev["payloadSchema"].is_object());
        }
    }

    #[test]
    fn parse_event_stream_rejects_unknown_event_and_bad_args() {
        assert_eq!(parse_event_stream_params(&None).unwrap_err().0, ERR_INVALID_PARAMS);
        assert_eq!(
            parse_event_stream_params(&Some(json!({ "name": "nope.event" })))
                .unwrap_err()
                .0,
            ERR_EVENT_NOT_FOUND
        );
        assert_eq!(
            parse_event_stream_params(&Some(json!({
                "name": "device.changed",
                "arguments": { "bogus": "x" }
            })))
            .unwrap_err()
            .0,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_event_stream_params(&Some(json!({
                "name": "device.changed",
                "arguments": { "room": 123 }
            })))
            .unwrap_err()
            .0,
            ERR_INVALID_PARAMS
        );
        assert!(parse_event_stream_params(&Some(json!({
            "name": "device.changed",
            "arguments": { "room": "Kitchen" },
            "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
        })))
        .is_ok());
    }

    #[test]
    fn parse_resource_uri_validates_known_and_device_paths() {
        assert_eq!(
            ResourceUri::parse("totem://devices").unwrap(),
            ResourceUri::Devices
        );
        assert_eq!(
            ResourceUri::parse("totem://device/home/kitchen/lamp")
                .unwrap()
                .as_uri(),
            "totem://device/home/kitchen/lamp"
        );
        assert!(ResourceUri::parse("totem://nothing").is_err());
        assert!(ResourceUri::parse("totem://device/").is_err());
        assert!(ResourceUri::parse("totem://device//bad").is_err());
        assert!(ResourceUri::parse("http://example.com").is_err());
    }
}
