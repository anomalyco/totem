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
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use uuid::Uuid;
use wrath_client::{error::TransportCause, ClientError, SseMessage, WrathClient};
use wrath_protocol::answer::kind_of_schema;
use wrath_protocol::{
    DeviceHealth, DeviceKind, Event, EventFrame, EventKind, EventStreamQuery, GrantApprovalPayload,
    GrantAskPayload, IntegrationStatus, Path, SchemaName, StreamControl,
};

use crate::index::{Invalidation, Inventory, McpIndex, Pending, MAX_DEVICES};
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
pub(crate) const INITIAL_BACKOFF_MS: u64 = 100;
/// Maximum reconnect backoff on transient hub SSE disconnects.
pub(crate) const MAX_BACKOFF_MS: u64 = 5_000;
/// Capacity requested on the live-only hub SSE stream.
const LIVE_SSE_CAPACITY: usize = 256;

mod alerts;
mod catalog;
mod projection;
pub(crate) mod replay;
pub use catalog::{
    event_types_list, parse_event_stream_params, parse_resource_uri_params, EventFilter,
    EventStreamRequest, ResourceUri, EVENT_TYPE_NAMES,
};
use projection::{
    changes_directory, classify_event, in_room, is_device_report, is_non_device_path,
    matching_resource_uris, ApprovalCache,
};
use replay::Replay;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamPhase {
    Pending,
    Gap,
    Active,
}

#[derive(Debug, Clone)]
struct StreamSub {
    id: Value,
    request: Arc<EventStreamRequest>,
    phase: StreamPhase,
}

#[derive(Default)]
pub(crate) struct Feed {
    pub(crate) replay: Replay,
    alerts: alerts::Alerts,
    approvals: ApprovalCache,
    seen_paths: HashSet<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum PumpLifecycle {
    #[default]
    Connecting,
    Connected,
    ShutDown,
}

#[derive(Clone, Default)]
struct HubState {
    streams: HashMap<String, StreamSub>,
    resources: HashSet<ResourceUri>,
    pump: PumpLifecycle,
}

impl HubState {
    fn register(&mut self, id: Value, request: EventStreamRequest) -> Result<(), (i32, String)> {
        if self.pump == PumpLifecycle::ShutDown {
            return Err(shutting_down());
        }
        let key = id.to_string();
        if self.streams.contains_key(&key) {
            return Err((
                ERR_INVALID_PARAMS,
                "An event stream with that request id is already open.".into(),
            ));
        }
        if self.streams.len() >= MAX_EVENT_SUBSCRIPTIONS {
            return Err((ERR_INTERNAL, format!(
                "Too many open event streams: at most {MAX_EVENT_SUBSCRIPTIONS} are allowed at once."
            )));
        }
        self.streams.insert(
            key,
            StreamSub {
                id,
                request: Arc::new(request),
                phase: StreamPhase::Pending,
            },
        );
        Ok(())
    }

    fn subscribe(&mut self, uri: ResourceUri) -> Result<(), (i32, String)> {
        if self.pump == PumpLifecycle::ShutDown {
            return Err(shutting_down());
        }
        if !self.resources.contains(&uri) && self.resources.len() >= MAX_RESOURCE_SUBSCRIPTIONS {
            return Err((ERR_INTERNAL, format!(
                "Too many resource subscriptions: at most {MAX_RESOURCE_SUBSCRIPTIONS} are allowed at once."
            )));
        }
        self.resources.insert(uri);
        Ok(())
    }
}

type Update = Box<dyn FnOnce(&mut HubState) + Send>;

/// The session task owns subscriptions and the SSE future. A slow stream read
/// or a full output queue never prevents cancellation or shutdown.
pub struct EventHub {
    identity: Arc<wrath_protocol::GrantsResponse>,
    index: McpIndex,
    client: WrathClient,
    out_tx: mpsc::Sender<String>,
    heartbeat_ms: u64,
    state: watch::Receiver<Arc<HubState>>,
    updates: mpsc::Sender<Update>,
    stop: Notify,
    wake_pump: Notify,
}

fn shutting_down() -> (i32, String) {
    (
        ERR_INTERNAL,
        "The server is shutting down and cannot open subscriptions.".into(),
    )
}

#[cfg(test)]
impl Feed {
    pub(crate) fn seeded(epoch: u64) -> Self {
        Self {
            replay: Replay::new(epoch),
            alerts: Default::default(),
            approvals: Default::default(),
            seen_paths: Default::default(),
        }
    }
}

impl EventHub {
    pub(crate) fn new(
        client: WrathClient,
        out_tx: mpsc::Sender<String>,
        heartbeat_ms: u64,
        index: McpIndex,
        identity: Arc<wrath_protocol::GrantsResponse>,
    ) -> Arc<Self> {
        let (snapshots, state) = watch::channel(Arc::new(HubState::default()));
        let (updates, inbox) = mpsc::channel(LIVE_SSE_CAPACITY);
        let hub = Arc::new(Self {
            identity,
            index,
            client,
            out_tx,
            state,
            updates,
            heartbeat_ms: heartbeat_ms.max(MIN_HEARTBEAT_MS),
            stop: Notify::new(),
            wake_pump: Notify::new(),
        });
        tokio::spawn(Arc::clone(&hub).run(inbox, snapshots));
        hub
    }

    async fn run(
        self: Arc<Self>,
        mut inbox: mpsc::Receiver<Update>,
        snapshots: watch::Sender<Arc<HubState>>,
    ) {
        // The stream stays pinned across subscription edits. Dropping it on
        // shutdown cancels pending reads, writes and reconnect backoff together.
        let stream = self.run_sse_pump();
        tokio::pin!(stream);
        loop {
            tokio::select! {
                biased;
                _ = self.stop.notified() => break,
                Some(update) = inbox.recv() => {
                    snapshots.send_modify(|current| update(Arc::make_mut(current)));
                }
                () = &mut stream => break,
            }
        }
        snapshots.send_replace(Arc::new(HubState {
            pump: PumpLifecycle::ShutDown,
            ..HubState::default()
        }));
    }

    fn snapshot(&self) -> Arc<HubState> {
        self.state.borrow().clone()
    }

    async fn update<T: Send + 'static>(
        &self,
        change: impl FnOnce(&mut HubState) -> T + Send + 'static,
    ) -> Option<T> {
        let (reply, answer) = oneshot::channel();
        self.updates
            .send(Box::new(move |state| {
                if !reply.is_closed() {
                    let _ = reply.send(change(state));
                }
            }))
            .await
            .ok()?;
        answer.await.ok()
    }

    pub(crate) fn stop(&self) {
        if !self.updates.is_closed() {
            self.index.invalidate(Invalidation::Revoked);
            self.stop.notify_one();
        }
    }

    pub async fn register_stream(
        &self,
        id: Value,
        request: EventStreamRequest,
    ) -> Result<(), (i32, String)> {
        let (result, phase) = self
            .update(move |state| (state.register(id, request), state.pump))
            .await
            .ok_or_else(shutting_down)?;
        result?;
        if phase == PumpLifecycle::Connected {
            self.wake_pump.notify_one();
        }
        Ok(())
    }

    /// Acknowledge removal before the next message can reuse this request id.
    pub async fn cancel_stream(&self, id: &Value) {
        let key = id.to_string();
        self.update(move |state| state.streams.remove(&key)).await;
    }

    pub async fn subscribe_resource(&self, uri: ResourceUri) -> Result<(), (i32, String)> {
        self.update(move |state| state.subscribe(uri))
            .await
            .ok_or_else(shutting_down)?
    }

    pub async fn unsubscribe_resource(&self, uri: ResourceUri) {
        self.update(move |state| state.resources.remove(&uri)).await;
    }

    /// Wait until the single owner has dropped the stream and closed its inbox.
    pub async fn shutdown(&self) {
        self.stop.notify_one();
        self.updates.closed().await;
    }

    fn encode_notification(method: &str, params: Value) -> String {
        let notification = JsonRpcNotification::new(method, params);
        escape_invisible_json(serde_json::to_string(&notification).expect("JSON notification"))
    }

    async fn send_notification(&self, method: &str, params: Value) -> bool {
        self.out_tx
            .send(Self::encode_notification(method, params))
            .await
            .is_ok()
    }

    async fn mark_gap(&self) {
        self.update(|state| {
            state.pump = PumpLifecycle::Connecting;
            for sub in state.streams.values_mut() {
                sub.phase = StreamPhase::Gap;
            }
        })
        .await;
    }

    /// Emits `notifications/events/heartbeat` for every active stream.
    async fn send_heartbeats(&self, replay: &Replay) -> bool {
        let ids: Vec<Value> = {
            let guard = self.snapshot();
            guard
                .streams
                .values()
                .filter(|s| s.phase == StreamPhase::Active)
                .map(|s| s.id.clone())
                .collect()
        };
        for id in ids {
            let ok = self
                .send_notification(
                    "notifications/events/heartbeat",
                    json!({
                        "cursor": replay.head(),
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
    async fn notify_transient_disconnect(&self, message: &str, cause: Option<TransportCause>) -> bool {
        self.index.invalidate(Invalidation::Disconnected(cause));
        let ids: Vec<Value> = self
            .update(|guard| {
                guard.pump = PumpLifecycle::Connecting;
                let mut out = Vec::new();
                for sub in guard.streams.values_mut() {
                    if sub.phase == StreamPhase::Active {
                        out.push(sub.id.clone());
                        sub.phase = StreamPhase::Gap;
                    }
                }
                out
            })
            .await
            .unwrap_or_default();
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
        self.index.invalidate(Invalidation::Revoked);
        let ids: Vec<Value> = self
            .update(|guard| {
                guard.pump = PumpLifecycle::ShutDown;
                let ids = guard.streams.values().map(|s| s.id.clone()).collect();
                guard.streams.clear();
                guard.resources.clear();
                ids
            })
            .await
            .unwrap_or_default();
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

    async fn run_sse_pump(&self) {
        #[cfg(test)]
        if self.client.isolated() {
            // The simulation driver delivers each frame synchronously.
            return std::future::pending().await;
        }
        let mut backoff_ms = INITIAL_BACKOFF_MS;

        let query = EventStreamQuery {
            path_glob: Some("/**".to_owned()),
            schema: Some("*".to_owned()),
            delivery: Some("latest".to_owned()),
            capacity: Some(LIVE_SSE_CAPACITY),
            include_retained: Some(false),
        };

        'reconnect: loop {
            if self.index.revoked() {
                break;
            }

            let connect = self.client.watch_events(&query).await;

            let mut stream = match connect {
                Ok(stream) => stream,
                Err(err) => {
                    if let Some((msg, reason)) = fatal_auth_error(&err) {
                        self.terminate_all_streams(msg, reason).await;
                        break;
                    }
                    if !self
                        .notify_transient_disconnect(
                            "Lost connection to the Wrath hub; reconnecting.",
                            err.transport_cause(),
                        )
                        .await
                    {
                        break;
                    }
                    let wait = Duration::from_millis(backoff_ms);
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                    tokio::time::sleep(wait).await;
                    continue;
                }
            };

            // Publish only after the stream proves the handshake identity and epoch.
            let initial_frame =
                tokio::time::timeout(Duration::from_millis(500), stream.next_message()).await;

            match initial_frame {
                Ok(Some(Ok(SseMessage::Control(StreamControl::Connected {
                    principal,
                    grant_epoch,
                }))))
                    if principal == self.identity.principal
                        && grant_epoch == self.identity.grant_epoch => {}
                Ok(Some(Ok(SseMessage::Control(StreamControl::Revoked { reason })))) => {
                    self.terminate_all_streams(
                        "This assistant's access was revoked.",
                        Some(&reason),
                    )
                    .await;
                    break;
                }
                Ok(Some(Ok(_))) => {
                    self.terminate_all_streams(
                        "This stream does not match the assistant session.",
                        None,
                    )
                    .await;
                    break;
                }
                failure @ (Err(_) | Ok(Some(Err(_)) | None)) => {
                    let cause = match failure {
                        Err(_) => Some(TransportCause::Timeout),
                        Ok(Some(Err(err))) => err.transport_cause(),
                        _ => None,
                    };
                    if !self
                        .notify_transient_disconnect(
                            "Lost connection to the Wrath hub; reconnecting.",
                            cause,
                        )
                        .await
                    {
                        break;
                    }
                    let wait = Duration::from_millis(backoff_ms);
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                    tokio::time::sleep(wait).await;
                    continue;
                }
            }
            self.index.reseed();
            let mut fetch = Box::pin(self.index.fetch(&self.client));
            let mut pending = Pending::default();
            let mut early = VecDeque::<(Box<EventFrame>, Option<DeviceHealth>)>::new();
            let mut expiry = None;
            let mut feed = Feed::default();

            let mut heartbeat = tokio::time::interval(Duration::from_millis(self.heartbeat_ms));
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip the immediate first tick so heartbeats fire after `heartbeat_ms`.
            heartbeat.tick().await;

            loop {
                if self.index.revoked() {
                    break 'reconnect;
                }

                let seeded = self.snapshot().pump == PumpLifecycle::Connected;
                tokio::select! {
                    biased;
                    (ticket, result) = &mut fetch => {
                        fetch = Box::pin(self.index.fetch(&self.client));
                        match result {
                            Ok(inventory) => {
                                // Seed edge detectors before the pending overlay folds
                                // the early frames into the directory's final state.
                                if !seeded {
                                    feed.alerts = alerts::Alerts::default();
                                    feed.alerts.reconcile(&inventory);
                                }
                                let Some(devices) = self.index.publish(&ticket, inventory, &mut pending) else { continue };
                                expiry = devices.next_expiry();
                                if seeded {
                                    let previous = ticket.labels();
                                    for change in alerts::override_changes(&previous, &devices) {
                                        if !self.publish_event(&mut feed.replay, change).await {
                                            break 'reconnect;
                                        }
                                    }
                                    feed.alerts.reconcile(&devices);
                                } else {
                                    self.update(|state| state.pump = PumpLifecycle::Connected).await;
                                    backoff_ms = INITIAL_BACKOFF_MS;
                                    feed.seen_paths.extend(devices.devices.iter().map(|d| d.path.to_string()));
                                    if !self.flush_pending_active(&feed.replay).await {
                                        break 'reconnect;
                                    }
                                    while let Some((frame, health)) = early.pop_front() {
                                        if !self.dispatch_frame(&frame, health.as_ref(), &devices, &mut feed).await {
                                            break 'reconnect;
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                if let Some((message,reason)) = fatal_auth_error(&err) {
                                    self.terminate_all_streams(message,reason).await;
                                    break 'reconnect;
                                }
                                if !self.notify_transient_disconnect(
                                    "Cannot load the device directory. Reconnecting.",
                                    err.transport_cause(),
                                ).await {
                                    break 'reconnect;
                                }
                                let wait = Duration::from_millis(backoff_ms);
                                backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                                tokio::time::sleep(wait).await;
                                continue 'reconnect;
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
                        if !self.notify_policy(None, &self.index.labels()).await {
                            break 'reconnect;
                        }
                    }
                    () = self.wake_pump.notified(), if seeded => {
                        if !self.flush_pending_active(&feed.replay).await {
                            break 'reconnect;
                        }
                    }
                    _ = heartbeat.tick(), if seeded => {
                        if !self.flush_pending_active(&feed.replay).await {
                            break 'reconnect;
                        }
                        if !self.send_heartbeats(&feed.replay).await {
                            break 'reconnect;
                        }
                    }
                    maybe_msg = stream.next_message() => {
                        match maybe_msg {
                            Some(Ok(SseMessage::Event(frame))) => {
                                let health = self.observe(&frame.event, &mut pending);
                                if !seeded {
                                    if early.len() == LIVE_SSE_CAPACITY {
                                        early.pop_front();
                                        self.mark_gap().await;
                                    }
                                    early.push_back((frame, health));
                                    continue;
                                }
                                if !self.flush_pending_active(&feed.replay).await {
                                    break 'reconnect;
                                }
                                if !self.dispatch_frame(&frame, health.as_ref(), &self.index.labels(), &mut feed).await {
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
                                pending = Pending::default();
                                early.clear();
                                feed = Feed::default();
                                expiry = None;
                                self.mark_gap().await;
                                self.index.reseed();
                            }
                            Some(Ok(SseMessage::Control(StreamControl::DevicePolicyChanged { id }))) => {
                                self.index.dirty();
                                if !self.notify_policy(id, &self.index.labels()).await {
                                    break 'reconnect;
                                }
                            }
                            Some(Ok(SseMessage::Control(StreamControl::Connected { .. }))) => {
                                self.terminate_all_streams("The hub stream changed identity.", None).await;
                                break 'reconnect;
                            }
                            Some(Ok(SseMessage::Control(StreamControl::Heartbeat { .. }))) => {}
                            failure @ (Some(Err(_)) | None) => {
                                let cause = failure.and_then(Result::err).and_then(|err| err.transport_cause());
                                if !self.notify_transient_disconnect(
                                    "Lost connection to the Wrath hub; reconnecting.",
                                    cause,
                                ).await {
                                    break 'reconnect;
                                }
                                let wait = Duration::from_millis(backoff_ms);
                                backoff_ms = (backoff_ms.saturating_mul(2)).min(MAX_BACKOFF_MS);
                                tokio::time::sleep(wait).await;
                                continue 'reconnect;
                            }
                        }
                    }
                }
            }
        }
    }

    async fn notify_policy(&self, id: Option<Uuid>, devices: &Inventory) -> bool {
        let uris: Vec<_> = {
            let guard = self.snapshot();
            guard
                .resources
                .iter()
                .filter(|uri| match uri {
                    ResourceUri::DeviceId(target) => {
                        id.is_none_or(|id| id == *target) && devices.by_id(*target).is_some()
                    }
                    ResourceUri::Device(path) => devices
                        .get(path.as_str())
                        .is_some_and(|d| id.is_none_or(|id| d.id == id)),
                    ResourceUri::Rooms => id.is_none(),
                    ResourceUri::Room(room) => {
                        id.is_none_or(|id| devices.by_id(id).is_some_and(|d| in_room(d, room)))
                    }
                    ResourceUri::Directory
                    | ResourceUri::Devices
                    | ResourceUri::Status
                    | ResourceUri::Access => true,
                    _ => false,
                })
                .map(ResourceUri::as_uri)
                .collect()
        };
        for uri in uris {
            if !self
                .send_notification("notifications/resources/updated", json!({"uri":uri}))
                .await
            {
                return false;
            }
        }
        true
    }

    pub(crate) fn observe(&self, event: &Event, pending: &mut Pending) -> Option<DeviceHealth> {
        // Forward asks immediately, even during a slow
        // refresh. Buffer only until initial naming is ready.
        if event.schema == SchemaName::grant_ask() {
            if let Ok(ask) = serde_json::from_value::<GrantAskPayload>(event.payload.clone()) {
                let _ = self.index.asks.send(ask);
            }
        }
        if matches!(event.kind, EventKind::Fact) {
            if changes_directory(event) {
                self.index.dirty();
            } else if is_device_report(event) || event.schema.as_str() == "device.health@1" {
                return self.index.observe(event, pending);
            }
        }
        None
    }

    pub(crate) async fn dispatch_frame(
        &self,
        frame: &EventFrame,
        health: Option<&DeviceHealth>,
        devices: &Inventory,
        feed: &mut Feed,
    ) -> bool {
        let event = &frame.event;
        if !matches!(event.kind, EventKind::Fact) {
            if matches!(event.kind, EventKind::Response { .. })
                && event.path.as_str() == "/adapters/flow"
                && !matches!(
                    event.schema.family(),
                    "flow.list.response" | "scene.list.response"
                )
            {
                let uris = {
                    let guard = self.snapshot();
                    matching_resource_uris(&guard.resources, event, None, false, devices)
                };
                for uri in uris {
                    if !self
                        .send_notification("notifications/resources/updated", json!({"uri":uri}))
                        .await
                    {
                        return false;
                    }
                }
            }
            return true;
        }

        let path_str = event.path.as_str();
        if feed.seen_paths.len() >= MAX_DEVICES {
            feed.seen_paths.clear();
        }
        let is_new_path = feed.seen_paths.insert(path_str.to_owned());
        let schema_family = event.schema.family();

        // A replacement can reuse the path. Never route the new device's
        // reports or commands using the previous occupant's identity.
        let identity_changed = !is_non_device_path(path_str)
            && devices
                .get(path_str)
                .is_none_or(|d| d.id != event.thing_id.id);
        if self.index.revoked() {
            self.terminate_all_streams("This assistant's access was revoked.", None)
                .await;
            return false;
        }
        let matched_events = if schema_family == "device.health" {
            Vec::new()
        } else if identity_changed {
            // Never label a replacement using the previous occupant's name.
            classify_event(frame, &Inventory::default(), &mut feed.approvals)
        } else {
            classify_event(frame, devices, &mut feed.approvals)
        };
        for event in matched_events {
            if !self.publish_event(&mut feed.replay, event).await {
                return false;
            }
        }
        if let Some(alert) = feed.alerts.observe(frame, health, devices) {
            if !self.publish_event(&mut feed.replay, alert).await {
                return false;
            }
        }
        let resource_uris = {
            let guard = self.snapshot();
            matching_resource_uris(
                &guard.resources,
                event,
                health,
                is_new_path || identity_changed,
                devices,
            )
        };

        for uri in resource_uris {
            let ok = self
                .send_notification("notifications/resources/updated", json!({ "uri": uri }))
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
        ClientError::MissingToken => Some(("This assistant has no usable access token.", None)),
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

    #[tokio::test]
    async fn cancellation_allows_id_reuse_and_shutdown_is_terminal() {
        let mut client = WrathClient::new("http://simulation.invalid", None).unwrap();
        let _requests = client.isolate();
        let identity = serde_json::from_value(json!({
            "principal":"/principals/example", "grant_epoch":1, "grants":[]
        }))
        .unwrap();
        let (output, _inbox) = mpsc::channel(1);
        let hub = EventHub::new(client, output, 100, McpIndex::default(), Arc::new(identity));
        let request =
            || parse_event_stream_params(&Some(json!({"name":"device.changed"}))).unwrap();
        let id = json!(1);
        hub.register_stream(id.clone(), request()).await.unwrap();
        let original = hub.snapshot();
        assert!(hub.register_stream(id.clone(), request()).await.is_err());
        hub.cancel_stream(&id).await;
        hub.register_stream(id.clone(), request()).await.unwrap();
        assert!(!Arc::ptr_eq(
            &original.streams["1"].request,
            &hub.snapshot().streams["1"].request,
        ));
        hub.shutdown().await;
        assert_eq!(hub.snapshot().pump, PumpLifecycle::ShutDown);
        assert!(hub.snapshot().streams.is_empty());
        assert!(hub.register_stream(id, request()).await.is_err());
        assert!(hub.subscribe_resource(ResourceUri::Status).await.is_err());
        hub.shutdown().await;
    }

    #[test]
    fn event_list_exposes_all_nine_push_event_types() {
        let list = event_types_list();
        let events = list["events"].as_array().expect("events array");
        assert_eq!(events.len(), 9);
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
        assert_eq!(
            parse_event_stream_params(&None).unwrap_err().0,
            ERR_INVALID_PARAMS
        );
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
            ResourceUri::parse("wrath://devices").unwrap(),
            ResourceUri::Devices
        );
        assert_eq!(
            ResourceUri::parse("wrath://device/home/kitchen/lamp")
                .unwrap()
                .as_uri(),
            "wrath://device/home/kitchen/lamp"
        );
        assert!(ResourceUri::parse("wrath://nothing").is_err());
        assert!(ResourceUri::parse("wrath://device/").is_err());
        assert!(ResourceUri::parse("wrath://device//bad").is_err());
        assert!(ResourceUri::parse("http://example.com").is_err());
    }
}
