//! Capability-injecting interpreter for a pushed (stream) adapter.
//!
//! The host owns the transport: it connects, reconnects, frames and authenticates. The pure
//! [`StreamAdapter`](crate::pure::StreamAdapter) only turns one decoded frame into the next
//! state plus deltas, and turns a command into a frame. This interpreter supplies the bus
//! side of that contract: manifest, principal, subscriptions, Thing registry, diffing,
//! causality and correlated responses.
//!
//! A [`FrameTransport`] is the tiny seam between the interpreter and the host's connection.
//! Implementations may wrap a WebSocket, a serial port, an MQTT client or, as in tests and
//! embedded use, a pair of channels.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tokio::sync::{mpsc, watch, Mutex};

use crate::pure::{AlgebraError, StreamAdapter};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, DeliveryClass, EgressRule, Event,
    EventKind, GrantTarget, PrincipalId, RouteFilter, SchemaName, SchemaPattern, Subscription,
};

use super::bindings::StreamBindings;
use super::diff::{key_from_path, DiffEngine};
use super::error::RuntimeError;
use super::manifest::{
    adapter_ack_name, adapter_ack_schema, adapter_error_name, adapter_error_schema, build_manifest,
    owned_glob, ManifestSpec,
};
use super::poll::remaining_request_budget;

const FRAME_QUEUE: usize = 64;
const COMMAND_QUEUE: usize = 64;
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ERROR_MESSAGE_CHARS: usize = 512;

/// Host-owned bidirectional frame transport.
///
/// `recv` returns `None` when the peer is gone for good; a `Some(Err(..))` is a transport
/// failure that the interpreter reports and stops on. `send` is only called for commands.
#[async_trait]
pub trait FrameTransport: Send + Sync + 'static {
    /// One decoded frame.
    type Frame: Send + Sync + 'static;

    /// Awaits the next inbound frame.
    async fn recv(&self) -> Option<Result<Self::Frame, RuntimeError>>;

    /// Sends one outbound frame.
    async fn send(&self, frame: Self::Frame) -> Result<(), RuntimeError>;

    /// Hands the transport the adapter's connection report before the first `recv`, so a
    /// transport that rides out failures on its own (reconnecting, polling again) can say
    /// whether its device answers. The default ignores it.
    fn report_connection(&self, report: crate::health::ConnectionReport) {
        let _ = report;
    }
}

#[async_trait]
impl<T> FrameTransport for Arc<T>
where
    T: FrameTransport + ?Sized,
{
    type Frame = T::Frame;

    async fn recv(&self) -> Option<Result<Self::Frame, RuntimeError>> {
        (**self).recv().await
    }

    async fn send(&self, frame: Self::Frame) -> Result<(), RuntimeError> {
        (**self).send(frame).await
    }

    fn report_connection(&self, report: crate::health::ConnectionReport) {
        (**self).report_connection(report);
    }
}

/// A [`FrameTransport`] backed by two bounded [`tokio::sync::mpsc`] channels.
///
/// The interpreter receives from `inbound` and writes commands to `outbound`. Use
/// [`ChannelFrameTransport::pair`] / [`ChannelFrameTransport::channels`] to get the peer ends.
pub struct ChannelFrameTransport<F> {
    inbound: Mutex<mpsc::Receiver<F>>,
    outbound: mpsc::Sender<F>,
}

impl<F: Send + 'static> ChannelFrameTransport<F> {
    /// Builds a transport from an inbound receiver and an outbound sender.
    pub fn new(inbound: mpsc::Receiver<F>, outbound: mpsc::Sender<F>) -> Self {
        Self {
            inbound: Mutex::new(inbound),
            outbound,
        }
    }

    /// Builds a transport plus its two peer ends, with the given channel capacity.
    ///
    /// Returns `(transport, peer_to_interpreter, interpreter_to_peer)`.
    pub fn channels(capacity: usize) -> (Self, mpsc::Sender<F>, mpsc::Receiver<F>) {
        let capacity = capacity.max(1);
        let (inbound_tx, inbound_rx) = mpsc::channel(capacity);
        let (outbound_tx, outbound_rx) = mpsc::channel(capacity);
        (Self::new(inbound_rx, outbound_tx), inbound_tx, outbound_rx)
    }

    /// Convenience wrapper around [`Self::channels`] with the default capacity.
    pub fn pair() -> (Self, mpsc::Sender<F>, mpsc::Receiver<F>) {
        Self::channels(FRAME_QUEUE)
    }
}

#[async_trait]
impl<F: Send + Sync + 'static> FrameTransport for ChannelFrameTransport<F> {
    type Frame = F;

    async fn recv(&self) -> Option<Result<Self::Frame, RuntimeError>> {
        self.inbound.lock().await.recv().await.map(Ok)
    }

    async fn send(&self, frame: Self::Frame) -> Result<(), RuntimeError> {
        self.outbound
            .send(frame)
            .await
            .map_err(|_| RuntimeError::transport("frame transport closed before send"))
    }
}

/// Runs a [`StreamAdapter`] as a standard [`totem_core::Adapter`].
pub struct StreamInterpreter<A: StreamAdapter, T: FrameTransport<Frame = A::Frame>> {
    adapter: A,
    bindings: StreamBindings,
    manifest: AdapterManifest,
    transport: T,
    principal: PrincipalId,
    error_schema: SchemaName,
    ready_tx: watch::Sender<bool>,
}

impl<A, T> StreamInterpreter<A, T>
where
    A: StreamAdapter,
    T: FrameTransport<Frame = A::Frame>,
{
    /// Assembles and validates the manifest; no frame is read until [`Adapter::run`].
    pub fn new(adapter: A, bindings: StreamBindings, transport: T) -> Result<Self, RuntimeError> {
        let manifest = build_manifest(ManifestSpec {
            name: &bindings.name,
            version: &bindings.version,
            owned_prefix: &bindings.owned_prefix,
            schemas: &bindings.schemas,
            command_schema: bindings.command_schema.as_ref(),
            auth: None,
            additional_auth: &[],
            clock_glob: None,
            input_route: None,
            egress: EgressRule::None,
        })?;
        let principal = manifest.principal.clone();
        let (ready_tx, _) = watch::channel(false);

        Ok(Self {
            adapter,
            bindings,
            manifest,
            transport,
            principal,
            error_schema: adapter_error_name(),
            ready_tx,
        })
    }

    /// Returns the manifest the host will install in the supervisor.
    pub fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    /// Waits until schemas, initial things and the command route are in place.
    pub async fn wait_ready(&self) -> Result<(), RuntimeError> {
        let mut rx = self.ready_tx.subscribe();
        if *rx.borrow() {
            return Ok(());
        }
        let waited = tokio::time::timeout(READY_TIMEOUT, rx.wait_for(|ready| *ready))
            .await
            .map_err(|_| {
                RuntimeError::transport(format!(
                    "adapter '{}' did not become ready within {READY_TIMEOUT:?}",
                    self.bindings.name
                ))
            })?;
        waited.map_err(|_| {
            RuntimeError::transport(format!(
                "adapter '{}' stopped before becoming ready",
                self.bindings.name
            ))
        })?;
        Ok(())
    }

    async fn drive(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), RuntimeError> {
        self.register_schemas(&ctx)?;
        self.transport
            .report_connection(crate::health::connection_report_for(&ctx));

        let accepted = self.bindings.command_schema.iter().cloned().collect();
        let allowed_emitted = self.bindings.schemas.iter().map(|s| s.name.clone());
        let mut diff = DiffEngine::new(
            self.bindings.owned_prefix.clone(),
            allowed_emitted,
            accepted,
            None,
        );
        diff.mount_initial(&ctx, &self.bindings.initial_things)?;

        let owned_glob = owned_glob(&self.bindings.owned_prefix)?;

        let command_sub = self.bindings.command_schema.as_ref().map(|schema| {
            ctx.subscribe(
                RouteFilter::new(
                    GrantTarget::PathGlob(owned_glob),
                    SchemaPattern::Exact(schema.clone()),
                )
                .with_retained(false),
                DeliveryClass::Latest {
                    capacity: COMMAND_QUEUE,
                },
            )
        });

        self.ready_tx.send_replace(true);
        if *shutdown.borrow() {
            return Ok(());
        }

        let mut state = A::State::default();

        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                delivery = recv_optional(command_sub.as_ref()) => {
                    let Some(delivery) = delivery else {
                        break;
                    };
                    if matches!(delivery.event.kind, EventKind::Request { .. }) {
                        self.handle_command(
                            &ctx,
                            &delivery.event,
                            &mut state,
                            &mut diff,
                            &mut shutdown,
                        )
                        .await;
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
                frame = self.transport.recv() => {
                    match frame {
                        None => break,
                        Some(Err(err)) => return Err(err),
                        Some(Ok(frame)) => {
                            match self.adapter.decode_frame(&state, frame) {
                                Ok((next, deltas)) => {
                                    let report = diff.apply(
                                        &ctx,
                                        &deltas,
                                        &self.principal,
                                        self.bindings.origin,
                                        None,
                                        None,
                                    );
                                    for err in &report.errors {
                                        tracing::warn!(
                                            adapter = %self.bindings.name,
                                            error = %err,
                                            "stream delta apply failed; continuing"
                                        );
                                    }
                                    if report.errors.is_empty() {
                                        state = next;
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        adapter = %self.bindings.name,
                                        error = %err,
                                        "stream frame rejected"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }

    fn register_schemas(&self, ctx: &AdapterContext) -> Result<(), RuntimeError> {
        for schema in &self.bindings.schemas {
            match ctx.register_schema(schema.clone()) {
                Ok(()) => {}
                Err(CoreError::Denied(message))
                    if schema.safety == totem_core::SafetyClass::Critical =>
                {
                    tracing::warn!(
                        adapter = %self.bindings.name,
                        schema = %schema.name,
                        reason = %message,
                        "critical schema registration deferred; host must have registered it"
                    );
                }
                Err(err) => return Err(err.into()),
            }
        }
        // Never auto-register an undeclared command_schema as SafetyClass::Standard.
        for builtin in [adapter_ack_schema(), adapter_error_schema()] {
            match ctx.register_schema(builtin) {
                Ok(()) | Err(CoreError::SchemaConflict(_)) => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }

    async fn handle_command(
        &self,
        ctx: &AdapterContext,
        request: &Event,
        state: &mut A::State,
        diff: &mut DiffEngine,
        shutdown: &mut watch::Receiver<bool>,
    ) {
        if request.causality.hop_count == 0 {
            tracing::warn!(
                adapter = %self.bindings.name,
                path = %request.path,
                "dropping hop-exhausted stream request before side effects"
            );
            return;
        }
        let Some(remaining) = remaining_request_budget(request) else {
            tracing::warn!(
                adapter = %self.bindings.name,
                path = %request.path,
                "dropping expired stream request before side effects"
            );
            return;
        };

        let key = match key_from_path(&self.bindings.owned_prefix, &request.path) {
            Ok(key) => key,
            Err(_) => {
                self.respond_error(ctx, request, "invalid_key", "invalid target path");
                return;
            }
        };
        if !diff.is_active(&key) {
            self.respond_error(
                ctx,
                request,
                "unknown_thing",
                "target thing is not mounted or has been removed",
            );
            return;
        }

        let command: A::Command = match serde_json::from_value(request.payload.clone()) {
            Ok(command) => command,
            Err(err) => {
                self.respond_error(ctx, request, "invalid_command", &err.to_string());
                return;
            }
        };

        let frame = match self.adapter.encode_command(state, &key, command) {
            Ok(frame) => frame,
            Err(err) => {
                self.respond_error(ctx, request, algebra_code(&err), &err.to_string());
                return;
            }
        };

        let send_outcome = tokio::select! {
            res = tokio::time::timeout(remaining, self.transport.send(frame)) => res,
            _ = shutdown.changed() => return,
        };
        match send_outcome {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::warn!(
                    adapter = %self.bindings.name,
                    error = %err,
                    "stream transport send failed"
                );
                self.respond_error(
                    ctx,
                    request,
                    "transport_error",
                    "stream transport failed to queue command frame",
                );
                return;
            }
            Err(_) => {
                self.respond_error(
                    ctx,
                    request,
                    "transport_timeout",
                    "stream transport timed out before sending command frame",
                );
                return;
            }
        }

        // H4: Use the non-retained `adapter.ack@1` schema for transport-queued acks so a
        // retained state schema is never poisoned by `{"ok": true}`.
        // C1: Stamp `self.bindings.origin` so external taint is never laundered.
        let response = Event::response_to(
            request,
            adapter_ack_name(),
            json!({ "ok": true }),
            self.principal.clone(),
            self.bindings.origin,
        );
        if let Err(err) = ctx.emit(response) {
            tracing::warn!(
                adapter = %self.bindings.name,
                error = %err,
                "failed emitting stream command ack; continuing"
            );
        }
    }

    fn respond_error(&self, ctx: &AdapterContext, request: &Event, code: &str, message: &str) {
        let payload = json!({
            "ok": false,
            "code": code,
            "message": safe_message(message),
        });
        let event = Event::response_to(
            request,
            self.error_schema.clone(),
            payload,
            self.principal.clone(),
            self.bindings.origin,
        );
        if let Err(err) = ctx.emit(event) {
            tracing::warn!(
                adapter = %self.bindings.name,
                error = %err,
                "failed emitting stream error response; continuing"
            );
        }
    }
}

#[async_trait]
impl<A, T> Adapter for StreamInterpreter<A, T>
where
    A: StreamAdapter,
    T: FrameTransport<Frame = A::Frame>,
{
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        self.drive(ctx, shutdown)
            .await
            .map_err(RuntimeError::into_core)
    }
}

async fn recv_optional(sub: Option<&Subscription>) -> Option<totem_core::Delivery> {
    match sub {
        Some(sub) => sub.recv().await,
        None => std::future::pending().await,
    }
}

fn algebra_code(err: &AlgebraError) -> &'static str {
    match err {
        AlgebraError::UnsupportedCommand { .. } => "unsupported_command",
        AlgebraError::UnknownThing { .. } => "unknown_thing",
        AlgebraError::UnexpectedStatus { .. } => "unexpected_status",
        AlgebraError::Decode { .. } => "decode_failed",
        AlgebraError::Encode { .. } => "encode_failed",
        AlgebraError::InvalidKey { .. }
        | AlgebraError::InvalidSchemaTag { .. }
        | AlgebraError::InvalidHttpSpec { .. } => "invalid_command",
    }
}

fn safe_message(message: &str) -> String {
    let mut out: String = message
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_ERROR_MESSAGE_CHARS)
        .collect();
    if message.chars().count() > MAX_ERROR_MESSAGE_CHARS {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use crate::pure::{AlgebraError, SchemaTag, StreamAdapter, ThingDelta, ThingKey};
    use crate::testing::TestHarness;
    use serde::Deserialize;
    use serde_json::json;
    use totem_core::{EventKind, Schema, SchemaName};

    use super::*;

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    struct StreamState {
        last_seq: u64,
    }

    #[derive(Debug, Deserialize)]
    struct Frame {
        seq: u64,
        id: String,
        open: bool,
    }

    #[derive(Debug, Deserialize)]
    struct Command {
        open: bool,
    }

    struct TestStream;

    impl StreamAdapter for TestStream {
        type State = StreamState;
        type Frame = String;
        type Command = Command;

        fn decode_frame(
            &self,
            state: &Self::State,
            frame: Self::Frame,
        ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
            let frame: Frame =
                serde_json::from_str(&frame).map_err(|err| AlgebraError::Decode {
                    message: err.to_string(),
                })?;
            if frame.seq <= state.last_seq {
                return Ok((state.clone(), Vec::new()));
            }
            let next = StreamState {
                last_seq: frame.seq,
            };
            Ok((
                next,
                vec![ThingDelta::Emit {
                    key: ThingKey::new(frame.id).expect("key"),
                    schema: SchemaTag::new("door.state@1").expect("tag"),
                    payload: json!({ "open": frame.open }),
                }],
            ))
        }

        fn encode_command(
            &self,
            _state: &Self::State,
            key: &ThingKey,
            cmd: Self::Command,
        ) -> Result<Self::Frame, AlgebraError> {
            Ok(json!({ "target": key.as_str(), "open": cmd.open }).to_string())
        }
    }

    fn schema() -> Schema {
        Schema::new(
            SchemaName::parse("door.state@1").expect("schema"),
            json!({ "type": "object" }),
        )
    }

    #[tokio::test]
    async fn stream_frames_become_facts_and_commands_become_frames() {
        let harness = TestHarness::new();
        let door_schema = schema();
        let bindings = StreamBindings::new("stream-test", "/stream")
            .expect("bindings")
            .with_schema(door_schema.clone())
            .with_command_schema(door_schema.name.clone())
            .with_initial_thing(
                ThingKey::new("bay-1").expect("key"),
                vec![SchemaTag::new("door.state@1").expect("tag")],
            );

        let (transport, inbound, mut outbound) = ChannelFrameTransport::pair();
        let interpreter =
            Arc::new(StreamInterpreter::new(TestStream, bindings, transport).expect("interpreter"));
        harness
            .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        interpreter.wait_ready().await.expect("ready");

        inbound
            .send(json!({ "seq": 1, "id": "bay-1", "open": true }).to_string())
            .await
            .expect("send frame");

        let fact = harness
            .next_fact_matching(
                "/stream/bay-1",
                door_schema.name.clone(),
                Duration::from_secs(5),
            )
            .await
            .expect("fact");
        assert_eq!(fact.payload["open"], true);

        let response = harness
            .request(
                "/stream/bay-1",
                door_schema.name.clone(),
                json!({ "open": false }),
            )
            .await
            .expect("command response");
        assert!(matches!(response.kind, EventKind::Response { .. }));
        assert_eq!(response.schema, adapter_ack_name());
        assert!(
            response.provenance.tainted_by_external,
            "external stream ack responses must preserve external taint"
        );
        assert_eq!(response.payload["ok"], true);

        let frame = tokio::time::timeout(Duration::from_secs(2), outbound.recv())
            .await
            .expect("command frame")
            .expect("frame");
        let frame: serde_json::Value = serde_json::from_str(&frame).expect("json");
        assert_eq!(frame["target"], "bay-1");
        assert_eq!(frame["open"], false);
    }

    #[tokio::test]
    async fn invalid_stream_command_is_a_correlated_error() {
        let harness = TestHarness::new();
        let door_schema = schema();
        let bindings = StreamBindings::new("stream-test", "/stream")
            .expect("bindings")
            .with_schema(door_schema.clone())
            .with_command_schema(door_schema.name.clone())
            .with_initial_thing(
                ThingKey::new("bay-1").expect("key"),
                vec![SchemaTag::new("door.state@1").expect("tag")],
            );
        let (transport, _inbound, _outbound) = ChannelFrameTransport::pair();
        let interpreter =
            Arc::new(StreamInterpreter::new(TestStream, bindings, transport).expect("interpreter"));
        harness
            .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        interpreter.wait_ready().await.expect("ready");

        let response = harness
            .request(
                "/stream/bay-1",
                door_schema.name.clone(),
                json!({ "wrong": 1 }),
            )
            .await
            .expect("error response");
        assert_eq!(response.schema, adapter_error_name());
        assert_eq!(response.payload["code"], "invalid_command");
    }
}
