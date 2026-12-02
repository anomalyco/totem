//! Clean-room MCP JSON-RPC 2.0 server over stdio backed by `totem-server`.
//!
//! Security properties:
//! - Connects strictly as an authenticated `Agent` principal (server stamps `Origin::LlmDerived`
//!   and fixes `SubscriberClass::Agent`).
//! - Tool descriptions in `tools/list` are 100% static (no live path/schema interpolation,
//!   preventing prompt injection into tool metadata).
//! - Pending `Ask` approvals are matched strictly by `(known_principal, path, schema, payload_hash)`
//!   and expose ONLY `approval_id` and a human-readable summary (never `correlation_id`,
//!   `payload_hash`, or copy-paste approval commands).
//! - Sticky session taint: once any returned event/response carries `tainted_by_external`,
//!   the server latches `sticky_tainted_event_id` and forces it as `caused_by` on all
//!   subsequent emits and requests so the model can never opt out of taint. The latched id
//!   is always the tainted event/outcome id, never a caller-supplied `caused_by`.
//! - The `grant.ask@1` watcher mutex is never held across network awaits, so one slow
//!   stream connect cannot stall unrelated tool calls.
//! - Concurrent JSON-RPC handling with bounded stdin line length and safe invalid-UTF-8 handling.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc, oneshot, Mutex, Semaphore};
use tokio::task::JoinSet;
use totem_client::{clamp_deadline_ms, ClientError, SseMessage, TotemClient};
use totem_core::compute_request_payload_hash;
use totem_protocol::{
    EmitEventRequest, Event, EventId, EventKind, EventStreamQuery, GrantAskPayload, Path,
    PrincipalId, RejectionReason, SchemaName, StreamControl, SubmitRequestBody,
};
use uuid::Uuid;

use crate::jsonrpc::{
    JsonRpcRequest, JsonRpcResponse, ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND, ERR_PARSE, JSONRPC_VERSION,
};

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26"];
/// Maximum permitted JSON-RPC line length over stdio (1 MiB).
pub const MAX_JSONRPC_LINE_BYTES: usize = 1024 * 1024;
/// Maximum number of concurrent in-flight JSON-RPC handler tasks.
const MAX_CONCURRENT_REQUESTS: usize = 64;
/// Maximum number of claimed `approval_id` entries retained for Ask deduplication.
const MAX_CLAIMED_ASK_IDS: usize = 1024;
/// How long `totem_send_request` waits for the SSE `connected` frame naming our principal
/// before falling back to `GET /v1/grants`.
const ASK_WATCHER_PRINCIPAL_TIMEOUT: Duration = Duration::from_millis(500);

struct AskWatcherState {
    active: bool,
    principal: Option<PrincipalId>,
}

#[derive(Default)]
struct ClaimedAsks {
    order: VecDeque<Uuid>,
    set: HashSet<Uuid>,
}

impl ClaimedAsks {
    fn try_claim(&mut self, id: Uuid) -> bool {
        if !self.set.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > MAX_CLAIMED_ASK_IDS {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        true
    }
}

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut too_long = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if too_long {
                return Ok(BoundedLine::TooLong);
            }
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            return Ok(BoundedLine::Line(buf));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if !too_long {
                if buf.len().saturating_add(nl_pos) > max_bytes {
                    too_long = true;
                } else {
                    buf.extend_from_slice(&available[..nl_pos]);
                }
            }
            reader.consume(nl_pos + 1);
            if too_long {
                return Ok(BoundedLine::TooLong);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(BoundedLine::Line(buf));
        }

        let len = available.len();
        if !too_long {
            if buf.len().saturating_add(len) > max_bytes {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }
}

/// Model Context Protocol server connecting as an authenticated `Agent` principal
/// to `totem-server` via `totem-protocol`.
pub struct McpServer {
    client: TotemClient,
    ask_tx: broadcast::Sender<GrantAskPayload>,
    ask_watcher: Arc<Mutex<AskWatcherState>>,
    claimed_asks: Arc<Mutex<ClaimedAsks>>,
    /// Sticky session taint: once latched by any `tainted_by_external` event/response,
    /// forced as `caused_by` on every subsequent emit and request in this session.
    sticky_tainted_event_id: Arc<Mutex<Option<EventId>>>,
}

impl McpServer {
    /// Creates a new MCP server targeting `base_url` with the given Agent capability token.
    ///
    /// # Panics
    ///
    /// Panics if `base_url` is not a valid `http`/`https` URL or the token contains
    /// control characters. Use [`McpServer::try_new`] to handle those cases instead.
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self::try_new(base_url, token)
            .expect("invalid Totem server base URL or Agent capability token")
    }

    /// Creates a new MCP server, validating the base URL and Agent capability token.
    ///
    /// An empty or whitespace-only token is rejected eagerly: starting without a
    /// credential would otherwise surface as a confusing per-tool error to the model.
    pub fn try_new(
        base_url: impl Into<String>,
        token: impl Into<String>,
    ) -> Result<Self, ClientError> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err(ClientError::MissingToken);
        }
        let (ask_tx, _) = broadcast::channel(64);
        Ok(Self {
            client: TotemClient::new(base_url.into(), Some(token))?,
            ask_tx,
            ask_watcher: Arc::new(Mutex::new(AskWatcherState {
                active: false,
                principal: None,
            })),
            claimed_asks: Arc::new(Mutex::new(ClaimedAsks::default())),
            sticky_tainted_event_id: Arc::new(Mutex::new(None)),
        })
    }

    /// Runs the concurrent JSON-RPC 2.0 newline-delimited message loop over `reader` and `writer`.
    pub async fn serve<R, W>(
        self: Arc<Self>,
        mut reader: R,
        mut writer: W,
    ) -> std::io::Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (out_tx, mut out_rx) = mpsc::channel::<String>(128);
        let writer_task = tokio::spawn(async move {
            while let Some(encoded) = out_rx.recv().await {
                if writer.write_all(encoded.as_bytes()).await.is_err() {
                    break;
                }
                if writer.write_all(b"\n").await.is_err() {
                    break;
                }
                if writer.flush().await.is_err() {
                    break;
                }
            }
            Ok::<(), std::io::Error>(())
        });

        let concurrency = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
        let mut tasks = JoinSet::new();

        loop {
            match read_bounded_line(&mut reader, MAX_JSONRPC_LINE_BYTES).await? {
                BoundedLine::Eof => break,
                BoundedLine::TooLong => {
                    let err_resp = JsonRpcResponse::err(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        format!(
                            "JSON-RPC message exceeds maximum line size of {MAX_JSONRPC_LINE_BYTES} bytes"
                        ),
                        None,
                    );
                    if let Ok(encoded) = serde_json::to_string(&err_resp) {
                        let _ = out_tx.send(encoded).await;
                    }
                }
                BoundedLine::Line(raw_bytes) => {
                    let raw_text = match String::from_utf8(raw_bytes) {
                        Ok(s) => s,
                        Err(err) => {
                            let err_resp = JsonRpcResponse::err(
                                Value::Null,
                                ERR_PARSE,
                                format!("invalid UTF-8 in JSON-RPC message: {err}"),
                                None,
                            );
                            if let Ok(encoded) = serde_json::to_string(&err_resp) {
                                let _ = out_tx.send(encoded).await;
                            }
                            continue;
                        }
                    };

                    let trimmed = raw_text.trim().to_string();
                    if trimmed.is_empty() {
                        continue;
                    }

                    // Reap completed tasks without blocking the reader loop.
                    while tasks.try_join_next().is_some() {}

                    let Ok(permit) = Arc::clone(&concurrency).acquire_owned().await else {
                        break;
                    };
                    let server = Arc::clone(&self);
                    let tx = out_tx.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Some(response) = server.handle_raw_message(&trimmed).await {
                            if let Ok(encoded) = serde_json::to_string(&response) {
                                let _ = tx.send(encoded).await;
                            }
                        }
                    });
                }
            }
        }

        // Wait for all in-flight JSON-RPC requests to finish before closing stdout.
        while tasks.join_next().await.is_some() {}
        drop(out_tx);
        let _ = writer_task.await;
        Ok(())
    }

    /// Handles a single JSON-RPC 2.0 payload string.
    ///
    /// Returns `None` for notifications (requests without an `id`).
    pub async fn handle_raw_message(&self, raw: &str) -> Option<JsonRpcResponse> {
        let req: JsonRpcRequest = match serde_json::from_str(raw) {
            Ok(req) => req,
            Err(err) => {
                return Some(JsonRpcResponse::err(
                    Value::Null,
                    ERR_PARSE,
                    format!("invalid JSON-RPC payload: {err}"),
                    None,
                ));
            }
        };

        if req.jsonrpc != JSONRPC_VERSION {
            let id = req.id.unwrap_or(Value::Null);
            return Some(JsonRpcResponse::err(
                id,
                ERR_INVALID_REQUEST,
                format!("unsupported jsonrpc version '{}'", req.jsonrpc),
                None,
            ));
        }

        // JSON-RPC notifications omit `id` and MUST NOT produce a response.
        let id = req.id?;

        let response = match req.method.as_str() {
            "initialize" => self.handle_initialize(id, req.params),
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => self.handle_tools_list(id),
            "tools/call" => self.handle_tools_call(id, req.params).await,
            "resources/list" => self.handle_resources_list(id),
            "resources/read" => self.handle_resources_read(id, req.params).await,
            other => JsonRpcResponse::err(
                id,
                ERR_METHOD_NOT_FOUND,
                format!("method not found: '{other}'"),
                None,
            ),
        };
        Some(response)
    }

    /// Latches sticky session taint if `event` is marked `tainted_by_external`.
    ///
    /// The latched id is ALWAYS `event.id` — never a caller-supplied `caused_by`, which a
    /// model could otherwise pass as a clean event to defeat the latch.
    async fn latch_taint_if_external(&self, event: &Event) {
        if event.provenance.tainted_by_external {
            let mut guard = self.sticky_tainted_event_id.lock().await;
            if guard.is_none() {
                // Pin to the first tainted event ID so hop_count stays healthy while
                // keeping `tainted_by_external = true` sticky for the entire session.
                *guard = Some(event.id);
            }
        }
    }

    /// Resolves the effective `caused_by` for any outgoing emit or request.
    ///
    /// Once sticky session taint is latched, it ALWAYS overrides any caller-supplied
    /// (or omitted) `caused_by` so the model can never opt out of taint.
    async fn effective_caused_by(&self, caller_caused_by: Option<Uuid>) -> Option<EventId> {
        let sticky = *self.sticky_tainted_event_id.lock().await;
        if let Some(tainted_id) = sticky {
            Some(tainted_id)
        } else {
            caller_caused_by.map(EventId)
        }
    }

    fn handle_initialize(&self, id: Value, params: Option<Value>) -> JsonRpcResponse {
        let requested_version = params
            .as_ref()
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str);

        let protocol_version = requested_version
            .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
            .unwrap_or(DEFAULT_PROTOCOL_VERSION);

        JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": protocol_version,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false }
                },
                "serverInfo": {
                    "name": "totem-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": "Totem MCP server operating as an authenticated Agent principal. All emitted events and submitted requests are stamped with LlmDerived provenance by the bus and strictly enforced by Totem core Grants."
            }),
        )
    }

    /// Returns static MCP tool definitions.
    ///
    /// Tool descriptions are intentionally 100% static so untrusted Thing paths or Schema
    /// descriptions can never inject instructions into the model's tool metadata. Live
    /// discovery is exposed strictly through tool call results and MCP resources.
    fn handle_tools_list(&self, id: Value) -> JsonRpcResponse {
        let tools = vec![
            json!({
                "name": "totem_list_paths",
                "description": "List registered Thing paths visible to this Agent principal's active Grants.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "totem_list_schemas",
                "description": "List versioned payload Schemas visible to this Agent principal's active Grants.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "totem_get_grants",
                "description": "List this Agent principal's active Grants and current grant epoch.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "totem_emit_event",
                "description": "Emit an immutable Fact Event onto the Totem EventBus as this Agent principal (enforced by core Grants and sticky taint tracking).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Absolute Totem Path"
                        },
                        "schema": {
                            "type": "string",
                            "description": "Versioned Schema name in name@major format"
                        },
                        "payload": {
                            "description": "JSON payload conforming to the target Schema"
                        },
                        "caused_by": {
                            "type": "string",
                            "description": "Optional causal parent EventId UUID"
                        },
                        "idempotency_key": {
                            "type": "string",
                            "description": "Optional deduplication key for reliable Routes"
                        }
                    },
                    "required": ["path", "schema", "payload"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "totem_send_request",
                "description": "Submit a correlated Request Event to an owning Adapter. If a Grant requires Ask approval, returns a pending_approval status with the approval_id and human summary while keeping the request suspended for out-of-band human approval.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Absolute Totem Path"
                        },
                        "schema": {
                            "type": "string",
                            "description": "Versioned request Schema name in name@major format"
                        },
                        "payload": {
                            "description": "JSON request payload"
                        },
                        "deadline_ms": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 600000,
                            "default": 5000,
                            "description": "Request deadline in milliseconds (clamped to 1..=600000)"
                        },
                        "timeout_ms": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 600000,
                            "description": "Alias for deadline_ms"
                        },
                        "caused_by": {
                            "type": "string",
                            "description": "Optional causal parent EventId UUID"
                        }
                    },
                    "required": ["path", "schema", "payload"],
                    "additionalProperties": false
                }
            }),
        ];

        JsonRpcResponse::ok(id, json!({ "tools": tools }))
    }

    async fn handle_tools_call(&self, id: Value, params: Option<Value>) -> JsonRpcResponse {
        let Some(params) = params else {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                "tools/call requires params object with 'name'",
                None,
            );
        };
        let call: ToolCallParams = match serde_json::from_value(params) {
            Ok(c) => c,
            Err(err) => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("invalid tools/call params: {err}"),
                    None,
                );
            }
        };

        let args = call.arguments.unwrap_or_else(|| json!({}));

        match call.name.as_str() {
            "totem_list_paths" => match self.client.list_paths().await {
                Ok(resp) => JsonRpcResponse::ok(id, tool_ok(&resp)),
                Err(err) => JsonRpcResponse::ok(id, tool_client_err(&err)),
            },
            "totem_list_schemas" => match self.client.list_schemas().await {
                Ok(resp) => JsonRpcResponse::ok(id, tool_ok(&resp)),
                Err(err) => JsonRpcResponse::ok(id, tool_client_err(&err)),
            },
            "totem_get_grants" => match self.client.list_grants().await {
                Ok(resp) => JsonRpcResponse::ok(id, tool_ok(&resp)),
                Err(err) => JsonRpcResponse::ok(id, tool_client_err(&err)),
            },
            "totem_emit_event" => self.exec_emit_event(id, args).await,
            "totem_send_request" => self.exec_send_request(id, args).await,
            unknown => JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                format!("unknown tool '{unknown}'"),
                None,
            ),
        }
    }

    async fn exec_emit_event(&self, id: Value, args: Value) -> JsonRpcResponse {
        let parsed: EmitToolArgs = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(err) => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("invalid arguments for totem_emit_event: {err}"),
                    None,
                );
            }
        };

        let path = match Path::new(&parsed.path) {
            Ok(p) => p,
            Err(err) => {
                return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, err.to_string(), None);
            }
        };
        let schema = match SchemaName::parse(&parsed.schema) {
            Ok(s) => s,
            Err(err) => {
                return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, err.to_string(), None);
            }
        };

        let caused_by = self.effective_caused_by(parsed.caused_by).await;

        let body = EmitEventRequest {
            path,
            schema,
            payload: parsed.payload,
            caused_by,
            idempotency_key: parsed.idempotency_key,
        };

        match self.client.emit_event(&body).await {
            Ok(resp) => JsonRpcResponse::ok(
                id,
                tool_ok(&json!({
                    "status": "accepted",
                    "event_id": resp.event_id,
                })),
            ),
            Err(err) => JsonRpcResponse::ok(id, tool_client_err(&err)),
        }
    }

    async fn exec_send_request(&self, id: Value, args: Value) -> JsonRpcResponse {
        let parsed: RequestToolArgs = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(err) => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("invalid arguments for totem_send_request: {err}"),
                    None,
                );
            }
        };

        let path = match Path::new(&parsed.path) {
            Ok(p) => p,
            Err(err) => {
                return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, err.to_string(), None);
            }
        };
        let schema = match SchemaName::parse(&parsed.schema) {
            Ok(s) => s,
            Err(err) => {
                return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, err.to_string(), None);
            }
        };
        let deadline_ms = clamp_deadline_ms(parsed.deadline_ms.or(parsed.timeout_ms).unwrap_or(5_000));
        let caused_by = self.effective_caused_by(parsed.caused_by).await;

        // Ensure the SSE watcher for `grant.ask@1` is connected and resolve our
        // exact authenticated principal before submitting the request.
        let my_principal = self.ensure_ask_watcher().await;
        let mut ask_rx = self.ask_tx.subscribe();

        let request_payload = parsed.payload;
        let body = SubmitRequestBody {
            path: path.clone(),
            schema: schema.clone(),
            payload: request_payload.clone(),
            deadline_ms,
            caused_by,
        };

        // Spawn POST /v1/requests in a background task so that if a Grant suspends
        // the request on `Ask`, returning `pending_approval` keeps the HTTP request
        // open on `totem-server` until an authorized human approves or denies it.
        let client = self.client.clone();
        let sticky_taint = Arc::clone(&self.sticky_tainted_event_id);
        let (done_tx, mut done_rx) = oneshot::channel();
        tokio::spawn(async move {
            let result = client.send_request(&body).await;
            if let Ok(ref reply) = result {
                if reply.outcome.provenance.tainted_by_external {
                    let mut guard = sticky_taint.lock().await;
                    if guard.is_none() {
                        // Latch the tainted outcome itself; a caller-supplied `caused_by`
                        // must never be able to stand in for it.
                        *guard = Some(reply.outcome.id);
                    }
                }
            }
            let _ = done_tx.send(result);
        });

        loop {
            tokio::select! {
                res = &mut done_rx => {
                    return match res {
                        Ok(Ok(reply)) => {
                            self.latch_taint_if_external(&reply.outcome).await;
                            match &reply.outcome.kind {
                                EventKind::Response { .. } => JsonRpcResponse::ok(
                                    id,
                                    tool_ok(&json!({
                                        "status": "ok",
                                        "correlation_id": reply.correlation_id,
                                        "outcome": reply.outcome,
                                    })),
                                ),
                                EventKind::Rejection { reason, .. } => {
                                    let status_label = match reason {
                                        RejectionReason::Denied { .. } => "denied",
                                        RejectionReason::NoRoute => "no_route",
                                        RejectionReason::Timeout => "timeout",
                                        RejectionReason::LoopDetected { .. } => "loop_detected",
                                        RejectionReason::RateLimited { .. } => "rate_limited",
                                    };
                                    JsonRpcResponse::ok(
                                        id,
                                        tool_error(&json!({
                                            "status": status_label,
                                            "correlation_id": reply.correlation_id,
                                            "reason": reason,
                                            "outcome": reply.outcome,
                                        })),
                                    )
                                }
                                _ => JsonRpcResponse::ok(id, tool_ok(&reply)),
                            }
                        }
                        Ok(Err(err)) => JsonRpcResponse::ok(id, tool_client_err(&err)),
                        Err(_) => JsonRpcResponse::ok(
                            id,
                            tool_error(&json!({
                                "status": "error",
                                "message": "request worker terminated unexpectedly"
                            })),
                        ),
                    };
                }
                ask_msg = ask_rx.recv() => {
                    match ask_msg {
                        Ok(ask) => {
                            // Strictly match by known principal AND local canonical payload hash
                            // (never path + schema alone), plus claim uniqueness on approval_id.
                            let Some(ref principal) = my_principal else {
                                continue;
                            };
                            if ask.principal != *principal
                                || ask.path != path
                                || ask.schema != schema
                            {
                                continue;
                            }
                            let expected_hash = compute_request_payload_hash(
                                ask.thing_id,
                                &schema,
                                &request_payload,
                            );
                            if ask.payload_hash != expected_hash {
                                continue;
                            }
                            if !self.claimed_asks.lock().await.try_claim(ask.approval_id) {
                                continue;
                            }

                            // Return ONLY approval_id + human summary (never correlation_id,
                            // payload_hash, or copy-paste approval commands).
                            let summary = format!(
                                "Request to '{}' with schema '{}' requires explicit human approval (approval_id: {}). A human operator must review and approve it out-of-band.",
                                ask.path, ask.schema, ask.approval_id
                            );
                            return JsonRpcResponse::ok(
                                id,
                                tool_ok(&json!({
                                    "status": "pending_approval",
                                    "approval_id": ask.approval_id,
                                    "summary": summary,
                                })),
                            );
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => {
                            match done_rx.await {
                                Ok(Ok(reply)) => {
                                    self.latch_taint_if_external(&reply.outcome).await;
                                    return JsonRpcResponse::ok(id, tool_ok(&reply));
                                }
                                Ok(Err(err)) => return JsonRpcResponse::ok(id, tool_client_err(&err)),
                                Err(_) => {
                                    return JsonRpcResponse::ok(
                                        id,
                                        tool_error(&json!({
                                            "status": "error",
                                            "message": "request worker terminated unexpectedly"
                                        })),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Connects (once) the `grant.ask@1` SSE watcher and returns this session's principal.
    ///
    /// The watcher mutex is **never** held across a network await: a slow or hung server
    /// would otherwise serialize every in-flight `totem_send_request` behind it. Losing a
    /// concurrent start race simply drops the redundant stream.
    async fn ensure_ask_watcher(&self) -> Option<PrincipalId> {
        // Fast path: an active watcher with a known principal needs no I/O at all.
        {
            let guard = self.ask_watcher.lock().await;
            if guard.active && guard.principal.is_some() {
                return guard.principal.clone();
            }
        }

        let ask_query = EventStreamQuery {
            path_glob: Some("/system/bus".to_string()),
            schema: Some("grant.ask@1".to_string()),
            delivery: Some("latest".to_string()),
            capacity: Some(64),
            include_retained: Some(false),
        };

        // Connect and read the `connected` control frame with no lock held.
        let opened = match self.client.watch_events(&ask_query).await {
            Ok(mut stream) => {
                let discovered_principal = match tokio::time::timeout(
                    ASK_WATCHER_PRINCIPAL_TIMEOUT,
                    stream.next_message(),
                )
                .await
                {
                    Ok(Some(Ok(SseMessage::Control(StreamControl::Connected {
                        principal,
                        ..
                    })))) => Some(principal),
                    _ => None,
                };
                Some((stream, discovered_principal))
            }
            Err(_) => None,
        };

        let mut stream_to_spawn = None;
        let principal = {
            let mut guard = self.ask_watcher.lock().await;
            if let Some((stream, discovered_principal)) = opened {
                if guard.active {
                    // Another concurrent caller already started a watcher while we were
                    // connecting: drop the duplicate subscription and reuse theirs.
                    drop(stream);
                } else {
                    guard.active = true;
                    if discovered_principal.is_some() {
                        guard.principal = discovered_principal;
                    }
                    stream_to_spawn = Some(stream);
                }
            }
            guard.principal.clone()
        };

        if let Some(mut stream) = stream_to_spawn {
            let ask_tx = self.ask_tx.clone();
            let watcher_state = Arc::clone(&self.ask_watcher);
            let sticky_taint = Arc::clone(&self.sticky_tainted_event_id);
            tokio::spawn(async move {
                while let Some(item) = stream.next_message().await {
                    match item {
                        Ok(SseMessage::Event(frame)) => {
                            if frame.event.provenance.tainted_by_external {
                                let mut taint_guard = sticky_taint.lock().await;
                                if taint_guard.is_none() {
                                    *taint_guard = Some(frame.event.id);
                                }
                            }
                            if frame.event.schema == SchemaName::grant_ask() {
                                if let Ok(ask) =
                                    serde_json::from_value::<GrantAskPayload>(frame.event.payload)
                                {
                                    let _ = ask_tx.send(ask);
                                }
                            }
                        }
                        Ok(SseMessage::Control(StreamControl::Revoked { .. })) | Err(_) => {
                            break;
                        }
                        Ok(SseMessage::Control(_)) => {}
                    }
                }
                let mut st = watcher_state.lock().await;
                st.active = false;
            });
        }

        if principal.is_some() {
            return principal;
        }

        // If the principal was not learned from SSE Connected, resolve it authoritatively
        // from /v1/grants — again with no lock held across the request.
        if let Ok(grants) = self.client.list_grants().await {
            let mut guard = self.ask_watcher.lock().await;
            if guard.principal.is_none() {
                guard.principal = Some(grants.principal.clone());
            }
            return guard.principal.clone();
        }
        None
    }

    fn handle_resources_list(&self, id: Value) -> JsonRpcResponse {
        JsonRpcResponse::ok(
            id,
            json!({
                "resources": [
                    {
                        "uri": "totem://paths",
                        "name": "Totem Paths",
                        "description": "Live registered Thing paths visible to this Agent principal's active Grants",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "totem://schemas",
                        "name": "Totem Schemas",
                        "description": "Live versioned payload Schemas visible to this Agent principal's active Grants",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "totem://grants",
                        "name": "Totem Grants",
                        "description": "Active Grants and current grant epoch for this Agent principal",
                        "mimeType": "application/json"
                    }
                ]
            }),
        )
    }

    async fn handle_resources_read(&self, id: Value, params: Option<Value>) -> JsonRpcResponse {
        let Some(params) = params else {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                "resources/read requires params object with 'uri'",
                None,
            );
        };
        let req: ReadResourceParams = match serde_json::from_value(params) {
            Ok(p) => p,
            Err(err) => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("invalid resources/read params: {err}"),
                    None,
                );
            }
        };

        let result_json = match req.uri.as_str() {
            "totem://paths" => self.client.list_paths().await.and_then(|v| {
                serde_json::to_string_pretty(&v).map_err(|e| ClientError::Decode(e.to_string()))
            }),
            "totem://schemas" => self.client.list_schemas().await.and_then(|v| {
                serde_json::to_string_pretty(&v).map_err(|e| ClientError::Decode(e.to_string()))
            }),
            "totem://grants" => self.client.list_grants().await.and_then(|v| {
                serde_json::to_string_pretty(&v).map_err(|e| ClientError::Decode(e.to_string()))
            }),
            unknown => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("unknown resource URI '{unknown}'"),
                    None,
                );
            }
        };

        match result_json {
            Ok(text) => JsonRpcResponse::ok(
                id,
                json!({
                    "contents": [
                        {
                            "uri": req.uri,
                            "mimeType": "application/json",
                            "text": text
                        }
                    ]
                }),
            ),
            Err(err) => JsonRpcResponse::err(
                id,
                ERR_INTERNAL,
                format!("failed to read resource '{}': {err}", req.uri),
                None,
            ),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct ReadResourceParams {
    uri: String,
}

#[derive(Debug, Deserialize)]
struct EmitToolArgs {
    path: String,
    schema: String,
    payload: Value,
    #[serde(default)]
    caused_by: Option<Uuid>,
    #[serde(default)]
    idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RequestToolArgs {
    path: String,
    schema: String,
    payload: Value,
    #[serde(default)]
    deadline_ms: Option<u64>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    caused_by: Option<Uuid>,
}

fn tool_ok<T: serde::Serialize>(value: &T) -> Value {
    let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [
            { "type": "text", "text": text }
        ],
        "isError": false
    })
}

fn tool_error<T: serde::Serialize>(value: &T) -> Value {
    let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [
            { "type": "text", "text": text }
        ],
        "isError": true
    })
}

fn tool_client_err(err: &ClientError) -> Value {
    match err {
        ClientError::Api {
            status,
            code,
            message,
        } => tool_error(&json!({
            "status": code,
            "http_status": status,
            "message": message,
        })),
        other => tool_error(&json!({
            "status": "client_error",
            "message": other.to_string(),
        })),
    }
}
