//! `totem-protocol`: Schema-first public client-server API contract and OpenAPI 3.1 generator.
//!
//! All domain types are imported directly from `totem-core` (single source of truth;
//! zero hand-duplicated mirror DTOs). Web, Mobile, CLI, TUI, MCP, and third-party
//! clients generate typed SDKs from [`openapi_spec()`] and `docs/openapi/v1.json`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{IntoParams, Modify, OpenApi, ToSchema};
use uuid::Uuid;

// Re-export core primitives directly so consumers use one canonical vocabulary.
pub use totem_core::{
    AdapterHealth, AdapterManifest, AdapterStatus, BusAction, BusId, Causality, CorrelationId,
    DeliveryClass, EgressRule, Event, EventId, EventKind, Grant, GrantApprovalPayload,
    GrantAskPayload, GrantConstraints, GrantEffect, GrantEpoch, GrantTarget, Origin, Path,
    PathGlob, PrincipalId, PrincipalKind, Provenance, RateLimit, RejectionReason, RouteFilter,
    RouteRole, SafetyClass, SandboxCapability, Schema, SchemaName, SchemaPattern, SecretMode,
    StreamCapabilityToken, SubscriberClass, ThingId, ThingRecord,
};

/// Response returned by `GET /v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HealthResponse {
    pub status: String,
    pub bus_id: BusId,
    pub adapters_running: usize,
}

/// SSE data frame emitted under `event: totem` for each delivered Event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EventFrame {
    pub id: EventId,
    pub event: Event,
}

/// SSE control frame emitted under `event: control` for stream lifecycle transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamControl {
    Connected {
        principal: PrincipalId,
        grant_epoch: GrantEpoch,
    },
    Heartbeat {
        timestamp: DateTime<Utc>,
    },
    Revoked {
        reason: String,
    },
    Lagged {
        dropped: u64,
    },
}

/// Query parameters accepted by `GET /v1/events`.
///
/// Note: `SubscriberClass` is fixed per principal at registration and cannot be
/// overridden via query parameters (C5).
#[derive(Debug, Clone, Default, Serialize, Deserialize, IntoParams, ToSchema)]
pub struct EventStreamQuery {
    /// Path glob filter (defaults to `/**`).
    pub path_glob: Option<String>,
    /// Schema pattern filter (`*`, `family`, or `family@major`; defaults to `*`).
    pub schema: Option<String>,
    /// Delivery class: `latest` (default) or `reliable`.
    pub delivery: Option<String>,
    /// Bounded queue capacity (defaults to 64).
    pub capacity: Option<usize>,
    /// Whether to replay matching in-memory retained events on connect (defaults to `true`).
    pub include_retained: Option<bool>,
}

/// Request body for `POST /v1/events`.
///
/// `thing_id` is resolved authoritatively from `path` in the `PathTree` (C1), and
/// `origin` is stamped authoritatively by the bus from the authenticated principal's
/// registered `PrincipalKind` (C4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EmitEventRequest {
    pub path: Path,
    pub schema: SchemaName,
    pub payload: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caused_by: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

/// Response body for `POST /v1/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EmitEventResponse {
    pub event_id: EventId,
}

/// Request body for `POST /v1/requests`.
///
/// `thing_id` is resolved authoritatively from `path` in the `PathTree` (C1), and
/// `origin` is stamped authoritatively by the bus from the authenticated principal's
/// registered `PrincipalKind` (C4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SubmitRequestBody {
    pub path: Path,
    pub schema: SchemaName,
    pub payload: serde_json::Value,
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caused_by: Option<EventId>,
}

fn default_deadline_ms() -> u64 {
    5_000
}

/// Response body for `POST /v1/requests` containing either the adapter's `Response`
/// or the bus's synthetic `Rejection` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RequestResponse {
    pub correlation_id: CorrelationId,
    pub outcome: Event,
}

/// Response body for `GET /v1/paths` (filtered by the authenticated principal's grants).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PathsResponse {
    pub paths: Vec<ThingRecord>,
}

/// Response body for `GET /v1/schemas` (filtered by the authenticated principal's grants).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SchemasResponse {
    pub schemas: Vec<Schema>,
}

/// Response body for `GET /v1/grants` returning the authenticated principal's own grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GrantsResponse {
    pub principal: PrincipalId,
    pub grant_epoch: GrantEpoch,
    pub grants: Vec<Grant>,
}

/// Request body for `POST /v1/approvals/{id}` bound to `correlation_id` and `payload_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApprovalDecisionRequest {
    pub correlation_id: CorrelationId,
    /// Canonical SHA-256 hex digest from `grant.ask@1` preventing approval replay.
    pub payload_hash: String,
    pub expires_at: DateTime<Utc>,
    pub approved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response body for `POST /v1/approvals/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApprovalDecisionResponse {
    pub approval_id: Uuid,
    pub event_id: EventId,
    pub approved: bool,
}

/// Uniform error envelope returned by HTTP endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiErrorResponse {
    pub code: String,
    pub message: String,
}

// OpenAPI path specifications (single source of truth for all HTTP endpoints).
#[allow(dead_code)]
mod openapi_paths {
    use super::*;

    #[utoipa::path(
        get,
        path = "/v1/health",
        tag = "system",
        responses(
            (status = 200, description = "Bus and server adapter health", body = HealthResponse)
        )
    )]
    pub fn get_health() {}

    #[utoipa::path(
        get,
        path = "/v1/openapi.json",
        tag = "system",
        responses(
            (status = 200, description = "OpenAPI 3.1 specification JSON", body = serde_json::Value)
        )
    )]
    pub fn get_openapi() {}

    #[utoipa::path(
        get,
        path = "/v1/events",
        tag = "events",
        params(EventStreamQuery),
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Server-Sent Events stream of EventFrame and StreamControl", content_type = "text/event-stream", body = EventFrame),
            (status = 400, description = "Invalid path_glob, schema, or delivery query parameter", body = ApiErrorResponse),
            (status = 401, description = "Missing, expired, or revoked capability token", body = ApiErrorResponse),
            (status = 403, description = "Requested filter exceeds capability token scope", body = ApiErrorResponse)
        )
    )]
    pub fn stream_events() {}

    #[utoipa::path(
        post,
        path = "/v1/events",
        tag = "events",
        request_body = EmitEventRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 202, description = "Event accepted and routed by EventBus", body = EmitEventResponse),
            (status = 400, description = "Invalid path, unregistered schema, or causality loop", body = ApiErrorResponse),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorResponse),
            (status = 403, description = "Denied by GrantTable or capability token scope", body = ApiErrorResponse),
            (status = 429, description = "Grant rate limit exceeded", body = ApiErrorResponse),
            (status = 503, description = "Reliable subscriber queue is full (backpressure)", body = ApiErrorResponse)
        )
    )]
    pub fn emit_event() {}

    #[utoipa::path(
        post,
        path = "/v1/requests",
        tag = "requests",
        request_body = SubmitRequestBody,
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Correlated Response or synthetic Rejection event", body = RequestResponse),
            (status = 400, description = "Invalid request body, unknown path, or unregistered schema", body = ApiErrorResponse),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorResponse),
            (status = 403, description = "Capability token scope exceeded or reserved schema", body = ApiErrorResponse),
            (status = 429, description = "Pending request or ask limit exceeded", body = ApiErrorResponse)
        )
    )]
    pub fn submit_request() {}

    #[utoipa::path(
        get,
        path = "/v1/paths",
        tag = "discovery",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Thing paths visible to the authenticated principal", body = PathsResponse),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorResponse)
        )
    )]
    pub fn list_paths() {}

    #[utoipa::path(
        get,
        path = "/v1/schemas",
        tag = "discovery",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Schemas visible to the authenticated principal", body = SchemasResponse),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorResponse)
        )
    )]
    pub fn list_schemas() {}

    #[utoipa::path(
        get,
        path = "/v1/grants",
        tag = "grants",
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Authenticated principal's active grants and epoch", body = GrantsResponse),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorResponse)
        )
    )]
    pub fn list_grants() {}

    #[utoipa::path(
        post,
        path = "/v1/approvals/{id}",
        tag = "grants",
        params(
            ("id" = Uuid, Path, description = "Pending Ask approval_id from grant.ask@1")
        ),
        request_body = ApprovalDecisionRequest,
        security(("bearer_capability" = [])),
        responses(
            (status = 200, description = "Approval decision recorded and applied", body = ApprovalDecisionResponse),
            (status = 400, description = "Mismatched correlation_id, payload_hash, or expired approval", body = ApiErrorResponse),
            (status = 401, description = "Unauthorized or revoked token", body = ApiErrorResponse),
            (status = 403, description = "Principal not permitted to approve Ask requests", body = ApiErrorResponse),
            (status = 404, description = "Pending approval_id not found", body = ApiErrorResponse)
        )
    )]
    pub fn submit_approval() {}
}

struct BearerSecurityAddon;

impl Modify for BearerSecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bearer_capability",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .bearer_format("totem_cap_<base64url>")
                        .description(Some(
                            "Short-lived capability token bound to (principal, grant_epoch, expires_at).",
                        ))
                        .build(),
                ),
            );
        }
    }
}

/// Complete OpenAPI 3.1 specification generated directly from `totem-core` and `totem-protocol`.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Totem API",
        version = "1.0.0",
        description = "Schema-first public client-server HTTP + SSE API for Totem. Generated directly from totem-core primitives."
    ),
    modifiers(&BearerSecurityAddon),
    paths(
        openapi_paths::get_health,
        openapi_paths::get_openapi,
        openapi_paths::stream_events,
        openapi_paths::emit_event,
        openapi_paths::submit_request,
        openapi_paths::list_paths,
        openapi_paths::list_schemas,
        openapi_paths::list_grants,
        openapi_paths::submit_approval,
    ),
    components(schemas(
        // Protocol envelopes
        HealthResponse,
        EventFrame,
        StreamControl,
        EventStreamQuery,
        EmitEventRequest,
        EmitEventResponse,
        SubmitRequestBody,
        RequestResponse,
        PathsResponse,
        SchemasResponse,
        GrantsResponse,
        ApprovalDecisionRequest,
        ApprovalDecisionResponse,
        ApiErrorResponse,
        // Core primitives (derived directly from totem-core, zero duplication)
        ThingId,
        totem_core::Path,
        PathGlob,
        ThingRecord,
        SchemaName,
        SchemaPattern,
        SafetyClass,
        SubscriberClass,
        Schema,
        EventId,
        CorrelationId,
        BusId,
        Origin,
        Provenance,
        Causality,
        RejectionReason,
        EventKind,
        Event,
        PrincipalId,
        PrincipalKind,
        BusAction,
        EgressRule,
        SecretMode,
        SandboxCapability,
        GrantEffect,
        GrantTarget,
        RateLimit,
        GrantConstraints,
        Grant,
        GrantEpoch,
        GrantAskPayload,
        GrantApprovalPayload,
        StreamCapabilityToken,
        DeliveryClass,
        RouteFilter,
        RouteRole,
        AdapterManifest,
        AdapterStatus,
        AdapterHealth,
    ))
)]
pub struct ApiDoc;

/// Returns the structured `utoipa::openapi::OpenApi` document.
pub fn openapi_document() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}

/// Returns the complete OpenAPI 3.1.0 specification as a `serde_json::Value`.
pub fn openapi_spec() -> serde_json::Value {
    serde_json::to_value(openapi_document()).expect("OpenAPI spec serialization cannot fail")
}

/// Returns a deterministic pretty-printed OpenAPI 3.1.0 JSON string (for `docs/openapi/v1.json`).
pub fn openapi_spec_pretty() -> String {
    let mut s = serde_json::to_string_pretty(&openapi_spec())
        .expect("OpenAPI spec pretty serialization cannot fail");
    s.push('\n');
    s
}
